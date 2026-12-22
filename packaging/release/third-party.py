#!/usr/bin/env python3
"""Write the generated part of THIRD-PARTY.md, the license list of lptr.

Usage: third-party.py [--check] [--fetch] [<tree>]

<tree>    the source tree, the tree of this script by default
--check   write nothing; compare the file with a new list
--fetch   let cargo and go download a missing source into their caches

The list names each third-party component that lptr links or embeds, for
the targets of the build matrix in .github/workflows/release.yml:

- The Rust crates: the normal dependencies of the package lptr with the
  default features, from "cargo tree". A crate that only a build script
  uses runs at build time, so it is not in the list. The same rule holds
  for a procedural macro, which runs inside the compiler.
- The Rust standard library, with the crates that it links.
- The Go modules of the packages that the c-archive links, from
  "go list -deps". The script uses the staged source, the module file,
  and the build tags of crates/lptr-transport/build.rs.
- The Go standard library and runtime.

The license texts come from the source of each component. The file
third-party.json beside this script records each exception:

  license        the license expression of a crate that names none, or the
                 one license that the archive takes from an offer
  texts          texts for a component whose source holds none.
                 "licenses/..." is a file beside this script, "tree:" starts
                 at the source tree, and "source:" at the component.
  reason         why the texts are there; the list prints it
  parts          license files below the top folder of a crate, for a part
                 that the program holds
  unused         license files of parts that the program does not hold
  xml_copyright  protocol files whose <copyright> element is a notice

The script stops when a component has no text for its license, when a
crate holds a license file below its top folder that no record names, or
when a record names no component. A new version of a recorded component
needs a new look at its record.

Exit codes:
  0  the script wrote the file, or the file is up to date (--check)
  1  a component or a record is wrong, or the file is stale (--check).
     stderr names each cause.
  2  a usage error, or cargo, go, or git failed
"""

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BEGIN = "<!-- The script packaging/release/third-party.py writes each line below this one. -->"
# Go names of the release targets.
GO_TARGETS = {
    "x86_64-unknown-linux-gnu": ("linux", "amd64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64"),
    "armv7-unknown-linux-gnueabihf": ("linux", "arm"),
    "aarch64-apple-darwin": ("darwin", "arm64"),
    "x86_64-apple-darwin": ("darwin", "amd64"),
}
# The archive takes the first license of this order that a component
# offers with its text.
PREFERENCE = ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Zlib"]
LICENSE_NAME = re.compile(
    r"(^|[-_.])(licen[cs]es?|copying|copyright|notices?|unlicense|patents)([-_.]|$)", re.I
)
# A file with one of these endings is code or configuration.
CODE_ENDINGS = (".rs", ".go", ".c", ".h", ".yml", ".yaml", ".py", ".sh", ".json", ".toml", ".tmpl")
TIMEOUT = 900


class Failure(Exception):
    """A component or a record is wrong."""


class ToolFailure(Exception):
    """An external program failed."""


class Component:
    """One third-party component with its source folder."""

    def __init__(self, kind, name, version, root, license=None, url="", targets=()):
        self.kind = kind
        self.name = name
        self.version = version
        self.root = Path(root)
        self.license = license
        self.url = url
        self.targets = set(targets)
        # (label, text) of each license and notice text.
        self.texts = []
        self.used = ""
        # The licenses of the parts that the used license does not name.
        self.part_licenses = []
        self.reason = ""

    @property
    def key(self):
        return f"{self.name} {self.version}".strip()


def flat(text):
    return " ".join(text.split())


def identify(text):
    """Return the set of SPDX names of the full license texts in a text."""
    t = flat(text).lower().replace("“", '"').replace("”", '"')
    found = set()
    if re.search(r"apache license version 2\.0,? january 2004", t):
        if "llvm exceptions to the apache 2.0 license" in t:
            found.add("Apache-2.0 WITH LLVM-exception")
        else:
            found.add("Apache-2.0")
    if "permission is hereby granted, free of charge, to any person obtaining a copy" in t:
        if "permission notice" in t:
            found.add("MIT")
        else:
            found.add("MIT-0")
    if re.search(r"permission to use, copy, modify,? (and/or|and) distribute this software", t):
        found.add("ISC" if "copyright notice and this permission notice appear" in t else "0BSD")
    if "permission to use, copy, modify, distribute, and sell this software" in t:
        found.add("HPND-sell-variant")
    if "redistribution and use in source and binary forms" in t:
        found.add("BSD-3-Clause" if "endorse or promote products" in t else "BSD-2-Clause")
    if "altered source versions must be plainly marked" in t:
        found.add("Zlib")
    for phrase, name in (
        ("boost software license - version 1.0", "BSL-1.0"),
        ("this is free and unencumbered software released into the public domain", "Unlicense"),
        ("unicode license v3", "Unicode-3.0"),
        ("mozilla public license version 2.0", "MPL-2.0"),
        ("gnu lesser general public license version 3, 29 june 2007", "LGPL-3.0"),
        ("gnu general public license version 3, 29 june 2007", "GPL-3.0"),
        ("gnu general public license version 2, june 1991", "GPL-2.0"),
        ("community data license agreement - permissive - version 2.0", "CDLA-Permissive-2.0"),
        ("cc0 1.0 universal", "CC0-1.0"),
        ("do what the fuck you want to public license", "WTFPL"),
    ):
        if phrase in t:
            found.add(name)
    return found


def base(name):
    return re.sub(r"-(only|or-later)$", "", name)


def parse(expression):
    """Parse an SPDX expression into nested ("AND"|"OR", [...]) tuples."""
    tokens = re.findall(r"\(|\)|[^\s()/]+|/", expression)
    tokens = ["OR" if t == "/" else t for t in tokens]

    def read_or():
        items = [read_and()]
        while tokens and tokens[0] == "OR":
            tokens.pop(0)
            items.append(read_and())
        return items[0] if len(items) == 1 else ("OR", items)

    def read_and():
        items = [read_one()]
        while tokens and tokens[0] == "AND":
            tokens.pop(0)
            items.append(read_one())
        return items[0] if len(items) == 1 else ("AND", items)

    def read_one():
        if not tokens:
            raise Failure(f"cannot read the license expression {expression!r}")
        token = tokens.pop(0)
        if token == "(":
            inner = read_or()
            if not tokens or tokens.pop(0) != ")":
                raise Failure(f"cannot read the license expression {expression!r}")
            return inner
        if token in (")", "AND", "OR", "WITH"):
            raise Failure(f"cannot read the license expression {expression!r}")
        if tokens and tokens[0] == "WITH" and len(tokens) > 1:
            tokens.pop(0)
            token = f"{token} WITH {tokens.pop(0)}"
        return token

    tree = read_or()
    if tokens:
        raise Failure(f"cannot read the license expression {expression!r}")
    return tree


def names(tree):
    if isinstance(tree, str):
        return {tree}
    return set().union(*(names(item) for item in tree[1]))


def choose(tree, have):
    """Return the licenses that the archive uses, or None without a text."""
    if isinstance(tree, str):
        return [tree] if base(tree) in have else None
    picks = [choose(item, have) for item in tree[1]]
    if tree[0] == "AND":
        if None in picks:
            return None
        return list(dict.fromkeys(name for pick in picks for name in pick))

    def rank(pick):
        return max(PREFERENCE.index(n) if n in PREFERENCE else len(PREFERENCE) for n in pick)

    return min((pick for pick in picks if pick is not None), key=rank, default=None)


def is_license_file(path):
    return bool(LICENSE_NAME.search(path.name)) and not path.name.lower().endswith(CODE_ENDINGS)


def read_text(path):
    data = path.read_bytes()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    lines = [line.rstrip() for line in text.replace("\f", "\n").splitlines()]
    return "\n".join(lines).strip("\n")


def crate_files(root):
    """Return the license files at the top of a crate, and those below."""
    top, below = [], []
    for folder, folders, files in os.walk(root):
        folders.sort()
        here = Path(folder)
        for name in sorted(files):
            path = here / name
            relative = path.relative_to(root)
            # A folder LICENSES at the top holds the texts of the crate.
            if len(relative.parts) == 2 and relative.parts[0] == "LICENSES":
                top.append(relative.as_posix())
            elif is_license_file(path):
                (top if len(relative.parts) == 1 else below).append(relative.as_posix())
    return top, below


def package_files(root, folders):
    """Return the license files beside the Go packages, up to the module."""
    seen = set()
    for folder in map(Path, folders):
        while folder not in seen:
            seen.add(folder)
            if folder == root:
                break
            folder = folder.parent
    found = [p for d in seen for p in d.iterdir() if is_license_file(p) and p.is_file()]
    return sorted(p.relative_to(root).as_posix() for p in found)


def recorded_text(component, entry, tree):
    if entry.startswith("source:"):
        return component.root / entry[len("source:"):]
    if entry.startswith("tree:"):
        return tree / entry[len("tree:"):]
    return HERE / entry


def fill(component, top, below, record, tree):
    """Read the texts of a component and choose its license."""
    record = record or {}
    parts, unused = record.get("parts", {}), record.get("unused", {})
    for path in list(parts) + list(unused):
        if path not in below and path not in top:
            raise Failure(f"the record names {path}, and the source holds no such license file")
    open_files = [p for p in below if p not in parts and p not in unused]
    if open_files:
        raise Failure(f"no record names the license file {', '.join(open_files)}")

    own = [(p, read_text(component.root / p)) for p in top if p not in unused]
    for entry in record.get("texts", []):
        path = recorded_text(component, entry, tree)
        if not path.is_file():
            raise Failure(f"the recorded text {entry} is missing")
        own.append((path.name, read_text(path)))
    own = [(label, text) for label, text in own if text]
    have = set().union(*(identify(text) for _, text in own)) if own else set()

    # The record can select one license of the offer of the crate.
    expression = component.license or record.get("license")
    if expression:
        expression_tree = parse(expression)
        used = choose(parse(record.get("license") or expression), have)
        if used is None:
            raise Failure(f"no license text for {expression}")
        # Leave out a text that belongs only to a license not used.
        refused = {base(n) for n in names(expression_tree)} - {base(n) for n in used}
        own = [(la, te) for la, te in own if not identify(te) or not identify(te) <= refused]
    else:
        used = sorted(have)
        if not used:
            raise Failure("no license text")
        expression = " AND ".join(used)
    component.license = expression
    component.used = " AND ".join(used)
    component.texts = own
    own_count = len(own)

    for path, what in sorted(parts.items()):
        component.texts.append((what, read_text(component.root / path)))
    for pattern in record.get("xml_copyright", []):
        files = sorted(component.root.glob(pattern))
        if not files:
            raise Failure(f"no protocol file for {pattern}")
        for path in files:
            match = re.search(r"<copyright>(.*?)</copyright>", read_text(path), re.S)
            if not match:
                raise Failure(f"no copyright element in {path.name}")
            # The element holds XML text, for example "&lt;" for "<".
            notice = html.unescape(match.group(1)).strip()
            lines = [line.strip() for line in notice.splitlines()]
            component.texts.append((path.name, "\n".join(lines)))
    in_parts = set().union(*(identify(text) for _, text in component.texts[own_count:]))
    component.part_licenses = sorted(in_parts - {base(name) for name in used})
    # LGPL-3.0 adds its terms to GPL-3.0, so both texts are necessary.
    if any("LGPL-3.0" in identify(text) for _, text in component.texts):
        component.texts.append(("GPL-3.0", read_text(HERE / "licenses/GPL-3.0.txt")))
    component.reason = record.get("reason", "")


def run(command, cwd, env=None):
    try:
        result = subprocess.run(
            [str(c) for c in command],
            cwd=cwd,
            env={**os.environ, **(env or {})},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ToolFailure(f"{command[0]} failed: {error}") from error
    if result.returncode != 0:
        words = " ".join(str(c) for c in command[:3])
        raise ToolFailure(f"{words} exited {result.returncode}:\n{result.stderr.strip()}")
    return result.stdout


def release_facts(tree):
    text = (tree / ".github/workflows/release.yml").read_text()
    targets = re.findall(r"- target: (\S+)\n\s+runner:", text)
    rust = re.search(r'RUST_VERSION: "([^"]+)"', text)
    unknown = [t for t in targets if t not in GO_TARGETS]
    if not targets or not rust or unknown:
        raise Failure(f"release.yml: cannot read the targets or the Rust version {unknown}")
    return targets, rust.group(1)


def rust_components(tree, targets, fetch):
    """Return the crates of lptr and the features of lptr-transport."""
    flags = ["--locked"] + ([] if fetch else ["--offline"])
    manifest = ["--manifest-path", tree / "Cargo.toml"]
    data = json.loads(run(["cargo", "metadata", "--format-version", "1", *flags, *manifest], tree))
    members = set(data["workspace_members"])
    packages = {}
    for package in data["packages"]:
        key = (package["name"], package["version"])
        if key in packages:
            raise Failure(f"two sources give the crate {' '.join(key)}")
        packages[key] = package
    components, features = {}, set()
    for target in targets:
        lines = run(
            ["cargo", "tree", *flags, *manifest, "--package", "lptr", "--target", target,
             "--edges", "normal,no-proc-macro", "--prefix", "none", "--no-dedupe",
             "--format", "{p}|{f}"],
            tree,
        ).splitlines()
        for line in sorted(set(filter(None, lines))):
            words, feature_list = line.rsplit("|", 1)
            name, version = words.split()[:2]
            package = packages[(name, version[1:])]
            if name == "lptr-transport":
                features.update(feature_list.split(","))
            if package["id"] in members:
                continue
            if (name, version) not in components:
                components[(name, version)] = Component(
                    "rust", name, version[1:], Path(package["manifest_path"]).parent,
                    package["license"], crate_url(package, tree))
            components[(name, version)].targets.add(target)
    return list(components.values()), features


def crate_url(package, tree):
    source = package["source"]
    if source is None:
        folder = Path(package["manifest_path"]).parent.relative_to(tree).as_posix()
        return f"`{folder}`, a changed copy"
    if source.startswith("registry+"):
        return f"https://crates.io/crates/{package['name']}/{package['version']}"
    url, commit = source[len("git+"):].split("#")
    return f"{url.split('?')[0]}, commit {commit[:7]}"


def std_components(record, version, targets):
    if record["version"] != version:
        raise Failure(
            f"the record is for Rust {record['version']}, and the release uses Rust {version}")
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    sources = sorted((cargo / "registry/src").glob("*"))
    result = []
    for name, number in record["crates"].items():
        root = next((s / f"{name}-{number}" for s in sources if (s / f"{name}-{number}").is_dir()), None)
        if root is None:
            raise Failure(f"the cargo cache has no source of {name} {number}")
        license = re.search(r'^license = "([^"]+)"', (root / "Cargo.toml").read_text(), re.M)
        result.append(Component("rust-std", name, number, root, license and license.group(1),
                                f"https://crates.io/crates/{name}/{number}", targets))
    std = Component("rust-std", "Rust standard library", version, result[0].root.parent,
                    record["license"], f"https://github.com/rust-lang/rust, tag {version}", targets)
    return std, result


def go_components(tree, targets, features, fetch, stage):
    """Return (component, package folders) for the modules and for Go."""
    crate = tree / "crates/lptr-transport"
    submodule = tree / "third_party/libtailscale"
    if not (submodule / "tailscale.go").is_file():
        raise Failure("the submodule third_party/libtailscale is missing")
    shutil.copytree(submodule, stage, ignore=shutil.ignore_patterns(".git"))
    for path in sorted((crate / "go").iterdir()):
        shutil.copyfile(path, stage / path.name)
    go_mod = (stage / "go.mod").read_text()
    go = re.search(r"^toolchain go(\S+)", go_mod, re.M) or re.search(r"^go (\S+)", go_mod, re.M)
    pairs = re.findall(r'cfg!\(feature = "([^"]+)"\), "([^"]+)"', (crate / "build.rs").read_text())
    if not go or not pairs:
        raise Failure("cannot read the Go version or the build tags of lptr-transport")
    tags = ",".join(tag for feature, tag in pairs if feature in features)
    env = {"CGO_ENABLED": "1", "GOTOOLCHAIN": f"go{go.group(1)}", "GOFLAGS": "-mod=readonly",
           "GOARM": "7", "GOWORK": "off"}
    if not fetch:
        env["GOPROXY"] = "off"
    commit = run(["git", "-c", "safe.directory=*", "-C", tree, "ls-tree", "HEAD",
                  "third_party/libtailscale"], tree).split()[2]
    goroot = Path(run(["go", "env", "GOROOT"], stage, env).strip())
    form = ("{{if .Standard}}std||{{else}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}"
            "{{end}}|{{.Dir}}")
    modules, std = {}, (Component("go-std", "Go standard library and runtime", go.group(1),
                                  goroot, None, "https://go.dev", targets), set())
    for target in targets:
        system, machine = GO_TARGETS[target]
        output = run(["go", "list", "-deps", "-tags", tags, "-f", form, "."], stage,
                     {**env, "GOOS": system, "GOARCH": machine})
        for line in output.splitlines():
            path, version, root, folder = line.split("|")
            if path == "std":
                std[1].add(folder)
                continue
            if path not in modules:
                url = f"https://pkg.go.dev/{path}@{version}"
                if not version:
                    version, url = f"commit {commit[:7]}", f"https://{path}"
                modules[path] = (Component("go", path, version, root, None, url), set())
            modules[path][0].targets.add(target)
            modules[path][1].add(folder)
    return std, list(modules.values())


def fence(text):
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def scope(component, targets):
    if component.targets == set(targets):
        return ""
    for word, label in (("linux", "Linux"), ("darwin", "macOS")):
        if component.targets == {t for t in targets if word in t}:
            return f" ({label} only)"
    return f" (only {', '.join(t for t in targets if t in component.targets)})"


SECTIONS = (
    ("rust", "Rust crates"),
    ("rust-std", "Rust standard library"),
    ("go", "Go modules"),
    ("go-std", "Go standard library and runtime"),
)


def render(components, targets):
    """Return the generated part. Each different text stands one time."""
    components = sorted(components, key=lambda c: (c.kind, c.name.lower(), c.name, c.version))
    texts = {}
    for component in components:
        for label, text in component.texts:
            title = " and ".join(sorted(identify(text))) or "Notice"
            entry = texts.setdefault(flat(text), {"title": title, "text": text, "users": {}})
            users = entry["users"].setdefault((component.kind, component.key), (component, []))
            if label not in users[1]:
                users[1].append(label)
    ordered = sorted(texts.values(), key=lambda e: (e["title"] == "Notice", e["title"]))
    number = {id(entry): i for i, entry in enumerate(ordered, 1)}
    of_component = {}
    for entry in ordered:
        for component, _ in entry["users"].values():
            of_component.setdefault((component.kind, component.key), []).append(number[id(entry)])

    out = [
        "## List of the components",
        "",
        "Each line gives the component, its version, and the license that the archive",
        "uses. A component that offers a choice has the offer in brackets. The numbers",
        "name the texts of the next section. A line without a limit holds for each of",
        "these targets:",
        "",
        *(f"- `{t}`" for t in targets),
        "",
        "The list holds no crate that only runs at build time, and no procedural macro.",
    ]
    for kind, title in SECTIONS:
        members = [c for c in components if c.kind == kind]
        if not members:
            continue
        out += ["", f"### {title}", ""]
        for c in members:
            offer = "" if c.license == c.used else f" [{c.license}]"
            numbers = ", ".join(map(str, of_component[(c.kind, c.key)]))
            parts = f"; parts under {', '.join(c.part_licenses)}" if c.part_licenses else ""
            out.append(f"- {c.key}{scope(c, targets)}: {c.used}{offer}{parts}; "
                       f"texts {numbers}; {c.url}")
    noted = [c for c in components if c.reason]
    if noted:
        out += ["", "### Notes on the texts", ""]
        out += [f"- {c.key}: {c.reason}" for c in noted]
    out += ["", "## License and notice texts"]
    for entry in ordered:
        out += ["", f"### Text {number[id(entry)]}: {entry['title']}", "", "Used by:", ""]
        lines = [f"- {c.key} ({', '.join(labels)})" for c, labels in entry["users"].values()]
        out += sorted(set(lines), key=lines.index)
        mark = fence(entry["text"])
        out += ["", mark + "text", entry["text"], mark]
    return "\n".join(out) + "\n"


def collect(tree, records, fetch, stage):
    """Return the filled components and the targets. Name each failure."""
    targets, rust = release_facts(tree)
    crates, features = rust_components(tree, targets, fetch)
    std, std_crates = std_components(records["rust_std"], rust, targets)
    go_std, modules = go_components(tree, targets, features, fetch, stage)
    named = records["components"]
    jobs = [(c, *crate_files(c.root), named.get(c.key)) for c in crates]
    # The standard library links the same source as an equal crate of lptr.
    jobs += [(c, *crate_files(c.root), named.get(c.key)) for c in std_crates]
    jobs.append((std, [], [], records["rust_std"]))
    jobs += [(c, package_files(c.root, folders), [], named.get(c.key)) for c, folders in modules]
    jobs.append((go_std[0], package_files(go_std[0].root, go_std[1]), [], records["go_std"]))
    failures = fill_all(jobs, named, tree)
    if failures:
        raise Failure("\n".join(failures))
    return [job[0] for job in jobs], targets


def fill_all(jobs, named, tree):
    failures = []
    for component, top, below, record in jobs:
        try:
            fill(component, top, below, record, tree)
        except Failure as error:
            failures.append(f"{component.key}: {error}")
    known = {job[0].key for job in jobs}
    failures += [f"{key}: the record matches no component" for key in named if key not in known]
    return failures


def replace_generated(old, generated):
    """Keep the hand-written part of the file, up to the marker line."""
    head, marker, _ = old.partition(BEGIN + "\n")
    if not marker:
        raise Failure(f"THIRD-PARTY.md has no line {BEGIN}")
    return head + marker + "\n" + generated


def main(arguments):
    parser = argparse.ArgumentParser(description="Write the license list of lptr.")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("tree", nargs="?", default=HERE.parent.parent, type=Path)
    options = parser.parse_args(arguments)
    tree = options.tree.resolve()
    target_file = tree / "THIRD-PARTY.md"
    try:
        records = json.loads((HERE / "third-party.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="third-party.") as folder:
            components, targets = collect(tree, records, options.fetch, Path(folder) / "stage")
        old = target_file.read_text(encoding="utf-8")
        new = replace_generated(old, render(components, targets))
    except ToolFailure as error:
        print(f"third-party: {error}", file=sys.stderr)
        return 2
    except (Failure, OSError) as error:
        for line in str(error).splitlines():
            print(f"third-party: {line}", file=sys.stderr)
        return 1
    for target in targets:
        count = {kind: sum(c.kind == kind and target in c.targets for c in components)
                 for kind, _ in SECTIONS}
        print(f"{target}: {count['rust']} crates, {count['go']} Go modules")
    if options.check:
        if old != new:
            print("third-party: THIRD-PARTY.md is stale; run third-party.py", file=sys.stderr)
            return 1
        print("THIRD-PARTY.md is up to date")
        return 0
    target_file.write_text(new, encoding="utf-8")
    print(f"wrote THIRD-PARTY.md: {len(new.encode())} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
