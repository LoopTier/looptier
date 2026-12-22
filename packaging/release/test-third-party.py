#!/usr/bin/env python3
"""Test third-party.py, the script that writes the license list.

Usage: test-third-party.py

Each test makes small components in a temporary folder. No test starts
cargo or go, and no test reads the network. The license texts of the
fixtures are files of the tree. The tests of the targets and of the build
tags read release.yml and build.rs of the tree.

Exit codes:
  0  no test failed
  1  one test or more failed
"""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TREE = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location("third_party", HERE / "third-party.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

MIT = (HERE / "licenses/MIT.txt").read_text()
APACHE = (TREE / "LICENSE-APACHE").read_text()
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]


class ThirdPartyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="third-party-test.")
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)

    def component(self, name, license, files, targets=TARGETS):
        root = self.work / name
        root.mkdir()
        for path, text in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        url = f"https://example.org/{name}"
        return tool.Component("rust", name, "1.0.0", root, license, url, targets)

    def fill(self, components, records=None):
        """Fill the components as the script does. Return the failures."""
        records = records or {}
        jobs = [(c, *tool.crate_files(c.root), records.get(c.key)) for c in components]
        return tool.fill_all(jobs, records, TREE)

    def test_a_component_with_no_license_text_fails_with_its_name(self):
        good = self.component("good", "MIT", {"LICENSE": MIT})
        bare = self.component("bare", "MIT", {"src/lib.rs": "// MIT\n"})
        self.assertEqual(self.fill([good, bare]), ["bare 1.0.0: no license text for MIT"])

    def test_a_component_with_no_license_name_and_no_text_fails(self):
        bare = self.component("bare", None, {"README.md": "text\n"})
        self.assertEqual(self.fill([bare]), ["bare 1.0.0: no license text"])

    def test_a_pointer_to_a_license_is_no_license_text(self):
        bare = self.component("bare", "MIT", {"LICENSE": "../LICENSE"})
        self.assertEqual(self.fill([bare]), ["bare 1.0.0: no license text for MIT"])

    def test_each_license_of_an_and_needs_its_text(self):
        half = self.component("half", "MIT AND Apache-2.0", {"LICENSE-MIT": MIT})
        failures = self.fill([half])
        self.assertEqual(failures, ["half 1.0.0: no license text for MIT AND Apache-2.0"])

    def test_a_recorded_text_stands_for_a_missing_one(self):
        bare = self.component("bare", "MIT", {"src/lib.rs": ""})
        record = {"bare 1.0.0": {"texts": ["licenses/MIT.txt"], "reason": "A reason."}}
        self.assertEqual(self.fill([bare], record), [])
        self.assertIn("- bare 1.0.0: A reason.", tool.render([bare], TARGETS))

    def test_a_record_without_its_component_fails(self):
        good = self.component("good", "MIT", {"LICENSE": MIT})
        failures = self.fill([good], {"good 0.9.0": {"texts": ["licenses/MIT.txt"]}})
        self.assertEqual(failures, ["good 0.9.0: the record matches no component"])

    def test_two_components_with_one_text_share_it(self):
        one = self.component("one", "MIT", {"LICENSE": MIT})
        # The same words with other line breaks are the same text.
        two = self.component("two", "MIT", {"LICENSE-MIT": MIT.replace("\n", "\r\n   ")})
        self.assertEqual(self.fill([one, two]), [])
        text = tool.render([two, one], TARGETS)
        self.assertEqual(text.count("Permission is hereby granted"), 1)
        self.assertIn("- one 1.0.0 (LICENSE)\n- two 1.0.0 (LICENSE-MIT)\n", text)
        self.assertIn("- one 1.0.0: MIT; texts 1; https://example.org/one", text)
        self.assertIn("- two 1.0.0: MIT; texts 1; https://example.org/two", text)

    def test_two_copyright_lines_give_two_texts(self):
        one = self.component("one", "MIT", {"LICENSE": "Copyright (c) 2020 One\n\n" + MIT})
        two = self.component("two", "MIT", {"LICENSE": "Copyright (c) 2021 Two\n\n" + MIT})
        self.assertEqual(self.fill([one, two]), [])
        text = tool.render([one, two], TARGETS)
        self.assertEqual(text.count("Permission is hereby granted"), 2)
        self.assertIn("Copyright (c) 2020 One", text)
        self.assertIn("Copyright (c) 2021 Two", text)

    def test_a_choice_uses_one_license_and_keeps_the_notice(self):
        files = {"LICENSE-MIT": MIT, "LICENSE-APACHE": APACHE, "NOTICE": "The notice of dual."}
        dual = self.component("dual", "MIT OR Apache-2.0", files)
        self.assertEqual(self.fill([dual]), [])
        text = tool.render([dual], TARGETS)
        self.assertIn("- dual 1.0.0: MIT [MIT OR Apache-2.0]; texts 1, 2; ", text)
        self.assertNotIn("TERMS AND CONDITIONS FOR USE", text)
        self.assertIn("The notice of dual.", text)

    def test_a_choice_takes_the_license_that_has_a_text(self):
        dual = self.component("dual", "MIT/Apache-2.0", {"LICENSE": APACHE})
        self.assertEqual(self.fill([dual]), [])
        self.assertEqual(dual.used, "Apache-2.0")

    def test_an_unused_text_with_its_own_copyright_line_stays(self):
        files = {"LICENSE-MIT": MIT, "LICENSE-APACHE": "Copyright 2017 Owner, Inc.\n\n" + APACHE}
        dual = self.component("dual", "MIT OR Apache-2.0", files)
        self.assertEqual(self.fill([dual]), [])
        text = tool.render([dual], TARGETS)
        self.assertIn("- dual 1.0.0: MIT [MIT OR Apache-2.0]; texts 1, 2; ", text)
        self.assertIn("- dual 1.0.0 (LICENSE-APACHE, for its copyright line)", text)
        self.assertEqual(dual.extra, 1)

    def test_an_unused_text_with_a_known_copyright_line_goes(self):
        files = {"LICENSE-MIT": "Copyright (c) 2017 Owner, Inc.\n\n" + MIT,
                 "LICENSE-APACHE": APACHE + "\n   Copyright 2017 Owner, Inc.\n"}
        dual = self.component("dual", "MIT OR Apache-2.0", files)
        self.assertEqual(self.fill([dual]), [])
        self.assertNotIn("TERMS AND CONDITIONS FOR USE", tool.render([dual], TARGETS))

    def test_a_license_template_names_no_copyright_owner(self):
        gpl = (HERE / "licenses/GPL-3.0.txt").read_text()
        for text in (APACHE, MIT, gpl, "Copyright (c) <year> <copyright holders>",
                     "Copyright {yyyy} {name of copyright owner}", "copyright license to use"):
            self.assertEqual(tool.copyright_lines(text), set())
        self.assertEqual(tool.copyright_lines("// Copyright (c) 2020, A B. All rights reserved."),
                         tool.copyright_lines("  Copyright \u00a9 2020 A B"))

    def test_a_third_party_file_is_a_license_file(self):
        for name in ("THIRD_PARTY", "THIRDPARTYNOTICES", "third-party.txt"):
            files = {"LICENSE": MIT, name: "The notice of a third person."}
            crate = self.component(name.lower(), "MIT", files)
            self.assertEqual(self.fill([crate]), [])
            self.assertIn("The notice of a third person.", tool.render([crate], TARGETS))
        self.assertFalse(tool.is_license_file(Path("third_party.rs")))

    def test_a_module_with_an_embedded_file_needs_a_record(self):
        module = self.component("module", None, {"LICENSE": MIT})
        module.embedded = {"build/font.woff2"}
        cause = "module 1.0.0: the record and the source differ for the embedded files "
        self.assertEqual(self.fill([module]), [cause + "build/font.woff2"])
        record = {"module 1.0.0": {"embeds": {"build/font.woff2": "a font"}}}
        self.assertEqual(self.fill([module], record), [])
        record["module 1.0.0"]["embeds"]["build/old.js"] = "web code"
        self.assertEqual(self.fill([module], record), [cause + "build/old.js"])

    def test_the_web_code_of_a_module_has_the_targets_of_the_module(self):
        module = self.component("module", None, {"LICENSE": MIT}, TARGETS[1:])
        entry = {"name": "font", "version": "2.0", "in": "module 1.0.0", "license": "MIT",
                 "url": "https://example.org/font", "texts": ["licenses/MIT.txt"]}
        jobs = tool.web_jobs([entry], [module])
        self.assertEqual(tool.fill_all(jobs, {}, TREE), [])
        self.assertIn("- font 2.0 (macOS only): MIT; texts 1; in module; ",
                      tool.render([jobs[0][0]], TARGETS))
        with self.assertRaisesRegex(tool.Failure, "font 2.0: the record names no linked module"):
            tool.web_jobs([entry], [])

    def test_a_record_with_a_path_that_does_not_exist_fails(self):
        crate = self.component("crate", "MIT", {"LICENSE": MIT})
        for key in ("parts", "unused"):
            self.assertEqual(self.fill([crate], {"crate 1.0.0": {key: {"c/COPYING": "code"}}}), [
                "crate 1.0.0: the record names c/COPYING, and the source holds no such license file"])
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"texts": ["licenses/none.txt"]}}),
                         ["crate 1.0.0: the recorded text licenses/none.txt is missing"])
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"xml_copyright": ["p/*.xml"]}}),
                         ["crate 1.0.0: no protocol file for p/*.xml"])

    def test_the_build_matrix_has_exactly_the_known_targets(self):
        good = (TREE / ".github/workflows/release.yml").read_text()
        flow = self.work / ".github/workflows/release.yml"
        flow.parent.mkdir(parents=True)
        flow.write_text(good)
        self.assertEqual(sorted(tool.release_facts(self.work)[0]), sorted(tool.GO_TARGETS))
        entry = "          - target: aarch64-apple-darwin\n            runner: "
        self.assertEqual(good.count(entry), 1)
        other_order = entry.replace("            runner", "            os: macos\n            runner")
        for bad in (good.replace(entry, other_order),
                    good.replace(entry, entry.replace("aarch64-apple", "riscv64-new"))):
            flow.write_text(bad)
            with self.assertRaisesRegex(tool.Failure, "the build targets are"):
                tool.release_facts(self.work)

    def test_each_build_tag_of_the_build_script_is_read(self):
        script = (TREE / "crates/lptr-transport/build.rs").read_text()
        self.assertEqual(tool.build_tags(script, {"net-tailcat", "net-tailscale"}), "looptier_tailcat")
        self.assertEqual(tool.build_tags(script, set()), "")
        for bad in (script + '(cfg!(feature = "new"),\n "new_tag")', "no tag"):
            with self.assertRaisesRegex(tool.Failure, "cannot read each build tag"):
                tool.build_tags(bad, set())

    def main(self, collect, *options):
        """Run main with the stand-in collect. Return its exit code and stderr."""
        with mock.patch.object(tool, "collect", collect), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            return tool.main([*options, str(self.work)]), errors.getvalue()

    def test_the_check_compares_and_writes_nothing(self):
        good = self.component("good", "MIT", {"LICENSE": MIT})
        self.assertEqual(self.fill([good]), [])
        collect = mock.Mock(return_value=([good], TARGETS))
        file = self.work / "THIRD-PARTY.md"
        file.write_text(f"# Title\n\n{tool.BEGIN}\nold list\n")
        code, errors = self.main(collect, "--check")
        self.assertEqual(code, 1)
        self.assertIn("THIRD-PARTY.md is stale", errors)
        self.assertIn("old list", file.read_text())
        self.assertEqual(self.main(collect), (0, ""))
        self.assertIn("- good 1.0.0: MIT; ", file.read_text())
        self.assertEqual(self.main(collect, "--check"), (0, ""))
        self.assertEqual([p.name for p in self.work.glob(".THIRD-PARTY*")], [])

    def test_a_failed_command_exits_2_and_a_wrong_component_exits_1(self):
        with self.assertRaisesRegex(tool.ToolFailure, "exited 3:\nthe cause"):
            tool.run(["sh", "-c", "echo the cause >&2; exit 3"], self.work)
        with self.assertRaisesRegex(tool.ToolFailure, "no-such-program failed"):
            tool.run(["no-such-program"], self.work)
        code, errors = self.main(mock.Mock(side_effect=tool.ToolFailure("cargo tree exited 101")))
        self.assertEqual((code, errors), (2, "third-party: cargo tree exited 101\n"))
        code, errors = self.main(mock.Mock(side_effect=tool.Failure("a: cause\nb: cause")))
        self.assertEqual((code, errors), (1, "third-party: a: cause\nthird-party: b: cause\n"))

    def test_a_failed_write_keeps_the_old_file(self):
        file = self.work / "THIRD-PARTY.md"
        file.write_text("old")
        with mock.patch.object(tool.os, "replace", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                tool.write_file(file, "new")
        self.assertEqual(file.read_text(), "old")
        self.assertEqual([p.name for p in self.work.iterdir()], ["THIRD-PARTY.md"])

    def test_a_license_file_of_a_part_needs_a_record(self):
        files = {"LICENSE": MIT, "c/COPYING": "Copyright 2020 Part\n" + MIT}
        crate = self.component("crate", "MIT", files)
        self.assertEqual(self.fill([crate]), ["crate 1.0.0: no record names the license file c/COPYING"])
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"parts": {"c/COPYING": "the C code"}}}), [])
        text = tool.render([crate], TARGETS)
        self.assertIn("- crate 1.0.0 (the C code)", text)
        self.assertIn("Copyright 2020 Part", text)

    def test_a_protocol_file_gives_its_copyright_element(self):
        protocol = "<protocol>\n<copyright>\n  Copyright 2020 A &lt;a@example.org&gt;\n</copyright>\n"
        crate = self.component("crate", "MIT", {"LICENSE": MIT, "p/a.xml": protocol})
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"xml_copyright": ["p/*.xml"]}}), [])
        self.assertIn("\nCopyright 2020 A <a@example.org>\n", tool.render([crate], TARGETS))

    def test_lgpl_brings_the_text_of_gpl(self):
        lgpl = (TREE / "vendor/easytier-core/LICENSE").read_text()
        crate = self.component("crate", "LGPL-3.0-or-later", {"LICENSE": lgpl})
        self.assertEqual(self.fill([crate]), [])
        text = tool.render([crate], TARGETS)
        self.assertIn(": LGPL-3.0\n", text)
        self.assertIn(": GPL-3.0\n", text)

    def test_a_go_package_takes_the_files_up_to_its_module(self):
        root = self.work / "module"
        for path in ("LICENSE", "a/b/LICENSE.txt", "a/b/x.go", "other/LICENSE"):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(MIT)
        self.assertEqual(tool.package_files(root, [root / "a/b"]), ["LICENSE", "a/b/LICENSE.txt"])

    def test_a_component_of_one_system_names_it(self):
        mac = self.component("mac", "MIT", {"LICENSE": MIT}, TARGETS[1:])
        self.assertEqual(self.fill([mac]), [])
        self.assertIn("- mac 1.0.0 (macOS only): MIT; ", tool.render([mac], TARGETS))

    def test_the_fence_is_longer_than_a_fence_in_the_text(self):
        self.assertEqual(tool.fence("a\n````\nb"), "`````")

    def test_the_hand_written_part_stays(self):
        old = f"# Title\n\n{tool.BEGIN}\nold list\n"
        self.assertEqual(tool.replace_generated(old, "new\n"), f"# Title\n\n{tool.BEGIN}\n\nnew\n")
        with self.assertRaises(tool.Failure):
            tool.replace_generated("# Title\n", "new\n")

    def test_each_text_file_has_a_record(self):
        records = (HERE / "third-party.json").read_text()
        json.loads(records)
        for path in sorted((HERE / "licenses").rglob("*")):
            name = path.relative_to(HERE).as_posix()
            if path.is_file() and name != "licenses/GPL-3.0.txt":
                self.assertIn(f'"{name}"', records)


if __name__ == "__main__":
    unittest.main(verbosity=2)
