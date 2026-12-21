//! The release scan `packaging/release/hook-scan.sh` against the source
//! tree.
//!
//! The scan runs on the `lptr` binary before a release upload. This crate
//! builds that binary, so its tests hold the check of the scan. The test
//! reads the script and the source files from the workspace, then runs
//! the script with `sh` on small files in a temporary folder.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The root folder of the workspace.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The path of the scan script.
fn script() -> PathBuf {
    workspace().join("packaging/release/hook-scan.sh")
}

/// The names of the list of the script. Each line between the two
/// `NAMES` marks is a name, unless it is empty or a comment.
fn listed_names(text: &str) -> BTreeSet<String> {
    let (_, rest) = text.split_once("<<'NAMES'\n").expect("the list starts");
    let (list, _) = rest.split_once("\nNAMES\n").expect("the list ends");
    list.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Each word in `text` that starts with `prefix` and goes on with upper
/// case letters, digits, and `_`.
fn prefixed_words(text: &str, prefix: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(at) = rest.find(prefix) {
        let tail = &rest[at + prefix.len()..];
        let len = tail
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(tail.len());
        if len > 0 {
            out.insert(format!("{prefix}{}", &tail[..len]));
        }
        rest = &tail[len..];
    }
}

/// Each Rust file under `folder`, at any depth.
fn rust_files(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("a source folder") {
        let path = entry.expect("a folder entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The Go build tag of the test hooks.
const HOOKS_TAG: &str = "looptier_testhooks";

/// Whether the build line of a Go file needs the tag [`HOOKS_TAG`].
///
/// The build line can stand after a comment, but always before the
/// package clause. The check reads a list of tags with `&&` only. It
/// refuses each other form that names the tag, so no file is lost.
fn needs_hooks_tag(text: &str) -> bool {
    let Some(rule) = text
        .lines()
        .take_while(|line| !line.starts_with("package "))
        .find_map(|line| line.strip_prefix("//go:build "))
    else {
        return false;
    };
    assert!(
        !rule.contains(HOOKS_TAG) || !rule.contains(['|', '(']),
        "the check cannot read the build line {rule:?}"
    );
    rule.split("&&").any(|tag| tag.trim() == HOOKS_TAG)
}

/// The hook names of the source tree.
///
/// - Each `//export` name and each `LOOPTIER_` variable of a Go file
///   whose build line needs the tag `looptier_testhooks`.
/// - Each `LPTR_TEST_` variable of a `src` folder of a crate. A test
///   feature reads its variables there. A name of a test module is in
///   the list too. No release build holds it, so the scan cannot fail
///   on it.
fn source_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let go = workspace().join("crates/lptr-transport/go");
    let mut go_files = 0;
    for entry in std::fs::read_dir(&go).expect("the Go folder") {
        let path = entry.expect("a folder entry").path();
        if path.extension().is_none_or(|ext| ext != "go") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a Go file");
        if !needs_hooks_tag(&text) {
            continue;
        }
        go_files += 1;
        for line in text.lines() {
            if let Some(name) = line.strip_prefix("//export ") {
                names.insert(name.trim().to_string());
            }
        }
        prefixed_words(&text, "LOOPTIER_", &mut names);
    }
    assert!(go_files > 0, "a Go file holds the test hooks");

    let mut files = Vec::new();
    for entry in std::fs::read_dir(workspace().join("crates")).expect("the crates") {
        let src = entry.expect("a crate").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a Rust file");
        prefixed_words(&text, "LPTR_TEST_", &mut names);
    }
    names
}

/// Run `script` with `sh` on `binary`, with no stdin.
fn scan(script: &Path, binary: &Path) -> Output {
    Command::new("sh")
        .arg(script)
        .arg(binary)
        .stdin(Stdio::null())
        .output()
        .expect("sh runs")
}

/// The exit code and the stderr text of one scan.
fn code_and_stderr(output: &Output) -> (Option<i32>, String) {
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The list of the scan holds each hook name of the source tree. The
/// check finds more than the two names of the first list.
///
/// Wrong product: a list without `TsnetDialHoldArm`. The difference then
/// holds that name, and the first assertion goes RED.
#[test]
fn the_list_holds_each_hook_name_of_the_source() {
    let text = std::fs::read_to_string(script()).expect("the script");
    let listed = listed_names(&text);
    let source = source_names();
    let missing: Vec<&String> = source.difference(&listed).collect();
    assert!(missing.is_empty(), "the scan lacks {missing:?}");
    for name in [
        "TsnetDialHoldArm",
        "TsnetSendTestConn",
        "TsnetTestTrackedConn",
        "TailcatTestToken",
        "LPTR_TEST_SERVICE_MANAGER",
        "LOOPTIER_TSNET_TEST_START_DELAY_MS",
    ] {
        assert!(source.contains(name), "the source check finds {name}");
    }
    assert!(source.len() >= 60, "{} names", source.len());
}

/// A file with no hook name passes. A file with one hook name fails
/// with exit 1 and names it. A missing or unreadable file gives exit 2.
///
/// Wrong product: a list that lacks one name of the source. The file
/// with that name then passes with exit 0, and the loop goes RED.
#[test]
fn the_scan_finds_each_hook_name() {
    let dir = tempfile::TempDir::new().expect("a folder");
    let clean = dir.path().join("clean.bin");
    std::fs::write(&clean, b"\x7fELF\0lptr 0.1.0\0LPTR_DATA_DIR\0").expect("a file");
    let output = scan(&script(), &clean);
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let file = dir.path().join("hook.bin");
    for name in source_names() {
        std::fs::write(&file, format!("\0\x01{name}\0\x02")).expect("a file");
        let (code, stderr) = code_and_stderr(&scan(&script(), &file));
        assert_eq!(code, Some(1), "{name}: {stderr}");
        assert!(
            stderr.contains(&format!("holds the test hook name {name}\n")),
            "{name}: {stderr}"
        );
    }

    let (code, stderr) = code_and_stderr(&scan(&script(), &dir.path().join("none.bin")));
    assert_eq!(code, Some(2), "a missing file: {stderr}");
    let closed = dir.path().join("closed.bin");
    std::fs::write(&closed, b"TsnetDialHoldArm").expect("a file");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
        .expect("the file closes");
    let (code, stderr) = code_and_stderr(&scan(&script(), &closed));
    assert_eq!(code, Some(2), "an unreadable file: {stderr}");
}

/// A copy of the script with a changed list.
fn script_copy(dir: &Path, name: &str, change: impl Fn(&str) -> String) -> PathBuf {
    let text = std::fs::read_to_string(script()).expect("the script");
    let changed = change(&text);
    assert_ne!(changed, text, "the change applies");
    let path = dir.join(name);
    std::fs::write(&path, changed).expect("a script copy");
    path
}

/// An empty list and a failed list command give exit 2 before the
/// search. The file holds a hook name, and the stdin is empty. A search
/// with no pattern would thus pass with exit 0.
///
/// Wrong product: a scan with no check of the list. The empty list then
/// gives exit 0, and the first assertion goes RED.
#[test]
fn the_scan_refuses_an_empty_or_failed_list() {
    let dir = tempfile::TempDir::new().expect("a folder");
    let binary = dir.path().join("hook.bin");
    std::fs::write(&binary, b"TsnetDialHoldArm").expect("a file");

    let empty = script_copy(dir.path(), "empty.sh", |text| {
        let (head, rest) = text.split_once("<<'NAMES'\n").expect("the list starts");
        let (_, tail) = rest.split_once("\nNAMES\n").expect("the list ends");
        format!("{head}<<'NAMES'\n# no name\nNAMES\n{tail}")
    });
    let (code, stderr) = code_and_stderr(&scan(&empty, &binary));
    assert_eq!(code, Some(2), "an empty list: {stderr}");
    assert!(
        stderr.contains("the list of test hook names is empty"),
        "{stderr}"
    );

    let failed = script_copy(dir.path(), "failed.sh", |text| {
        text.replace("hook_names() {\n", "hook_names() {\n    return 3\n")
    });
    let (code, stderr) = code_and_stderr(&scan(&failed, &binary));
    assert_eq!(code, Some(2), "a failed list: {stderr}");
    assert!(
        stderr.contains("the list of test hook names failed"),
        "{stderr}"
    );
}
