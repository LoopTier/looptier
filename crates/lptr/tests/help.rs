//! Command-line tests of the help text of the default Point rows.

mod common;

use common::lptr_cmd;
use tempfile::TempDir;

/// The connect rows: each takes an optional Point and the network flag.
const CONNECT_ROWS: [[&str; 2]; 8] = [
    ["point", "ping"],
    ["terminal", "exec"],
    ["terminal", "result"],
    ["terminal", "new"],
    ["terminal", "attach"],
    ["terminal", "list"],
    ["terminal", "show"],
    ["terminal", "stop"],
];

/// Run `lptr <row> --help`, require exit 0, and return the stdout.
fn help_of(data_dir: &std::path::Path, row: &[&str]) -> String {
    let output = lptr_cmd(data_dir)
        .args(row)
        .arg("--help")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the help must run");
    assert_eq!(output.status.code(), Some(0), "{row:?}: the help exits 0");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The help of each row shows the optional Point and its flags.
///
/// Every connect row shows `[<point>]` and `--network <name>`. `point
/// paths` shows `[<point>]` and no `--network`. `point use` shows
/// `[<point>]` and `--clear`.
///
/// The usage line of a row is a fixed text. The case therefore reads
/// the option line of the flag, which clap writes from the argument.
///
/// Falsification: rename the flag of `NetworkArg` in `main.rs` to
/// `--net`. Every connect row then goes RED on the option line.
#[test]
fn default_point_rows() {
    let tmp = TempDir::new().expect("a data directory");
    for row in CONNECT_ROWS {
        let text = help_of(tmp.path(), &row);
        assert!(
            text.contains("[<point>]"),
            "{row:?}: the optional Point: {text}"
        );
        assert!(
            text.contains("--network <name>"),
            "{row:?}: the network flag: {text}"
        );
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with("--network <name>")),
            "{row:?}: the option line of the network flag: {text}"
        );
    }

    let paths = help_of(tmp.path(), &["point", "paths"]);
    assert!(
        paths.contains("[<point>]"),
        "paths: the optional Point: {paths}"
    );
    assert!(
        !paths.contains("--network"),
        "paths: no network flag: {paths}"
    );

    let used = help_of(tmp.path(), &["point", "use"]);
    assert!(
        used.contains("[<point>]"),
        "use: the optional Point: {used}"
    );
    assert!(used.contains("--clear"), "use: the clear flag: {used}");
}

/// The help of `file rm` names both Ctrl-C ends of a removal.
///
/// Falsification: drop the Ctrl-C paragraph from the `Rm` doc comment
/// in `main.rs`. The help then lacks the sentences, and the test goes
/// RED.
#[test]
fn file_rm_names_ctrl_c() {
    let tmp = TempDir::new().expect("a data directory");
    let text = help_of(tmp.path(), &["file", "rm"]);
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for sentence in [
        "The first Ctrl-C stops the removal before its next path.",
        "The command prints the count of the removed paths and exits 1.",
        "The second Ctrl-C ends the command at once with exit 130.",
    ] {
        assert!(flat.contains(sentence), "{sentence}: {text}");
    }
}

/// The help of each `service` row with `--force` shows the catalog text
/// on the option line of the flag.
///
/// Falsification: let `localize_help` in `main.rs` match the group name
/// `services`. The flag then has no help text and the option line
/// assertion goes RED.
#[test]
fn service_force_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    assert_eq!(
        cat.service_force_help(),
        "End the open terminal sessions of this Point (Linux)."
    );
    for (action, text) in [
        ("install", cat.service_force_help_reinstall()),
        ("uninstall", cat.service_force_help()),
        ("stop", cat.service_force_help()),
        ("restart", cat.service_force_help()),
    ] {
        let output = lptr_cmd(tmp.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .args(["service", action, "--help"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the help must run");
        assert_eq!(output.status.code(), Some(0), "{action}: the help exits 0");
        let help = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = help.lines().map(str::trim).collect();
        let index = lines
            .iter()
            .position(|line| line.starts_with("--force"))
            .unwrap_or_else(|| panic!("{action}: an option line for --force: {help}"));
        // The long help puts the text on the line below the flag.
        let same_line = lines[index].trim_start_matches("--force").trim_start();
        let shown = if same_line.is_empty() {
            lines.get(index + 1).copied().unwrap_or_default()
        } else {
            same_line
        };
        assert_eq!(shown, text, "{action}: the help text of --force: {help}");
    }
}
