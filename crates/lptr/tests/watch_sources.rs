//! Command-line tests of the `--watch` flag on the state commands.
//!
//! Nine state commands take `--watch`. Every other command refuses the
//! flag with the usage error of clap and exit code 2.

mod common;

use common::lptr_cmd;
use tempfile::TempDir;

/// The nine commands that take `--watch`.
const WATCH_ROWS: [&[&str]; 9] = [
    &["status"],
    &["point", "paths"],
    &["process", "list"],
    &["terminal", "list"],
    &["control", "list"],
    &["grant", "list"],
    &["grant", "requests"],
    &["network", "local"],
    &["network", "peers"],
];

/// The three commands that gain `--json`.
const NEW_JSON_ROWS: [&[&str]; 3] = [
    &["grant", "requests"],
    &["network", "local"],
    &["network", "peers"],
];

/// Commands outside the nine, each with `--watch`.
const REFUSED_ROWS: [&[&str]; 5] = [
    &["file", "ls", "a3f9:~", "--watch"],
    &["clipboard", "get", "--watch", "--watch"],
    &["network", "list", "--watch"],
    &["point", "self", "--watch"],
    &["service", "status", "--watch"],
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

/// Whether the help holds the option line of one flag.
fn has_option_line(text: &str, flag: &str) -> bool {
    text.lines().any(|line| line.trim_start().starts_with(flag))
}

/// A command outside the nine refuses `--watch` with the usage error and
/// exit code 2. The help of the nine shows `--watch`, and the help of the
/// three new JSON rows shows `--json`.
///
/// Falsification: give the `watch` field of `NetworkAction::Local` in
/// `main.rs` the long name `follow`. The help assertion of `network
/// local` goes RED.
#[test]
fn refused_outside_the_nine() {
    let tmp = TempDir::new().expect("a data directory");
    for row in REFUSED_ROWS {
        let output = lptr_cmd(tmp.path())
            .args(row)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{row:?}: exit 2: {stderr}");
        assert!(
            stderr.contains("--watch"),
            "{row:?}: the usage error names the flag: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{row:?}: no output");
    }
    let duplicate = lptr_cmd(tmp.path())
        .args(["clipboard", "get", "--watch", "--watch"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command must run");
    let stderr = String::from_utf8_lossy(&duplicate.stderr);
    assert!(
        stderr.contains("cannot be used multiple times"),
        "the second run names the duplicate flag: {stderr}"
    );

    for row in WATCH_ROWS {
        let text = help_of(tmp.path(), row);
        assert!(
            has_option_line(&text, "--watch"),
            "{row:?}: the help shows --watch: {text}"
        );
    }
    for row in NEW_JSON_ROWS {
        let text = help_of(tmp.path(), row);
        assert!(
            has_option_line(&text, "--json"),
            "{row:?}: the help shows --json: {text}"
        );
    }
}
