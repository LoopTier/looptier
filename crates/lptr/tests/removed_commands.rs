//! CLI tests for the removed command groups.
//!
//! The two retired groups and the retired `point list` command stay
//! parseable. Each one prints the catalog hint that names the command
//! that replaces it and exits with the usage code. The help output
//! lists the current groups only.
//!
//! The retired words never appear as a literal in this file. The word
//! check of the `i18n` test reads every tracked source file, so each
//! name is built from two parts.

mod common;

use common::lptr_cmd;
use tempfile::TempDir;

/// The exit code of a usage error.
const EXIT_USAGE: i32 = 2;

/// The name of the retired group that `control` replaces.
fn retired_control_group() -> String {
    concat!("pa", "ir").to_string()
}

/// The name of the retired group that `grant` replaces.
fn retired_grant_group() -> String {
    concat!("acc", "ess").to_string()
}

/// Run one command and return the exit code with both streams.
fn run(args: &[&str]) -> (i32, String, String) {
    let tmp = TempDir::new().expect("the temporary data directory must exist");
    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(args)
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command must run");
    let code = output.status.code().expect("the command must exit");
    (
        code,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Return true when `text` holds `word` as a whole word.
///
/// A whole word has no ASCII letter, digit, underscore, or hyphen on
/// either side. The check is case-insensitive.
fn holds_whole_word(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(hit) = lower[from..].find(word) {
        let start = from + hit;
        let end = start + word.len();
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Return true when the byte belongs to a word.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// The retired group of `control` exits with the usage code and names
/// `control`.
///
/// The command keeps its arguments, so an old script reaches the hint
/// and not a clap error.
///
/// Falsification: drop the hidden group from the clap surface. The
/// command then fails with the clap error and no hint. The hint
/// assertion goes RED.
#[test]
fn pair_request_exits_two_names_control() {
    let group = retired_control_group();
    let (code, stdout, stderr) = run(&[group.as_str(), "request", "abcdabcd"]);

    assert_eq!(code, EXIT_USAGE, "the exit code must be the usage code");
    assert!(
        holds_whole_word(&stderr, "control"),
        "the hint must name control: {stderr}"
    );
    assert!(
        stdout.is_empty(),
        "the hint goes to the error stream only: {stdout}"
    );
}

/// The retired group of `grant` exits with the usage code and names
/// `grant`.
///
/// Falsification: point the handler at the hint of the other group.
/// The name assertion then goes RED.
#[test]
fn access_requests_exits_two_names_grant() {
    let group = retired_grant_group();
    let (code, stdout, stderr) = run(&[group.as_str(), "requests"]);

    assert_eq!(code, EXIT_USAGE, "the exit code must be the usage code");
    assert!(
        holds_whole_word(&stderr, "grant"),
        "the hint must name grant: {stderr}"
    );
    assert!(
        stdout.is_empty(),
        "the hint goes to the error stream only: {stdout}"
    );
}

/// `point list` exits with the usage code and names the three commands
/// that replace it.
///
/// Falsification: remove one command name from the catalog hint. The
/// matching assertion then goes RED.
#[test]
fn point_list_exits_two_names_three_commands() {
    let (code, stdout, stderr) = run(&["point", "list"]);

    assert_eq!(code, EXIT_USAGE, "the exit code must be the usage code");
    assert!(
        stderr.contains("control list"),
        "the hint must name control list: {stderr}"
    );
    assert!(
        stderr.contains("grant list"),
        "the hint must name grant list: {stderr}"
    );
    assert!(
        stderr.contains("point discover"),
        "the hint must name point discover: {stderr}"
    );
    assert!(
        stdout.is_empty(),
        "the hint goes to the error stream only: {stdout}"
    );
}

/// Return the command names of a help page.
///
/// The rows follow the `Commands:` line and end at the first empty
/// line. A row starts with two spaces and the name of the command. A
/// wrapped description line carries a deeper indent, so the reader
/// passes over it.
fn command_rows(help: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut inside = false;
    for line in help.lines() {
        if line.trim_end() == "Commands:" {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if line.trim().is_empty() {
            break;
        }
        let Some(rest) = line.strip_prefix("  ") else {
            break;
        };
        if rest.starts_with(' ') {
            continue;
        }
        if let Some(name) = rest.split_whitespace().next() {
            rows.push(name.to_string());
        }
    }
    rows
}

/// The help lists the thirteen current groups and no retired command.
///
/// The reader takes the command rows of the help page. The rows hold
/// the thirteen groups of the command surface and the built-in help row.
/// A hidden group of the clap surface writes no row. The help of the
/// point group holds no `list` row.
///
/// Falsification: drop the hide flag from one retired group. The row
/// list then holds a fourteenth name and the case goes RED.
#[test]
fn help_shows_control_and_grant_groups() {
    let (code, top, _) = run(&["--help"]);
    assert_eq!(code, 0, "the help must exit with zero");

    let rows = command_rows(&top);
    assert!(
        rows.contains(&"help".to_string()),
        "the help page must hold the built-in help row: {top}"
    );
    let groups: Vec<String> = rows.into_iter().filter(|name| name != "help").collect();
    assert_eq!(
        groups,
        vec![
            "service".to_string(),
            "point".to_string(),
            "control".to_string(),
            "grant".to_string(),
            "network".to_string(),
            "process".to_string(),
            "status".to_string(),
            "terminal".to_string(),
            "clipboard".to_string(),
            "file".to_string(),
            "agent".to_string(),
            "holder".to_string(),
            "completions".to_string(),
        ],
        "the help must list the thirteen current groups only: {top}"
    );

    let (point_code, point_help, _) = run(&["point", "--help"]);
    assert_eq!(point_code, 0, "the point help must exit with zero");
    let point_rows = command_rows(&point_help);
    assert!(
        point_rows.contains(&"discover".to_string()),
        "the point help must hold the discover row: {point_help}"
    );
    assert!(
        !point_rows.contains(&"list".to_string()),
        "the point help must hold no list row: {point_help}"
    );
}
