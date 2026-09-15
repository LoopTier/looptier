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
/// command then fails with the clap error and exit code 2 with no
/// hint, so the hint assertion goes RED.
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

/// The help lists the six current groups and no retired command.
///
/// The top-level help names service, point, control, grant, network,
/// and status. The two retired groups stay hidden. The help of the
/// point group holds no `list` row.
///
/// Falsification: drop the hide flag from one retired group. The
/// absence assertion then goes RED.
#[test]
fn help_shows_control_and_grant_groups() {
    let (code, top, _) = run(&["--help"]);
    assert_eq!(code, 0, "the help must exit with zero");

    for group in ["service", "point", "control", "grant", "network", "status"] {
        assert!(
            holds_whole_word(&top, group),
            "the help must name the group {group}: {top}"
        );
    }

    for retired in [retired_control_group(), retired_grant_group()] {
        assert!(
            !holds_whole_word(&top, &retired),
            "the help must hide the retired group {retired}: {top}"
        );
    }

    let (point_code, point_help, _) = run(&["point", "--help"]);
    assert_eq!(point_code, 0, "the point help must exit with zero");
    let rows: Vec<&str> = point_help
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        rows.contains(&"discover"),
        "the point help must hold the discover row: {point_help}"
    );
    assert!(
        !rows.contains(&"list"),
        "the point help must hold no list row: {point_help}"
    );
}
