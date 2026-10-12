//! CLI tests of `service logs` on Linux: the wrap of `journalctl` with
//! the flags of the argument map, the pass-through of its output and
//! exit code, and the message of a missing tool.
//!
//! A fake `journalctl` of the harness records its arguments and prints
//! two JSON lines. No real journal is read: the run through the real
//! tool is a live case of the evidence run.

#![cfg(target_os = "linux")]

mod common;

use common::{FAKE_JOURNAL_LINES, FakeTools};
use std::process::Command;
use tempfile::TempDir;

/// An `lptr service logs` command with the fake tools first on `PATH`.
fn logs_cmd(tools: &FakeTools, only: bool, data_dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    cmd.env_clear()
        .env("LPTR_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env("PATH", tools.path_env(only))
        .args(["service", "logs"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd
}

/// The base call of every row: `--user -u lptr.service --no-pager`.
const BASE: &str = "journalctl --user -u lptr.service --no-pager";

/// `service logs` wraps `journalctl` with the flags of the argument map.
/// The output and the exit code of the tool pass through.
///
/// Each form runs once. The record of the fake tool holds the argument
/// list of each call. The output of the tool reaches stdout of the
/// command as it is, with stdout on a pipe. The exit code of the
/// command is the code of the tool. Without `journalctl` on `PATH` the
/// command fails with exit 1 and names the tool.
///
/// Falsification: pass `-n 10` instead of `-n 100` without the flag.
/// The first row goes RED.
#[test]
fn wraps_journalctl_with_the_flags() {
    let data_dir = TempDir::new().unwrap();
    let tools = FakeTools::builder().write();
    let rows: [(&[&str], &str); 5] = [
        (&[], "-n 100"),
        (&["-n", "50"], "-n 50"),
        (&["-n", "0", "-f"], "-n 0 -f"),
        (&["--since", "10m", "--json"], "-n 100 --since -10m -o json"),
        (&["--json", "-f"], "-f -o json"),
    ];
    for (index, (args, tail)) in rows.iter().enumerate() {
        let output = logs_cmd(&tools, false, data_dir.path())
            .args(*args)
            .output()
            .expect("the lptr binary must start");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            FAKE_JOURNAL_LINES.to_vec(),
            "{args:?}: the output of the tool passes through"
        );
        assert!(stderr.is_empty(), "{args:?}: stderr is empty: {stderr}");
        let records = tools.records();
        assert_eq!(records.len(), index + 1, "one call per form: {records:?}");
        assert_eq!(records[index], format!("{BASE} {tail}"), "{args:?}");
    }

    // A timestamp passes as one argument, and the exit code of the tool
    // is the exit code of the command.
    let failing = FakeTools::builder().journalctl_exit(3).write();
    let output = logs_cmd(&failing, false, data_dir.path())
        .args(["--since", "2026-10-10 12:00"])
        .output()
        .expect("the lptr binary must start");
    assert_eq!(output.status.code(), Some(3), "the code of the tool");
    assert_eq!(
        failing.records(),
        vec![format!("{BASE} -n 100 --since 2026-10-10 12:00")]
    );

    // A `--since` outside the two forms is a usage error.
    let output = logs_cmd(&tools, false, data_dir.path())
        .args(["--since", "soon"])
        .output()
        .expect("the lptr binary must start");
    assert_eq!(output.status.code(), Some(2), "a usage error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("soon"), "the value is named: {stderr}");
    assert_eq!(tools.records().len(), 5, "no call for a usage error");

    // Without the tool on PATH: exit 1 with `tool_missing` and the name.
    let missing = FakeTools::builder().without_journalctl().write();
    let output = logs_cmd(&missing, true, data_dir.path())
        .output()
        .expect("the lptr binary must start");
    assert_eq!(output.status.code(), Some(1), "a missing tool is exit 1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("error: ") && stderr.contains("journalctl is not on PATH"),
        "the message names the tool: {stderr}"
    );
    assert!(output.stdout.is_empty(), "nothing on stdout");
    assert!(missing.records().is_empty(), "no tool ran");
}
