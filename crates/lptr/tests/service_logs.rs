//! CLI tests of `service logs` on Linux: the wrap of `journalctl` with
//! the flags of the argument map, the pass-through of its output and
//! exit code, and the message of a missing tool.
//!
//! A fake `journalctl` of the harness records its arguments and prints
//! two JSON lines. No real journal is read: the run through the real
//! tool is a live case of the evidence run.
//!
//! The macOS cases select the `log` tool with the manager variable of a
//! test build. A fake `log` records its arguments and prints the lines of
//! `log show` and `log stream`.

#![cfg(target_os = "linux")]

mod common;

use common::{
    FAKE_JOURNAL_LINES, FAKE_LOG_COLUMNS, FAKE_LOG_FILTERING, FakeLog, FakeTools, fake_log_event,
    fake_log_finished,
};
use lptr::service_manager::MANAGER_OVERRIDE_VAR;
use std::io::BufRead;
use std::ops::RangeInclusive;
use std::process::Command;
use std::time::{Duration, Instant};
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

/// The bound of one `service logs` run against the fake `log`.
const RUN_BOUND: Duration = Duration::from_secs(30);

/// The predicate of the unified log for the Service.
const PREDICATE: &str = r#"subsystem == "dev.looptier.lptr""#;

/// An `lptr service logs` command that selects the macOS tool `log`.
fn macos_cmd(tools: &FakeTools, only: bool, data_dir: &std::path::Path) -> Command {
    let mut cmd = logs_cmd(tools, only, data_dir);
    cmd.env(MANAGER_OVERRIDE_VAR, "launchd");
    cmd
}

/// Run `cmd` with `args`, bounded at [`RUN_BOUND`].
fn run_bounded(cmd: Command, args: &[&str]) -> std::process::Output {
    assert_cmd::Command::from_std(cmd)
        .args(args)
        .timeout(RUN_BOUND)
        .output()
        .expect("the lptr binary must start and end in time")
}

/// The record of one fake `log` call: `log` and each argument in brackets.
fn log_call(words: &[&str]) -> String {
    let mut call = "log".to_string();
    for word in words {
        call.push_str(&format!(" [{word}]"));
    }
    call
}

/// The record of `log show` with the base arguments and `tail`.
fn show_call(tail: &[&str]) -> String {
    log_call(
        &[
            &["show", "--predicate", PREDICATE, "--info", "--debug"],
            tail,
        ]
        .concat(),
    )
}

/// The record of `log stream` with the style `style`.
fn stream_call(style: &str) -> String {
    log_call(&[
        "stream",
        "--predicate",
        PREDICATE,
        "--level",
        "debug",
        "--style",
        style,
    ])
}

/// The fake events of `source` with the indices of `range`.
fn events(source: &str, range: RangeInclusive<u32>, json: bool) -> Vec<String> {
    range
        .map(|index| fake_log_event(source, index, json))
        .collect()
}

/// The stdout of `log stream --style compact` with the two fake events.
fn compact_stream() -> Vec<String> {
    let mut lines = vec![FAKE_LOG_FILTERING.to_string(), FAKE_LOG_COLUMNS.to_string()];
    lines.extend(events("stream", 1..=2, false));
    lines
}

/// `service logs` on macOS runs `log show`, `log stream`, or both, with
/// the arguments of the argument map.
///
/// Each form runs once. The record of the fake tool holds the exact
/// argument list of each call. Without `-f` the CLI prints the last N
/// lines of `show`: 100 without `-n`. With `-f`, `-n <N>` keeps the last
/// N lines of `show` and `stream` follows. `-f` alone and `-n 0 -f` run
/// `stream` only. `--since` with `-f` prints the whole window. A minute
/// timestamp reaches `--start` with `:00`; a timestamp with seconds
/// reaches it as given. With `--json` both calls take `--style ndjson`.
/// Every printed line is then one log event. The text line of `stream`
/// and the summary object of `show` do not reach stdout. So `--json -n
/// 2` prints the last two events. Each run exits 0 with an empty stderr.
///
/// Falsification: keep the first N lines in `copy_lines`. The first row
/// goes RED. Print every line with `--json`. The `--json -f` row goes
/// RED. Return after `show` with `-f`. The `-n 3 -f` row goes RED. Keep
/// the summary object. The `--json -n 2` row goes RED. Pass the minute
/// timestamp as given. The minute row goes RED.
#[test]
fn wraps_log_with_the_flags() {
    let data_dir = TempDir::new().unwrap();
    let tools = FakeTools::builder().log_tool(FakeLog::default()).write();
    let compact_1h = show_call(&["--last", "1h", "--style", "compact"]);
    let with_columns = |range| {
        let mut lines = vec![FAKE_LOG_COLUMNS.to_string()];
        lines.extend(events("show", range, false));
        lines
    };
    let rows: Vec<(&[&str], Vec<String>, Vec<String>)> = vec![
        (
            &[],
            vec![compact_1h.clone()],
            events("show", 21..=120, false),
        ),
        (
            &["-n", "50"],
            vec![compact_1h.clone()],
            events("show", 71..=120, false),
        ),
        (
            &["-n", "200"],
            vec![compact_1h.clone()],
            with_columns(1..=120),
        ),
        (&["-n", "0"], vec![compact_1h.clone()], Vec::new()),
        (&["-f"], vec![stream_call("compact")], compact_stream()),
        (
            &["-n", "0", "-f"],
            vec![stream_call("compact")],
            compact_stream(),
        ),
        (
            &["-n", "3", "-f"],
            vec![compact_1h.clone(), stream_call("compact")],
            [events("show", 118..=120, false), compact_stream()].concat(),
        ),
        (
            &["--since", "10m", "--json"],
            vec![show_call(&["--last", "10m", "--style", "ndjson"])],
            events("show", 21..=120, true),
        ),
        (
            &["--json", "-n", "2"],
            vec![show_call(&["--last", "1h", "--style", "ndjson"])],
            events("show", 119..=120, true),
        ),
        (
            &["--since", "2026-10-10 12:00:00"],
            vec![show_call(&[
                "--start",
                "2026-10-10 12:00:00",
                "--style",
                "compact",
            ])],
            events("show", 21..=120, false),
        ),
        (
            &["--since", "2026-10-10 12:05"],
            vec![show_call(&[
                "--start",
                "2026-10-10 12:05:00",
                "--style",
                "compact",
            ])],
            events("show", 21..=120, false),
        ),
        (
            &["--json", "-f"],
            vec![stream_call("ndjson")],
            events("stream", 1..=2, true),
        ),
        (
            &["--since", "2h", "-f", "--json"],
            vec![
                show_call(&["--last", "2h", "--style", "ndjson"]),
                stream_call("ndjson"),
            ],
            [events("show", 1..=120, true), events("stream", 1..=2, true)].concat(),
        ),
        (
            &["-f", "--since", "1d"],
            vec![
                show_call(&["--last", "1d", "--style", "compact"]),
                stream_call("compact"),
            ],
            [with_columns(1..=120), compact_stream()].concat(),
        ),
    ];
    for (args, calls, lines) in rows {
        let before = tools.records().len();
        let output = run_bounded(macos_cmd(&tools, false, data_dir.path()), args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert!(stderr.is_empty(), "{args:?}: stderr is empty: {stderr}");
        assert_eq!(
            tools.records().split_off(before),
            calls,
            "{args:?}: the calls of the tool"
        );
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            lines,
            "{args:?}: the printed lines"
        );
        if args.contains(&"--json") {
            for line in stdout.lines() {
                let value: serde_json::Value = serde_json::from_str(line)
                    .unwrap_or_else(|error| panic!("{args:?}: {line:?} is not JSON: {error}"));
                assert!(value.is_object(), "{args:?}: {line:?} is one object");
                assert!(
                    value.get("eventMessage").is_some(),
                    "{args:?}: {line:?} is a log event"
                );
            }
            assert!(
                !stdout.lines().any(|line| line == fake_log_finished(120)),
                "{args:?}: the summary object of show does not print"
            );
        }
    }
}

/// The exit code of `log` is the exit code of the command, and a missing
/// `log` is `tool_missing`.
///
/// A `show` that fails with 3 gives exit 3, also with `-f`, and no
/// `stream` call follows. A `stream` that fails with 4 gives exit 4,
/// with and without `--json`. Without `log` on `PATH` the command exits
/// 1 and names the tool on stderr. It prints nothing on stdout and calls
/// no tool. That holds for the `show` and the `stream` form.
///
/// Falsification: name `journalctl` in the `tool_missing` error of
/// `run_logs`. The missing tool assertion goes RED. Stream after a
/// failed `show`. The call list of the `-n 5 -f` run goes RED.
#[test]
fn log_exit_codes_and_missing_tool() {
    let data_dir = TempDir::new().unwrap();
    let failing_show = FakeTools::builder()
        .log_tool(FakeLog {
            show_exit: 3,
            ..FakeLog::default()
        })
        .write();
    let compact_1h = show_call(&["--last", "1h", "--style", "compact"]);
    for args in [&["-n", "5"][..], &["-n", "5", "-f"][..]] {
        let before = failing_show.records().len();
        let output = run_bounded(macos_cmd(&failing_show, false, data_dir.path()), args);
        assert_eq!(output.status.code(), Some(3), "{args:?}: the code of show");
        assert_eq!(
            failing_show.records().split_off(before),
            vec![compact_1h.clone()],
            "{args:?}: no stream after a failed show"
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .collect::<Vec<_>>(),
            events("show", 116..=120, false),
            "{args:?}: the kept lines print before the exit"
        );
    }

    let failing_stream = FakeTools::builder()
        .log_tool(FakeLog {
            stream_exit: 4,
            ..FakeLog::default()
        })
        .write();
    for args in [&["-f"][..], &["-f", "--json"][..]] {
        let output = run_bounded(macos_cmd(&failing_stream, false, data_dir.path()), args);
        assert_eq!(
            output.status.code(),
            Some(4),
            "{args:?}: the code of stream"
        );
    }

    let missing = FakeTools::builder().write();
    for args in [&[][..], &["-f"][..]] {
        let output = run_bounded(macos_cmd(&missing, true, data_dir.path()), args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: a missing tool is exit 1"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("error: ") && stderr.contains("log is not on PATH"),
            "{args:?}: the message names the tool: {stderr}"
        );
        assert!(
            !stderr.contains("journalctl"),
            "{args:?}: the message names log only: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}: nothing on stdout");
        assert!(missing.records().is_empty(), "{args:?}: no tool ran");
    }
}

/// A reader that closes the pipe ends `service logs -f --json`.
///
/// The fake `stream` prints 600 events with a 50 ms wait after each.
/// Its own end thus comes after 30 s. The test reads three lines and closes
/// the pipe. The command then ends within 10 s. Its exit code is 141,
/// the code of the tool that `SIGPIPE` ended. The one call is `stream`.
///
/// Falsification: keep the pipe of the tool open until the tool ends in
/// `run_piped`. The bound of the end goes RED.
#[test]
fn log_stream_ends_when_the_reader_closes() {
    let data_dir = TempDir::new().unwrap();
    let tools = FakeTools::builder()
        .log_tool(FakeLog {
            stream_events: 600,
            stream_pause_ms: 50,
            ..FakeLog::default()
        })
        .write();
    let mut cmd = macos_cmd(&tools, false, data_dir.path());
    let mut child = cmd
        .args(["-f", "--json"])
        .spawn()
        .expect("the lptr binary must start");
    let stdout = child.stdout.take().expect("stdout is a pipe");
    let mut reader = std::io::BufReader::new(stdout);
    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("read a stream line");
        assert!(read > 0, "the stream ended early: {lines:?}");
        lines.push(line.trim_end().to_string());
    }
    assert_eq!(lines, events("stream", 1..=3, true), "the first lines");
    drop(reader);

    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the command") {
            break status;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the command did not end within 10 s after the pipe closed");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code(),
        Some(128 + libc::SIGPIPE),
        "the code of the tool"
    );
    assert_eq!(
        tools.records(),
        vec![stream_call("ndjson")],
        "one stream call"
    );
}

/// A reader that closes the pipe ends `service logs -f --json` after one
/// more event.
///
/// The fake `stream` prints 10 events with a 2 s wait after each, and it
/// records each event before its print. The test reads three lines and
/// closes the pipe. The write of the fourth event then fails in the CLI.
/// The CLI sends the tool the signal of a closed pipe, so the tool ends
/// in its wait and prints no fifth event. The command ends within 10 s
/// after the close with exit 141, the code of the tool that `SIGPIPE`
/// ended. The record of the tool holds four events.
///
/// Falsification: in `run_piped`, send no signal after a failed copy.
/// The tool then ends at its own next write, after one more wait, and the
/// record holds five events.
#[test]
fn log_stream_ends_after_one_more_event_when_the_reader_closes() {
    let data_dir = TempDir::new().unwrap();
    let tools = FakeTools::builder()
        .log_tool(FakeLog {
            stream_events: 10,
            stream_pause_ms: 2_000,
            ..FakeLog::default()
        })
        .write();
    let mut cmd = macos_cmd(&tools, false, data_dir.path());
    let mut child = cmd
        .args(["-f", "--json"])
        .spawn()
        .expect("the lptr binary must start");
    let stdout = child.stdout.take().expect("stdout is a pipe");
    let mut reader = std::io::BufReader::new(stdout);
    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("read a stream line");
        assert!(read > 0, "the stream ended early: {lines:?}");
        lines.push(line.trim_end().to_string());
    }
    assert_eq!(lines, events("stream", 1..=3, true), "the first lines");
    drop(reader);

    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the command") {
            break status;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the command did not end within 10 s after the pipe closed");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code(),
        Some(128 + libc::SIGPIPE),
        "the code of the tool"
    );
    assert_eq!(
        tools.stream_events_printed(),
        4,
        "the tool prints the failed event and no more"
    );
    assert_eq!(
        tools.records(),
        vec![stream_call("ndjson")],
        "one stream call"
    );
}
