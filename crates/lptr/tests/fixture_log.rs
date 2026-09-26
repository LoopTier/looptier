//! Tests of the opt-in fixture log of the test fixtures.
//!
//! The log is test code. The fixtures write it when a variable names a
//! file, so other work on the host can prove which process a test owned.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::ServiceProcess;
use common::fixture_log::{End, LOG_VAR, ROUND_VAR, Settings, Tracked, rfc3339};
use serde_json::{Map, Value, json};

/// The variable that lets the inner case run.
const INNER_VAR: &str = "LOOPTIER_FIXTURE_LOG_INNER";

/// The name of the inner case.
const INNER_CASE: &str = "service_process_inner";

/// The bound of one run of the inner case.
const INNER_BOUND: Duration = Duration::from_secs(120);

/// Read every line of a log file as one JSON object.
fn read_lines(path: &Path) -> Vec<Map<String, Value>> {
    std::fs::read_to_string(path)
        .expect("the log must exist")
        .lines()
        .map(|line| match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(fields)) => fields,
            other => panic!("each line must be one JSON object: {other:?}"),
        })
        .collect()
}

/// Report whether a text has the shape of UTC RFC 3339 with milliseconds.
fn is_rfc3339(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22];
    bytes.len() == 24
        && digits.iter().all(|at| bytes[*at].is_ascii_digit())
        && &text[4..5] == "-"
        && &text[10..11] == "T"
        && &text[19..20] == "."
        && text.ends_with('Z')
}

/// Start `sleep 30` as a stand-in for a server.
fn start_sleep() -> (Command, std::process::Child) {
    let mut command = Command::new("sleep");
    command
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("sleep must start");
    (command, child)
}

/// The settings follow the two variables, and the time format holds.
///
/// An unset or empty path turns the log off. An empty round counts as no
/// round. The formatter gives the epoch, a leap day, and a date of this
/// century in UTC RFC 3339 with milliseconds.
///
/// Falsification: let `Settings::from_values` take an empty path. The
/// empty value then turns the log on, and its assertion goes RED.
#[test]
fn settings_follow_the_variables() {
    assert_eq!(
        Settings::from_values(None, Some("r".to_string())),
        None,
        "the log is off when the variable is unset"
    );
    assert_eq!(
        Settings::from_values(Some("".into()), Some("r".to_string())),
        None,
        "the log is off when the variable is empty"
    );
    let on = Settings::from_values(Some("/x/log.jsonl".into()), Some(String::new()))
        .expect("a path turns the log on");
    assert_eq!(on.path, PathBuf::from("/x/log.jsonl"));
    assert_eq!(on.round, None, "an empty round is no round");
    let named = Settings::from_values(Some("/x/log.jsonl".into()), Some("r7".to_string()))
        .expect("a path turns the log on");
    assert_eq!(named.round.as_deref(), Some("r7"));

    assert_eq!(rfc3339(0, 0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(951_782_400, 5), "2000-02-29T00:00:00.005Z");
    assert_eq!(rfc3339(1_790_000_000, 123), "2026-09-21T14:13:20.123Z");
    assert_eq!(rfc3339(4_102_444_799, 999), "2099-12-31T23:59:59.999Z");
}

/// Every line carries its keys, and a stop line proves the end.
///
/// A child `sleep 30` stands in for a server with a known listener and a
/// configuration file. Its start line carries every key of a line:
///
/// - the event, the round, the host, the time, and the name of this test,
/// - the process ID and the kernel start time on Linux,
/// - the absolute program and the arguments,
/// - the listener and the configuration.
///
/// A stop line while the
/// child runs shows `still_alive: true`. After SIGKILL and the reap, the
/// stop line shows the signal and `still_alive: false`. A found process
/// that is no child gives `not_a_child`. The end forms `{"code": n}` and
/// null also hold. The file takes the lines in order.
///
/// Falsification: let `Tracked::still_alive` ignore the end of the
/// process. The stop line after the reap then shows `still_alive: true`,
/// and its assertion goes RED.
#[test]
fn lines_carry_every_field() {
    let dir = tempfile::tempdir().expect("the directory must open");
    let settings = Settings::from_values(
        Some(dir.path().join("log.jsonl").into()),
        Some("round-7".to_string()),
    )
    .expect("a path turns the log on");
    let (command, mut child) = start_sleep();
    let config = dir.path().join("server.yaml");
    let tracked = Tracked::child(&command, &child)
        .listen("127.0.0.1:4242")
        .config(&config);
    let start = tracked.start_line(&settings);
    let running = tracked.stop_line(&settings, End::NotAChild);
    let _ = child.kill();
    let end = End::of_wait(child.wait());
    assert_eq!(end, End::Signal(libc::SIGKILL));
    let stop = tracked.stop_line(&settings, end);
    for line in [&start, &running, &stop] {
        assert!(settings.append(line), "the line must reach the file");
    }

    let lines = read_lines(&settings.path);
    assert_eq!(lines.len(), 3, "one line per append");
    let first = &lines[0];
    let mut keys: Vec<&str> = first.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "args",
            "config",
            "event",
            "exe",
            "host",
            "listen",
            "pid",
            "round",
            "start_time",
            "test",
            "time"
        ]
    );
    assert_eq!(first["event"], "start");
    assert_eq!(first["round"], "round-7");
    assert!(
        first["host"].as_str().is_some_and(|host| !host.is_empty()),
        "{first:?}"
    );
    assert!(first["time"].as_str().is_some_and(is_rfc3339), "{first:?}");
    assert_eq!(first["test"], "lines_carry_every_field");
    assert_eq!(first["pid"], child.id());
    if cfg!(target_os = "linux") {
        assert!(
            first["start_time"].as_str().is_some_and(is_rfc3339),
            "{first:?}"
        );
    } else {
        assert!(first["start_time"].is_null(), "{first:?}");
    }
    let exe = first["exe"].as_str().expect("the program is text");
    assert!(
        Path::new(exe).is_absolute() && exe.ends_with("sleep"),
        "{exe}"
    );
    assert_eq!(first["args"], json!(["30"]));
    assert_eq!(first["listen"], json!(["127.0.0.1:4242"]));
    assert_eq!(first["config"], config.display().to_string());

    assert_eq!(lines[1]["event"], "stop");
    assert_eq!(lines[1]["end"], "not_a_child");
    assert_eq!(lines[1]["still_alive"], true, "the child still ran");
    assert_eq!(lines[1]["start_time"], first["start_time"]);
    assert_eq!(lines[2]["end"], json!({ "signal": libc::SIGKILL }));
    assert_eq!(lines[2]["still_alive"], false, "the reaped child is gone");

    assert_eq!(
        tracked.stop_line(&settings, End::Code(3))["end"],
        json!({ "code": 3 })
    );
    assert!(tracked.stop_line(&settings, End::Unobserved)["end"].is_null());
    assert_eq!(
        tracked.start_line(&settings)["config"],
        config.display().to_string()
    );
    assert!(
        Tracked::child(&command, &child).start_line(&settings)["config"].is_null(),
        "no configuration gives null"
    );

    let (_, mut other) = start_sleep();
    let pid = i32::try_from(other.id()).expect("the process ID must fit");
    // The start of a command returns before the kernel shows its new
    // arguments. The case thus waits for them with a bound.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let (found, found_line) = loop {
        let found = Tracked::found(pid);
        let line = found.start_line(&settings);
        if line["args"] != json!([]) || std::time::Instant::now() > deadline {
            break (found, line);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(found_line["pid"], pid);
    assert_eq!(found_line["args"], json!(["30"]), "{found_line:?}");
    assert!(
        found_line["exe"]
            .as_str()
            .is_some_and(|exe| exe.ends_with("sleep")),
        "{found_line:?}"
    );
    assert!(found.still_alive(), "the found process runs");
    let _ = other.kill();
    let _ = other.wait();
    let gone = found.stop_line(&settings, End::NotAChild);
    assert_eq!(gone["end"], "not_a_child");
    assert_eq!(gone["still_alive"], false);
}

/// Run the inner case in a process of its own, with a log path.
///
/// The variable of the test runner names the inner case, so the lines
/// carry its name.
fn run_inner(log: &Path) -> std::process::Output {
    let exe = std::env::current_exe().expect("the test binary must have a path");
    assert_cmd::Command::new(exe)
        .args(["--exact", INNER_CASE, "--nocapture", "--test-threads", "1"])
        .env(INNER_VAR, "1")
        .env(LOG_VAR, log)
        .env(ROUND_VAR, "round-selftest")
        .env("NEXTEST_TEST_NAME", INNER_CASE)
        .timeout(INNER_BOUND)
        .output()
        .expect("the inner case must run")
}

/// A real Service run writes one start line and one stop line.
///
/// The inner case starts `lptr service run` through the fixture, without
/// local discovery, and drops it. The log then holds a start line with the
/// program, `service run`, and the listener of the ready line. The stop
/// line names the same process and start time, the exit code 0 after
/// SIGTERM, and `still_alive: false`. A second run with a log path in a
/// missing directory still passes. It prints one warning line per failed
/// write on stderr and creates no file.
///
/// Falsification: let `ServiceProcess::stop_with_status` skip the stop
/// line. The log then holds one line, and the count assertion goes RED.
#[test]
fn a_service_run_logs_its_start_and_stop() {
    let dir = tempfile::tempdir().expect("the directory must open");
    let log = dir.path().join("fixture.jsonl");
    let output = run_inner(&log);
    assert!(
        output.status.success(),
        "the inner case must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = read_lines(&log);
    assert_eq!(lines.len(), 2, "one start and one stop: {lines:?}");
    let (start, stop) = (&lines[0], &lines[1]);
    for line in [start, stop] {
        assert_eq!(line["round"], "round-selftest");
        assert_eq!(line["test"], INNER_CASE);
        assert!(line["config"].is_null(), "{line:?}");
    }
    assert_eq!(start["event"], "start");
    assert!(
        start["exe"]
            .as_str()
            .is_some_and(|exe| Path::new(exe).is_absolute() && exe.ends_with("/lptr")),
        "{start:?}"
    );
    assert_eq!(start["args"], json!(["service", "run"]));
    let listen = start["listen"].as_array().expect("the listeners");
    assert_eq!(listen.len(), 1, "{start:?}");
    let port: u16 = listen[0]
        .as_str()
        .and_then(|address| address.strip_prefix("0.0.0.0:"))
        .and_then(|port| port.parse().ok())
        .expect("the listener is 0.0.0.0 and the port");
    assert!(port > 0);
    assert_eq!(stop["event"], "stop");
    assert_eq!(stop["pid"], start["pid"]);
    assert_eq!(stop["start_time"], start["start_time"]);
    assert_eq!(stop["end"], json!({ "code": 0 }), "SIGTERM ends it cleanly");
    assert_eq!(stop["still_alive"], false, "the proof of the end");

    let missing = dir.path().join("missing").join("fixture.jsonl");
    let output = run_inner(&missing);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "a failed write fails no test: {stderr}"
    );
    let warnings = stderr
        .lines()
        .filter(|line| line.starts_with("warning: the fixture log"))
        .count();
    assert_eq!(warnings, 2, "one warning per failed write: {stderr}");
    assert!(!missing.exists());
}

/// The inner case of [`a_service_run_logs_its_start_and_stop`].
///
/// It starts one Service through the fixture and drops it. Without the
/// inner variable it does nothing, so a normal run passes at once.
#[test]
fn service_process_inner() {
    if std::env::var_os(INNER_VAR).is_none() {
        return;
    }
    let dir = tempfile::tempdir().expect("the directory must open");
    let service = ServiceProcess::builder(dir.path())
        .without_local_discovery()
        .start();
    assert!(service.port > 0);
    drop(service);
}
