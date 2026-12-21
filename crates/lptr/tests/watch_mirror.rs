//! Command-line tests of the watches that follow the holder mirror:
//! `process list --watch` and `terminal list --watch`.
//!
//! A watch runs as a child `lptr` process with a piped output against the
//! data directory of the Target. The Target starts its session holder
//! from the `lptr` binary of this build. A Controller makes the changes:
//! terminal sessions and exec children on the Target. The restart case
//! runs the Target as its own process and stops it.

mod common;

use common::ServiceProcess;
use common::holders::{HolderGuard, alive, holder_pids, send_signal, wait_until};
use common::seeded::{Markers, write_trust};
use common::services::{Fixture, Guard, Output, Service, wait_for_output};
use common::watch::WatchChild;
use common::write_identity;
use lptr::client::{open_connection, read_server_msg, send_request};
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::{SessionMsg, decode};
use lptr_ipc::{CMD_TERMINAL_ATTACH, ServerMsg, TerminalAttachParams, encode_body};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The bound of a change line after its event (PRD SC-6).
const LINE_BOUND: Duration = Duration::from_secs(1);

/// The bound of a snapshot and of one command of a case.
const START_BOUND: Duration = Duration::from_secs(30);

/// The bound of a line that a case waits for after a slow step.
const STEP_BOUND: Duration = Duration::from_secs(10);

/// The bound in which no further line may come.
const QUIET: Duration = Duration::from_millis(400);

/// One line of a JSON watch as a value.
fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line).unwrap_or_else(|error| panic!("a JSON line: {line:?}: {error}"))
}

/// The kind word and the row of one row line, or a panic.
fn row_of(line: &str) -> (String, serde_json::Value) {
    let value = json(line);
    assert_eq!(value["event"], "change", "a change line: {line}");
    let kind = value["kind"]
        .as_str()
        .unwrap_or_else(|| panic!("a row line: {line}"))
        .to_string();
    (kind, value["row"].clone())
}

/// The sorted keys of one JSON object.
fn keys_of(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Run one `terminal` command of the first Controller on the Target and
/// require success.
async fn terminal(fixture: &Fixture, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    let output = fixture.controller_run(0, &all).await;
    assert_eq!(output.code, 0, "{arguments:?}: {}", output.stderr);
    output
}

/// Create a detached session of `/bin/sh` with a name.
async fn new_session(fixture: &Fixture, name: &str) {
    terminal(
        fixture,
        &["new", "-d", "--name", name, "--shell", "/bin/sh"],
    )
    .await;
}

/// The two halves of one IPC connection of a control client.
type ControlClient = (
    tokio::net::unix::OwnedReadHalf,
    tokio::net::unix::OwnedWriteHalf,
);

/// Attach one control client of the first Controller to a session of the
/// Target over its IPC socket.
///
/// The client reads `attached`. It counts in the `attached` field of the
/// session while the answer lives. The drop of the answer detaches it.
async fn attach_control(fixture: &Fixture, name: &str) -> ControlClient {
    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: fixture.target_prefix(),
        session: name.to_string(),
        cols: None,
        rows: None,
        control: true,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    let answer = tokio::time::timeout(START_BOUND, read_server_msg(&mut reader))
        .await
        .expect("the attach answers inside its bound")
        .expect("an answer must come");
    match answer {
        ServerMsg::Update { body } => match decode(&body) {
            Ok(SessionMsg::Attached { name: got, .. }) => assert_eq!(got, name),
            other => panic!("the control attach must pass, got {other:?}"),
        },
        other => panic!("the control attach must pass, got {other:?}"),
    }
    (reader, writer)
}

/// Wait until the Service holds a number of watches.
async fn wait_watches(daemon: &lptr_daemon::Daemon, count: usize) {
    let deadline = Instant::now() + START_BOUND;
    while daemon.changes().open_watches() != count {
        assert!(Instant::now() < deadline, "{count} watches run");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Read the snapshot of a JSON watch.
fn snapshot(watch: &mut WatchChild) -> serde_json::Value {
    let (_, line) = watch.next(START_BOUND);
    let value = json(&line);
    assert_eq!(value["event"], "snapshot", "the snapshot first: {line}");
    value
}

/// Check that a line came within the bound of an event.
///
/// The case takes the marker of an event before the command or the step
/// that causes it. A line before its marker is an inverted time, and the
/// check fails.
fn in_time(at: Instant, event: Instant, what: &str) {
    let late = at
        .checked_duration_since(event)
        .unwrap_or_else(|| panic!("{what}: the line came before the marker of its event"));
    assert!(
        late <= LINE_BOUND,
        "{what}: the line came {late:?} after its event"
    );
}

/// `process list --watch --json` and `terminal list --watch --json` follow
/// the holder mirror of the Target.
///
/// No holder runs at the start, so the terminal snapshot names the holder
/// `absent`. A new session starts the holder. The terminal watch then
/// prints the `holder` line `running` and the session `added`. The
/// process watch prints the session `added`. An exec child in the session
/// gives `added` and, at its end, `removed` on the process watch alone. The
/// stop of the session gives `removed` on both. Each line comes within one
/// second of its event. The rows of the process watch carry the keys of
/// the one-shot `process list --json` rows.
///
/// An attach of a control client gives one `updated` line with `attached`
/// 1 on the terminal watch. Its detach gives one with 0. The process watch
/// prints no line for either. A terminal watch that opens during the
/// attach shows the sessions of the one-shot `terminal list --json`, with
/// the count 1.
///
/// A process row has no field for the end of its process. The `removed`
/// line thus marks the end of the child. The child waits for a file. The
/// case takes the marker of its end and then creates the file. Each
/// marker comes before the command or the step that causes its event.
///
/// Falsification: let `ProcessListView::apply` keep a removed row. The
/// child `removed` assertion goes RED. Let the holder skip
/// `announce_changed` at an attach. The `updated` line of the attach
/// never comes, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_changes() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let daemon = Arc::clone(fixture.target.daemon());
    let mut processes = WatchChild::spawn(target, &["process", "list", "--watch", "--json"], "C");
    let mut sessions = WatchChild::spawn(target, &["terminal", "list", "--watch", "--json"], "C");
    assert_eq!(snapshot(&mut processes)["processes"], serde_json::json!([]));
    let first = snapshot(&mut sessions);
    assert_eq!(first["holder"], "absent", "no holder runs yet: {first}");
    assert_eq!(first["sessions"], serde_json::json!([]));
    wait_watches(&daemon, 2).await;

    let started = Instant::now();
    new_session(&fixture, "w").await;
    let (at, line) = sessions.next(STEP_BOUND);
    assert_eq!(
        line, "{\"event\":\"change\",\"field\":\"holder\",\"value\":\"running\"}\n",
        "the holder line first"
    );
    in_time(at, started, "the holder line");
    let (at, line) = sessions.next(STEP_BOUND);
    let (kind, session_row) = row_of(&line);
    assert_eq!(
        (kind.as_str(), &session_row["name"]),
        ("added", &serde_json::json!("w"))
    );
    in_time(at, started, "the terminal session line");
    let session_id = session_row["id"]
        .as_str()
        .expect("a session ID")
        .to_string();
    let (at, line) = processes.next(STEP_BOUND);
    let (kind, process_row) = row_of(&line);
    assert_eq!(
        (kind.as_str(), process_row["id"].as_str()),
        ("added", Some(session_id.as_str()))
    );
    in_time(at, started, "the process session line");

    let one_shot = fixture.target_run(&["process", "list", "--json"]).await;
    assert_eq!(one_shot.code, 0, "{}", one_shot.stderr);
    let one_shot: serde_json::Value =
        serde_json::from_slice(&one_shot.stdout).expect("the one-shot JSON");
    assert_eq!(
        keys_of(&process_row),
        keys_of(&one_shot["processes"][0]),
        "the process row keys"
    );
    assert_eq!(process_row, one_shot["processes"][0], "the row values");

    let attaching = Instant::now();
    let control = attach_control(&fixture, "w").await;
    let (at, line) = sessions.next(STEP_BOUND);
    let (kind, row) = row_of(&line);
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), &row["attached"]),
        ("updated", Some(session_id.as_str()), &serde_json::json!(1)),
        "the attach: {line}"
    );
    in_time(at, attaching, "the attach line");
    let listed = terminal(&fixture, &["list", "--json"]).await;
    let listed: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the one-shot JSON");
    let mut during = WatchChild::spawn(target, &["terminal", "list", "--watch", "--json"], "C");
    let opened = snapshot(&mut during);
    assert_eq!(
        opened["sessions"], listed["sessions"],
        "a watch during the attach shows the one-shot rows"
    );
    assert_eq!(
        opened["sessions"][0]["attached"], 1,
        "the count of the attach"
    );
    drop(during);
    let detaching = Instant::now();
    drop(control);
    let (at, line) = sessions.next(STEP_BOUND);
    let (kind, row) = row_of(&line);
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), &row["attached"]),
        ("updated", Some(session_id.as_str()), &serde_json::json!(0)),
        "the detach: {line}"
    );
    in_time(at, detaching, "the detach line");
    assert!(
        processes.try_next(QUIET).is_none(),
        "the process watch prints no line for an attach: {:?}",
        processes.seen
    );

    let work = tempfile::TempDir::new().expect("a work directory");
    let gate = work.path().join("go");
    let gate_text = gate.display().to_string();
    let begun = Instant::now();
    terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "w",
            "--async",
            "--",
            "while",
            "[",
            "!",
            "-e",
            &gate_text,
            "];",
            "do",
            "sleep",
            "0.05;",
            "done",
        ],
    )
    .await;
    let (at, line) = processes.next(STEP_BOUND);
    let (kind, child_row) = row_of(&line);
    assert_eq!(kind, "added", "the child starts: {line}");
    assert_eq!(
        child_row["session"],
        session_id.as_str(),
        "the child names its session"
    );
    let mut child_keys = keys_of(&process_row);
    child_keys.push("session".to_string());
    child_keys.sort();
    assert_eq!(keys_of(&child_row), child_keys, "the child row keys");
    in_time(at, begun, "the child line");
    assert!(
        processes.try_next(QUIET).is_none(),
        "the child runs until its gate opens: {:?}",
        processes.seen
    );
    let end = Instant::now();
    std::fs::write(&gate, b"").expect("the gate must open");
    let (at, line) = processes.next(STEP_BOUND);
    let (kind, ended) = row_of(&line);
    assert_eq!(
        (kind.as_str(), &ended["id"]),
        ("removed", &child_row["id"]),
        "the child ends"
    );
    in_time(at, end, "the end of the child");

    let stopped = Instant::now();
    terminal(&fixture, &["stop", "w"]).await;
    for (watch, label) in [(&mut processes, "process"), (&mut sessions, "terminal")] {
        let (at, line) = watch.next(STEP_BOUND);
        let (kind, row) = row_of(&line);
        assert_eq!(
            (kind.as_str(), row["id"].as_str()),
            ("removed", Some(session_id.as_str())),
            "{label}: the session ends"
        );
        in_time(at, stopped, label);
        assert!(
            watch.try_next(QUIET).is_none(),
            "{label}: one line per change: {:?}",
            watch.seen
        );
    }
    assert_eq!(
        sessions.seen.len(),
        6,
        "the terminal watch saw no child: {:?}",
        sessions.seen
    );
}

/// A holder that ends under the two watches gives its lines within one
/// second.
///
/// The watches start with no holder. Each round starts a session, so a
/// holder starts. The terminal watch prints `holder` `running` and the
/// session `added`; the process watch prints the session `added`. The
/// round then ends the holder: first with SIGKILL, then with SIGTERM.
/// The process watch prints the session `removed`. The terminal watch
/// prints the `holder` line `absent` and the session `removed`, in either
/// order. Each line comes within one second of the signal, and no other
/// line follows.
///
/// Falsification: let a closed feed keep the holder state `running`. The
/// `absent` line never comes, and its assertion goes RED. Let a closed
/// feed keep the rows. After SIGKILL no `removed` line comes, and that
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_end() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let daemon = Arc::clone(fixture.target.daemon());
    let mut processes = WatchChild::spawn(target, &["process", "list", "--watch", "--json"], "C");
    let mut sessions = WatchChild::spawn(target, &["terminal", "list", "--watch", "--json"], "C");
    assert_eq!(snapshot(&mut processes)["processes"], serde_json::json!([]));
    assert_eq!(snapshot(&mut sessions)["holder"], "absent", "no holder yet");
    wait_watches(&daemon, 2).await;
    let running = "{\"event\":\"change\",\"field\":\"holder\",\"value\":\"running\"}\n";
    let absent = "{\"event\":\"change\",\"field\":\"holder\",\"value\":\"absent\"}\n";

    for (signal, label) in [(libc::SIGKILL, "SIGKILL"), (libc::SIGTERM, "SIGTERM")] {
        new_session(&fixture, "e").await;
        assert_eq!(
            sessions.next(STEP_BOUND).1,
            running,
            "{label}: the holder starts"
        );
        let (kind, row) = row_of(&sessions.next(STEP_BOUND).1);
        assert_eq!(kind, "added", "{label}: the terminal session");
        let id = row["id"].as_str().expect("a session ID").to_string();
        let (kind, row) = row_of(&processes.next(STEP_BOUND).1);
        assert_eq!(
            (kind.as_str(), row["id"].as_str()),
            ("added", Some(id.as_str())),
            "{label}: the process session"
        );
        let holders = holder_pids(target);
        assert_eq!(holders.len(), 1, "{label}: one holder: {holders:?}");

        let ended = Instant::now();
        send_signal(holders[0], signal);
        let (at, line) = processes.next(STEP_BOUND);
        let (kind, row) = row_of(&line);
        assert_eq!(
            (kind.as_str(), row["id"].as_str()),
            ("removed", Some(id.as_str())),
            "{label}: the process row goes"
        );
        in_time(at, ended, label);
        let mut lines = Vec::new();
        for _ in 0..2 {
            let (at, line) = sessions.next(STEP_BOUND);
            in_time(at, ended, label);
            lines.push(line);
        }
        assert!(
            lines.iter().any(|line| line == absent),
            "{label}: the holder line absent: {lines:?}"
        );
        let gone = lines
            .iter()
            .filter(|line| *line != absent)
            .map(|line| row_of(line))
            .any(|(kind, row)| kind == "removed" && row["id"] == id.as_str());
        assert!(gone, "{label}: the terminal row goes: {lines:?}");
        for (watch, name) in [(&mut processes, "process"), (&mut sessions, "terminal")] {
            assert!(
                watch.try_next(QUIET).is_none(),
                "{label}: {name}: no other line: {:?}",
                watch.seen
            );
        }
        assert!(
            wait_until(STEP_BOUND, || !alive(holders[0])),
            "{label}: the holder ends"
        );
    }
}

/// The count of the next `processes` line of a status watch.
///
/// The commands of the Controller open a Session to the Target. The
/// status watch thus also prints the lines of the Session fields. The
/// call passes over them.
fn next_processes(status: &mut WatchChild) -> u64 {
    loop {
        let (_, line) = status.next(STEP_BOUND);
        let value = json(&line);
        if value["field"] == "processes" {
            return value["value"].as_u64().expect("a count");
        }
    }
}

/// Ten exec children that end at once give ten `removed` lines in order.
///
/// Two process watches and one status watch run. Ten asynchronous
/// children start one after another, and each one waits for one file. The
/// case creates the file, so all ten end at once. Each process watch
/// prints ten `added` lines and ten `removed` lines, one per child, none
/// merged. Both process watches print the same order: the order of the
/// holder events. The status watch prints the counts 2 to 11 and then 10
/// down to 1, one line per event.
///
/// Falsification: let the relay of a watch pass over an event that
/// waits behind the event that it sends. Two events then make one line,
/// and the count assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_in_order() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let daemon = Arc::clone(fixture.target.daemon());
    new_session(&fixture, "w").await;
    let mut first = WatchChild::spawn(target, &["process", "list", "--watch", "--json"], "C");
    let mut second = WatchChild::spawn(target, &["process", "list", "--watch", "--json"], "C");
    let mut status = WatchChild::spawn(target, &["status", "--watch", "--json"], "C");
    for watch in [&mut first, &mut second] {
        let rows = snapshot(watch)["processes"].as_array().map_or(0, Vec::len);
        assert_eq!(rows, 1, "the session alone");
    }
    assert_eq!(snapshot(&mut status)["processes"], 1);
    wait_watches(&daemon, 3).await;

    let work = tempfile::TempDir::new().expect("a work directory");
    let go = work.path().join("go");
    let go_text = go.display().to_string();
    for _ in 0..10 {
        terminal(
            &fixture,
            &[
                "exec",
                "--session",
                "w",
                "--async",
                "--",
                "while",
                "[",
                "!",
                "-e",
                &go_text,
                "];",
                "do",
                "sleep",
                "0.05;",
                "done",
            ],
        )
        .await;
    }
    let mut added = Vec::new();
    for watch in [&mut first, &mut second] {
        let ids: Vec<String> = (0..10)
            .map(|_| {
                let (kind, row) = row_of(&watch.next(STEP_BOUND).1);
                assert_eq!(kind, "added");
                row["id"].as_str().expect("an ID").to_string()
            })
            .collect();
        added.push(ids);
    }
    assert_eq!(
        added[0], added[1],
        "both watches show the starts in one order"
    );
    let counts: Vec<u64> = (0..10).map(|_| next_processes(&mut status)).collect();
    assert_eq!(
        counts,
        (2..=11).collect::<Vec<u64>>(),
        "one count per start"
    );

    std::fs::write(&go, b"").expect("the file must be written");
    let mut removed = Vec::new();
    for watch in [&mut first, &mut second] {
        let ids: Vec<String> = (0..10)
            .map(|_| {
                let (kind, row) = row_of(&watch.next(STEP_BOUND).1);
                assert_eq!(kind, "removed");
                row["id"].as_str().expect("an ID").to_string()
            })
            .collect();
        assert!(
            watch.try_next(QUIET).is_none(),
            "ten lines, none merged: {:?}",
            watch.seen
        );
        removed.push(ids);
    }
    assert_eq!(
        removed[0], removed[1],
        "both watches show the ends in one order"
    );
    let mut ended = removed[0].clone();
    ended.sort();
    let mut started = added[0].clone();
    started.sort();
    assert_eq!(ended, started, "one removed line per child");
    let counts: Vec<u64> = (0..10).map(|_| next_processes(&mut status)).collect();
    assert_eq!(
        counts,
        (1..=10).rev().collect::<Vec<u64>>(),
        "one count per end"
    );
    while let Some((_, line)) = status.try_next(QUIET) {
        assert_ne!(
            json(&line)["field"],
            "processes",
            "no further count: {line}"
        );
    }
    terminal(&fixture, &["stop", "w"]).await;
}

/// The pipe form of `process list --watch`: the table once, then one row
/// line per change.
///
/// The table is the table of the one-shot command, with its header and
/// no CHANGE column. An exec child then gives the header of the change
/// lines once and the row line `added`. Its end gives the row line
/// `removed`. Each row line holds the kind word first and then the cells
/// of the one-shot row. The words come from the catalog of the locale:
/// the case runs a second watch under `de_DE.UTF-8`.
///
/// Falsification: let `change_lines` print its header before every row
/// line. The line after `added` is then the header, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipe_rows() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let daemon = Arc::clone(fixture.target.daemon());
    new_session(&fixture, "w").await;
    let table = fixture.target_run(&["process", "list"]).await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let table = table.lines();
    assert_eq!(table.len(), 2, "a header and the session: {table:?}");

    let mut english = WatchChild::spawn(target, &["process", "list", "--watch"], "C");
    let mut german = WatchChild::spawn(target, &["process", "list", "--watch"], "de_DE.UTF-8");
    let de = Catalog::load(&["de".parse().expect("a language tag")]);
    let en = Catalog::english();
    let german_table = fixture
        .target_run_in_locale("de_DE.UTF-8", &["process", "list"])
        .await
        .lines();
    for (watch, expected, cat) in [
        (&mut english, &table, &en),
        (&mut german, &german_table, &de),
    ] {
        let printed: Vec<String> = (0..expected.len())
            .map(|_| watch.next(START_BOUND).1.trim_end().to_string())
            .collect();
        assert_eq!(&printed, expected, "the table once");
        let change = cat.get("header-change");
        assert!(
            !printed[0].contains(&change),
            "no CHANGE column in the table"
        );
    }
    wait_watches(&daemon, 2).await;

    let mut running = fixture.start_exec(0, &["--", "sleep", "30"]);
    fixture.wait_entries(2).await;
    let one_shot = fixture.target_run(&["process", "list"]).await.lines();
    let german_one_shot = fixture
        .target_run_in_locale("de_DE.UTF-8", &["process", "list"])
        .await
        .lines();
    // The end of the client ends the child. The session stays.
    running.end();
    fixture.wait_entries(1).await;
    for (watch, rows, cat) in [
        (&mut english, &one_shot, &en),
        (&mut german, &german_one_shot, &de),
    ] {
        let child_row = squash(&rows[2]);
        let header = squash(&format!("{} {}", cat.get("header-change"), rows[0]));
        let (_, line) = watch.next(STEP_BOUND);
        assert_eq!(squash(&line), header, "the header of the change lines");
        for key in ["kind-change-added", "kind-change-removed"] {
            let (_, line) = watch.next(STEP_BOUND);
            assert_eq!(
                squash(&line),
                format!("{} {child_row}", cat.get(key)),
                "the row line {key}"
            );
        }
        assert!(
            watch.try_next(QUIET).is_none(),
            "one line per change: {:?}",
            watch.seen
        );
    }
    // A word that left the pending list has its German text. Until the
    // translation pass the German watch shows the English fallback.
    for key in ["header-change", "kind-change-added", "kind-change-removed"] {
        if !lptr::i18n::PENDING_TRANSLATION_KEYS.contains(&key) {
            assert_ne!(de.get(key), en.get(key), "the German word of {key}");
        }
    }
}

/// The own-Point texts of `terminal list --watch`.
///
/// A watch on a pipe with no holder prints the empty line of this Point.
/// It does not print the line of a target Point. The help of `--watch` says that the
/// watch follows this Point only. Both texts come from the catalog.
///
/// Falsification: let the watch form print the table of the one-shot.
/// The empty line then names the target Point, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_point_texts() {
    let fixture = Fixture::start(1).await;
    let en = Catalog::english();
    let mut watch = WatchChild::spawn(fixture.target.dir(), &["terminal", "list", "--watch"], "C");
    let (_, line) = watch.next(START_BOUND);
    assert_eq!(
        line.trim_end(),
        en.get("msg-terminal-list-empty-here"),
        "the empty line of this Point"
    );
    assert_ne!(
        en.get("msg-terminal-list-empty-here"),
        en.get("msg-terminal-list-empty")
    );
    let help = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["terminal", "list", "--help"])
        .output()
        .expect("the help must run");
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        squash(&text).contains(&squash(&en.get("msg-terminal-list-watch-help"))),
        "the help of --watch: {text}"
    );
}

/// Start the Target as its own process with the grant of the Controller.
fn start_target(target_dir: &Path, controller: &Service) -> ServiceProcess {
    let target = ServiceProcess::builder(target_dir)
        .without_local_discovery()
        .start();
    controller.seed_peer_process(target_dir, "target", target.port);
    target
}

/// Run one `lptr` command of the Controller and require success.
async fn controller_run(controller: &Service, arguments: &[&str]) {
    let mut command = Fixture::command(controller.dir(), "C");
    command.args(arguments);
    let output = wait_for_output(Guard::new(command.spawn().expect("lptr must start"))).await;
    assert_eq!(output.code, 0, "{arguments:?}: {}", output.stderr);
}

/// The session IDs of one snapshot, sorted.
fn ids_of(rows: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = rows
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// A Service restart, and a new watch after it.
///
/// The Target runs as its own process with two sessions. The SIGTERM of
/// the Service ends the open watch with one `lost` line and exit code 3.
/// The watch ends for good. A new Service then starts. Its new watches
/// list the two sessions of the holder in their snapshots. The Service
/// rebuilds the mirror before the snapshot. On Linux the case then also
/// ends the holder before a restart. The snapshots then list no session,
/// and the `holder` field reads `absent`.
///
/// Falsification: skip the mirror refresh before the snapshot of the two
/// views (`refresh_mirror_first` gives false). The new snapshot then
/// lists no session, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_after_restart() {
    let mut controller = Service::start();
    controller.serve_ipc();
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let _guard = HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    write_identity(target_dir.path());
    write_trust(
        target_dir.path(),
        &[(
            controller.dir(),
            Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
        )],
    );
    let mut target = start_target(target_dir.path(), &controller);
    let (target_id, _) = common::seeded::identity_id(target_dir.path());
    let prefix = target_id[..12].to_string();
    for name in ["a", "b"] {
        controller_run(
            &controller,
            &[
                "terminal", "new", &prefix, "-d", "--name", name, "--shell", "/bin/sh",
            ],
        )
        .await;
    }
    let mut old = WatchChild::spawn(
        target_dir.path(),
        &["process", "list", "--watch", "--json"],
        "C",
    );
    let before = ids_of(&snapshot(&mut old)["processes"]);
    assert_eq!(before.len(), 2, "two sessions: {before:?}");

    send_signal(target.pid(), libc::SIGTERM);
    assert!(target.wait(STEP_BOUND).is_some(), "the Service stops");
    let (_, lost) = old.next(STEP_BOUND);
    assert_eq!(
        lost,
        "{\"event\":\"lost\",\"reason\":\"service_stopped\"}\n"
    );
    assert_eq!(
        old.wait(STEP_BOUND).code(),
        Some(3),
        "the stopped Service code"
    );
    let holders = holder_pids(target_dir.path());
    assert_eq!(holders.len(), 1, "the holder runs on");

    let target = start_target(target_dir.path(), &controller);
    let mut processes = WatchChild::spawn(
        target_dir.path(),
        &["process", "list", "--watch", "--json"],
        "C",
    );
    let mut sessions = WatchChild::spawn(
        target_dir.path(),
        &["terminal", "list", "--watch", "--json"],
        "C",
    );
    assert_eq!(
        ids_of(&snapshot(&mut processes)["processes"]),
        before,
        "the process snapshot"
    );
    let listed = snapshot(&mut sessions);
    assert_eq!(ids_of(&listed["sessions"]), before, "the terminal snapshot");
    assert_eq!(listed["holder"], "running");
    assert!(
        old.try_next(QUIET).is_none(),
        "the old watch does not connect again"
    );
    drop(processes);
    drop(sessions);

    if cfg!(target_os = "linux") {
        let mut target = target;
        send_signal(target.pid(), libc::SIGTERM);
        assert!(target.wait(STEP_BOUND).is_some(), "the Service stops");
        for pid in &holders {
            send_signal(*pid, libc::SIGTERM);
        }
        assert!(
            wait_until(STEP_BOUND, || holders.iter().all(|pid| !alive(*pid))),
            "the holder ends"
        );
        let _target = start_target(target_dir.path(), &controller);
        let mut processes = WatchChild::spawn(
            target_dir.path(),
            &["process", "list", "--watch", "--json"],
            "C",
        );
        let mut sessions = WatchChild::spawn(
            target_dir.path(),
            &["terminal", "list", "--watch", "--json"],
            "C",
        );
        assert_eq!(snapshot(&mut processes)["processes"], serde_json::json!([]));
        let listed = snapshot(&mut sessions);
        assert_eq!(
            listed["sessions"],
            serde_json::json!([]),
            "no session: {listed}"
        );
        assert_eq!(listed["holder"], "absent", "no holder: {listed}");
    }
}

/// Write a script that runs this build as the holder of a build text.
fn holder_build(dir: &Path, build: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(build);
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nLPTR_TEST_HOLDER_BUILD={build} exec {} \"$@\"\n",
            assert_cmd::cargo::cargo_bin("lptr").display()
        ),
    )
    .expect("the script must write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    path
}

/// Read the lines of a watch for a time, and answer them.
fn lines_for(watch: &mut WatchChild, time: Duration) -> Vec<String> {
    let deadline = Instant::now() + time;
    let mut lines = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match watch.try_next(left) {
            Some((_, line)) => lines.push(line),
            None => break,
        }
    }
    lines
}

/// The `removed` lines of a JSON watch.
fn removed_lines(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|line| {
            let value = json(line);
            value["event"] == "change" && value["kind"] == "removed"
        })
        .collect()
}

/// `terminal list --watch` goes on across a holder restart and shows no
/// session as removed.
///
/// Two terminal sessions run under a holder of build `build-a`. A JSON
/// watch reads its snapshot. `holder restart` moves the holder to build
/// `build-b` and exits 0. For 10 s the watch prints no `removed` line, and
/// it still runs. A stop of one session then gives its `removed` line: the
/// mirror follows the new image.
///
/// Falsification: let the feed read the restart event as the end of the
/// holder (`FeedEnd::Closed`). The mirror then empties, the watch prints
/// both sessions as removed, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_list_watch_survives_a_restart() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let _holder = HolderGuard {
        data_dir: target.to_path_buf(),
    };
    let scripts = tempfile::TempDir::new().expect("the script folder");
    let terminal_service = fixture.target.daemon().terminal();
    terminal_service.set_holder_exe(holder_build(scripts.path(), "build-a"));
    new_session(&fixture, "one").await;
    new_session(&fixture, "two").await;
    let mut sessions = WatchChild::spawn(target, &["terminal", "list", "--watch", "--json"], "C");
    let first = snapshot(&mut sessions);
    assert_eq!(
        first["sessions"].as_array().map(Vec::len),
        Some(2),
        "both sessions: {first}"
    );
    wait_watches(fixture.target.daemon(), 1).await;
    terminal_service.set_holder_exe(holder_build(scripts.path(), "build-b"));
    let restarted = fixture.target_run(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let lines = lines_for(&mut sessions, Duration::from_secs(10));
    assert!(
        removed_lines(&lines).is_empty(),
        "no session reads as removed: {lines:#?}"
    );
    assert!(sessions.running(), "the watch stays open");
    let stopped = Instant::now();
    terminal(&fixture, &["stop", "one"]).await;
    let (at, line) = sessions.until(STEP_BOUND, |line| {
        let value = json(line);
        value["kind"] == "removed" && value["row"]["name"] == "one"
    });
    in_time(at, stopped, "the stop after the restart");
    assert!(!line.is_empty());
}

/// `agent session list --watch` goes on across a holder restart and shows
/// no session as removed or ended.
///
/// An Agent session of the fake Codex agent runs. A JSON watch reads its
/// snapshot. `holder restart` exits 0. For 10 s the watch prints no
/// `removed` line and no row in another state than `running`. The watch
/// still runs.
///
/// Falsification: let the feed read the restart event as the end of the
/// holder (`FeedEnd::Closed`). The mirror then empties, the row reads as
/// ended, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_session_list_watch_survives_a_restart() {
    use common::fake_agent::{AgentBench, FakeType, Hup};
    let bench = AgentBench::start().await;
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let work = bench.folder("codex-work-work");
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(
        bench.fakes.wait_ready("codex-work", 1, STEP_BOUND),
        "the agent starts"
    );
    let target = bench.fixture.target.dir();
    let mut watch = WatchChild::spawn(
        target,
        &["agent", "session", "list", "--watch", "--json"],
        "C",
    );
    let first = snapshot(&mut watch);
    assert_eq!(
        first["sessions"][0]["state"], "running",
        "the session runs: {first}"
    );
    wait_watches(bench.fixture.target.daemon(), 1).await;
    let scripts = tempfile::TempDir::new().expect("the script folder");
    bench
        .fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(holder_build(scripts.path(), "build-b"));
    let restarted = bench.on_target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let lines = lines_for(&mut watch, Duration::from_secs(10));
    assert!(
        removed_lines(&lines).is_empty(),
        "no session reads as removed: {lines:#?}"
    );
    for line in &lines {
        let value = json(line);
        if value["event"] == "change" && value["kind"] == "updated" {
            assert_eq!(value["row"]["state"], "running", "the session runs: {line}");
        }
    }
    assert!(watch.running(), "the watch stays open");
}
