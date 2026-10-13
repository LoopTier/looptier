//! Command-line tests of `status --watch`: the watch form of the state
//! commands.
//!
//! A watch runs as a child `lptr` process with a piped output or a
//! pseudo-terminal. The test reads it line by line and keeps the arrival
//! time of each line. Most cases run the Services inside the test
//! process, so a case reads the watch count of the Service directly. The
//! stop case runs the Service as its own process and kills it.

mod common;

use common::ServiceProcess;
use common::holders::send_signal;
use common::pty::PtyClient;
use common::services::{Fixture, Guard, Service};
use common::watch::WatchChild;
use lptr::client::ClientError;
use lptr::i18n::Catalog;
use lptr_daemon::process::registry::HolderEntry;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The bound of one change line after its event (the one-second rule).
const LINE_BOUND: Duration = Duration::from_secs(1);

/// The bound of a snapshot, a command, or an end.
const START_BOUND: Duration = Duration::from_secs(30);

/// Parse one JSON line.
fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line.trim_end()).expect("each line is one JSON object")
}

/// Whether a line is one change of a field with a value.
fn is_field(line: &str, field: &str, value: &serde_json::Value) -> bool {
    let object = json(line);
    object["event"] == "change" && object["field"] == field && &object["value"] == value
}

/// Check the form of one JSON Line: compact, `event` first, one `\n`.
fn check_line_form(line: &str) {
    assert!(
        line.ends_with('\n'),
        "the line ends with a line feed: {line:?}"
    );
    let body = &line[..line.len() - 1];
    assert!(!body.contains('\n'), "one object per line: {line:?}");
    assert!(
        body.starts_with("{\"event\":\""),
        "event comes first: {line:?}"
    );
    let value = json(body);
    assert_eq!(
        serde_json::to_string(&value).map(|text| text.len()).ok(),
        Some(body.len()),
        "the line is compact: {line:?}"
    );
}

/// The status of `status --json` without the uptime, which ticks.
fn without_uptime(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(service) = value.get_mut("service").and_then(|v| v.as_object_mut()) {
        service.remove("uptime_seconds");
    }
    value
}

/// Run one command against a data directory and require exit 0.
async fn run_ok(dir: &Path, args: &[&str]) -> String {
    let mut command = Fixture::command(dir, "C");
    command.args(args);
    let output = common::services::wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await;
    assert_eq!(
        output.code,
        0,
        "{args:?} succeeds: {} {}",
        output.stdout_text(),
        output.stderr
    );
    output.stdout_text()
}

/// Open a Session from the Controller to the Target.
///
/// `point paths` dials the Target once. The Session stays open after the
/// command.
async fn open_session(fixture: &Fixture) {
    run_ok(
        fixture.controllers[0].dir(),
        &["point", "paths", &fixture.target_prefix()],
    )
    .await;
}

/// Let one link request of an unlinked Point arrive at the Target.
///
/// The request enters the link manager of the Target. The responder of a
/// link flow enters it the same way after the handshake. The normal suite
/// has no DNS-SD daemon, and `control request` finds its target through a
/// browse. The event comes from the link manager. The line is thus the
/// line of a request over the wire.
fn arrive_request(target: &Service) {
    let dialer = Service::start();
    let outcome = lptr_secure::HandshakeOutcome::from_parts(
        dialer.daemon().identity().public_key().clone(),
        lptr_secure::SessionMode::LinkOnly,
        Some([7; 32]),
    );
    target
        .daemon()
        .link_manager()
        .lock()
        .expect("the link manager")
        .create_inbound(
            &dialer.device_id(),
            outcome,
            "dialer",
            lptr_trust::link::LinkKind::Control,
        )
        .expect("the request arrives");
}

/// Send one link request from an unlinked Point to the Target over the
/// wire.
///
/// `grant add` of the dialer offers control of the dialer to the Target.
/// Its first contact reads the address of the Target from the seeded
/// discovery entry: the loopback address and port. It dials that address
/// with the link dial. The responder of the Target creates the request.
/// The command then waits for the answer of the Target, and the guard
/// ends it.
fn request_over_the_wire(dialer: &mut Service, target: &Service) -> Guard {
    dialer.seed_discovery(target);
    dialer.serve_ipc();
    let mut command = Fixture::command(dialer.dir(), "C");
    command.args(["grant", "add", &target.device_id().full()[..12]]);
    Guard::new(command.spawn().expect("the lptr binary must start"))
}

/// Wait until the Target holds a number of watches.
async fn wait_watches(fixture_daemon: &lptr_daemon::Daemon, count: usize, bound: Duration) {
    let deadline = Instant::now() + bound;
    while fixture_daemon.changes().open_watches() != count {
        assert!(
            Instant::now() < deadline,
            "the Service holds {count} watches inside {bound:?}, it holds {}",
            fixture_daemon.changes().open_watches()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One mirror entry of a terminal session on the Target.
fn mirror_entry(id: &str) -> HolderEntry {
    HolderEntry {
        id: id.to_string(),
        controller_id: "a".repeat(52),
        controller_short_id: "a".repeat(12),
        controller_name: "desk".to_string(),
        started_at: 1_700_000_000,
        cwd: "/tmp".to_string(),
        command: "/bin/sh".to_string(),
        pid: 4242,
        session: None,
        child: false,
        handle: None,
        summary: None,
    }
}

/// The JSON watch prints the snapshot with `event` first and the keys of
/// the one-shot `status --json`. Then one field line follows per change.
/// A new Session gives `links` and `sessions`. A link request gives
/// `requests`. An exec child and its end give `processes`. No line names
/// `service` or `point`. Every line is compact UTF-8 with one `\n`. On a
/// pseudo-terminal the lines are the same, with no escape sequence.
///
/// Falsification: write the body before the event in `json_line`
/// (`crates/lptr/src/watch.rs`). The form check of the first line goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_then_changes() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let one_shot: serde_json::Value =
        serde_json::from_str(&run_ok(target, &["status", "--json"]).await).expect("one JSON");

    let mut watch = WatchChild::spawn(target, &["status", "--watch", "--json"], "C");
    let (_, first) = watch.next(START_BOUND);
    check_line_form(&first);
    let mut snapshot = json(&first);
    assert_eq!(snapshot["event"], "snapshot", "{first}");
    snapshot.as_object_mut().expect("an object").remove("event");
    assert_eq!(
        without_uptime(snapshot),
        without_uptime(one_shot.clone()),
        "the snapshot keys and values equal the one-shot JSON"
    );

    open_session(&fixture).await;
    let links = serde_json::json!({"control": 0, "grant": 1, "online": 1});
    watch.until(START_BOUND, |line| is_field(line, "links", &links));
    watch.until(START_BOUND, |line| {
        is_field(line, "sessions", &serde_json::json!(1))
    });

    arrive_request(&fixture.target);
    watch.until(START_BOUND, |line| {
        is_field(line, "requests", &serde_json::json!({"pending": 1}))
    });

    let running = fixture.start_exec(0, &["--", "sleep", "30"]);
    watch.until(START_BOUND, |line| {
        is_field(line, "processes", &serde_json::json!(1))
    });
    fixture.end_commands(vec![running]).await;
    watch.until(START_BOUND, |line| {
        is_field(line, "processes", &serde_json::json!(0))
    });

    for line in &watch.seen {
        check_line_form(line);
    }
    for line in &watch.seen[1..] {
        let object = json(line);
        assert_eq!(object["event"], "change", "{line}");
        assert!(
            object["field"] != "service" && object["field"] != "point",
            "no line names the service or the point: {line}"
        );
        assert!(
            object.get("value").is_some(),
            "the field form holds a value: {line}"
        );
    }

    // The same watch on a pseudo-terminal prints the same JSON Lines.
    let mut pty = PtyClient::spawn(target, &["status", "--watch", "--json"], &[], 200, 50);
    assert!(
        pty.wait_text("\"event\":\"snapshot\"", START_BOUND),
        "the snapshot reaches the terminal"
    );
    fixture.target.daemon().set_advertising(true);
    let deadline = Instant::now() + START_BOUND;
    while !pty.raw_text().contains("\"field\":\"discovery\"") {
        assert!(Instant::now() < deadline, "the change reaches the terminal");
        std::thread::sleep(Duration::from_millis(20));
    }
    let raw = pty.raw_text();
    assert!(!raw.contains('\u{1b}'), "no escape sequence: {raw:?}");
    let lines: Vec<&str> = raw
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    assert_eq!(lines.len(), 2, "{raw:?}");
    assert!(lines[0].starts_with("{\"event\":\"snapshot\","), "{raw:?}");
    assert_eq!(
        lines[1],
        "{\"event\":\"change\",\"field\":\"discovery\",\"value\":{\"advertising\":true}}"
    );
}

/// Each change line arrives within one second of its action. The actions
/// are a Session from the peer, a link request, and an exec child from a
/// second CLI. The values are `sessions` 1, `requests.pending` 1, and
/// `processes` 1. The wire and the second CLI make lines of one form.
///
/// The Session and the request both come over the wire on the loopback
/// address. The request is the `grant add` offer of an unlinked dialer.
/// `control request` finds a Local target only through a DNS-SD browse,
/// and the normal suite has no DNS-SD daemon. The first contact of
/// `grant add` reads the seeded discovery entry instead.
///
/// Falsification: drop the `publish_session` call after the insert in
/// `admit_session` (`crates/lptr-daemon/src/session_lifecycle.rs`). The
/// sessions line never comes, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn within_one_second() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let mut watch = WatchChild::spawn(target, &["status", "--watch", "--json"], "C");
    let (_, first) = watch.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot");
    assert_eq!(json(&first)["sessions"], 0, "{first}");

    // A link comes up: the peer opens a Session over the wire.
    let recorded = Instant::now();
    open_session(&fixture).await;
    let (at, line) = watch.until(START_BOUND, |line| json(line)["field"] == "sessions");
    assert_eq!(json(&line)["value"], 1, "{line}");
    assert!(
        at.duration_since(recorded) <= LINE_BOUND,
        "the Session line arrives within one second: {:?}",
        at.duration_since(recorded)
    );

    let mut dialer = Service::start();
    let recorded = Instant::now();
    let mut offer = request_over_the_wire(&mut dialer, &fixture.target);
    let (at, line) = watch.until(START_BOUND, |line| json(line)["field"] == "requests");
    assert_eq!(json(&line)["value"]["pending"], 1, "{line}");
    assert!(
        at.duration_since(recorded) <= LINE_BOUND,
        "the request line arrives within one second: {:?}",
        at.duration_since(recorded)
    );
    let inbound = fixture
        .target
        .daemon()
        .link_manager()
        .lock()
        .expect("the link manager")
        .open_request_facts();
    assert_eq!(
        inbound
            .iter()
            .map(|facts| (facts.peer_short_id.clone(), facts.direction, facts.kind))
            .collect::<Vec<_>>(),
        [(
            dialer.short_id(),
            lptr_trust::link::Direction::Inbound,
            lptr_trust::link::LinkKind::Grant
        )],
        "the request came over the wire from the dialer"
    );

    let recorded = Instant::now();
    let running = fixture.start_exec(0, &["--", "sleep", "30"]);
    let (at, line) = watch.until(START_BOUND, |line| json(line)["field"] == "processes");
    assert_eq!(json(&line)["value"], 1, "{line}");
    assert!(
        at.duration_since(recorded) <= LINE_BOUND,
        "the process line arrives within one second: {:?}",
        at.duration_since(recorded)
    );
    fixture.end_commands(vec![running]).await;
    offer.end();
}

/// On a terminal without `--json` the watch moves the cursor home and
/// erases the screen. Then it prints the whole table. It does so at the
/// snapshot and at every change. No kind word appears.
///
/// Falsification: drop `ERASE_SCREEN` from `Feed::redraw`
/// (`crates/lptr/src/watch.rs`). The first assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_redraw() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let one_shot = run_ok(target, &["status"]).await;
    let mut pty = PtyClient::spawn(target, &["status", "--watch"], &[], 200, 50);
    assert!(pty.wait_text("discovery:", START_BOUND), "the table prints");
    let raw = pty.raw_text();
    assert!(
        raw.starts_with("\u{1b}[H\u{1b}[2J"),
        "the cursor move and the erase come first: {raw:?}"
    );
    let first = raw
        .trim_start_matches("\u{1b}[H\u{1b}[2J")
        .replace('\r', "");
    let stable = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| !line.starts_with("service:"))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        stable(&first),
        stable(&one_shot),
        "the whole table of the one-shot form"
    );

    open_session(&fixture).await;
    let deadline = Instant::now() + START_BOUND;
    loop {
        let raw = pty.raw_text();
        let frames: Vec<&str> = raw.split("\u{1b}[H\u{1b}[2J").collect();
        let last = frames.last().copied().unwrap_or_default().replace('\r', "");
        if frames.len() >= 3 && last.contains("sessions: 1") {
            assert!(last.contains("Point ID:"), "the whole table: {last}");
            assert!(last.contains("discovery:"), "the whole table: {last}");
            assert!(!raw.contains("CHANGE"), "no change header: {raw:?}");
            for word in ["added", "updated", "removed"] {
                assert!(!raw.contains(word), "no kind word: {raw:?}");
            }
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a redraw with the Session: {raw:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// On a pipe without `--json` the status watch prints the table once.
/// Then it prints the changed line of the table per change. A German watch prints
/// the German lines of the catalog. The row lines of the process watch are
/// the case `watch_mirror::pipe_rows`.
///
/// Falsification: return the sessions line for the `processes` field in
/// `StatusWatch::change` (`crates/lptr/src/commands/status.rs`). The
/// process line assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipe_lines() {
    let fixture = Fixture::start(1).await;
    let target = fixture.target.dir();
    let one_shot = run_ok(target, &["status"]).await;
    open_session(&fixture).await;
    let opened = run_ok(target, &["status"]).await;

    let mut watch = WatchChild::spawn(target, &["status", "--watch"], "C");
    let mut german = WatchChild::spawn(target, &["status", "--watch"], "de_DE.UTF-8");
    let table = watch.table();
    let stable = |lines: &[String]| -> Vec<String> {
        lines
            .iter()
            .map(|line| line.trim_end_matches('\n').to_string())
            .filter(|line| !line.starts_with("service:"))
            .collect()
    };
    let opened_lines: Vec<String> = opened.lines().map(str::to_string).collect();
    assert_eq!(stable(&table), stable(&opened_lines), "the table once");
    assert_ne!(opened, one_shot, "the Session shows in the table");
    let german_table = german.table_until("Prozesse");
    assert!(!german_table.is_empty(), "the German table prints");

    let running = fixture.start_exec(0, &["--", "sleep", "30"]);
    let (_, line) = watch.next(START_BOUND);
    assert_eq!(line, "processes: 1\n");
    fixture.end_commands(vec![running]).await;
    let (_, line) = watch.next(START_BOUND);
    assert_eq!(line, "processes: 0\n");
    assert!(
        watch.try_next(Duration::from_millis(300)).is_none(),
        "one line per change"
    );

    let de = Catalog::load(&["de".parse().expect("a language tag")]);
    let (_, line) = german.next(START_BOUND);
    assert_eq!(line.trim_end(), de.status_processes_line(1));
    let (_, line) = german.next(START_BOUND);
    assert_eq!(line.trim_end(), de.status_processes_line(0));
}

impl WatchChild {
    /// Read the lines of the status table, up to its last line.
    fn table(&mut self) -> Vec<String> {
        let mut table = Vec::new();
        loop {
            let (_, line) = self.next(START_BOUND);
            let done = line.starts_with("discovery:");
            table.push(line);
            if done {
                return table;
            }
        }
    }

    /// Read the lines of a table up to the line that starts with `last`
    /// or holds it.
    fn table_until(&mut self, last: &str) -> Vec<String> {
        let mut table = Vec::new();
        loop {
            let (_, line) = self.next(START_BOUND);
            let done = line.contains(last);
            table.push(line);
            if done {
                // The discovery line follows the process line.
                let (_, line) = self.next(START_BOUND);
                table.push(line);
                return table;
            }
        }
    }
}

/// SIGINT ends the watch by the signal, the end that the shell reports
/// as 130, as `clipboard get --watch` ends. No lost line prints. Within
/// one second the Service holds no watch, and a change reaches no client.
///
/// Falsification: install a SIGINT handler that exits with 0 in the
/// runner. The signal assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctrl_c() {
    let fixture = Fixture::start(0).await;
    let daemon = Arc::clone(fixture.target.daemon());
    let mut watch = WatchChild::spawn(fixture.target.dir(), &["status", "--watch", "--json"], "C");
    let (_, first) = watch.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot");
    wait_watches(&daemon, 1, START_BOUND).await;

    send_signal(watch.pid(), libc::SIGINT);
    let status = watch.wait(START_BOUND);
    assert_eq!(
        status.signal(),
        Some(libc::SIGINT),
        "the signal ends the watch"
    );
    assert_eq!(
        status.code(),
        None,
        "no exit code of its own: the shell shows 130"
    );
    assert!(
        watch.try_next(Duration::from_millis(200)).is_none(),
        "no lost line"
    );
    assert_eq!(watch.seen.len(), 1, "{:?}", watch.seen);
    wait_watches(&daemon, 0, LINE_BOUND).await;

    daemon.set_advertising(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        daemon.changes().open_watches(),
        0,
        "the change reaches no client"
    );
}

/// A Service that stops under two watches ends both. The JSON watch
/// prints one lost line and exits 3. The plain watch prints the line of
/// the stopped Service on stderr and exits 3. Neither connects again.
///
/// Falsification: return `EXIT_CODE_ERROR` for the stopped Service in
/// `lptr::watch::run`. The exit code assertion goes RED.
#[test]
fn service_lost() {
    let tmp = tempfile::TempDir::new().expect("a data directory");
    let mut service = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .env("RUST_LOG", "info,lptr_daemon::watch=debug")
        .start();
    let mut json_watch = WatchChild::spawn(tmp.path(), &["status", "--watch", "--json"], "C");
    let mut plain = WatchChild::spawn(tmp.path(), &["status", "--watch"], "C");
    let (_, first) = json_watch.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot");
    plain.table();

    send_signal(service.pid(), libc::SIGKILL);
    assert!(
        service.wait(Duration::from_secs(5)).is_some(),
        "the Service ends"
    );
    let (_, lost) = json_watch.next(START_BOUND);
    assert_eq!(
        lost,
        "{\"event\":\"lost\",\"reason\":\"service_stopped\"}\n"
    );
    assert_eq!(json_watch.wait(START_BOUND).code(), Some(3));
    assert!(
        json_watch.try_next(Duration::from_millis(200)).is_none(),
        "exactly one more line"
    );
    assert_eq!(plain.wait(START_BOUND).code(), Some(3));
    let stopped = Catalog::english().render_client_error(&ClientError::ServiceStopped);
    assert!(
        plain.stderr_text().contains(&stopped),
        "the line of the stopped Service: {}",
        plain.stderr_text()
    );
    assert!(
        plain.try_next(Duration::from_millis(200)).is_none(),
        "no stdout line"
    );
    drop(service);

    let restarted = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .env("RUST_LOG", "info,lptr_daemon::watch=debug")
        .start();
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        !json_watch.running() && !plain.running(),
        "neither watch runs"
    );
    assert!(
        restarted
            .wait_for_log_line("watch opened", Duration::from_millis(100))
            .is_none(),
        "no watch connects again"
    );
}

/// A watch with no change stays silent and keeps its connection past the
/// first-reply deadline. A later change still arrives within one second.
///
/// Falsification: keep the first-reply deadline on every read of
/// `stream_with` (`crates/lptr/src/client.rs`). The watch then ends at
/// 90 seconds, and the count assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_stays_open() {
    let fixture = Fixture::start(0).await;
    let daemon = Arc::clone(fixture.target.daemon());
    let mut watch = WatchChild::spawn(fixture.target.dir(), &["status", "--watch", "--json"], "C");
    let (_, first) = watch.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot");
    wait_watches(&daemon, 1, START_BOUND).await;

    let silence = Duration::from_secs(95);
    let started = Instant::now();
    while started.elapsed() < silence {
        assert!(
            watch.try_next(Duration::from_secs(5)).is_none(),
            "no line during the silence"
        );
        assert_eq!(daemon.changes().open_watches(), 1, "the watch stays open");
    }
    let recorded = Instant::now();
    daemon.set_advertising(true);
    let (at, line) = watch.next(START_BOUND);
    assert!(is_field(
        &line,
        "discovery",
        &serde_json::json!({"advertising": true})
    ));
    assert!(
        at.duration_since(recorded) <= LINE_BOUND,
        "within one second"
    );
    assert!(watch.running(), "the watch keeps running");
}

/// An error final ends a watch with one lost line that names its code
/// and exit code 1. The removal of the watched Point gives `no_link`. A
/// full queue gives `watch_lagged` after the lines in order, with no
/// line dropped and none merged. The other watches go on.
///
/// The lagged watch is `process list --watch --json`. Its read is held
/// while the mirror changes 2000 times, one change per millisecond. The
/// socket buffer takes many lines, so 20 changes do not fill the queue.
/// Two changes add and then remove each row, and each row has its own ID.
/// The lines of the watch are one exact prefix of the changes, as ID and
/// kind.
///
/// Falsification: end the relay with `End::Closed` on a lag
/// (`crates/lptr-daemon/src/watch.rs`). The lagged watch then ends with
/// no final, and the lost line assertion goes RED. Let the relay skip two
/// adjacent events. The prefix assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_final_reasons() {
    // The removal of the watched Point.
    let fixture = Fixture::start(1).await;
    let controller = fixture.controllers[0].dir();
    let prefix = fixture.target_prefix();
    let mut paths = WatchChild::spawn(
        controller,
        &["point", "paths", &prefix, "--watch", "--json"],
        "C",
    );
    let mut status = WatchChild::spawn(controller, &["status", "--watch", "--json"], "C");
    let (_, first) = paths.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot", "{first}");
    let (_, first) = status.next(START_BOUND);
    assert_eq!(json(&first)["event"], "snapshot", "{first}");
    run_ok(controller, &["point", "remove", &prefix]).await;
    let (_, lost) = paths.next(START_BOUND);
    assert_eq!(lost, "{\"event\":\"lost\",\"reason\":\"no_link\"}\n");
    assert_eq!(paths.wait(START_BOUND).code(), Some(1));
    status.until(START_BOUND, |line| json(line)["field"] == "links");
    assert!(status.running(), "the other watch goes on");

    // A full queue of eight events.
    let mut service = Service::start_with_watch_queue(8);
    service.serve_ipc();
    let daemon = Arc::clone(service.daemon());
    let mut held = WatchChild::spawn(
        service.dir(),
        &["process", "list", "--watch", "--json"],
        "C",
    );
    let mut other = WatchChild::spawn(service.dir(), &["status", "--watch", "--json"], "C");
    held.next(START_BOUND);
    other.next(START_BOUND);
    wait_watches(&daemon, 2, START_BOUND).await;

    send_signal(held.pid(), libc::SIGSTOP);
    let changes = 2000;
    let mut sent = Vec::with_capacity(changes);
    for n in 0..changes {
        // Each row has its own ID, so two dropped changes of one row show.
        let id = format!("5e55{:04x}", n / 2);
        if n % 2 == 0 {
            daemon.processes().mirror_add(mirror_entry(&id));
            sent.push((id, "added".to_string()));
        } else {
            daemon.processes().mirror_remove(&id);
            sent.push((id, "removed".to_string()));
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    send_signal(held.pid(), libc::SIGCONT);

    let mut received = Vec::new();
    let end = loop {
        let (_, line) = held.next(START_BOUND);
        let object = json(&line);
        if object["event"] == "lost" {
            break line;
        }
        let id = object["row"]["id"].as_str().unwrap_or("none").to_string();
        let kind = object["kind"].as_str().unwrap_or("none").to_string();
        received.push((id, kind));
    };
    assert_eq!(end, "{\"event\":\"lost\",\"reason\":\"watch_lagged\"}\n");
    assert_eq!(held.wait(START_BOUND).code(), Some(1));
    assert!(!received.is_empty(), "the watch read lines before the end");
    assert!(received.len() < changes, "the queue filled before the end");
    assert_eq!(
        received,
        sent[..received.len()],
        "the lines are one exact prefix of the changes: no line dropped, none merged"
    );

    let mut others = 0;
    while others < changes {
        let (_, line) = other.next(START_BOUND);
        assert_eq!(
            json(&line)["value"],
            u64::from(others % 2 == 0),
            "the other watch reads every change: {line}"
        );
        others += 1;
    }
    assert!(other.running(), "the other watch goes on");
}

/// A reader that closes the output ends the watch at the next line with
/// exit 0 and no error text. The Service releases the watch.
///
/// Falsification: compare with `ErrorKind::Other` in `Feed::write`
/// (`crates/lptr/src/watch.rs`). The exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_pipe_exit_zero() {
    let fixture = Fixture::start(0).await;
    let daemon = Arc::clone(fixture.target.daemon());
    let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", fixture.target.dir())
        .env("LC_ALL", "C")
        .args(["status", "--watch", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the watch must start");
    let guard_pid = child.id();
    let mut reader = BufReader::new(child.stdout.take().expect("a piped output"));
    let mut first = String::new();
    reader.read_line(&mut first).expect("the snapshot line");
    assert!(first.starts_with("{\"event\":\"snapshot\","), "{first}");
    wait_watches(&daemon, 1, START_BOUND).await;
    drop(reader);

    let recorded = Instant::now();
    daemon.set_advertising(true);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status;
        }
        if recorded.elapsed() > LINE_BOUND {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the watch {guard_pid} ends within one second");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(0), "a closed output ends with 0");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("a piped error output")
        .read_to_string(&mut stderr)
        .expect("the error output");
    assert!(stderr.is_empty(), "no error text: {stderr}");
    wait_watches(&daemon, 0, LINE_BOUND).await;
}

/// One watch whose reader closes the output after the first line.
///
/// The drop kills and reaps the child, so no watch outlives its case.
struct ClosedWatch {
    /// The child, until the case reaps it.
    child: Option<Child>,
}

/// Whether a line is the JSON snapshot line.
fn is_snapshot(line: &str) -> bool {
    line.starts_with("{\"event\":\"snapshot\",")
}

impl ClosedWatch {
    /// Start `lptr <args>`, read the first line, and close the output.
    ///
    /// `first` checks the first line: the snapshot line, or the first
    /// line of the table.
    fn spawn(data_dir: &Path, args: &[&str], first: fn(&str) -> bool) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the watch must start");
        let mut reader = BufReader::new(child.stdout.take().expect("a piped output"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("the first line");
        assert!(first(&line), "the first line: {line:?}");
        drop(reader);
        Self { child: Some(child) }
    }

    /// Wait for the end inside the bound. Return the status and the
    /// error output.
    fn wait(&mut self, bound: Duration) -> (ExitStatus, String) {
        self.wait_from(Instant::now(), bound)
    }

    /// Wait for the end inside the bound from an earlier start.
    ///
    /// The start is the time of the event that ends the watch.
    fn wait_from(&mut self, start: Instant, bound: Duration) -> (ExitStatus, String) {
        let deadline = start + bound;
        let child = self.child.as_mut().expect("the watch runs");
        let status = loop {
            if let Ok(Some(status)) = child.try_wait() {
                break status;
            }
            assert!(Instant::now() < deadline, "the watch ends inside {bound:?}");
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            pipe.read_to_string(&mut stderr).expect("the error output");
        }
        self.child = None;
        (status, stderr)
    }
}

impl Drop for ClosedWatch {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A reader that closed the output before the Service stops gets no
/// lost line. The lost write finds the closed output, and the watch
/// exits 0 with no error text.
///
/// Falsification: return `code` without the check of `feed.closed`
/// after the lost line in `lptr::watch::run`. The watch then exits 3,
/// and the exit code assertion goes RED.
#[test]
fn closed_pipe_then_service_stops() {
    let tmp = tempfile::TempDir::new().expect("a data directory");
    let mut service = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let mut watch = ClosedWatch::spawn(tmp.path(), &["status", "--watch", "--json"], is_snapshot);
    send_signal(service.pid(), libc::SIGKILL);
    assert!(
        service.wait(Duration::from_secs(5)).is_some(),
        "the Service ends"
    );
    let (status, stderr) = watch.wait(START_BOUND);
    assert_eq!(status.code(), Some(0), "a closed output ends with 0");
    assert!(stderr.is_empty(), "no error text: {stderr}");
}

/// A reader that closed the output before an error final gets no lost
/// line either. The watch exits 0 with no error text. The Service
/// releases the watch.
///
/// Falsification: return `code` without the check of `feed.closed`
/// after the lost line in `lptr::watch::run`. The watch then exits 1,
/// and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_pipe_then_error_final() {
    let fixture = Fixture::start(1).await;
    let controller = fixture.controllers[0].dir();
    let daemon = Arc::clone(fixture.controllers[0].daemon());
    let prefix = fixture.target_prefix();
    let mut watch = ClosedWatch::spawn(
        controller,
        &["point", "paths", &prefix, "--watch", "--json"],
        is_snapshot,
    );
    wait_watches(&daemon, 1, START_BOUND).await;
    run_ok(controller, &["point", "remove", &prefix]).await;
    let (status, stderr) = watch.wait(START_BOUND);
    assert_eq!(status.code(), Some(0), "a closed output ends with 0");
    assert!(stderr.is_empty(), "no error text: {stderr}");
    wait_watches(&daemon, 0, LINE_BOUND).await;
}

/// The table and line forms end quietly too when the reader closed the
/// output before the end. A change, a Service stop, and an error final
/// then give exit 0 and no error text. Each end comes within one second
/// of its event, the bound of the JSON form. These forms print their lost text
/// on stderr, so they probe stdout before it.
///
/// Falsification: print the lost text without the stdout probe in
/// `lost_unless_closed` (`crates/lptr/src/watch.rs`). The Service stop
/// then exits 3, and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_pipe_plain_forms() {
    let tmp = tempfile::TempDir::new().expect("a data directory");
    let mut service = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let mut watch = ClosedWatch::spawn(tmp.path(), &["status", "--watch"], |line| {
        line.starts_with("Point ID:")
    });
    let killed = Instant::now();
    send_signal(service.pid(), libc::SIGKILL);
    let (status, stderr) = watch.wait_from(killed, LINE_BOUND);
    assert_eq!(
        status.code(),
        Some(0),
        "a closed output ends with 0 at a Service stop"
    );
    assert!(stderr.is_empty(), "no error text: {stderr}");
    assert!(
        service.wait(Duration::from_secs(5)).is_some(),
        "the Service ends"
    );

    let fixture = Fixture::start(1).await;
    let controller = fixture.controllers[0].dir();
    let daemon = Arc::clone(fixture.controllers[0].daemon());
    let prefix = fixture.target_prefix();

    // A change line finds the closed output.
    let mut watch = ClosedWatch::spawn(controller, &["status", "--watch"], |line| {
        line.starts_with("Point ID:")
    });
    wait_watches(&daemon, 1, START_BOUND).await;
    let changed = Instant::now();
    daemon.set_advertising(true);
    let (status, stderr) = watch.wait_from(changed, LINE_BOUND);
    assert_eq!(
        status.code(),
        Some(0),
        "a closed output ends with 0 at a change"
    );
    assert!(stderr.is_empty(), "no error text: {stderr}");
    wait_watches(&daemon, 0, LINE_BOUND).await;

    let mut watch = ClosedWatch::spawn(
        controller,
        &["point", "paths", &prefix, "--watch"],
        |line| !line.trim().is_empty(),
    );
    wait_watches(&daemon, 1, START_BOUND).await;
    run_ok(controller, &["point", "remove", &prefix]).await;
    let removed = Instant::now();
    let (status, stderr) = watch.wait_from(removed, LINE_BOUND);
    assert_eq!(
        status.code(),
        Some(0),
        "a closed output ends with 0 at an error final"
    );
    assert!(stderr.is_empty(), "no error text: {stderr}");
    wait_watches(&daemon, 0, LINE_BOUND).await;
}
