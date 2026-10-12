//! Command-line tests of the `--watch` flag on the state commands.
//!
//! Nine state commands take `--watch`. Every other command refuses the
//! flag with the usage error of clap and exit code 2.

mod common;

use common::link::{Pick, drive_grant_add};
use common::lptr_cmd;
use common::services::{Fixture, Guard, Service};
use common::watch::WatchChild;
use lptr::i18n::Catalog;
use lptr_daemon::Daemon;
use lptr_daemon::network::NetworkType;
use lptr_daemon::network::local_status::LocalProbe;
use lptr_daemon::watch::{Change, ChangeEvent, Source};
use lptr_transport::DiscoveredPoint;
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, PeerSink, PeerUpdate, StackState,
};
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The bound of a snapshot line or an end.
const START_BOUND: Duration = Duration::from_secs(30);

/// The bound of one change line after its event (the one-second rule).
const LINE_BOUND: Duration = Duration::from_secs(1);

/// The name of a network profile with no running stack.
const DOWN: &str = "et-down";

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

/// One `lptr` child with a piped output and a reader of its first line.
///
/// The drop kills and reaps the child, so no watch outlives its case.
struct FirstLine {
    /// The child, until the case reaps it.
    child: Option<Child>,
    /// The lines of the output.
    lines: mpsc::Receiver<String>,
}

impl FirstLine {
    /// Start `lptr <args>` against one data directory.
    fn spawn(data_dir: &std::path::Path, args: &[&str]) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command must start");
        let stdout = child.stdout.take().expect("a piped output");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child: Some(child),
            lines,
        }
    }

    /// Read the first line inside the bound.
    fn first(&mut self, row: &[&str]) -> String {
        match self.lines.recv_timeout(START_BOUND) {
            Ok(line) => line,
            Err(_) => {
                let stderr = self.end().1;
                panic!("{row:?}: a first line inside {START_BOUND:?}; stderr {stderr}")
            }
        }
    }

    /// Wait for the end inside the bound, or kill the child. Return the
    /// exit code and the error output.
    fn end(&mut self) -> (Option<i32>, String) {
        let Some(mut child) = self.child.take() else {
            return (None, String::new());
        };
        let deadline = Instant::now() + START_BOUND;
        let code = loop {
            if let Ok(Some(status)) = child.try_wait() {
                break status.code();
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        (code, stderr)
    }
}

impl Drop for FirstLine {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The keys of one JSON object, sorted, without `event`.
fn keys_of(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.retain(|key| key != "event");
    keys.sort();
    keys
}

/// Each of the nine watches opens against a Service. Eight print the
/// snapshot first, with the keys of the one-shot `--json` object.
/// `terminal list --watch` stops with the usage error and the catalog
/// text. Its view of the holder mirror is not built yet. It opens no
/// watch on the Service.
///
/// Falsification: let `terminal list --watch` run the watch runner in
/// `main.rs`. The Service answers `unknown_command`, and the refusal
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_watch_opens_against_a_service() {
    let fixture = Fixture::start(1).await;
    let controller = &fixture.controllers[0];
    controller
        .daemon()
        .network_registry()
        .lock()
        .expect("the registry lock")
        .add(
            "et-down-id".to_string(),
            NetworkType::Easytier,
            DOWN.to_string(),
            None,
        )
        .expect("the profile must be added");
    let prefix = fixture.target_prefix();
    let rows: [Vec<&str>; 8] = [
        vec!["status"],
        vec!["point", "paths", &prefix],
        vec!["process", "list"],
        vec!["control", "list"],
        vec!["grant", "list"],
        vec!["grant", "requests"],
        vec!["network", "local"],
        vec!["network", "peers", DOWN],
    ];
    for row in &rows {
        let mut one_shot = Fixture::command(controller.dir(), "C");
        one_shot.args(row).arg("--json");
        let output = common::services::wait_for_output(Guard::new(
            one_shot.spawn().expect("the lptr binary must start"),
        ))
        .await;
        assert_eq!(output.code, 0, "{row:?} --json: {}", output.stderr);
        let one_shot: serde_json::Value =
            serde_json::from_str(&output.stdout_text()).expect("one JSON object");

        let mut args = row.clone();
        args.extend(["--watch", "--json"]);
        let mut watch = FirstLine::spawn(controller.dir(), &args);
        let first = watch.first(row);
        let snapshot: serde_json::Value = serde_json::from_str(&first).expect("one JSON line");
        assert_eq!(snapshot["event"], "snapshot", "{row:?}: {first}");
        assert_eq!(
            keys_of(&snapshot),
            keys_of(&one_shot),
            "{row:?}: the snapshot keys equal the one-shot keys"
        );
    }

    // The eight watches end with their killed clients.
    let deadline = Instant::now() + START_BOUND;
    while controller.daemon().changes().open_watches() != 0 {
        assert!(
            Instant::now() < deadline,
            "the Service releases the watches"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let refusal = Catalog::english().get("error-terminal-list-watch-later");
    for args in [
        &["terminal", "list", "--watch"][..],
        &["terminal", "list", "--watch", "--json"][..],
    ] {
        let mut watch = FirstLine::spawn(controller.dir(), args);
        let (code, stderr) = watch.end();
        assert_eq!(code, Some(2), "{args:?}: the usage error: {stderr}");
        assert!(
            stderr.contains(&refusal),
            "{args:?}: the catalog text: {stderr}"
        );
        assert!(
            watch
                .lines
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "{args:?}: no output line"
        );
    }
    assert_eq!(
        controller.daemon().changes().open_watches(),
        0,
        "the refusal opens no watch on the Service"
    );
}

// ---------------------------------------------------------------------------
// The helpers of the source cases
// ---------------------------------------------------------------------------

/// Parse one JSON line.
fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line.trim_end()).expect("each line is one JSON object")
}

/// The keys of one JSON object, sorted.
fn object_keys(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// The sorted list of the keys of one row form.
fn keys(names: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
    keys.sort();
    keys
}

/// Check one JSON change line: compact, `event` first, one line feed.
fn check_change_line(line: &str) -> serde_json::Value {
    assert!(
        line.starts_with("{\"event\":\"change\","),
        "the line starts with the change event: {line:?}"
    );
    assert!(
        line.ends_with('\n') && !line[..line.len() - 1].contains('\n'),
        "one line: {line:?}"
    );
    json(line)
}

/// Run `lptr <args>` against a data directory and return the output.
async fn run(dir: &Path, args: &[&str]) -> common::services::Output {
    let mut command = Fixture::command(dir, "C");
    command.args(args);
    common::services::wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await
}

/// Run `lptr <args>`, require exit 0, and return the stdout.
async fn run_ok(dir: &Path, args: &[&str]) -> String {
    let output = run(dir, args).await;
    assert_eq!(
        output.code,
        0,
        "{args:?} succeeds: {} {}",
        output.stdout_text(),
        output.stderr
    );
    output.stdout_text()
}

/// The change events of one Service, each with its arrival time.
///
/// A task reads a subscription of the hub. A case compares the arrival
/// time of a watch line with the time of its event on the Service.
struct EventClock {
    /// The events in sequence order, each with its arrival time.
    events: Arc<Mutex<Vec<(Instant, ChangeEvent)>>>,
    /// The reader task.
    task: tokio::task::JoinHandle<()>,
}

impl EventClock {
    /// Start to read the events of `sources`.
    fn start(daemon: &Daemon, sources: &[Source]) -> Self {
        let mut subscription = daemon.changes().subscribe(sources);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let task = tokio::spawn(async move {
            while let Ok(event) = subscription.next().await {
                sink.lock()
                    .expect("the event list")
                    .push((Instant::now(), event));
            }
        });
        Self { events, task }
    }

    /// The first event that meets the test, with its arrival time.
    fn find(&self, test: impl Fn(&Change) -> bool) -> Option<(Instant, u64)> {
        self.events
            .lock()
            .expect("the event list")
            .iter()
            .find(|(_, event)| test(&event.change))
            .map(|(at, event)| (*at, event.seq))
    }

    /// Wait for the first event that meets the test.
    async fn wait(&self, test: impl Fn(&Change) -> bool) -> (Instant, u64) {
        let deadline = Instant::now() + START_BOUND;
        loop {
            if let Some(found) = self.find(&test) {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "the event inside {START_BOUND:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for EventClock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Require a line within one second of its event.
fn within_a_second(line_at: Instant, event_at: Instant, what: &str) {
    let late = line_at.saturating_duration_since(event_at);
    assert!(
        late <= LINE_BOUND,
        "{what}: the line arrives within one second of its event: {late:?}"
    );
}

/// A test stack whose node reports its peers.
///
/// The case sends a report through the sink that the Service gave the
/// stack. A read of the node answers the last report, as a real node
/// does. The stack counts the reads of its node. A case thus sees that
/// the Service reads the node at the snapshot alone.
struct ReportingStack {
    /// The sink that the Service gave the stack.
    sink: Mutex<Option<PeerSink>>,
    /// The state and the peers of the last report.
    node: Mutex<(StackState, Vec<OverlayPeer>)>,
    /// The reads of the node: the peer reads and the state reads.
    reads: AtomicUsize,
}

impl ReportingStack {
    /// A stack with no report yet.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sink: Mutex::new(None),
            node: Mutex::new((StackState::Joining, Vec::new())),
            reads: AtomicUsize::new(0),
        })
    }

    /// Send one report of the node: its state and its peers.
    fn report(&self, state: StackState, addresses: &[&str]) {
        let peers = addresses
            .iter()
            .map(|address| OverlayPeer {
                name: format!("node-{}", address.rsplit('.').next().unwrap_or("x")),
                address: (*address).to_string(),
                presence: "online".to_string(),
            })
            .collect::<Vec<_>>();
        *self.node.lock().expect("the node") = (state.clone(), peers.clone());
        let sink = self.sink.lock().expect("the sink");
        sink.as_ref()
            .expect("the Service follows the stack")
            .send(PeerUpdate { state, peers });
    }
}

impl NetworkStack for ReportingStack {
    fn state_sync(&self) -> StackState {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.node.lock().expect("the node").0.clone()
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.node.lock().expect("the node").1.clone()
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "dial".into(),
                source: std::io::Error::other("the test stack dials nothing"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(std::future::pending())
    }

    fn watch_peers(&self, sink: PeerSink) -> bool {
        *self.sink.lock().expect("the sink") = Some(sink);
        true
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// Add an overlay profile with a reporting test stack to one Service.
fn add_reporting_profile(daemon: &Daemon, name: &str) -> Arc<ReportingStack> {
    let id = format!("{name}-id");
    daemon
        .network_registry()
        .lock()
        .expect("the registry lock")
        .add(id.clone(), NetworkType::Easytier, name.to_string(), None)
        .expect("the profile must be added");
    let stack = ReportingStack::new();
    assert!(daemon.insert_test_stack(id, stack.clone()));
    stack
}

/// One discovery entry of a Point on the loopback address.
fn discovered(id: lptr_identity::DeviceId, port: u16) -> DiscoveredPoint {
    DiscoveredPoint {
        device_id: id,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        port,
        target_capable: true,
        seen_at: Instant::now(),
    }
}

/// The reading of the wired test interface.
fn wired() -> LocalProbe {
    LocalProbe {
        primary_ip: Some("192.0.2.10".to_string()),
        interface: (Some("Ethernet".to_string()), Some("eth9".to_string())),
    }
}

/// The reading of the wireless test interface.
fn wireless() -> LocalProbe {
    LocalProbe {
        primary_ip: Some("192.0.2.20".to_string()),
        interface: (Some("Wi-Fi".to_string()), Some("wlan9".to_string())),
    }
}

/// Replace the reader of the host interfaces of one Service.
///
/// The reader answers the wired interface and counts its reads. The
/// follower of the interface events then takes the readings that the
/// case gives to `nudge_local_interfaces`, not the kernel messages.
fn fake_interfaces(daemon: &Daemon) -> Arc<AtomicUsize> {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    daemon.set_local_probe(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        wired()
    }));
    reads
}

/// Let one link request of an unlinked Point arrive at a Service.
///
/// The request enters the link manager as the responder of the link
/// flow enters it. The answer is the request ID.
fn arrive_request(target: &Service) -> String {
    let dialer = Service::start();
    let outcome = lptr_secure::HandshakeOutcome::from_parts(
        dialer.daemon().identity().public_key().clone(),
        lptr_secure::SessionMode::LinkOnly,
        Some([7; 32]),
    );
    let mut manager = target.daemon().link_manager().lock().expect("the manager");
    manager
        .create_inbound(
            &dialer.device_id(),
            outcome,
            "dialer",
            lptr_trust::link::LinkKind::Control,
        )
        .expect("the request arrives");
    manager
        .open_request_facts()
        .into_iter()
        .map(|facts| facts.id)
        .next()
        .expect("one open request")
}

/// The cells of each line of a plain table.
///
/// A measured latency (`0.1 ms`) changes from one dial to the next, and
/// the column width follows it. The cells therefore drop the padding and
/// hold the word `latency` in place of the measured value.
fn table_cells(lines: &[String]) -> Vec<Vec<String>> {
    lines
        .iter()
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let mut cells = Vec::new();
            let mut at = 0;
            while at < words.len() {
                let measured = words[at].parse::<f64>().is_ok() && words.get(at + 1) == Some(&"ms");
                if measured {
                    cells.push("latency".to_string());
                    at += 2;
                } else {
                    cells.push(words[at].to_string());
                    at += 1;
                }
            }
            cells
        })
        .collect()
}

/// Read `count` more lines of a plain snapshot.
fn read_lines(watch: &mut WatchChild, count: usize) -> Vec<String> {
    (0..count)
        .map(|_| watch.next(START_BOUND).1.trim_end().to_string())
        .collect()
}

/// Read the change lines of a row change on a pipe.
///
/// The CHANGE header comes first when `header` is true. The row line
/// follows. The answer is the row line.
fn read_row_line(watch: &mut WatchChild, header: bool) -> (Instant, String) {
    let cat = Catalog::english();
    if header {
        let (_, line) = watch.next(START_BOUND);
        assert!(
            line.starts_with(&cat.get("header-change")),
            "the header of the change lines comes first: {line:?}"
        );
    }
    let (at, line) = watch.next(START_BOUND);
    (at, line.trim_end().to_string())
}

// ---------------------------------------------------------------------------
// The source cases
// ---------------------------------------------------------------------------

/// The six watches of the link and trust sources follow the form of the
/// status watch. Each JSON snapshot holds `event` first and the keys of
/// the one-shot `--json`. Each change line has the row form with the row
/// of the `--json` form, or the field form. Each plain watch prints its
/// table once and then one line per change, with CHANGE first.
///
/// Falsification: let `ListWatch::change_json` give the row of the
/// Service as it stands. The `control list` row then holds `id`, and
/// the row key assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn six_commands_form() {
    let fixture = Fixture::start(1).await;
    let target = &fixture.target;
    let controller = &fixture.controllers[0];
    let prefix = fixture.target_prefix();
    let cat = Catalog::english();
    fake_interfaces(controller.daemon());
    let stack = add_reporting_profile(controller.daemon(), "et-peers");
    let mut extra = Vec::new();

    for (round, as_json) in [(0u8, true), (1u8, false)] {
        let form: &[&str] = if as_json {
            &["--watch", "--json"]
        } else {
            &["--watch"]
        };
        let watch_of = |dir: &Path, row: &[&str]| -> (WatchChild, String) {
            let mut args = row.to_vec();
            args.extend_from_slice(form);
            let mut watch = WatchChild::spawn(dir, &args, "C");
            let first = watch.next(START_BOUND).1;
            (watch, first)
        };
        // The snapshot of each form against the one-shot output.
        let check_snapshot =
            |dir: &Path, row: &[&str], first: &str, watch: &mut WatchChild, one: &str| {
                if as_json {
                    let one_shot: serde_json::Value = serde_json::from_str(one).expect("JSON");
                    let snapshot = json(first);
                    assert!(
                        first.starts_with("{\"event\":\"snapshot\","),
                        "{row:?}: {first}"
                    );
                    let mut snapshot_keys = object_keys(&snapshot);
                    snapshot_keys.retain(|key| key != "event");
                    assert_eq!(
                        snapshot_keys,
                        object_keys(&one_shot),
                        "{row:?}: the keys of the one-shot --json in {dir:?}"
                    );
                } else {
                    let mut table = vec![first.trim_end().to_string()];
                    let rest = one.lines().count().saturating_sub(1);
                    table.extend(read_lines(watch, rest));
                    let one_shot_table: Vec<String> = one
                        .lines()
                        .map(|line| line.trim_end().to_string())
                        .collect();
                    assert_eq!(
                        table_cells(&table),
                        table_cells(&one_shot_table),
                        "{row:?}: the table once, as the one-shot prints it: \
                         {table:?} against {one_shot_table:?}"
                    );
                    assert!(
                        !table.iter().any(|line| line.starts_with("CHANGE")),
                        "{row:?}: no CHANGE column in the table: {table:?}"
                    );
                }
            };
        let one_shot = |dir: &Path, row: &[&str]| {
            let mut args = row.to_vec();
            if as_json {
                args.push("--json");
            }
            let dir = dir.to_path_buf();
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
            async move {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                run_ok(&dir, &args).await
            }
        };

        // point paths: a route record adds an overlay row.
        let row: &[&str] = &["point", "paths", &prefix];
        let one = one_shot(controller.dir(), row).await;
        let (mut watch, first) = watch_of(controller.dir(), row);
        check_snapshot(controller.dir(), row, &first, &mut watch, &one);
        let profile = format!("et-r{round}");
        let address = format!("100.64.0.{}", 9 + round);
        controller
            .daemon()
            .record_overlay_peer(&profile, &target.device_id(), &address, 47_100)
            .await
            .expect("the route record");
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["kind"], "added", "{change}");
            assert_eq!(change["row"]["network"], profile.as_str(), "{change}");
            assert_eq!(change["row"]["address"], address.as_str(), "{change}");
            assert_eq!(change["row"]["port"], 47_100, "{change}");
            assert_eq!(
                object_keys(&change["row"]),
                keys(&[
                    "network",
                    "address",
                    "port",
                    "latency_us",
                    "active",
                    "draining"
                ]),
                "the row of the one-shot --json"
            );
        } else {
            let (_, line) = read_row_line(&mut watch, true);
            assert!(
                line.starts_with("added") && line.contains(&profile) && line.contains(&address),
                "the added row: {line:?}"
            );
        }
        drop(watch);

        // control list: a record of a new controlled Point.
        let point = Service::start();
        let row: &[&str] = &["control", "list"];
        let one = one_shot(controller.dir(), row).await;
        let (mut watch, first) = watch_of(controller.dir(), row);
        check_snapshot(controller.dir(), row, &first, &mut watch, &one);
        controller.seed_record(&point, false, true, "new-point");
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["kind"], "added", "{change}");
            assert_eq!(change["row"]["short_id"], point.short_id(), "{change}");
            assert_eq!(
                object_keys(&change["row"]),
                keys(&["short_id", "name", "since", "online"]),
                "the row of the one-shot --json"
            );
        } else {
            let (_, line) = read_row_line(&mut watch, true);
            assert!(
                line.starts_with("added") && line.contains(&point.short_id()),
                "the added row: {line:?}"
            );
        }
        drop(watch);

        // grant list: a record of a new controlling Point.
        let row: &[&str] = &["grant", "list"];
        let one = one_shot(target.dir(), row).await;
        let (mut watch, first) = watch_of(target.dir(), row);
        check_snapshot(target.dir(), row, &first, &mut watch, &one);
        target.seed_record(&point, true, false, "new-point");
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["kind"], "added", "{change}");
            assert_eq!(change["row"]["short_id"], point.short_id(), "{change}");
            assert_eq!(
                object_keys(&change["row"]),
                keys(&["short_id", "name", "granted", "online"]),
                "the row of the one-shot --json"
            );
        } else {
            let (_, line) = read_row_line(&mut watch, true);
            assert!(
                line.starts_with("added") && line.contains(&point.short_id()),
                "the added row: {line:?}"
            );
        }
        drop(watch);
        extra.push(point);

        // grant requests: an inbound request arrives.
        let row: &[&str] = &["grant", "requests"];
        let one = one_shot(target.dir(), row).await;
        let (mut watch, first) = watch_of(target.dir(), row);
        check_snapshot(target.dir(), row, &first, &mut watch, &one);
        let id = arrive_request(target);
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["kind"], "added", "{change}");
            assert_eq!(change["row"]["id"], id.as_str(), "{change}");
            assert_eq!(
                object_keys(&change["row"]),
                keys(&["id", "peer_short_id", "peer_name", "kind", "remaining_secs"]),
                "the row of the one-shot --json"
            );
        } else {
            let (_, line) = read_row_line(&mut watch, true);
            assert!(
                line.starts_with("added") && line.contains(&id),
                "the added row: {line:?}"
            );
        }
        drop(watch);
        target
            .daemon()
            .link_manager()
            .lock()
            .expect("the manager")
            .deny(&id)
            .expect("the deny frees the slot");

        // network local: a discovery entry changes the count.
        let row: &[&str] = &["network", "local"];
        let one = one_shot(controller.dir(), row).await;
        let (mut watch, first) = watch_of(controller.dir(), row);
        check_snapshot(controller.dir(), row, &first, &mut watch, &one);
        let before = controller
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the cache")
            .len();
        let seen = Service::start();
        controller
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the cache")
            .insert(discovered(seen.device_id(), 47_100));
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["field"], "discovered_count", "{change}");
            assert_eq!(change["value"], before + 1, "{change}");
        } else {
            let (_, line) = watch.next(START_BOUND);
            assert!(
                line.starts_with(&format!("{}:", cat.get("label-discovery")))
                    && line.contains(&(before + 1).to_string()),
                "the line of the count: {line:?}"
            );
        }
        drop(watch);
        extra.push(seen);

        // network peers: the node reports a new peer.
        let row: &[&str] = &["network", "peers", "et-peers"];
        let one = one_shot(controller.dir(), row).await;
        let (mut watch, first) = watch_of(controller.dir(), row);
        check_snapshot(controller.dir(), row, &first, &mut watch, &one);
        let addresses: Vec<String> = (0..=round).map(|n| format!("100.64.1.{n}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        stack.report(StackState::Joined, &addresses);
        let new = format!("100.64.1.{round}");
        if as_json {
            let change = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(change["kind"], "added", "{change}");
            assert_eq!(change["row"]["address"], new.as_str(), "{change}");
            assert_eq!(
                object_keys(&change["row"]),
                keys(&["name", "address", "presence"]),
                "the row of the one-shot --json"
            );
            let state = check_change_line(&watch.next(START_BOUND).1);
            assert_eq!(state["field"], "state", "{state}");
            assert_eq!(state["value"], "joined", "{state}");
        } else {
            let (_, line) = read_row_line(&mut watch, true);
            assert!(
                line.starts_with("added") && line.contains(&new),
                "the added row: {line:?}"
            );
        }
        drop(watch);
    }
    let deadline = Instant::now() + START_BOUND;
    for daemon in [target.daemon(), controller.daemon()] {
        while daemon.changes().open_watches() != 0 {
            assert!(
                Instant::now() < deadline,
                "the Service releases the watches"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A change of a second CLI reaches the watches of a Service. So does a
/// change over the wire. Each line comes within one second of its event.
///
/// Two Services A and B start unlinked. A watches `grant requests` and
/// `control list`. B runs `grant add <A>`, the wire form of a link
/// request (the suite has no DNS-SD daemon for `control request`). A
/// allows it, and B picks the true card. A then watches the paths of B,
/// and a second CLI on A runs `point remove <B>`.
///
/// Falsification: drop the publish of the trust sink in
/// `watch::install_sinks`. The `control list` line never comes, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_cli_changes() {
    let mut a = Service::start();
    let mut b = Service::start();
    a.listen().await;
    b.listen().await;
    a.serve_ipc();
    b.serve_ipc();
    a.seed_discovery(&b);
    b.seed_discovery(&a);
    let clock = EventClock::start(a.daemon(), &[Source::Links, Source::Trust]);

    let mut requests = WatchChild::spawn(a.dir(), &["grant", "requests", "--watch", "--json"], "C");
    let mut control = WatchChild::spawn(a.dir(), &["control", "list", "--watch", "--json"], "C");
    assert_eq!(json(&requests.next(START_BOUND).1)["event"], "snapshot");
    assert_eq!(json(&control.next(START_BOUND).1)["event"], "snapshot");

    let a_prefix = a.device_id().full()[..12].to_string();
    let (b_dir, a_dir) = (b.dir().to_path_buf(), a.dir().to_path_buf());
    let link =
        tokio::task::spawn_blocking(move || drive_grant_add(&b_dir, &a_dir, &a_prefix, Pick::True))
            .await
            .expect("the link driver");
    assert!(
        link.request.success() && link.allow.success(),
        "the link ends: {} / {}",
        link.request.end_text(),
        link.allow.end_text()
    );

    let (arrived, _) = clock
        .wait(|change| matches!(change, Change::RequestAdded(facts) if facts.id == link.request_id))
        .await;
    let (at, line) = requests.next(START_BOUND);
    let added = check_change_line(&line);
    assert_eq!(added["kind"], "added", "{added}");
    assert_eq!(added["row"]["id"], link.request_id.as_str(), "{added}");
    assert_eq!(added["row"]["peer_short_id"], b.short_id(), "{added}");
    within_a_second(at, arrived, "the request");
    let (at, line) = requests.next(START_BOUND);
    let decided = check_change_line(&line);
    assert_eq!(decided["kind"], "removed", "{decided}");
    assert_eq!(decided["row"]["id"], link.request_id.as_str(), "{decided}");
    let (decided_at, _) = clock
        .wait(|change| {
            matches!(change, Change::RequestUpdated(facts) | Change::RequestRemoved(facts)
                if facts.id == link.request_id && !matches!(facts.state, lptr_trust::link::RequestState::Pending))
        })
        .await;
    within_a_second(at, decided_at, "the decision");

    let b_id = b.device_id();
    let (written, _) = clock
        .wait(|change| matches!(change, Change::RecordWritten(facts) if facts.device_id == b_id && facts.control_since.is_some()))
        .await;
    let (at, line) = control.next(START_BOUND);
    let linked = check_change_line(&line);
    assert_eq!(linked["kind"], "added", "{linked}");
    assert_eq!(linked["row"]["short_id"], b.short_id(), "{linked}");
    within_a_second(at, written, "the record");

    // The paths of B, then the removal of B by a second CLI on A.
    let b_prefix = b.device_id().full()[..12].to_string();
    let mut paths = WatchChild::spawn(
        a.dir(),
        &["point", "paths", &b_prefix, "--watch", "--json"],
        "C",
    );
    let snapshot = json(&paths.next(START_BOUND).1);
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    assert_eq!(snapshot["paths"][0]["network"], "local", "{snapshot}");
    run_ok(a.dir(), &["point", "remove", &b_prefix]).await;
    let ended = Instant::now();
    let (at, line) = control.until(START_BOUND, |line| json(line)["kind"] == "removed");
    let removed = check_change_line(&line);
    assert_eq!(removed["row"]["short_id"], b.short_id(), "{removed}");
    assert!(
        at <= ended + LINE_BOUND,
        "the removal line within one second of the command end"
    );
    let (at, line) = paths.next(START_BOUND);
    assert_eq!(line, "{\"event\":\"lost\",\"reason\":\"no_link\"}\n");
    assert!(at <= ended + LINE_BOUND, "the lost line within one second");
    assert_eq!(
        paths.wait(START_BOUND).code(),
        Some(1),
        "the lost end exits 1"
    );
}

/// A request and its decision come in order. The record event of the
/// decision has a lower sequence number than the end of the request.
/// A reader that merges the two watches thus never sees the request end
/// before the entry. The expiry and the deny remove the request and
/// write no record.
///
/// The case runs the link 20 times, each time with two fresh Services.
/// The dialer runs `grant add`, the wire form of a link request. The
/// decider thus gains control, and its `control list` gets the entry.
///
/// Falsification: emit the end of the request before the record write
/// in `LinkManager::complete_link`. The order assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_then_decision() {
    for run in 0..20 {
        let mut a = Service::start();
        let mut b = Service::start();
        a.listen().await;
        b.listen().await;
        a.serve_ipc();
        b.serve_ipc();
        a.seed_discovery(&b);
        b.seed_discovery(&a);
        let clock = EventClock::start(b.daemon(), &[Source::Links, Source::Trust]);
        let mut requests =
            WatchChild::spawn(b.dir(), &["grant", "requests", "--watch", "--json"], "C");
        let mut control =
            WatchChild::spawn(b.dir(), &["control", "list", "--watch", "--json"], "C");
        assert_eq!(json(&requests.next(START_BOUND).1)["event"], "snapshot");
        assert_eq!(json(&control.next(START_BOUND).1)["event"], "snapshot");

        let b_prefix = b.device_id().full()[..12].to_string();
        let (a_dir, b_dir) = (a.dir().to_path_buf(), b.dir().to_path_buf());
        let link = tokio::task::spawn_blocking(move || {
            drive_grant_add(&a_dir, &b_dir, &b_prefix, Pick::True)
        })
        .await
        .expect("the link driver");
        assert!(
            link.request.success() && link.allow.success(),
            "run {run}: the link ends: {} / {}",
            link.request.end_text(),
            link.allow.end_text()
        );

        let added = check_change_line(&requests.next(START_BOUND).1);
        assert_eq!(
            (added["kind"].as_str(), added["row"]["id"].as_str()),
            (Some("added"), Some(link.request_id.as_str())),
            "run {run}: {added}"
        );
        let removed = check_change_line(&requests.next(START_BOUND).1);
        assert_eq!(
            (removed["kind"].as_str(), removed["row"]["id"].as_str()),
            (Some("removed"), Some(link.request_id.as_str())),
            "run {run}: {removed}"
        );
        let entry = check_change_line(&control.next(START_BOUND).1);
        assert_eq!(
            (entry["kind"].as_str(), entry["row"]["short_id"].as_str()),
            (Some("added"), Some(a.short_id().as_str())),
            "run {run}: {entry}"
        );

        let a_id = a.device_id();
        let (_, record) = clock
            .wait(
                |change| matches!(change, Change::RecordWritten(facts) if facts.device_id == a_id),
            )
            .await;
        let (_, end) = clock
            .wait(|change| matches!(change, Change::RequestRemoved(facts) if facts.id == link.request_id))
            .await;
        assert!(
            record < end,
            "run {run}: the record event ({record}) precedes the request end ({end})"
        );
    }

    // The deny and the expiry remove the request and add no entry.
    let mut a = Service::start();
    let mut b = Service::start();
    a.listen().await;
    b.listen().await;
    a.serve_ipc();
    b.serve_ipc();
    a.seed_discovery(&b);
    let mut requests = WatchChild::spawn(b.dir(), &["grant", "requests", "--watch", "--json"], "C");
    let mut control = WatchChild::spawn(b.dir(), &["control", "list", "--watch", "--json"], "C");
    assert_eq!(json(&requests.next(START_BOUND).1)["event"], "snapshot");
    assert_eq!(json(&control.next(START_BOUND).1)["event"], "snapshot");
    let b_prefix = b.device_id().full()[..12].to_string();
    for end in ["deny", "expire"] {
        let mut offer = Fixture::command(a.dir(), "C");
        offer.args(["grant", "add", &b_prefix]);
        let mut offer = Guard::new(offer.spawn().expect("the lptr binary must start"));
        let added = check_change_line(&requests.next(START_BOUND).1);
        assert_eq!(added["kind"], "added", "{end}: {added}");
        let id = added["row"]["id"].as_str().expect("an ID").to_string();
        if end == "deny" {
            run_ok(b.dir(), &["grant", "deny", &id]).await;
        } else {
            b.daemon()
                .link_manager()
                .lock()
                .expect("the manager")
                .expire(&id)
                .expect("the request expires");
        }
        let removed = check_change_line(&requests.next(START_BOUND).1);
        assert_eq!(
            (removed["kind"].as_str(), removed["row"]["id"].as_str()),
            (Some("removed"), Some(id.as_str())),
            "{end}: {removed}"
        );
        assert!(
            control.try_next(LINE_BOUND).is_none(),
            "{end}: no entry: {:?}",
            control.seen
        );
        offer.end();
    }
}

/// A Point goes away and returns under `point paths --watch`. The
/// snapshot dials the Point once. A change never dials and never
/// probes. The dial and probe counters of the Service rise for two
/// commands only. They are the snapshot and the second CLI.
/// The Sessions of the Point open twice, for the same two commands.
///
/// Falsification: let `PathsView::apply` ignore the discovery events.
/// The `removed` line never comes, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paths_gone_and_back() {
    let fixture = Fixture::start(1).await;
    let controller = &fixture.controllers[0];
    let target_id = fixture.target.device_id();
    let prefix = fixture.target_prefix();
    let clock = EventClock::start(controller.daemon(), &[Source::Sessions]);
    // The number of Session opens of the Target. One open is a change
    // from no active Session to an active Session.
    let opened = || {
        let mut active = false;
        let mut opens = 0;
        for (_, event) in clock.events.lock().expect("the event list").iter() {
            if let Change::Session {
                peer, active: now, ..
            } = &event.change
                && *peer == target_id
            {
                if now.is_some() && !active {
                    opens += 1;
                }
                active = now.is_some();
            }
        }
        opens
    };

    let daemon = controller.daemon();
    let (dials, probes) = (daemon.dial_count(), daemon.probe_count());
    let mut watch = WatchChild::spawn(
        controller.dir(),
        &["point", "paths", &prefix, "--watch", "--json"],
        "C",
    );
    let snapshot = json(&watch.next(START_BOUND).1);
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    assert_eq!(snapshot["paths"][0]["network"], "local", "{snapshot}");
    assert_eq!(snapshot["paths"][0]["active"], true, "{snapshot}");
    assert_eq!(opened(), 1, "the snapshot opens one Session");
    assert_eq!(daemon.dial_count(), dials + 1, "the snapshot dials once");
    let snapshot_probes = daemon.probe_count();
    assert!(
        snapshot_probes <= probes + 1,
        "the snapshot sends one probe at most: {probes} then {snapshot_probes}"
    );

    // The Point goes away: its Session ends, then its discovery entry.
    let request = daemon
        .session_request(&target_id)
        .expect("the admission lock")
        .expect("the open Session");
    daemon
        .invalidate_session(&request)
        .expect("the Session ends");
    let ended = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(ended["kind"], "updated", "{ended}");
    assert_eq!(ended["row"]["network"], "local", "{ended}");
    assert_eq!(ended["row"]["active"], false, "{ended}");
    daemon
        .discovery_cache()
        .lock()
        .expect("the cache")
        .remove(&target_id);
    let gone = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(gone["kind"], "removed", "{gone}");
    assert_eq!(gone["row"]["network"], "local", "{gone}");

    // The Point returns: its discovery entry, then a Session of a
    // second CLI.
    controller.seed_discovery(&fixture.target);
    let back = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(back["kind"], "added", "{back}");
    assert_eq!(back["row"]["active"], false, "{back}");
    assert_eq!(
        (daemon.dial_count(), daemon.probe_count()),
        (dials + 1, snapshot_probes),
        "the end, the removal, and the return give no dial and no probe"
    );
    run_ok(controller.dir(), &["point", "paths", &prefix]).await;
    let active = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(active["kind"], "updated", "{active}");
    assert_eq!(active["row"]["active"], true, "{active}");
    assert_eq!(opened(), 2, "the second CLI opens one more Session");
    assert_eq!(daemon.dial_count(), dials + 2, "the second CLI dials once");
    let cli_probes = daemon.probe_count();

    // Five more changes: five route records.
    for n in 0..5u8 {
        daemon
            .record_overlay_peer(
                &format!("et-{n}"),
                &target_id,
                &format!("100.64.2.{n}"),
                47_100,
            )
            .await
            .expect("the route record");
        let line = check_change_line(&watch.next(START_BOUND).1);
        assert_eq!(line["kind"], "added", "{line}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(opened(), 2, "no change opens a Session");
    assert_eq!(
        (daemon.dial_count(), daemon.probe_count()),
        (dials + 2, cli_probes),
        "no change dials or probes"
    );
    assert!(watch.running(), "the watch stays open");
}

/// `network local --watch` follows the discovery cache and the host
/// interface events. `network peers --watch` follows the reports of the
/// node. Neither reads its source at an interval. Each read counter
/// stays at the reads of the snapshot and the events.
///
/// Falsification: drop the publish of the registry sink in
/// `watch::install_sinks`. The interface lines never come, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_local_changes() {
    let mut service = Service::start();
    service.serve_ipc();
    let daemon = service.daemon();
    let reads = fake_interfaces(daemon);
    let mut watch = WatchChild::spawn(
        service.dir(),
        &["network", "local", "--watch", "--json"],
        "C",
    );
    let snapshot = json(&watch.next(START_BOUND).1);
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    assert_eq!(snapshot["state"], "ethernet", "{snapshot}");
    assert_eq!(snapshot["discovered_count"], 0, "{snapshot}");
    assert_eq!(reads.load(Ordering::SeqCst), 1, "the snapshot reads once");

    let point = Service::start();
    daemon
        .discovery_cache()
        .lock()
        .expect("the cache")
        .insert(discovered(point.device_id(), 47_100));
    let (at, line) = watch.next(START_BOUND);
    let added = check_change_line(&line);
    assert_eq!(
        (added["field"].as_str(), &added["value"]),
        (Some("discovered_count"), &serde_json::json!(1))
    );
    let _ = at;
    daemon
        .discovery_cache()
        .lock()
        .expect("the cache")
        .remove(&point.device_id());
    let removed = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(
        (removed["field"].as_str(), &removed["value"]),
        (Some("discovered_count"), &serde_json::json!(0))
    );

    // A burst of two kernel messages with no wait between them: the
    // host moves to Wi-Fi and back. Each message gives its own lines.
    let recorded = Instant::now();
    assert!(
        daemon.nudge_local_interfaces(wireless()),
        "the follower runs"
    );
    assert!(daemon.nudge_local_interfaces(wired()), "the follower runs");
    let mut fields = Vec::new();
    for _ in 0..8 {
        let (at, line) = watch.next(START_BOUND);
        within_a_second(at, recorded, "the interface line");
        let change = check_change_line(&line);
        fields.push((
            change["field"].as_str().unwrap_or_default().to_string(),
            change["value"].clone(),
        ));
    }
    let field = |key: &str, value: &str| (key.to_string(), serde_json::json!(value));
    assert_eq!(
        fields,
        [
            field("state", "wifi"),
            field("interface_type", "Wi-Fi"),
            field("interface_name", "wlan9"),
            field("local_ip", "192.0.2.20"),
            field("state", "ethernet"),
            field("interface_type", "Ethernet"),
            field("interface_name", "eth9"),
            field("local_ip", "192.0.2.10"),
        ],
        "one field line per changed key and message, in key order"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "one read for the snapshot; each message carries its reading; no interval read"
    );
    assert!(
        watch.try_next(Duration::from_millis(100)).is_none(),
        "no line without an event"
    );
    drop(watch);
    let deadline = Instant::now() + START_BOUND;
    while daemon.nudge_local_interfaces(wired()) {
        assert!(
            Instant::now() < deadline,
            "the follower ends with the watch"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A kernel message during the snapshot read of a `network local` watch
/// gives its lines after the snapshot. The snapshot and the follower
/// share one source gate through the read, the publish, and the mark. A
/// one-shot read then answers the reading of the follower.
///
/// Falsification: let the follower publish without the source gate in
/// `local_watch::follow`. The follower then publishes the Wi-Fi reading
/// first. The snapshot publishes its older reading with a later mark,
/// and the watch never shows Wi-Fi.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_local_snapshot_holds_the_follower() {
    let mut service = Service::start();
    service.serve_ipc();
    let daemon = service.daemon();
    let reads = Arc::new(AtomicUsize::new(0));
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let counted = Arc::clone(&reads);
    daemon.set_local_probe(Arc::new(move || {
        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            // The snapshot read waits until the case releases it.
            let _ = released
                .lock()
                .expect("the release")
                .recv_timeout(START_BOUND);
        }
        wired()
    }));
    let mut watch = WatchChild::spawn(
        service.dir(),
        &["network", "local", "--watch", "--json"],
        "C",
    );
    let deadline = Instant::now() + START_BOUND;
    while reads.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the snapshot read starts");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // One kernel message while the snapshot read runs: the host is on
    // Wi-Fi now.
    assert!(
        daemon.nudge_local_interfaces(wireless()),
        "the follower takes the message during the snapshot read"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    release.send(()).expect("the release");

    let snapshot = json(&watch.next(START_BOUND).1);
    assert_eq!(snapshot["state"], "ethernet", "{snapshot}");
    let mut state = String::new();
    while let Some((_, line)) = watch.try_next(Duration::from_secs(2)) {
        let change = check_change_line(&line);
        if change["field"] == "state" {
            state = change["value"].as_str().unwrap_or_default().to_string();
        }
    }
    assert_eq!(
        state, "wifi",
        "the watch ends at the host state of the last message; seen {:?}",
        watch.seen
    );
    let one = json(&run_ok(service.dir(), &["network", "local", "--json"]).await);
    assert_eq!(
        one["state"], "wifi",
        "the one-shot answers the follower: {one}"
    );
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "one read of the host: the snapshot; the one-shot takes the reading of the follower"
    );
}

/// Lost kernel messages end every open `network local` watch. Each watch
/// prints the `lost` line with the reason `watch_lagged` and exits 1. The
/// follower reads the host again. A new watch and a one-shot read then
/// show the fresh state.
///
/// Falsification: let `NetworkLocalView::apply` skip the lag change. The
/// watches stay open and print the Wi-Fi lines, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_local_lost_messages_end_the_watch() {
    let mut service = Service::start();
    service.serve_ipc();
    let daemon = service.daemon();
    let host = Arc::new(Mutex::new(wired()));
    let reads = Arc::new(AtomicUsize::new(0));
    let (state, counted) = (Arc::clone(&host), Arc::clone(&reads));
    daemon.set_local_probe(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        state.lock().expect("the host state").clone()
    }));
    let args = ["network", "local", "--watch", "--json"];
    let mut watches = [
        WatchChild::spawn(service.dir(), &args, "C"),
        WatchChild::spawn(service.dir(), &args, "C"),
    ];
    for watch in &mut watches {
        let snapshot = json(&watch.next(START_BOUND).1);
        assert_eq!(snapshot["state"], "ethernet", "{snapshot}");
    }

    // The host moves to Wi-Fi, and the kernel loses the messages.
    *host.lock().expect("the host state") = wireless();
    assert!(
        daemon.lose_local_interface_messages(),
        "the follower takes the loss"
    );
    for watch in &mut watches {
        let (_, line) = watch.next(START_BOUND);
        assert_eq!(
            line, "{\"event\":\"lost\",\"reason\":\"watch_lagged\"}\n",
            "every open watch ends with the lag end; seen {:?}",
            watch.seen
        );
        assert_eq!(
            watch.wait(START_BOUND).code(),
            Some(1),
            "the lost end exits 1"
        );
    }
    assert!(
        reads.load(Ordering::SeqCst) >= 2,
        "the host is read again after the loss"
    );

    let mut fresh = WatchChild::spawn(service.dir(), &args, "C");
    let snapshot = json(&fresh.next(START_BOUND).1);
    assert_eq!(
        (snapshot["event"].as_str(), snapshot["state"].as_str()),
        (Some("snapshot"), Some("wifi")),
        "a new watch starts from a fresh snapshot: {snapshot}"
    );
    let one = json(&run_ok(service.dir(), &["network", "local", "--json"]).await);
    assert_eq!(
        one["state"], "wifi",
        "the one-shot shows the fresh state: {one}"
    );
}

/// A follower that fails ends every open `network local` watch. Each
/// watch prints the `lost` line with the reason `watch_lagged` and exits 1.
/// A one-shot read then reads the host itself. A third watch starts a
/// fresh follower: its snapshot shows the host, and a later change gives
/// its lines.
///
/// Falsification: let `NetworkLocalView::apply` skip the lag change. The
/// two watches stay open, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_local_follower_failure_ends_the_watches() {
    let mut service = Service::start();
    service.serve_ipc();
    let daemon = service.daemon();
    let host = Arc::new(Mutex::new(wired()));
    let reads = Arc::new(AtomicUsize::new(0));
    let (state, counted) = (Arc::clone(&host), Arc::clone(&reads));
    daemon.set_local_probe(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        state.lock().expect("the host state").clone()
    }));
    let args = ["network", "local", "--watch", "--json"];
    let mut watches = [
        WatchChild::spawn(service.dir(), &args, "C"),
        WatchChild::spawn(service.dir(), &args, "C"),
    ];
    for watch in &mut watches {
        let snapshot = json(&watch.next(START_BOUND).1);
        assert_eq!(snapshot["state"], "ethernet", "{snapshot}");
    }

    // The host moves to Wi-Fi, and the source of the follower fails.
    *host.lock().expect("the host state") = wireless();
    let before = reads.load(Ordering::SeqCst);
    assert!(
        daemon.fail_local_interface_events(),
        "the follower takes the failure"
    );
    for watch in &mut watches {
        let (_, line) = watch.next(START_BOUND);
        assert_eq!(
            line, "{\"event\":\"lost\",\"reason\":\"watch_lagged\"}\n",
            "every open watch ends with the lag end; seen {:?}",
            watch.seen
        );
        assert_eq!(
            watch.wait(START_BOUND).code(),
            Some(1),
            "the lost end exits 1"
        );
    }
    let one = json(&run_ok(service.dir(), &["network", "local", "--json"]).await);
    assert_eq!(
        one["state"], "wifi",
        "the one-shot reads the host itself: {one}"
    );
    assert!(
        reads.load(Ordering::SeqCst) > before,
        "the one-shot reads the host after the failure"
    );

    let mut fresh = WatchChild::spawn(service.dir(), &args, "C");
    let snapshot = json(&fresh.next(START_BOUND).1);
    assert_eq!(
        (snapshot["event"].as_str(), snapshot["state"].as_str()),
        (Some("snapshot"), Some("wifi")),
        "a new watch starts from a fresh snapshot: {snapshot}"
    );
    assert!(
        daemon.nudge_local_interfaces(wired()),
        "the new watch holds a fresh follower"
    );
    let change = check_change_line(&fresh.next(START_BOUND).1);
    assert_eq!(
        (change["field"].as_str(), change["value"].as_str()),
        (Some("state"), Some("ethernet")),
        "a later change reaches the new watch; seen {:?}",
        fresh.seen
    );
}

/// `network peers --watch` shows each reported peer `added` and
/// `removed` by its address and the `state` field line. The Service
/// reads the node at the snapshot alone.
///
/// Falsification: drop the publish in the sink of `watch::follow_peers`.
/// The row lines never come, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_peers_changes() {
    let mut service = Service::start();
    service.serve_ipc();
    let stack = add_reporting_profile(service.daemon(), "et-peers");
    let mut watch = WatchChild::spawn(
        service.dir(),
        &["network", "peers", "et-peers", "--watch", "--json"],
        "C",
    );
    let snapshot = json(&watch.next(START_BOUND).1);
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    assert_eq!(snapshot["state"], "joining", "{snapshot}");
    assert_eq!(snapshot["peers"], serde_json::json!([]), "{snapshot}");
    let snapshot_reads = stack.reads.load(Ordering::SeqCst);
    assert_eq!(
        snapshot_reads, 2,
        "the snapshot reads the peers and the state once"
    );

    // A burst of two reports with no wait between them: the peer comes
    // and goes. Each report gives its own line.
    let recorded = Instant::now();
    stack.report(StackState::Joining, &["100.64.3.1"]);
    stack.report(StackState::Joining, &[]);
    let (at, line) = watch.next(START_BOUND);
    within_a_second(at, recorded, "the peer line");
    let added = check_change_line(&line);
    assert_eq!(
        (added["kind"].as_str(), added["row"]["address"].as_str()),
        (Some("added"), Some("100.64.3.1"))
    );
    let removed = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(
        (removed["kind"].as_str(), removed["row"]["address"].as_str()),
        (Some("removed"), Some("100.64.3.1"))
    );
    stack.report(StackState::Joined, &[]);
    let state = check_change_line(&watch.next(START_BOUND).1);
    assert_eq!(
        (state["field"].as_str(), state["value"].as_str()),
        (Some("state"), Some("joined"))
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        stack.reads.load(Ordering::SeqCst),
        snapshot_reads,
        "no read of the node after the snapshot"
    );
    assert!(
        watch.try_next(Duration::from_millis(100)).is_none(),
        "no line without a report"
    );

    // A profile with no running node: the registry state gives the
    // `state` line.
    service
        .daemon()
        .network_registry()
        .lock()
        .expect("the registry lock")
        .add(
            "et-down-id".to_string(),
            NetworkType::Easytier,
            "et-down".to_string(),
            None,
        )
        .expect("the profile must be added");
    let mut down = WatchChild::spawn(
        service.dir(),
        &["network", "peers", "et-down", "--watch", "--json"],
        "C",
    );
    let snapshot = json(&down.next(START_BOUND).1);
    assert_eq!(snapshot["state"], "joining", "{snapshot}");
    let recorded = Instant::now();
    service
        .daemon()
        .network_registry()
        .lock()
        .expect("the registry lock")
        .set_state(
            "et-down-id",
            lptr_daemon::network::NetworkState::Error,
            None,
        );
    let (at, line) = down.next(START_BOUND);
    within_a_second(at, recorded, "the registry state line");
    let state = check_change_line(&line);
    assert_eq!(
        (state["field"].as_str(), state["value"].as_str()),
        (Some("state"), Some("error"))
    );
}
