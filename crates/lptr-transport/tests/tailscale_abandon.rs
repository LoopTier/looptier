#![allow(missing_docs)]
#![cfg(all(feature = "net-tailscale", unix))]
//! The close of a join that the caller gave up.
//!
//! The join call of the embedded node blocks its thread. A caller with
//! a deadline gives the join up and closes the node through the log
//! record. The node, its log route, and the calling thread must all
//! end after that close.
//!
//! The test needs no control server. It holds a bound socket on a
//! loopback port and never listens on it, so every connection to that
//! port gets a refusal. The bound socket also keeps the port: no other
//! process can take it while the test runs.

use lptr_transport::TransportError;
use lptr_transport::tailscale::{
    NodeLog, NodePhase, TailscaleNode, join_return_hook, last_join_code, log_files_created,
    server_closes,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The wait for the node to log the cause of its failed control dial.
const CAUSE_WAIT: Duration = Duration::from_secs(30);

/// The wait for a thread or a reader to end after the close.
const END_WAIT: Duration = Duration::from_secs(20);

/// The wait for the user log line of the node.
const USER_LOG_WAIT: Duration = Duration::from_secs(15);

/// The test-only knob that widens the start window of a node.
///
/// The overlay file `go/looptier_node.go` reads the value one time, at
/// the initialization of its package. A value above zero holds each
/// node in the starting phase for that many milliseconds.
const START_DELAY_KNOB: &str = "LOOPTIER_TSNET_TEST_START_DELAY_MS";

/// The start delay of the child run of a close test.
///
/// The test waits for the starting phase of the node, and it then
/// works inside that phase. The value must carry that work: a close
/// call, or a state directory that the test takes away.
const START_DELAY: Duration = Duration::from_millis(600);

/// The bound of the first hold of the join hook test.
///
/// The hold must outlast the two steps that follow the arm of the
/// test. It must also end inside the wait of that test.
const FIRST_HOLD: Duration = Duration::from_secs(2);

/// The bound of the second hold of the join hook test.
///
/// The hold must outlast every assertion of that test.
const SECOND_HOLD: Duration = Duration::from_secs(60);

/// The time that a call in the join hook needs to leave it.
const HOLD_SETTLE: Duration = Duration::from_millis(250);

/// The wait for a join of an abandoned record to return.
///
/// The join must not start the node, so it returns at once. A join
/// that starts the node waits for the control server instead, and it
/// passes this bound.
const EARLY_JOIN_WAIT: Duration = Duration::from_secs(10);

/// A fake key with the shape of a Tailscale auth key.
///
/// The join never reaches a control server, so no server checks it.
const FAKE_KEY: &str = "tskey-auth-kNOTAREALKEYCNTRL-0123456789abcdef";

/// A text that only the user logger of the node writes.
///
/// The tsnet server holds two loggers. The backend logger carries the
/// control client lines. The user logger carries the state lines of
/// the backend, and this text comes from that logger alone
/// (`tsnet.go:764`, through `Server.logf` at `tsnet.go:897`). A route
/// that covers the backend logger only never sees it.
const USER_LOG_MARK: &str = "LocalBackend state is";

/// Hold a loopback port with a bound socket that never listens.
///
/// A connection to the port gets a refusal, and no other process can
/// take the port while the socket lives.
struct ClosedPort {
    _socket: socket2::Socket,
    port: u16,
}

impl ClosedPort {
    fn take() -> Self {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("the socket must open");
        let address: std::net::SocketAddr = "127.0.0.1:0".parse().expect("the address must parse");
        socket.bind(&address.into()).expect("the bind must work");
        let port = socket
            .local_addr()
            .expect("the socket must carry an address")
            .as_socket_ipv4()
            .expect("the address must be IPv4")
            .port();
        Self {
            _socket: socket,
            port,
        }
    }

    /// Return the control URL of the closed port.
    fn control_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

/// Watch one node log record until it holds the user log mark.
///
/// The general ring keeps the last 32 lines only. The node writes its
/// user log lines at the start of the backend, and it then fills the
/// ring with the lines of its control retry. A slow reader therefore
/// misses the mark, so the watcher polls the ring often and stops at
/// the first hit.
///
/// The thread gives `true` when it found the mark.
fn watch_for_user_log(log: Arc<NodeLog>) -> std::thread::JoinHandle<bool> {
    std::thread::Builder::new()
        .name("user-log-watch".to_string())
        .spawn(move || {
            let deadline = Instant::now() + USER_LOG_WAIT;
            while Instant::now() < deadline {
                if log.recent().iter().any(|line| line.contains(USER_LOG_MARK)) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            false
        })
        .expect("the watch thread must start")
}

/// Run one test of this binary again, with the start delay knob set.
///
/// The Go runtime copies the process environment when the c-archive
/// loads. A set from this process therefore stays invisible to the
/// overlay, and only a child process can carry the knob.
///
/// The function fails the test when the child run fails, and it shows
/// the output of the child.
fn rerun_with_start_delay(test_name: &str) {
    let exe = std::env::current_exe().expect("the test binary must have a path");
    let output = std::process::Command::new(exe)
        .args(["--exact", test_name, "--nocapture", "--test-threads", "1"])
        .env(START_DELAY_KNOB, START_DELAY.as_millis().to_string())
        .output()
        .expect("the child test run must start");
    assert!(
        output.status.success(),
        "the child run of {test_name} failed: {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Report the error of one abandoned join as an abandoned join.
///
/// The overlay gives its own return code for a join that the caller
/// gave up, and the transport maps that code to one error. A join that
/// the node itself ended carries another error, so this test tells the
/// two apart.
fn assert_abandoned(result: Result<TailscaleNode, TransportError>, case: &str) {
    match result {
        Ok(_) => panic!("an abandoned join must report an error: {case}"),
        Err(TransportError::JoinAbandoned { .. }) => {}
        Err(other) => panic!("an abandoned join must name the abandon: {case}: {other}"),
    }
}

/// Wait until `ready` answers true, or until the bound passes.
fn wait_until(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    ready()
}

/// Wait until the node of `log` reports the phase `phase`.
///
/// The overlay names the phase of each node, so a test acts at the
/// exact point of the lifecycle. A wait on a timer would pick the
/// phase by luck.
fn wait_for_phase(log: &NodeLog, phase: NodePhase, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if log.node_phase() == Some(phase) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    log.node_phase() == Some(phase)
}

/// Start one join against `control_url` on its own thread.
///
/// The join needs no control server: it waits for a server that never
/// answers. The caller ends the call through the log record.
fn spawn_join(
    control_url: &str,
    state_dir: std::path::PathBuf,
    log: &Arc<NodeLog>,
) -> std::thread::JoinHandle<Result<TailscaleNode, TransportError>> {
    let join_log = Arc::clone(log);
    let join_url = control_url.to_string();
    std::thread::Builder::new()
        .name("join-test".to_string())
        .spawn(move || {
            TailscaleNode::join_with_log(state_dir, &join_url, FAKE_KEY, "abandon-test", join_log)
        })
        .expect("the join thread must start")
}

/// Take the write end of a new pipe as a raw descriptor.
///
/// The caller gives the descriptor to the overlay. A rejected install
/// leaves the descriptor with the caller, so the caller closes it.
fn pipe_write_fd() -> (std::io::PipeReader, std::os::raw::c_int) {
    use std::os::fd::{IntoRawFd, OwnedFd};

    let (reader, writer) = std::io::pipe().expect("the pipe must open");
    (reader, OwnedFd::from(writer).into_raw_fd())
}

/// Give up one join against a closed control port and close the node.
///
/// The function returns the state directory mode of the node.
fn abandon_one_join(control_url: &str, name: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let state_dir = dir.path().join(name);
    // Make the state directory with a public mode first. The join then
    // finds the directory and makes nothing, so only the transport can
    // bring the mode to 0700. The mode assertion below is therefore
    // red under any process mask.
    std::fs::create_dir_all(&state_dir).expect("the state directory must open");
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755))
        .expect("the state directory must take the public mode");
    let log = Arc::new(NodeLog::with_secret(control_url, FAKE_KEY));

    // The watch starts before the join, so no user log line can pass
    // it.
    let watcher = watch_for_user_log(Arc::clone(&log));
    let join_log = Arc::clone(&log);
    let join_url = control_url.to_string();
    let join_dir = state_dir.clone();
    let joiner = std::thread::Builder::new()
        .name("join-test".to_string())
        .spawn(move || {
            TailscaleNode::join_with_log(join_dir, &join_url, FAKE_KEY, "abandon-test", join_log)
        })
        .expect("the join thread must start");

    // The node writes its backend state through its user logger. The
    // overlay route covers both loggers, so that line must reach the
    // record.
    //
    // Falsification: drop the `s.s.UserLogf = write` assignment from
    // `TsnetSetLogFDTracked` in the overlay file `go/looptier_logs.go`
    // -> the line goes to the process error output and this assertion
    // fails.
    assert!(
        watcher.join().expect("the watch thread must not panic"),
        "the route must carry the user log of the node"
    );

    // Wait for the node to name the cause of its failed control dial.
    // A join that returns by itself ends the wait too.
    wait_until(CAUSE_WAIT, || log.cause().is_some() || joiner.is_finished());
    assert!(
        !joiner.is_finished(),
        "the join call must still wait for the control server"
    );
    let cause = log.cause().expect("the node must name the failed dial");
    assert!(
        cause.contains("127.0.0.1"),
        "the cause must name the control endpoint: {cause}"
    );
    assert!(
        lptr_transport::tailscale::live_log_readers() > 0,
        "the node must hold one log reader"
    );

    // The node state directory holds the node state and the log ring
    // of the node. Only the user of the service may read it.
    let mode = std::fs::metadata(&state_dir)
        .expect("the state directory must exist")
        .permissions()
        .mode()
        & 0o777;

    // Give the join up. The close cancels the join call, closes the
    // node, and closes the log route.
    //
    // The node reached its control retry, so its server started. The
    // close must therefore close that server one time.
    //
    // Falsification: write the closed phase into the record inside
    // `takeNodeForClose` in the overlay file `go/looptier_node.go`
    // again -> `closeNode` finds no started node, the server close
    // never runs, and the close count assertion fails.
    let closes_before = server_closes();
    assert!(log.abandon_join(), "the close must find the node");
    assert_eq!(
        server_closes() - closes_before,
        1,
        "the close of a started node must close its server one time"
    );

    assert!(
        wait_until(END_WAIT, || joiner.is_finished()),
        "the abandoned join thread must end after the close"
    );
    let result = joiner.join().expect("the join thread must not panic");
    let message = match result {
        Ok(_) => panic!("an abandoned join must report an error, not a node"),
        Err(e) => {
            assert!(
                matches!(e, TransportError::JoinAbandoned { .. }),
                "an abandoned join must name the abandon: {e}"
            );
            e.to_string()
        }
    };
    assert!(
        !message.contains(FAKE_KEY),
        "the join error must carry no key: {message}"
    );

    // A second close finds nothing left.
    assert!(!log.abandon_join(), "the node must close one time only");
    mode
}

/// A join that the caller gives up leaves no thread and no reader.
///
/// The test runs the same join twice against the same closed port, so
/// a leak of the first join shows in the count of the second one.
///
/// Falsification: return 0 from `TsnetCloseAlways` in the overlay file
/// `go/looptier_node.go` before it cancels the join -> the join call
/// keeps waiting, the join thread never ends, and the thread
/// assertion fails.
#[test]
fn an_abandoned_join_leaves_no_thread() {
    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let baseline = lptr_transport::tailscale::live_log_readers();
    let closes_baseline = server_closes();

    let first_mode = abandon_one_join(&control_url, "first");
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= baseline
        }),
        "the log reader of the first join must end: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The same port a second time. A leak of the first join would
    // raise the reader count above the baseline here.
    let second_mode = abandon_one_join(&control_url, "second");
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= baseline
        }),
        "the log reader of the second join must end: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // Falsification target of the directory mode: drop the
    // `set_permissions` call from `setup_node` -> the mode stays at
    // the 0755 of the test and these assertions fail.
    assert_eq!(
        first_mode, 0o700,
        "the node state directory must be private"
    );
    assert_eq!(
        second_mode, 0o700,
        "the node state directory must be private"
    );

    // Two joins started a node, so the two closes closed two servers.
    assert_eq!(
        server_closes() - closes_baseline,
        2,
        "each started node must close its server one time"
    );
}

/// A setup that fails after the node exists leaves no node behind.
///
/// A NUL byte in the auth key or in the hostname stops the setup after
/// `tailscale_new`. The guard of the constructor must close the node,
/// so the node table and the log reader count come back to their
/// baseline.
///
/// Falsification: remove the `Drop` implementation of `NodeGuard` in
/// `crates/lptr-transport/src/tailscale.rs` -> the node stays in the
/// table and the node count assertion fails.
#[test]
fn a_failed_setup_leaves_no_node() {
    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let closes_baseline = server_closes();

    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));

    // A NUL byte in the hostname stops the setup after the log route.
    let bad_host = TailscaleNode::join_with_log(
        dir.path().join("host"),
        &control_url,
        FAKE_KEY,
        "abandon\0test",
        Arc::clone(&log),
    );
    assert!(
        bad_host.is_err(),
        "a NUL byte in the hostname must fail the join"
    );

    // A NUL byte in the auth key stops the setup after the full node
    // configuration.
    let bad_key = TailscaleNode::join_with_log(
        dir.path().join("key"),
        &control_url,
        "tskey-auth-\0nul",
        "abandon-test",
        Arc::clone(&log),
    );
    assert!(
        bad_key.is_err(),
        "a NUL byte in the auth key must fail the join"
    );

    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "a failed setup must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= reader_baseline
        }),
        "a failed setup must leave no log reader: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The setup failed before the join, so no server started. A close
    // of such a node must not call the close of the server: the
    // subsystem table of that server is empty.
    assert_eq!(
        server_closes(),
        closes_baseline,
        "a node that never started must close no server"
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A close before the handle publication still closes the node.
///
/// The join call publishes its node handle inside the call. A caller
/// at a short deadline can arrive first, and `abandon_join` then finds
/// no handle. The abandon mark stays, so the handle publication closes
/// the node and the join reports an error without a start.
///
/// Falsification: drop the `join.abandoned = true` assignment from
/// `NodeLog::abandon_join` in
/// `crates/lptr-transport/src/tailscale.rs` -> the join starts the
/// node, it waits for the control server, and the return assertion
/// fails at its bound.
#[test]
fn a_close_before_the_join_leaves_no_node() {
    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let closes_baseline = server_closes();

    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let state_dir = dir.path().join("early");
    let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
    // The close runs before any join call, so the record holds no
    // handle. The mark stays for the join call.
    assert!(
        !log.abandon_join(),
        "the record holds no node handle before the join"
    );

    let join_log = Arc::clone(&log);
    let join_url = control_url.clone();
    let joiner = std::thread::Builder::new()
        .name("early-join-test".to_string())
        .spawn(move || {
            TailscaleNode::join_with_log(state_dir, &join_url, FAKE_KEY, "abandon-test", join_log)
        })
        .expect("the join thread must start");
    assert!(
        wait_until(EARLY_JOIN_WAIT, || joiner.is_finished()),
        "a join of an abandoned record must return without a start"
    );
    let result = joiner.join().expect("the join thread must not panic");
    let message = match result {
        Ok(_) => panic!("an abandoned record must fail the join"),
        Err(e) => {
            assert!(
                matches!(e, TransportError::JoinAbandoned { .. }),
                "an abandoned record must name the abandon: {e}"
            );
            e.to_string()
        }
    };
    assert!(
        !message.contains(FAKE_KEY),
        "the join error must carry no key: {message}"
    );

    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the abandoned join must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= reader_baseline
        }),
        "the abandoned join must leave no log reader: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The join never started the node, so the close of that node must
    // leave the server close out. The count is the negative control of
    // the close count in `an_abandoned_join_leaves_no_thread`.
    assert_eq!(
        server_closes(),
        closes_baseline,
        "a node that never started must close no server"
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A close at any point of the join leaves no node.
///
/// The close and the join race. The close can arrive before the node
/// handle reaches the record, while the server starts, or after the
/// start. The upstream forbids a close before or with the start. The
/// overlay therefore holds the close of the middle point until the
/// start ends.
///
/// The test knob `LOOPTIER_TSNET_TEST_START_DELAY_MS` widens the
/// starting phase of the node. Each case then waits for its exact
/// phase through the phase observer of the overlay. The Go runtime
/// reads that knob at its own start, so the work runs in a child
/// process.
///
/// The invariant is the same at each phase: the join reports the
/// abandon, and the node leaves the table. A close of a started server
/// closes that server one time.
///
/// Falsification: remove the starting branch of `takeNodeForClose` in
/// the overlay file `go/looptier_node.go`. The close then runs with
/// the start, and the record leaves the table. The later start makes
/// a node that no cancel reaches. The join then waits for the control
/// server, and the return assertion fails.
#[test]
fn a_close_at_any_point_of_the_join_leaves_no_node() {
    let Ok(raw_delay) = std::env::var(START_DELAY_KNOB) else {
        // The overlay reads the knob one time, at the load of the
        // c-archive. The deterministic run therefore needs its own
        // process.
        rerun_with_start_delay("a_close_at_any_point_of_the_join_leaves_no_node");
        return;
    };
    let delay = Duration::from_millis(raw_delay.parse().expect("the knob must hold a number"));
    // The phase wait must outlast the start delay of the knob.
    let phase_wait = delay + END_WAIT;

    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");

    // The phase of the close, and the count of server closes that the
    // case must add.
    //
    // A close in the starting phase waits for the start, and the
    // overlay then closes a started server. A close after the start
    // closes that server at once. A close at the join start races the
    // publication of the node handle. It waits for no phase, and its
    // count stays open.
    let cases: [(&str, Option<NodePhase>, Option<usize>); 3] = [
        ("at the join start", None, None),
        ("in the starting phase", Some(NodePhase::Starting), Some(1)),
        ("after the start", Some(NodePhase::Started), Some(1)),
    ];

    for (case, phase, expected_closes) in cases {
        let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
        let state_dir = dir.path().join(case.replace(' ', "-"));
        let closes_before = server_closes();
        let joiner = spawn_join(&control_url, state_dir, &log);

        if let Some(phase) = phase {
            assert!(
                wait_for_phase(&log, phase, phase_wait),
                "the node must reach the {phase:?} phase for the close {case}"
            );
        }
        log.abandon_join();

        assert!(
            wait_until(END_WAIT, || joiner.is_finished()),
            "the join must return after the close {case}"
        );
        let result = joiner.join().expect("the join thread must not panic");
        assert_abandoned(result, case);
        if let Some(expected) = expected_closes {
            assert_eq!(
                server_closes() - closes_before,
                expected,
                "the close {case} must close the server of the node"
            );
        }
    }

    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the closes must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= reader_baseline
        }),
        "the closes must leave no log reader: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A log route after the start of the node fails, and it makes no
/// file.
///
/// The install of a log route writes the two logger fields of the
/// server. The start of that server reads the same fields, and a live
/// node writes its log through them. An install after the created
/// phase would therefore race the start. It would also take the route
/// of a live node away. The overlay must reject it.
///
/// A closed node must reject the same call. It must also make no file
/// of the descriptor: the caller still owns that descriptor.
///
/// Falsification: drop the phase test from `installLogFile` in the
/// overlay file `go/looptier_node.go`. The install then returns 0,
/// and the overlay makes a file. Both assertions of the first call
/// fail.
#[test]
fn a_late_log_route_is_rejected() {
    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
    let joiner = spawn_join(&control_url, dir.path().join("late-route"), &log);

    assert!(
        wait_for_phase(&log, NodePhase::Started, END_WAIT),
        "the node must start before the second log route"
    );

    let files_before = log_files_created();
    let (reader, write_fd) = pipe_write_fd();
    assert_eq!(
        log.install_log_route(write_fd),
        Some(libc::EBUSY),
        "a log route after the start must report the busy node"
    );
    assert_eq!(
        log_files_created(),
        files_before,
        "a rejected log route must make no file"
    );
    // The overlay kept the descriptor out, so this side closes it.
    // SAFETY: this side owns the descriptor.
    unsafe { libc::close(write_fd) };
    drop(reader);

    // The node keeps its own route: the record still takes lines.
    // The reader of that route runs on its own thread. The wait
    // therefore covers the hand of one line to the record.
    assert!(
        wait_until(END_WAIT, || !log.recent().is_empty()),
        "the node must keep the log route of its setup"
    );

    // Close the node. The same call must then name the unknown node.
    assert!(log.abandon_join(), "the close must find the node");
    assert!(
        wait_until(END_WAIT, || joiner.is_finished()),
        "the abandoned join must return after the close"
    );
    assert_abandoned(
        joiner.join().expect("the join thread must not panic"),
        "after the late log route",
    );
    assert_eq!(
        log.node_phase(),
        Some(NodePhase::Gone),
        "the close must retire the record of the node"
    );

    let (closed_reader, closed_fd) = pipe_write_fd();
    assert_eq!(
        log.install_log_route(closed_fd),
        Some(libc::EBADF),
        "a log route of a closed node must report the unknown node"
    );
    assert_eq!(
        log_files_created(),
        files_before,
        "a log route of a closed node must make no file"
    );
    // SAFETY: this side owns the descriptor.
    unsafe { libc::close(closed_fd) };
    drop(closed_reader);

    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the close must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= reader_baseline
        }),
        "the close must leave no log reader: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A start that fails after a close reports the close.
///
/// The host program gives the join up while the start of the node
/// runs. The overlay records that close and performs it after the
/// start. A start that failed as well changes nothing: the host
/// program asked for the close, and the node is gone. The join must
/// name the close.
///
/// The test holds the node in the starting phase with the knob. It
/// then puts a file at the path of the state directory. The start of
/// the node then fails with a directory error.
///
/// Falsification: return the code of the start error from that branch
/// of `upTracked` in the overlay file `go/looptier_node.go`. The join
/// call then reports -1, and the code assertion fails.
#[test]
fn a_failed_start_after_a_close_reports_the_close() {
    let Ok(raw_delay) = std::env::var(START_DELAY_KNOB) else {
        // The overlay reads the knob one time, at the load of the
        // c-archive. The deterministic run therefore needs its own
        // process.
        rerun_with_start_delay("a_failed_start_after_a_close_reports_the_close");
        return;
    };
    let delay = Duration::from_millis(raw_delay.parse().expect("the knob must hold a number"));
    // The phase wait must outlast the start delay of the knob.
    let phase_wait = delay + END_WAIT;

    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let closes_baseline = server_closes();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let state_dir = dir.path().join("failed-start");
    let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
    let joiner = spawn_join(&control_url, state_dir.clone(), &log);

    assert!(
        wait_for_phase(&log, NodePhase::Starting, phase_wait),
        "the node must reach the starting phase"
    );

    // The node makes its state directory at its start. A file at that
    // path fails that step.
    std::fs::remove_dir_all(&state_dir).expect("the state directory must go");
    std::fs::write(&state_dir, b"").expect("the file must take the path of the directory");

    // The close arrives in the starting phase. The overlay records it,
    // and the join call performs it after the start.
    assert!(log.abandon_join(), "the close must find the node");

    assert!(
        wait_until(END_WAIT, || joiner.is_finished()),
        "the join must return after the failed start"
    );
    assert_abandoned(
        joiner.join().expect("the join thread must not panic"),
        "a failed start after a close",
    );
    assert_eq!(
        last_join_code(),
        libc::ECANCELED,
        "a join that the host program gave up must report the cancel"
    );
    assert_eq!(
        server_closes(),
        closes_baseline,
        "a node that never started must close no server"
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the close must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A close at the end of the join call still reports the abandon.
///
/// The join call returns from the FFI, and the decision that follows
/// reads the abandon mark of the record. A close in that window must
/// still make the join report the abandon. The node is closed, so the
/// call must hand no node back.
///
/// The test hook holds the join call in that window. The start delay
/// knob widens the starting phase. A file at the path of the state
/// directory then fails the start, so the join call returns by
/// itself. The abandon mark therefore comes after that return.
///
/// Falsification: drop the `abandoned` test from the decision of
/// `up_node` in `crates/lptr-transport/src/tailscale.rs`. The join
/// then reports the start error instead of the abandon, and
/// `assert_abandoned` fails.
#[test]
fn a_close_at_the_end_of_the_join_reports_the_abandon() {
    let Ok(raw_delay) = std::env::var(START_DELAY_KNOB) else {
        // The overlay reads the knob one time, at the load of the
        // c-archive. The deterministic run therefore needs its own
        // process.
        rerun_with_start_delay("a_close_at_the_end_of_the_join_reports_the_abandon");
        return;
    };
    let delay = Duration::from_millis(raw_delay.parse().expect("the knob must hold a number"));
    // The phase wait must outlast the start delay of the knob.
    let phase_wait = delay + END_WAIT;

    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let state_dir = dir.path().join("join-end");
    let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));

    join_return_hook().arm();
    let joiner = spawn_join(&control_url, state_dir.clone(), &log);

    assert!(
        wait_for_phase(&log, NodePhase::Starting, phase_wait),
        "the node must reach the starting phase"
    );
    // The node makes its state directory at its start. A file at that
    // path fails that step, so the join call returns by itself.
    std::fs::remove_dir_all(&state_dir).expect("the state directory must go");
    std::fs::write(&state_dir, b"").expect("the file must take the path of the directory");

    assert!(
        join_return_hook().wait_for_join(phase_wait),
        "the join call must reach the hook"
    );
    // The close lands between the join call and the decision.
    assert!(log.abandon_join(), "the close must find the node");
    join_return_hook().release();

    assert!(
        wait_until(END_WAIT, || joiner.is_finished()),
        "the join must return after the release"
    );
    assert_abandoned(
        joiner.join().expect("the join thread must not panic"),
        "a close at the end of the join",
    );
    // The join call of the overlay named the failed start. Only the
    // record of the host program names the abandon. The decision of
    // the caller is therefore the one under test.
    assert_eq!(
        last_join_code(),
        -1,
        "the join call must report the failed start"
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the close must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A second arm of the join hook outlives the end of an earlier hold.
///
/// The hook holds one join call at a time, and a guard disarms it at
/// every exit of that hold. A test can arm the hook again while the
/// earlier hold still waits. The guard of that hold must then leave
/// the new arm alone: the guard carries the arm count of its own
/// hold.
///
/// The test needs no join and no node. The hold stands inside the
/// join call, and the test enters it from a thread of its own.
///
/// Falsification: drop the generation test from the `Drop`
/// implementation of `JoinHookDisarm` in
/// `crates/lptr-transport/src/tailscale.rs`. The guard of the first
/// hold then takes the second arm away, and the second call reaches
/// no hold.
#[test]
fn a_second_arm_of_the_join_hook_outlives_an_earlier_hold() {
    let hook = join_return_hook();
    // The first hold ends at its own bound. That bound must carry the
    // two steps of this thread after the wait below.
    hook.set_hold_bound(FIRST_HOLD);
    hook.arm();
    let first = std::thread::Builder::new()
        .name("join-hook-first".to_string())
        .spawn(|| join_return_hook().reach())
        .expect("the first thread must start");
    assert!(
        hook.wait_for_join(END_WAIT),
        "the first call must reach the hook"
    );

    // The second arm lands while the first hold still waits.
    hook.arm();
    assert!(
        !first.is_finished(),
        "the first hold must still wait at the second arm"
    );
    // The hold of the second call must outlast the assertions below.
    hook.set_hold_bound(SECOND_HOLD);
    assert!(
        wait_until(END_WAIT, || first.is_finished()),
        "the first hold must end at its own bound"
    );
    first.join().expect("the first thread must not panic");

    let second = std::thread::Builder::new()
        .name("join-hook-second".to_string())
        .spawn(|| join_return_hook().reach())
        .expect("the second thread must start");
    assert!(
        hook.wait_for_join(END_WAIT),
        "the second call must reach the hook of its own arm"
    );
    std::thread::sleep(HOLD_SETTLE);
    assert!(
        !second.is_finished(),
        "the second call must stay in the hook until its release"
    );

    hook.release();
    assert!(
        wait_until(END_WAIT, || second.is_finished()),
        "the second call must return after its release"
    );
    second.join().expect("the second thread must not panic");
}

/// A close future that no caller polls leaves the close to the drop.
///
/// The close call marks the node, and the drop of the node then leaves
/// the close alone. The mark stands inside the returned future. A
/// caller that drops that future without a poll therefore leaves no
/// mark behind. The drop of the node then closes it.
///
/// The node of this test never starts. Its close takes the record out
/// of the node table of the overlay. The table count is therefore the
/// evidence of the close.
///
/// Falsification: move the `close_started.store(true, ...)` call of
/// `TailscaleNode::close` in `crates/lptr-transport/src/tailscale.rs`
/// out of the async block, in front of `Box::pin`. The drop then finds
/// the mark, it closes nothing, and the node stays in the table.
#[test]
fn an_unpolled_close_future_leaves_the_close_to_the_drop() {
    use lptr_transport::stack::NetworkStack;

    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let baseline = lptr_transport::tailscale::tracked_nodes();
    let node = TailscaleNode::new_for_test(dir.path().join("unpolled-close"));
    assert_eq!(
        lptr_transport::tailscale::tracked_nodes(),
        baseline + 1,
        "the new node must enter the node table"
    );

    // The future never reaches its first poll.
    let close = node.close();
    drop(close);
    assert_eq!(
        lptr_transport::tailscale::tracked_nodes(),
        baseline + 1,
        "a close future without a poll must close no node"
    );

    drop(node);
    assert_eq!(
        lptr_transport::tailscale::tracked_nodes(),
        baseline,
        "the drop must close the node of an unpolled close future"
    );
}
