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
use lptr_transport::tailscale::{NodeLog, TailscaleNode, server_closes};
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

/// The start delay of the child run of the close test.
///
/// The value must carry the thread start, the node setup, and the
/// close call of the test inside the start window.
const START_DELAY: Duration = Duration::from_millis(600);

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
/// start. The upstream forbids a close before or with the start, so
/// the overlay holds the close of the middle point until the start
/// ends.
///
/// The test knob `LOOPTIER_TSNET_TEST_START_DELAY_MS` holds the node
/// in the starting phase, so each case picks its phase without a
/// timing sweep. The Go runtime reads that knob at its own start, so
/// the work runs in a child process.
///
/// The invariant is the same at each phase: the join reports the
/// abandon, and the node leaves the table. A close of a started server
/// closes that server one time.
///
/// Falsification: remove the starting branch of `takeNodeForClose` in
/// the overlay file `go/looptier_node.go` -> the close runs with the
/// start, the record leaves the table, and the later start makes a
/// node that no cancel reaches. The join then waits for the control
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

    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");

    // The wait before the close, and the count of server closes that
    // the case must add.
    //
    // A close in the starting phase waits for the start, and the
    // overlay then closes a started server. A close after the start
    // closes that server at once. A close at the join start races the
    // publication of the node handle, so its count stays open.
    let cases: [(&str, Duration, Option<usize>); 3] = [
        ("at the join start", Duration::ZERO, None),
        ("in the starting phase", delay / 2, Some(1)),
        ("after the start", delay * 2, Some(1)),
    ];

    for (case, wait, expected_closes) in cases {
        let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
        let join_log = Arc::clone(&log);
        let join_url = control_url.clone();
        let state_dir = dir.path().join(case.replace(' ', "-"));
        let closes_before = server_closes();
        let joiner = std::thread::Builder::new()
            .name("phase-join-test".to_string())
            .spawn(move || {
                TailscaleNode::join_with_log(
                    state_dir,
                    &join_url,
                    FAKE_KEY,
                    "abandon-test",
                    join_log,
                )
            })
            .expect("the join thread must start");

        std::thread::sleep(wait);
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
