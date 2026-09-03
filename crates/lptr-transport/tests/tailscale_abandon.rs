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

use lptr_transport::tailscale::{NodeLog, TailscaleNode};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The wait for the node to log the cause of its failed control dial.
const CAUSE_WAIT: Duration = Duration::from_secs(30);

/// The wait for a thread or a reader to end after the close.
const END_WAIT: Duration = Duration::from_secs(20);

/// The wait for the user log line of the node.
const USER_LOG_WAIT: Duration = Duration::from_secs(15);

/// The steps of the close sweep over the start window of a node.
const CLOSE_SWEEP_STEPS: u32 = 20;

/// The delay that one step of the close sweep adds.
const CLOSE_SWEEP_STEP: Duration = Duration::from_millis(2);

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
    assert!(log.abandon_join(), "the close must find the node");

    assert!(
        wait_until(END_WAIT, || joiner.is_finished()),
        "the abandoned join thread must end after the close"
    );
    let result = joiner.join().expect("the join thread must not panic");
    assert!(
        result.is_err(),
        "an abandoned join must report an error, not a node"
    );
    let message = result.err().expect("the join must fail").to_string();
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
    let message = result
        .err()
        .expect("an abandoned record must fail the join")
        .to_string();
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
/// The sweep walks the delay of the close over the start window, so it
/// covers every phase. The invariant is the same at each phase: the
/// join returns an error, and the node leaves the table.
///
/// Falsification: remove the starting branch of `takeNodeForClose` in
/// the overlay file `go/looptier_node.go` -> the close runs with the
/// start, the record leaves the table, and the later start makes a
/// node that no cancel reaches. The join then waits for the control
/// server, and the return assertion fails.
#[test]
fn a_close_at_any_point_of_the_join_leaves_no_node() {
    let closed = ClosedPort::take();
    let control_url = closed.control_url();
    let node_baseline = lptr_transport::tailscale::tracked_nodes();
    let reader_baseline = lptr_transport::tailscale::live_log_readers();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");

    for step in 0..=CLOSE_SWEEP_STEPS {
        let log = Arc::new(NodeLog::with_secret(&control_url, FAKE_KEY));
        let join_log = Arc::clone(&log);
        let join_url = control_url.clone();
        let state_dir = dir.path().join(format!("sweep-{step}"));
        let joiner = std::thread::Builder::new()
            .name("sweep-join-test".to_string())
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

        std::thread::sleep(CLOSE_SWEEP_STEP * step);
        log.abandon_join();

        assert!(
            wait_until(END_WAIT, || joiner.is_finished()),
            "the join must return after the close of step {step}"
        );
        let result = joiner.join().expect("the join thread must not panic");
        assert!(
            result.is_err(),
            "a closed node must fail the join of step {step}"
        );
    }

    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::tracked_nodes() <= node_baseline
        }),
        "the sweep must leave no node: {} nodes",
        lptr_transport::tailscale::tracked_nodes()
    );
    assert!(
        wait_until(END_WAIT, || {
            lptr_transport::tailscale::live_log_readers() <= reader_baseline
        }),
        "the sweep must leave no log reader: {} readers",
        lptr_transport::tailscale::live_log_readers()
    );

    // The port stays held until the end of the test.
    drop(closed);
}
