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

/// A fake key with the shape of a Tailscale auth key.
///
/// The join never reaches a control server, so no server checks it.
const FAKE_KEY: &str = "tskey-auth-kNOTAREALKEYCNTRL-0123456789abcdef";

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
    let log = Arc::new(NodeLog::with_secret(control_url, FAKE_KEY));

    let join_log = Arc::clone(&log);
    let join_url = control_url.to_string();
    let join_dir = state_dir.clone();
    let joiner = std::thread::Builder::new()
        .name("join-test".to_string())
        .spawn(move || {
            TailscaleNode::join_with_log(join_dir, &join_url, FAKE_KEY, "abandon-test", join_log)
        })
        .expect("the join thread must start");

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
    // `set_permissions` call from `setup_node` -> the mode follows the
    // process mask and these assertions fail.
    assert_eq!(
        first_mode, 0o700,
        "the node state directory must be private"
    );
    assert_eq!(
        second_mode, 0o700,
        "the node state directory must be private"
    );
}
