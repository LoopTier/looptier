#![allow(missing_docs)]
#![cfg(all(feature = "net-tailscale", unix))]
//! The ownership of the listener and the connections of a node.
//!
//! The overlay owns the accept path. Each accept call receives on a
//! duplicate of the Go side, so a close of the descriptor of this side
//! cannot reach it. A socket that takes the free number cannot reach
//! it either.
//!
//! The overlay also owns each accepted connection. The record of a
//! connection carries its own id. A socket pair that takes the free
//! descriptor number therefore keeps its own record.
//!
//! The listener cache of the node carries a closed state. A listen
//! after the close of the node therefore builds no listener.
//!
//! The tests need no control server and no tailnet. The overlay builds
//! one listener record without a tailnet listener, and the tests feed
//! that record. The live path of a node runs in the overlay test of
//! the `lptr` crate, against the headscale fixture.

use lptr_transport::stack::NetworkStack;
use lptr_transport::tailscale::{
    TailscaleNode, accept_test_conn, arm_accept_hold, close_test_listener, open_test_conn,
    open_test_listener, release_held_accept, reuse_test_conn_number, send_test_conn,
    test_conn_cleanups, tracked_listeners, use_test_listen_records, wait_for_held_accept,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The wait for the accept call to reach the hold.
const HOLD_WAIT: Duration = Duration::from_secs(10);

/// The wait for the accept call to return after the release.
const ACCEPT_WAIT: Duration = Duration::from_secs(10);

/// The wait for the cleanup of one connection record.
const CLEANUP_WAIT: Duration = Duration::from_secs(5);

/// The wait for the end of file of a closed connection.
const EOF_WAIT: Duration = Duration::from_secs(5);

/// The time that a second cleanup of one record would need.
const SETTLE: Duration = Duration::from_millis(250);

/// The wait for one listen call of a closed node.
const LISTEN_WAIT: Duration = Duration::from_secs(3);

/// The wait for the accept loop to end after the close.
const LOOP_WAIT: Duration = Duration::from_secs(5);

/// The bound of the runtime shutdown of a test.
///
/// A failed run can leave the accept call of a listener parked on a
/// blocking thread. The drop of the runtime would then wait for that
/// thread. The bound gives the test binary its exit back.
const SHUTDOWN_BOUND: Duration = Duration::from_millis(500);

/// The port of the listen calls of the tests.
const PORT: u16 = lptr_transport::DEFAULT_PORT;

/// The wait for one line of the unrelated socket.
///
/// The socket holds its bytes from the start of the wait. A read that
/// finds nothing inside the bound means that another reader took the
/// bytes.
const READ_WAIT: Duration = Duration::from_secs(3);

/// The mark that the unrelated socket carries.
const MARK: &[u8] = b"ping";

/// Make one stream socket pair.
///
/// The caller owns both descriptors.
fn socket_pair() -> (i32, i32) {
    let mut fds = [-1i32; 2];
    // SAFETY: the call writes two descriptors into the array.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "the socket pair must open");
    (fds[0], fds[1])
}

/// Make one pipe.
///
/// The caller owns both descriptors.
fn pipe_pair() -> (i32, i32) {
    let mut fds = [-1i32; 2];
    // SAFETY: the call writes two descriptors into the array.
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "the pipe must open");
    (fds[0], fds[1])
}

/// Take the blocking mode off one descriptor.
fn set_nonblocking(fd: i32) {
    // SAFETY: the descriptor is open, and the call reads and writes
    // its flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0, "the flags of the descriptor must read");
    // SAFETY: see above.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_eq!(rc, 0, "the descriptor must take the nonblocking mode");
}

/// Write one mark into `fd`.
fn write_mark(fd: i32) {
    // SAFETY: the descriptor is open, and the buffer holds the bytes
    // of the mark.
    let n = unsafe { libc::write(fd, MARK.as_ptr() as *const libc::c_void, MARK.len()) };
    assert_eq!(n, MARK.len() as isize, "the mark must reach the socket");
}

/// Read the bytes of `fd` inside `bound`.
///
/// It returns the bytes of the first read that gave data, or an empty
/// vector.
fn read_within(fd: i32, bound: Duration) -> Vec<u8> {
    let deadline = Instant::now() + bound;
    let mut buf = [0u8; 32];
    loop {
        // SAFETY: the descriptor is open, and the buffer takes the
        // bytes of the read.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            return buf[..n as usize].to_vec();
        }
        if Instant::now() >= deadline {
            return Vec::new();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Close one descriptor.
fn close_fd(fd: i32) {
    // SAFETY: the descriptor is open, and this test owns it.
    unsafe { libc::close(fd) };
}

/// Wait for the end of file on `fd`.
///
/// A read gives zero bytes when the far end closed. The function takes
/// the blocking mode off the descriptor, so a live connection holds
/// the test for the bound only.
fn wait_for_eof(fd: i32, bound: Duration) -> bool {
    set_nonblocking(fd);
    let deadline = Instant::now() + bound;
    let mut buf = [0u8; 32];
    loop {
        // SAFETY: the descriptor is open, and the buffer takes the
        // bytes of the read.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n == 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until `ready` answers true, or until the bound passes.
fn wait_until(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    ready()
}

/// Build one runtime for a test of the listener cache.
///
/// The accept loop of a test needs one worker, and the close of the
/// node needs another one.
fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the runtime must start")
}

/// A tracked listener delivers one connection descriptor.
///
/// The overlay sends the descriptor through the socket pair of the
/// listener, and the accept call receives it. The received descriptor
/// names the same pipe, so a write of this test reaches it.
///
/// Falsification: drop the `defer syscall.Close(dup)` in `sendConnFd`
/// of `go/looptier_listener.go`, and send on `l.sendFd`. The send
/// still works. This test alone therefore cannot see that change. The
/// reuse test below covers the duplicate of the accept side.
#[test]
fn a_tracked_listener_delivers_one_descriptor() {
    let ld = open_test_listener().expect("the listener record must open");
    let (read_end, write_end) = pipe_pair();

    // The overlay takes the read end, exactly as its accept loop takes
    // the descriptor of a connection.
    assert!(
        send_test_conn(ld, read_end),
        "the send of the overlay must reach the socket of the listener"
    );

    let conn = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    write_mark(write_end);
    let got = read_within(conn, READ_WAIT);
    assert_eq!(
        got, MARK,
        "the received descriptor must name the pipe of the sender"
    );

    close_fd(conn);
    close_fd(write_end);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// A close of the listener leaves a reused descriptor number alone.
///
/// The test holds the accept call in the window between the duplicate
/// of the receive end and the receive call. It then retires the
/// listener and gives the number of this side to an unrelated socket.
/// The accept call must end with an error, and the unrelated socket
/// must keep its own bytes.
///
/// The test puts the unrelated socket at the exact number with `dup2`.
/// That call closes the descriptor of this side and installs the
/// socket in one step. No other thread can therefore take the number
/// first.
///
/// Falsification: receive on the number of the host program in
/// `TsnetAcceptTracked` of `go/looptier_listener.go`
/// (`syscall.Recvmsg(int(ld), ...)`). The accept call then reads the
/// unrelated socket, and the read below finds no mark.
#[test]
fn a_closed_listener_leaves_a_reused_number_alone() {
    let ld = open_test_listener().expect("the listener record must open");

    arm_accept_hold();
    let accept = std::thread::Builder::new()
        .name("accept-test".to_string())
        .spawn(move || accept_test_conn(ld))
        .expect("the accept thread must start");
    assert!(
        wait_for_held_accept(HOLD_WAIT),
        "the accept call must reach the window of the hold"
    );

    // The overlay retires the listener. Its own descriptors close, and
    // the number of this side stays valid for the whole call.
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );

    // An unrelated socket takes the number of the listener.
    let (unrelated, peer) = socket_pair();
    set_nonblocking(unrelated);
    // SAFETY: both descriptors are open. The call closes the
    // descriptor of the listener and installs the unrelated socket at
    // that number.
    let placed = unsafe { libc::dup2(unrelated, ld) };
    assert_eq!(placed, ld, "the unrelated socket must take the number");
    close_fd(unrelated);
    write_mark(peer);

    release_held_accept();
    let result = wait_for_accept(accept);
    assert!(
        result.is_err(),
        "the accept of a retired listener must report an error"
    );

    let got = read_within(ld, READ_WAIT);
    assert_eq!(
        got, MARK,
        "the accept call must leave the bytes of the unrelated socket"
    );

    close_fd(ld);
    close_fd(peer);
}

/// Wait for the accept thread and return its result.
///
/// The wait carries a bound: a held accept call that never returns
/// would otherwise hold the test binary.
fn wait_for_accept(handle: std::thread::JoinHandle<Result<i32, i32>>) -> Result<i32, i32> {
    let deadline = Instant::now() + ACCEPT_WAIT;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the accept call must return after the release"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    handle.join().expect("the accept thread must not panic")
}

/// The overlay closes one accepted connection one time.
///
/// The accept loop sends the descriptor of a connection, and it then
/// closes its own copy of that number. A later socket pair can take
/// the free number. The record of the first connection must stay its
/// own. Its cleanup must still close the Go end and the connection of
/// the tailnet.
///
/// The test receives the descriptor before the sender closes its own
/// copy, so the two numbers differ. A second connection then takes
/// the free number.
///
/// Falsification: key the record of `newTrackedConn` in
/// `go/looptier_listener.go` by the C-side number again. Let the
/// cleanup look the record up by that number. The second connection
/// then hides the first record. The cleanup count of the first
/// connection stays at zero.
#[test]
fn a_reused_connection_number_leaves_the_first_connection_alone() {
    let ld = open_test_listener().expect("the listener record must open");
    let conn = open_test_conn(ld).expect("the connection of the test must open");
    assert_eq!(
        test_conn_cleanups(conn.id),
        0,
        "the new connection must carry no cleanup"
    );

    // The sender still holds its own copy of the number, so the
    // receive lands on another number.
    let stream = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    let reused = reuse_test_conn_number().expect("a second connection must take the free number");
    assert_ne!(
        stream, reused,
        "the receive of this side must land on another number"
    );

    // This side closes the connection. The Go end of the first record
    // then reaches its end of file.
    close_fd(stream);
    assert!(
        wait_until(CLEANUP_WAIT, || test_conn_cleanups(conn.id) >= 1),
        "the first connection must clean its own record up"
    );
    assert!(
        wait_for_eof(conn.peer_fd, EOF_WAIT),
        "the cleanup must close the connection of the tailnet"
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        test_conn_cleanups(conn.id),
        1,
        "the cleanup of one connection must run one time"
    );

    close_fd(conn.peer_fd);
    close_fd(reused);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// A listen after the close of the node builds no listener.
///
/// The close moves the listener cache to its closed state. A listen
/// after that step must fail, and it must leave no record in the
/// overlay. Such a record would have no owner: the close already
/// passed the listener step.
///
/// The node of this test joins no tailnet. The knob of the crate
/// makes the listen build a listener record of a test instead. Every
/// other step of the listen path stays the same.
///
/// Falsification: let `close_node_handle` in
/// `crates/lptr-transport/src/tailscale.rs` put `ListenerState::None`
/// back into the cache. The listen then builds a record, and the
/// count of the overlay rises.
#[test]
fn a_listen_after_the_close_builds_no_listener() {
    use_test_listen_records();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = TailscaleNode::new_for_test(dir.path().join("closed-listen"));
    let baseline = tracked_listeners();
    let runtime = test_runtime();

    let listen_result = runtime.block_on(async {
        node.close().await;
        // The bound covers a listen that built a record: such a call
        // parks in its accept, because no connection arrives.
        tokio::time::timeout(LISTEN_WAIT, node.listen(PORT)).await
    });
    let records = tracked_listeners();
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    let Ok(result) = listen_result else {
        panic!("the listen of a closed node must return inside the bound");
    };
    assert!(result.is_err(), "the listen of a closed node must fail");
    assert_eq!(
        records, baseline,
        "the listen of a closed node must build no record"
    );
}

/// A close under an accept loop leaves no listener record.
///
/// The accept loop of the daemon stands inside an accept call for
/// most of its life. A close of the node must end that call, retire
/// the listener, and end the loop. The overlay must then hold no
/// listener record.
///
/// The hold of the accept call makes the order deterministic. The
/// loop reaches the window of its accept call, and the close runs
/// against that point.
///
/// The listen after the close belongs to the test above. The loop
/// here ends at its first failed accept, so it takes no second
/// listen.
///
/// Falsification: drop the `tailscale_listener_close_tracked` call
/// from `close_node_handle` in
/// `crates/lptr-transport/src/tailscale.rs`. The parked accept call
/// then never ends, the loop never ends, and the record stays in the
/// overlay.
#[test]
fn a_close_under_an_accept_loop_leaves_no_listener() {
    use_test_listen_records();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = Arc::new(TailscaleNode::new_for_test(dir.path().join("close-race")));
    let baseline = tracked_listeners();
    let runtime = test_runtime();

    let (held, after_close, ended) = runtime.block_on(async {
        arm_accept_hold();
        let loop_node = Arc::clone(&node);
        // The loop of the daemon: it ends at the first failed listen.
        let accept_loop =
            tokio::spawn(async move { while loop_node.listen(PORT).await.is_ok() {} });
        let held = tokio::task::spawn_blocking(|| wait_for_held_accept(HOLD_WAIT))
            .await
            .unwrap_or(false);

        node.close().await;
        let after_close = tracked_listeners();

        release_held_accept();
        // The loop must end by itself, and it must not panic.
        let ended = matches!(
            tokio::time::timeout(LOOP_WAIT, accept_loop).await,
            Ok(Ok(()))
        );
        (held, after_close, ended)
    });
    let records = tracked_listeners();
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the accept call of the loop must reach its window");
    assert_eq!(
        after_close, baseline,
        "the close must retire the listener of the node"
    );
    assert!(ended, "the accept loop must end after the close");
    assert_eq!(
        records, baseline,
        "the close must leave no listener record behind"
    );
}
