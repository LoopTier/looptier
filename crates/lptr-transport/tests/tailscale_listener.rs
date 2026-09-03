#![allow(missing_docs)]
#![cfg(all(feature = "net-tailscale", unix))]
//! The ownership of the listener descriptors of an embedded node.
//!
//! The overlay owns the accept path. Each accept call receives on a
//! duplicate of the Go side, so a close of the descriptor of this side
//! cannot reach it. A socket that takes the free number cannot reach
//! it either.
//!
//! The tests need no control server and no tailnet. The overlay builds
//! one listener record without a tailnet listener, and the tests feed
//! that record. The live path of a node runs in the overlay test of
//! the `lptr` crate, against the headscale fixture.

use lptr_transport::tailscale::{
    accept_test_conn, arm_accept_hold, close_test_listener, open_test_listener,
    release_held_accept, send_test_conn, wait_for_held_accept,
};
use std::time::{Duration, Instant};

/// The wait for the accept call to reach the hold.
const HOLD_WAIT: Duration = Duration::from_secs(10);

/// The wait for the accept call to return after the release.
const ACCEPT_WAIT: Duration = Duration::from_secs(10);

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

/// A tracked listener delivers one connection descriptor.
///
/// The overlay sends the descriptor through the socket pair of the
/// listener, and the accept call receives it. The received descriptor
/// names the same pipe, so a write of this test reaches it.
///
/// Falsification: drop the `defer syscall.Close(dup)` and send on
/// `l.sendFd` in `sendConnFd` of `go/looptier_listener.go` -> the send
/// still works, so this test alone cannot see that change. The reuse
/// test below covers the duplicate of the accept side.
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
/// socket in one step, so no other thread can take the number first.
///
/// Falsification: receive on the number of the host program in
/// `TsnetAcceptTracked` of `go/looptier_listener.go`
/// (`syscall.Recvmsg(int(ld), ...)`) -> the accept call reads the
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
