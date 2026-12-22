#![allow(missing_docs)]
#![cfg(all(feature = "net-tailscale", unix))]
//! The ownership of the listener and the connections of a node.
//!
//! The overlay owns the accept path. Each accept call receives on a
//! duplicate of the Go side. A close of the descriptor of this side
//! therefore cannot reach it. A socket that takes the free number
//! cannot reach it either.
//!
//! The overlay also owns each connection of a node, on the accept
//! path and on the dial path. The record of a connection carries its
//! own id. Two connected sockets that take the free descriptor number
//! therefore keeps its own record.
//!
//! The Go end of a connection is a socket of the Go runtime. A close
//! of one side therefore ends both copy goroutines, and neither side
//! must act first.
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
    ListenerParts, TailscaleNode, accept_test_conn, arm_accept_hold, arm_conn_cleanup_hold,
    arm_forward_hold, close_test_listener, conn_cleanup_total, conn_copy_exit_total,
    open_probe_listener, open_test_conn, open_test_dial_conn, open_test_listener,
    probe_listener_parts, release_held_accept, release_held_conn_cleanup, release_held_forward,
    reuse_test_conn_number, reuse_test_dial_number, send_rights_test_conn, send_short_test_conn,
    send_test_conn, test_conn_cleanups, test_conn_copy_exits, tracked_conns, tracked_listeners,
    use_test_listen_records, wait_for_held_accept, wait_for_held_conn_cleanup,
    wait_for_held_forward,
};
use std::os::raw::c_int;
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

/// Make two connected stream sockets.
///
/// The caller owns both descriptors.
fn socket_pair() -> (i32, i32) {
    let mut fds = [-1i32; 2];
    // SAFETY: the call writes two descriptors into the array.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "the two sockets must open");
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

/// What one bounded read of a descriptor found.
#[derive(Debug, PartialEq, Eq)]
enum ReadEnd {
    /// The first read that gave data returned these bytes.
    Data(Vec<u8>),
    /// A read gave zero bytes: the far end closed.
    EndOfFile,
    /// No byte and no end of file arrived inside the bound.
    TimedOut,
}

impl ReadEnd {
    /// The answer of a read that got the mark.
    fn mark() -> Self {
        Self::Data(MARK.to_vec())
    }
}

/// Read the bytes of `fd` inside `bound`.
///
/// It returns the bytes of the first read that gave data. A read of
/// zero bytes returns the end of file at once. A closed connection
/// therefore holds the test for no bound. A descriptor in the blocking
/// mode waits in the read itself.
fn read_within(fd: i32, bound: Duration) -> ReadEnd {
    let deadline = Instant::now() + bound;
    let mut buf = [0u8; 32];
    loop {
        // SAFETY: the descriptor is open, and the buffer takes the
        // bytes of the read.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            return ReadEnd::Data(buf[..n as usize].to_vec());
        }
        if n == 0 {
            return ReadEnd::EndOfFile;
        }
        if Instant::now() >= deadline {
            return ReadEnd::TimedOut;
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
/// The overlay sends the descriptor through the connected sockets of the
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
        got,
        ReadEnd::mark(),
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

/// A retirement closes every part of the listener on the Go side.
///
/// The Go side holds a copy of the receive end, the send end, and the
/// network listener of the node. A retirement must close all three.
/// The shutdown of the two sockets alone ends every accept call. A
/// part that stays open therefore leaves no other trace.
///
/// The probe reads each part before the retirement as well. Every part
/// must be open at that point, so the probe can see an open part.
///
/// Falsification: drop the `syscall.Close(held.sendFd)` call of
/// `retireListener` in `go/looptier_listener.go`. The send end then
/// stays open, and the send assertion goes RED.
#[test]
fn a_retirement_closes_both_ends_and_the_network_listener() {
    let ld = open_probe_listener().expect("the probe listener must open");
    assert_eq!(
        probe_listener_parts(),
        Some(ListenerParts {
            receive_copy: true,
            send_end: true,
            network_listener: true,
        }),
        "every part of a new listener must be open"
    );

    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    let parts = probe_listener_parts().expect("the probe must still read the parts");
    assert!(
        !parts.receive_copy,
        "the retirement must close the Go copy of the receive end"
    );
    assert!(!parts.send_end, "the retirement must close the send end");
    assert!(
        !parts.network_listener,
        "the retirement must close the network listener"
    );
    close_fd(ld);
}

/// A short record ends the accept with an error.
///
/// The two sockets of a listener carry a stream, so one transfer can
/// hold a part of a record. The overlay sends such a part with one
/// descriptor. The accept call waits for the rest of the record,
/// finds nothing, and reports the error. It closes the descriptor
/// that it received. The far end of that socket then reads the end of
/// its stream, and the connection retires.
///
/// The accept also retires the listener. The stream of the two
/// sockets holds a part of a record at that point. A later close of
/// the listener therefore finds no record.
///
/// Falsification: drop the `readFrameTail` call of
/// `TsnetAcceptTracked` in `go/looptier_listener.go` and give the
/// descriptor to the caller. The accept then answers a short record,
/// and the case goes RED.
#[test]
fn a_short_record_ends_the_accept_with_an_error() {
    let ld = open_test_listener().expect("the listener record must open");
    let (conn_end, far_end) = socket_pair();

    // The overlay takes the one end, and it sends one byte less than
    // a record with it.
    assert!(
        send_short_test_conn(ld, conn_end),
        "the short frame must reach the socket of the listener"
    );

    let rc = accept_test_conn(ld).expect_err("the accept must refuse a short record");
    assert_ne!(rc, 0, "the accept must report an error code");

    // Every copy of the sent end is closed, so the far end reads the
    // end of its stream.
    assert!(
        wait_for_eof(far_end, EOF_WAIT),
        "the accept must close the descriptor of a short record"
    );

    close_fd(far_end);
    assert_eq!(
        close_test_listener(ld),
        libc::EBADF,
        "the accept must have retired the listener"
    );
    close_fd(ld);
}

/// A short record never takes the record that follows it.
///
/// The overlay sends a part of one record, and it then sends a whole
/// record. The accept reads the part and waits for the rest of it.
/// The bytes that wait are the next record, so that rest never
/// arrives. The accept must refuse the short record. It must leave
/// the next record alone.
///
/// The stream of the two sockets then holds bytes without an owner.
/// No later accept can align with them. The accept therefore retires the
/// listener. The record leaves the table, and a later accept reports
/// EBADF. Every descriptor of the two records closes, so both far
/// ends read the end of their stream.
///
/// Falsification: read the tail with a plain read in `readFrameTail`
/// of `go/looptier_listener.go` (`syscall.Read(fd, rest)`). The read
/// then takes the first byte of the next record as the tail. The
/// accept answers the short record, and the case goes RED.
#[test]
fn a_short_record_never_takes_the_next_record() {
    let ld = open_test_listener().expect("the listener record must open");
    let (short_end, short_far) = socket_pair();
    let (whole_end, whole_far) = socket_pair();

    // The overlay sends a part of one record, and a whole record
    // behind it.
    assert!(
        send_short_test_conn(ld, short_end),
        "the short record must reach the socket of the listener"
    );
    assert!(
        send_test_conn(ld, whole_end),
        "the whole record must reach the socket of the listener"
    );

    let rc = accept_test_conn(ld).expect_err("the accept must refuse a short record");
    assert_ne!(rc, 0, "the accept must report an error code");

    // The two sockets of the listener end, so no misaligned byte
    // stays.
    assert_eq!(
        tracked_listeners(),
        0,
        "the short record must retire the listener"
    );
    assert_eq!(
        accept_test_conn(ld).expect_err("a later accept must find no listener"),
        libc::EBADF,
        "a later accept must report EBADF"
    );
    assert_eq!(
        close_test_listener(ld),
        libc::EBADF,
        "the record must leave the table at the short record"
    );

    // The host program closes its own copy last. Every descriptor of
    // the two records then closes.
    close_fd(ld);
    assert!(
        wait_for_eof(short_far, EOF_WAIT),
        "the accept must close the descriptor of the short record"
    );
    assert!(
        wait_for_eof(whole_far, EOF_WAIT),
        "the whole record must reach no caller of the accept"
    );
    close_fd(short_far);
    close_fd(whole_far);
}

/// Assert that an accept retired the probe listener `ld`.
///
/// The record leaves the table, so a later accept and a later close
/// both report EBADF. Every part of the Go side closes as well.
fn assert_retired(ld: i32) {
    assert_eq!(
        tracked_listeners(),
        0,
        "the refused record must retire the listener"
    );
    assert_eq!(
        accept_test_conn(ld).expect_err("a later accept must find no listener"),
        libc::EBADF,
        "a later accept must report EBADF"
    );
    assert_eq!(
        close_test_listener(ld),
        libc::EBADF,
        "the record must leave the table at the refused record"
    );
    assert_eq!(
        probe_listener_parts(),
        Some(ListenerParts {
            receive_copy: false,
            send_end: false,
            network_listener: false,
        }),
        "the retirement must close every part of the listener"
    );
}

/// A record without rights retires the listener.
///
/// The overlay sends a whole frame without a descriptor. The message
/// holds no connection, and its bytes stand on the stream without an
/// owner. The accept must report an error and retire the listener.
///
/// Falsification: restore the flag-free receive of `TsnetAcceptTracked`
/// in `go/looptier_listener.go`. A receive without a control part then
/// reports the close of the listener and returns. The listener stays,
/// and the case goes RED.
#[test]
fn a_record_without_rights_retires_the_listener() {
    let ld = open_probe_listener().expect("the probe listener must open");

    assert!(
        send_rights_test_conn(ld, &[]),
        "the frame without rights must reach the socket of the listener"
    );
    let rc = accept_test_conn(ld).expect_err("the accept must refuse a record without rights");
    assert_ne!(rc, 0, "the accept must report an error code");

    assert_retired(ld);
    close_fd(ld);
}

/// A record with two descriptors retires the listener.
///
/// The control buffer of the accept holds the largest rights message
/// of the kernel. Both descriptors of the message therefore arrive.
/// The accept must close both, report an error, and retire the
/// listener. The far end of each sent socket then reads the end of its
/// stream.
///
/// Falsification: restore the flag-free receive of `TsnetAcceptTracked`
/// in `go/looptier_listener.go`, with its control buffer of one
/// descriptor. The kernel then cuts the second descriptor, and the
/// accept takes the first one as a whole record. The case goes RED.
#[test]
fn a_record_with_two_descriptors_retires_the_listener() {
    let ld = open_probe_listener().expect("the probe listener must open");
    let (first_end, first_far) = socket_pair();
    let (second_end, second_far) = socket_pair();

    assert!(
        send_rights_test_conn(ld, &[first_end, second_end]),
        "the record with two descriptors must reach the socket of the listener"
    );
    let rc = accept_test_conn(ld).expect_err("the accept must refuse two descriptors");
    assert_ne!(rc, 0, "the accept must report an error code");

    assert_retired(ld);
    close_fd(ld);
    assert!(
        wait_for_eof(first_far, EOF_WAIT),
        "the accept must close the first descriptor"
    );
    assert!(
        wait_for_eof(second_far, EOF_WAIT),
        "the accept must close the second descriptor"
    );
    close_fd(first_far);
    close_fd(second_far);
}

/// The count of descriptors in the record of the cut case.
///
/// A control buffer of two descriptors cuts a message of this count.
const CUT_RIGHTS: usize = 3;

/// A control part that a small buffer cuts leaves no descriptor open.
///
/// The overlay sends a whole frame with three descriptors. A control
/// buffer of two descriptors cuts that control part. The kernel of
/// darwin still installs the third descriptor in the process. That
/// descriptor then has no number on the Go side, so no call can close
/// it.
///
/// The accept must hold every descriptor of the message, close all of
/// them, report an error, and retire the listener. The far end of each
/// sent socket then reads the end of its stream.
///
/// Falsification: make `rightsSlots` of `go/looptier_listener.go` 2.
/// On darwin the third far end then reads no end of file, and the case
/// goes RED.
#[test]
fn a_three_descriptor_record_closes_every_one() {
    let ld = open_probe_listener().expect("the probe listener must open");
    let pairs: Vec<(i32, i32)> = (0..CUT_RIGHTS).map(|_| socket_pair()).collect();
    let sent: Vec<i32> = pairs.iter().map(|&(end, _)| end).collect();

    assert!(
        send_rights_test_conn(ld, &sent),
        "the record with three descriptors must reach the socket of the listener"
    );
    let rc = accept_test_conn(ld).expect_err("the accept must refuse three descriptors");
    assert_ne!(rc, 0, "the accept must report an error code");

    assert_retired(ld);
    close_fd(ld);
    for (index, &(_, far)) in pairs.iter().enumerate() {
        assert!(
            wait_for_eof(far, EOF_WAIT),
            "the accept must close descriptor {} of {CUT_RIGHTS}",
            index + 1
        );
    }
    for &(_, far) in &pairs {
        close_fd(far);
    }
}

/// The count of descriptors in the largest record of a test.
///
/// Linux refuses a send with more descriptors in one message. Darwin
/// takes this count as well.
const MOST_RIGHTS: usize = 253;

/// A record with the most descriptors of one message closes every one.
///
/// The overlay sends a whole frame with the largest rights message
/// that both kernels take. Every descriptor is a copy of one socket
/// end. The accept must close every copy. The far end of that socket
/// then reads the end of its stream. One copy that stays open keeps
/// the stream open.
///
/// The kernel of darwin installs every descriptor of a message before
/// it cuts the control part. A buffer below this count therefore
/// leaves copies open on darwin. Linux drops the copies behind the end
/// of the buffer, so this case guards the darwin build alone.
///
/// Falsification: make `rightsSlots` of `go/looptier_listener.go` 8.
/// On darwin the far end then reads no end of file, and the case goes
/// RED.
#[test]
fn a_record_with_the_most_descriptors_closes_every_one() {
    let ld = open_probe_listener().expect("the probe listener must open");
    let (sent_end, far_end) = socket_pair();
    let mut copies = vec![sent_end];
    for _ in 1..MOST_RIGHTS {
        // SAFETY: the descriptor is open. The copy names the same
        // socket, and this test owns it.
        let copy = unsafe { libc::dup(sent_end) };
        assert!(copy >= 0, "the copy of the sent end must open");
        copies.push(copy);
    }

    assert!(
        send_rights_test_conn(ld, &copies),
        "the record with the most descriptors must reach the socket of the listener"
    );
    let rc = accept_test_conn(ld).expect_err("the accept must refuse the record");
    assert_ne!(rc, 0, "the accept must report an error code");

    assert_retired(ld);
    close_fd(ld);
    assert!(
        wait_for_eof(far_end, EOF_WAIT),
        "the accept must close every copy of the sent end"
    );
    close_fd(far_end);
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
    let result = join_within(accept, "the accept call must return after the release");
    assert!(
        result.is_err(),
        "the accept of a retired listener must report an error"
    );

    let got = read_within(ld, READ_WAIT);
    assert_eq!(
        got,
        ReadEnd::mark(),
        "the accept call must leave the bytes of the unrelated socket"
    );

    close_fd(ld);
    close_fd(peer);
}

/// Wait for one test thread and return its result.
///
/// The wait carries a bound. A held call that never returns would
/// otherwise hold the test binary.
fn join_within<T>(handle: std::thread::JoinHandle<T>, what: &str) -> T {
    let deadline = Instant::now() + ACCEPT_WAIT;
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
    handle.join().expect("the test thread must not panic")
}

/// The overlay closes one accepted connection one time.
///
/// The forwarding step of the accept loop sends the descriptor of a
/// connection. The overlay keeps its copy of that number while the
/// record is in flight. The accept closes that copy after it reads
/// the record. A later socket set can then take the free number. The
/// record of the first connection must stay its own. Its cleanup must
/// still close the Go end and the connection of the tailnet.
///
/// The second connection enters the overlay before this side closes
/// the first one. The cleanup of the first record therefore runs
/// against a table that already holds the second record.
///
/// Falsification: key the record of `newTrackedConn` in
/// `go/looptier_listener.go` by the C-side number again. Let the
/// cleanup look the record up by that number. The second connection
/// then hides the first record. The cleanup count of the first
/// connection stays at zero.
///
/// Falsification: close the copy right after the send in `sendConnFd`
/// of `go/looptier_listener.go`, and keep it off the pending list. The
/// number is then free before the accept, and the first reuse
/// assertion goes RED.
#[test]
fn a_reused_connection_number_leaves_the_first_connection_alone() {
    let ld = open_test_listener().expect("the listener record must open");
    let first = open_test_conn(ld).expect("the connection of the test must open");
    assert_eq!(
        test_conn_cleanups(first.id),
        0,
        "the new connection must carry no cleanup"
    );

    // The copy of the overlay holds the number while the record is in
    // flight. No second connection can take the number yet.
    assert!(
        reuse_test_conn_number(ld).is_none(),
        "the copy of the overlay must hold the number until the accept"
    );

    // This side takes the first connection. The accept closes the copy
    // of the overlay, so a second connection can take the number. Both
    // records then live.
    let stream = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    let second = reuse_test_conn_number(ld)
        .expect("a second connection must take the number that the accept freed");
    assert_ne!(
        first.id, second.id,
        "the two connections must carry two records"
    );
    assert_eq!(
        test_conn_cleanups(first.id),
        0,
        "the second connection must clean no other record"
    );

    // This side closes the first connection. The Go end of the first
    // record then reaches its end of file.
    close_fd(stream);
    assert!(
        wait_until(CLEANUP_WAIT, || test_conn_cleanups(first.id) >= 1),
        "the first connection must clean its own record up"
    );
    assert!(
        wait_for_eof(first.peer_fd, EOF_WAIT),
        "the cleanup must close the connection of the tailnet"
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        test_conn_cleanups(first.id),
        1,
        "the cleanup of one connection must run one time"
    );
    assert_eq!(
        test_conn_cleanups(second.id),
        0,
        "the cleanup of the first connection must leave the second record alone"
    );

    close_fd(first.peer_fd);
    close_fd(second.peer_fd);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// The overlay closes one dialed connection one time.
///
/// This side owns the descriptor number of a dialed connection. It
/// closes that number at the end of the connection. A second dial
/// can take the free number before the cleanup of the first record
/// runs. That record must stay its own. Its cleanup must still close
/// the Go end and the connection of the tailnet.
///
/// The test holds the cleanup of the first record at its entry. The
/// second dial then lands inside the window of the fault. The
/// placeholder takes the number in the same step as the close. No
/// other thread can therefore take the number first.
///
/// Falsification: give the dialed connection the upstream record
/// again. Call `newConn` from `trackDialedConn` in
/// `go/looptier_dial.go`. The overlay then holds no record of the
/// connection, and the cleanup of the first record reaches no hold.
#[test]
fn a_reused_dial_number_leaves_the_first_connection_alone() {
    let first = open_test_dial_conn().expect("the dialed connection must open");
    assert_eq!(
        test_conn_cleanups(first.id),
        0,
        "the new connection must carry no cleanup"
    );
    arm_conn_cleanup_hold(first.id);

    // This side closes the number of the dial. The placeholder takes
    // the number in the same step, so the second dial finds it free.
    let (placeholder, placeholder_peer) = socket_pair();
    // SAFETY: both descriptors are open. The call closes the
    // descriptor of the connection and installs the placeholder at
    // that number.
    let placed = unsafe { libc::dup2(placeholder, first.host_fd) };
    assert_eq!(
        placed, first.host_fd,
        "the placeholder must take the number of the dial"
    );
    close_fd(placeholder);
    close_fd(placeholder_peer);
    assert!(
        wait_for_held_conn_cleanup(HOLD_WAIT),
        "the cleanup of the first connection must reach the hold"
    );

    // The second dial takes the number of the first one.
    let second =
        reuse_test_dial_number(first.host_fd).expect("a second dial must take the free number");
    assert_ne!(
        first.id, second.id,
        "the two connections must carry two records"
    );
    assert_eq!(
        test_conn_cleanups(first.id),
        0,
        "the held cleanup must wait for the release"
    );

    release_held_conn_cleanup();
    assert!(
        wait_until(CLEANUP_WAIT, || test_conn_cleanups(first.id) >= 1),
        "the first connection must clean its own record up"
    );
    assert!(
        wait_for_eof(first.peer_fd, EOF_WAIT),
        "the cleanup must close the connection of the tailnet"
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        test_conn_cleanups(first.id),
        1,
        "the cleanup of one connection must run one time"
    );
    assert_eq!(
        test_conn_cleanups(second.id),
        0,
        "the cleanup of the first connection must leave the second record alone"
    );

    close_fd(first.peer_fd);
    close_fd(second.peer_fd);
    close_fd(second.host_fd);
}

/// A failed send closes the connection through its own record.
///
/// The forwarding step of the accept loop builds the record of a
/// connection first. It then sends the descriptor of that connection.
/// A retirement of the listener between those two steps makes the
/// send fail. The host program then serves no connection.
///
/// One record must still cover every close of that connection. The
/// step therefore calls the cleanup of the record. The Go end and the
/// connection each close one time, both copy goroutines end, and the
/// record leaves the table.
///
/// The hold puts the step between the record and the send. A wait on
/// a timer would pick that point by luck.
///
/// The cleanup hold proves the owner of the close. The step itself
/// must run the cleanup, so the step stands in that hold. A cleanup
/// from a copy goroutine would let the step return instead.
///
/// Falsification: close the connection directly in `forwardOne` of
/// `go/looptier_listener.go`. Put `netConn.Close()` in the place of
/// `c.cleanup()` on the failed-send path. The step then returns at
/// once, and a copy goroutine reaches the cleanup. The thread
/// assertion below fails.
#[test]
fn a_failed_send_closes_the_connection_through_its_record() {
    let ld = open_test_listener().expect("the listener record must open");
    let records = tracked_conns();
    let cleanups = conn_cleanup_total();
    let exits = conn_copy_exit_total();

    arm_forward_hold();
    let forward = std::thread::Builder::new()
        .name("forward-test".to_string())
        .spawn(move || open_test_conn(ld).is_some())
        .expect("the forward thread must start");
    assert!(
        wait_for_held_forward(HOLD_WAIT),
        "the forwarding step must reach the window of the hold"
    );
    assert_eq!(
        tracked_conns(),
        records + 1,
        "the step must build the record before the send"
    );

    // The cleanup of the failed send must run inside the forwarding
    // step. The hold of the next cleanup therefore holds that step.
    arm_conn_cleanup_hold(0);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    release_held_forward();

    assert!(
        wait_for_held_conn_cleanup(HOLD_WAIT),
        "the failed send must reach the cleanup of its record"
    );
    std::thread::sleep(SETTLE);
    assert!(
        !forward.is_finished(),
        "the forwarding step must run the cleanup itself"
    );

    release_held_conn_cleanup();
    let sent = join_within(forward, "the forwarding step must return after the release");
    assert!(!sent, "the send of a retired listener must fail");
    assert!(
        wait_until(CLEANUP_WAIT, || conn_copy_exit_total() == exits + 2),
        "both copy goroutines must end after the failed send"
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        conn_cleanup_total(),
        cleanups + 1,
        "the cleanup of one connection must run one time"
    );
    assert_eq!(
        conn_copy_exit_total(),
        exits + 2,
        "the connection must carry two copy goroutines"
    );
    assert_eq!(
        tracked_conns(),
        records,
        "the cleanup must take the record out of the table"
    );

    close_fd(ld);
}

/// A close of this side ends both copy goroutines of a connection.
///
/// The forwarding step of the accept loop builds one record for each
/// connection. The record enters the table of the overlay, and the
/// cleanup takes it out. The accept closes the copy of the overlay,
/// so this side holds the only copy after the accept. A close of that
/// copy must end both copy goroutines, and the cleanup must run one
/// time.
///
/// Falsification: build the connection in `forwardOne` of
/// `go/looptier_listener.go` with the upstream `newConn` again. The
/// record then stands in the upstream connection table. The overlay
/// forwards no record, so the export of the test reports its failure
/// and the connection never opens.
#[test]
fn a_host_first_close_ends_both_copies_of_a_connection() {
    let ld = open_test_listener().expect("the listener record must open");
    let baseline = tracked_conns();
    let conn = open_test_conn(ld).expect("the connection of the test must open");
    assert_eq!(
        tracked_conns(),
        baseline + 1,
        "the forwarded connection must enter the table of the overlay"
    );

    let stream = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    set_nonblocking(stream);
    write_mark(conn.peer_fd);
    assert_eq!(
        read_within(stream, READ_WAIT),
        ReadEnd::mark(),
        "the connection must carry the bytes of the tailnet"
    );

    // This side closes first. It holds the only copy of the
    // descriptor, so the Go end reaches its end of file.
    close_fd(stream);
    assert!(
        wait_until(CLEANUP_WAIT, || test_conn_copy_exits(conn.id) == 2),
        "both copy goroutines must end after the close of this side"
    );
    assert_eq!(
        test_conn_cleanups(conn.id),
        1,
        "the cleanup of one connection must run one time"
    );
    assert!(
        wait_for_eof(conn.peer_fd, EOF_WAIT),
        "the cleanup must close the connection of the tailnet"
    );
    assert_eq!(
        tracked_conns(),
        baseline,
        "the cleanup must take the record out of the table"
    );

    close_fd(conn.peer_fd);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// A close from the tailnet ends both copy goroutines of a
/// connection.
///
/// The far end of the connection stands for the tailnet. A close of
/// that end must reach this side without a step of this side. The
/// forward copy ends, the cleanup runs, and this side reads the end
/// of file. The reverse copy stands in a read of the Go end at that
/// point. The close of that end must end it as well.
///
/// The round trip below puts the reverse copy inside that read. The
/// copy carries one mark of this side, and it then waits for the next
/// bytes. The close of the tailnet arrives against that wait.
///
/// Falsification: give the record a blocking `*os.File` Go end again
/// in `newTrackedConn` of `go/looptier_listener.go`, with the two
/// `syscall.Shutdown` calls on `goEnd.Fd()`. The close of that file
/// leaves the parked read of the reverse copy alone. The copy exit
/// count then stays at one, and the wait below fails at its bound.
#[test]
fn a_tailnet_first_close_ends_both_copies_of_a_connection() {
    let ld = open_test_listener().expect("the listener record must open");
    let conn = open_test_conn(ld).expect("the connection of the test must open");
    let stream = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    set_nonblocking(conn.peer_fd);

    // The mark of this side reaches the tailnet through the reverse
    // copy. That copy then stands in its next read of the Go end.
    write_mark(stream);
    assert_eq!(
        read_within(conn.peer_fd, READ_WAIT),
        ReadEnd::mark(),
        "the connection must carry the bytes of this side"
    );
    std::thread::sleep(SETTLE);

    // The tailnet closes first. This side holds its descriptor for
    // the whole test.
    close_fd(conn.peer_fd);
    assert!(
        wait_until(CLEANUP_WAIT, || test_conn_copy_exits(conn.id) == 2),
        "both copy goroutines must end after the close of the tailnet"
    );
    assert_eq!(
        test_conn_cleanups(conn.id),
        1,
        "the cleanup of one connection must run one time"
    );
    assert!(
        wait_for_eof(stream, EOF_WAIT),
        "this side must read the end of file of the connection"
    );

    close_fd(stream);
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// A failed accept lets the next listen build a new listener.
///
/// The overlay retires a listener at a record of another shape. The
/// accept of the node then fails. The node must let the retired
/// descriptor go: it takes no connection again. The next listen then
/// builds a new listener, and that listener serves a connection.
///
/// The node of this test joins no tailnet. The knob of the crate makes
/// each listen build a listener record of a test.
///
/// Falsification: keep the `Open` state at a failed accept in `listen`
/// of `crates/lptr-transport/src/tailscale.rs`. Drop the
/// `drop_failed_listener` call. The node then keeps the retired
/// descriptor, and the state assertion goes RED.
#[test]
fn a_failed_accept_lets_the_next_listen_build_a_new_listener() {
    use tokio::io::AsyncReadExt;

    use_test_listen_records();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = Arc::new(TailscaleNode::new_for_test(
        dir.path().join("retired-listen"),
    ));
    let baseline = tracked_listeners();
    let runtime = test_runtime();

    // The first listen builds a listener and waits in its accept.
    let first_node = Arc::clone(&node);
    let first = runtime.spawn(async move { first_node.listen(PORT).await.map(|_| ()) });
    assert!(
        wait_until(LISTEN_WAIT, || node.listener_fd().is_some()),
        "the first listen must build a listener"
    );
    let retired = node
        .listener_fd()
        .expect("the node must hold its first listener");

    // A record without rights makes the overlay retire the listener.
    assert!(
        send_rights_test_conn(retired, &[]),
        "the record without rights must reach the socket of the listener"
    );
    let first_result = runtime
        .block_on(async { tokio::time::timeout(ACCEPT_WAIT, first).await })
        .expect("the first listen must return inside the bound")
        .expect("the first listen task must not panic");
    assert!(
        first_result.is_err(),
        "the accept of a retired listener must fail"
    );
    assert_eq!(
        node.listener_fd(),
        None,
        "the failed accept must drop the retired listener from the node"
    );
    assert_eq!(
        tracked_listeners(),
        baseline,
        "the overlay must hold no listener record after the failed accept"
    );

    // The next listen builds a new listener.
    let second_node = Arc::clone(&node);
    let second = runtime.spawn(async move { second_node.listen(PORT).await });
    assert!(
        wait_until(LISTEN_WAIT, || node.listener_fd().is_some()),
        "the next listen must build a new listener"
    );
    let fresh = node
        .listener_fd()
        .expect("the node must hold its new listener");
    assert_eq!(
        tracked_listeners(),
        baseline + 1,
        "the overlay must hold the record of the new listener"
    );

    // The new listener serves one connection.
    let (conn_end, far_end) = socket_pair();
    assert!(
        send_test_conn(fresh, conn_end),
        "the connection must reach the new listener"
    );
    let accepted = runtime
        .block_on(async { tokio::time::timeout(ACCEPT_WAIT, second).await })
        .expect("the next listen must return inside the bound")
        .expect("the next listen task must not panic")
        .expect("the new listener must give one connection");
    write_mark(far_end);
    let got = runtime.block_on(async {
        let mut conn = accepted.conn;
        let mut buf = vec![0u8; MARK.len()];
        tokio::time::timeout(READ_WAIT, conn.read_exact(&mut buf))
            .await
            .expect("the mark must arrive inside the bound")
            .expect("the connection must read the mark");
        buf
    });
    assert_eq!(
        got, MARK,
        "the connection of the new listener must carry the bytes of the far end"
    );

    runtime.block_on(async { node.close().await });
    let records = tracked_listeners();
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    close_fd(far_end);
    assert_eq!(
        records, baseline,
        "the close of the node must retire the new listener"
    );
}

/// Hold every free descriptor number below `number`.
///
/// Each file takes the lowest free number. The function keeps each file
/// below `number`, and it closes the file that takes `number`. The next
/// descriptor of the process then takes `number`. The caller drops the
/// files after that step.
fn hold_numbers_below(number: i32) -> Vec<std::fs::File> {
    use std::os::fd::AsRawFd;

    let mut held = Vec::new();
    loop {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let fd = file.as_raw_fd();
        if fd == number {
            drop(file);
            return held;
        }
        assert!(
            fd < number,
            "the number {number} must be free, but a new file took {fd}"
        );
        held.push(file);
    }
}

/// A stale failed accept leaves a new listener at the same number.
///
/// Two listen calls of one node share its listener. The stale call
/// stops in the hold of its accept. The other call receives a record
/// without rights, so the overlay retires the listener. That failed
/// accept drops the listener from the node, and it frees the number. A
/// third listen then builds a new listener at that number.
///
/// The stale accept then goes on, and it fails on the retired socket.
/// Its cleanup names the old listener: the same number with an older
/// generation. The cleanup must leave the new listener in the node and
/// in the overlay. The new listener must still serve a connection.
///
/// Falsification: match the listener by its descriptor alone in
/// `drop_failed_listener` of `crates/lptr-transport/src/tailscale.rs`.
/// Drop the generation clause. The stale cleanup then retires the new
/// listener, and the state assertion goes RED.
#[test]
fn a_stale_failed_accept_leaves_a_new_listener_at_the_same_number() {
    use tokio::io::AsyncReadExt;

    use_test_listen_records();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = Arc::new(TailscaleNode::new_for_test(dir.path().join("stale-accept")));
    let baseline = tracked_listeners();
    let runtime = test_runtime();

    // The stale call builds the listener, and it stops in the window of
    // its accept.
    arm_accept_hold();
    let stale_node = Arc::clone(&node);
    let stale = runtime.spawn(async move { stale_node.listen(PORT).await.map(|_| ()) });
    assert!(
        wait_for_held_accept(HOLD_WAIT),
        "the stale accept must reach the window of the hold"
    );
    let number = node
        .listener_fd()
        .expect("the node must hold its first listener");

    // The other call shares the listener. A record without rights makes
    // the overlay retire it.
    let failing_node = Arc::clone(&node);
    let failing = runtime.spawn(async move { failing_node.listen(PORT).await.map(|_| ()) });
    assert!(
        send_rights_test_conn(number, &[]),
        "the record without rights must reach the socket of the listener"
    );
    let failing_result = runtime
        .block_on(async { tokio::time::timeout(ACCEPT_WAIT, failing).await })
        .expect("the failing listen must return inside the bound")
        .expect("the failing listen task must not panic");
    assert!(
        failing_result.is_err(),
        "the accept of the record without rights must fail"
    );
    assert_eq!(
        node.listener_fd(),
        None,
        "the failed accept must drop the retired listener from the node"
    );

    // Every lower free number is held, so the new listener takes the
    // number of the old one.
    let held = hold_numbers_below(number);
    let live_node = Arc::clone(&node);
    let live = runtime.spawn(async move { live_node.listen(PORT).await });
    assert!(
        wait_until(LISTEN_WAIT, || node.listener_fd().is_some()),
        "the next listen must build a new listener"
    );
    drop(held);
    assert_eq!(
        node.listener_fd(),
        Some(number),
        "the new listener must take the number of the old listener"
    );

    // The stale accept goes on. It fails on the retired socket, and its
    // cleanup names the old listener.
    release_held_accept();
    let stale_result = runtime
        .block_on(async { tokio::time::timeout(ACCEPT_WAIT, stale).await })
        .expect("the stale listen must return inside the bound")
        .expect("the stale listen task must not panic");
    assert!(
        stale_result.is_err(),
        "the stale accept must fail on the retired listener"
    );
    assert_eq!(
        node.listener_fd(),
        Some(number),
        "the stale failed accept must leave the new listener in the node"
    );
    assert_eq!(
        tracked_listeners(),
        baseline + 1,
        "the stale failed accept must leave the record of the new listener"
    );

    // The new listener still serves one connection.
    let (conn_end, far_end) = socket_pair();
    assert!(
        send_test_conn(number, conn_end),
        "the connection must reach the new listener"
    );
    let accepted = runtime
        .block_on(async { tokio::time::timeout(ACCEPT_WAIT, live).await })
        .expect("the live listen must return inside the bound")
        .expect("the live listen task must not panic")
        .expect("the new listener must give one connection");
    write_mark(far_end);
    let got = runtime.block_on(async {
        let mut conn = accepted.conn;
        let mut buf = vec![0u8; MARK.len()];
        tokio::time::timeout(READ_WAIT, conn.read_exact(&mut buf))
            .await
            .expect("the mark must arrive inside the bound")
            .expect("the connection must read the mark");
        buf
    });
    assert_eq!(
        got, MARK,
        "the connection of the new listener must carry the bytes of the far end"
    );

    runtime.block_on(async { node.close().await });
    let records = tracked_listeners();
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    close_fd(far_end);
    assert_eq!(
        records, baseline,
        "the close of the node must retire the new listener"
    );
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

// SAFETY: the export of the overlay file `go/looptier_testhooks.go`
// reads `n` bytes at `text`. It writes to a duplicate of `fd`.
unsafe extern "C" {
    fn TsnetTestLogLine(
        fd: std::os::raw::c_int,
        text: *const std::os::raw::c_char,
        n: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
}

/// A log line of a node holds no NUL byte.
///
/// The logger of the Tailscale library marks a structured line with a
/// NUL byte. The log route of a node writes that byte as the text
/// `\x00`. It keeps the rest of the line. A second line takes its
/// own line end.
///
/// Falsification: let the route write the line unchanged. The read of
/// the pipe then holds a NUL byte.
#[test]
fn a_log_line_of_a_node_holds_no_nul_byte() {
    let (read, write) = pipe_pair();
    for line in [&b"[v\0JSON]1{\"Hostinfo\":{}}"[..], b"plain\r\n"] {
        // SAFETY: the pointer names `line.len()` readable bytes, and the
        // descriptor is the open write end of the pipe.
        let rc = unsafe { TsnetTestLogLine(write, line.as_ptr().cast(), line.len() as i32) };
        assert_eq!(rc, 0, "the line must pass the route");
    }
    close_fd(write);
    let mut text = Vec::new();
    // SAFETY: the read end is open, and this test owns it.
    let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(read) };
    std::io::Read::read_to_end(&mut file, &mut text).expect("the pipe must read");
    assert!(
        !text.contains(&0),
        "the route must write no NUL byte: {text:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&text),
        "[v\\x00JSON]1{\"Hostinfo\":{}}\nplain\n",
        "the route must keep the rest of each line"
    );
}

// SAFETY: `tailscale_new`, `TsnetCloseAlways`, and
// `TsnetTestRouteDroppedLines` are exports of the archive that take no
// pointer. `TsnetSetLogFDTracked` takes a node and
// a descriptor that it owns after a success. `TsnetTestNodeLogLine`
// reads `n` bytes at `text`. `TsnetTestLogDrops` takes two numbers, and
// the descriptor stays with the caller.
unsafe extern "C" {
    fn tailscale_new() -> std::os::raw::c_int;
    fn TsnetSetLogFDTracked(
        sd: std::os::raw::c_int,
        fd: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn TsnetTestNodeLogLine(
        sd: std::os::raw::c_int,
        text: *const std::os::raw::c_char,
        n: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn TsnetCloseAlways(sd: std::os::raw::c_int) -> std::os::raw::c_int;
    fn TsnetTestRouteDroppedLines() -> std::os::raw::c_int;
    fn TsnetTestLogDrops(fd: std::os::raw::c_int, n: std::os::raw::c_int) -> std::os::raw::c_int;
}

/// A line through the installed log route of a node holds no NUL
/// byte.
///
/// The test makes a node and installs its log route on a pipe. It
/// writes one line with a NUL byte through the logger that the node
/// holds. The close of the node closes the route, and the read end
/// sees the end of file. The read must hold the escaped line and no
/// NUL byte.
///
/// Falsification: let the install give the node a writer without the
/// escape. The read then holds a NUL byte.
#[test]
fn a_line_through_the_route_of_a_node_holds_no_nul_byte() {
    // SAFETY: the call takes no argument and makes one node.
    let sd = unsafe { tailscale_new() };
    let (read, write) = pipe_pair();
    // SAFETY: the node exists, and the write end moves to the node.
    assert_eq!(unsafe { TsnetSetLogFDTracked(sd, write) }, 0);
    let line = b"[v\0JSON]1{\"Hostinfo\":{}}";
    // SAFETY: the pointer names `line.len()` readable bytes.
    let rc = unsafe { TsnetTestNodeLogLine(sd, line.as_ptr().cast(), line.len() as i32) };
    assert_eq!(rc, 0, "the line must pass the route of the node");
    // SAFETY: the call takes one number.
    assert_eq!(unsafe { TsnetCloseAlways(sd) }, 0, "the node must close");
    let reading = std::thread::spawn(move || {
        let mut text = Vec::new();
        // SAFETY: the read end is open, and this thread owns it.
        let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(read) };
        std::io::Read::read_to_end(&mut file, &mut text).map(|_| text)
    });
    assert!(
        wait_until(CLEANUP_WAIT, || reading.is_finished()),
        "the close of the node must close its log route"
    );
    let text = reading
        .join()
        .expect("the reader must not panic")
        .expect("the pipe must read");
    assert!(
        !text.contains(&0),
        "the route of a node must write no NUL byte: {text:?}"
    );
    let text = String::from_utf8_lossy(&text);
    assert!(
        text.lines().any(|l| l == "[v\\x00JSON]1{\"Hostinfo\":{}}"),
        "the route must write the escaped line: {text}"
    );
}

/// The longest time of all lines that fill the log route of a node.
///
/// One line of a full route waits 100 ms at most. The limit is far
/// above that bound, so a busy host passes too.
const FILL_LIMIT: Duration = Duration::from_secs(30);

/// The longest time of one node close with a full log pipe.
///
/// The close of a route waits 1 s at most for its writer.
const FULL_CLOSE_LIMIT: Duration = Duration::from_secs(15);

/// The count of lines that fill a log route in each case.
///
/// The lines have 1000 bytes each. A pipe holds 64 KiB, and the queue
/// of a route holds 64 lines.
const FILL_LINES: usize = 1_000;

/// Give the count of the lines that a full log route dropped.
fn route_dropped_lines() -> c_int {
    // SAFETY: the call takes no argument and reads one count.
    unsafe { TsnetTestRouteDroppedLines() }
}

/// Write one line through the installed logger of a node.
fn node_log_line(sd: c_int, line: &str) {
    // SAFETY: the pointer names `line.len()` readable bytes.
    let rc = unsafe { TsnetTestNodeLogLine(sd, line.as_ptr().cast(), line.len() as c_int) };
    assert_eq!(rc, 0, "the node must have a logger");
}

/// Write lines through the logger of a node until its route drops one.
///
/// The lines run on a thread. A line that blocks its writer then fails
/// the test at [`FILL_LIMIT`]. The function gives the count of the
/// written lines.
fn fill_node_route(sd: c_int, line: &str) -> usize {
    let drops = route_dropped_lines();
    let line = line.to_owned();
    let writer = std::thread::spawn(move || {
        let mut written = 0;
        while written < FILL_LINES && route_dropped_lines() == drops {
            node_log_line(sd, &line);
            written += 1;
        }
        written
    });
    assert!(
        wait_until(FILL_LIMIT, || writer.is_finished()),
        "a log line of a node must not wait for the reader"
    );
    let written = writer.join().expect("the writer must not panic");
    assert!(
        route_dropped_lines() > drops,
        "a route with a full pipe must count a dropped line"
    );
    written
}

/// A log reader that reads nothing blocks no log line of a node.
///
/// The reader holds the pipe and reads nothing. The test writes lines
/// through the logger of the node until the pipe and the queue are
/// full. Each line returns, and the drop count of the route goes up. After
/// the reader starts to read, a new line arrives whole. That line holds
/// the text of a node key. The node route keeps such a line, because the
/// host program removes the secrets of a node. The close of the node
/// gives the reader its end of file. A second node with a full pipe
/// closes inside a bound.
///
/// Falsification: let the logger of the node write to the file itself.
/// The line that finds a full pipe then waits, and the assertion on the
/// writer goes RED.
#[test]
fn a_full_log_pipe_blocks_no_log_line_of_a_node() {
    use std::io::BufRead;

    let start = || {
        // SAFETY: the call takes no argument and makes one node.
        let sd = unsafe { tailscale_new() };
        let (read, write) = pipe_pair();
        // SAFETY: the node exists, and the write end moves to the node.
        assert_eq!(unsafe { TsnetSetLogFDTracked(sd, write) }, 0);
        (sd, read)
    };
    let filler = "x".repeat(1_000);
    let (sd, read) = start();
    fill_node_route(sd, &filler);

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        // SAFETY: the read end is open, and this thread owns it.
        let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(read) };
        for line in std::io::BufReader::new(file).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let marker = format!("nodekey:{} {}", "a1".repeat(32), "m".repeat(900));
    let deadline = Instant::now() + FILL_LIMIT;
    let mut seen = Vec::new();
    while !seen.contains(&marker) && Instant::now() < deadline {
        node_log_line(sd, &marker);
        while Instant::now() < deadline
            && let Ok(line) = rx.recv_timeout(Duration::from_millis(100))
        {
            seen.push(line);
        }
    }
    assert!(
        seen.contains(&marker),
        "a new line must arrive after the reader reads"
    );
    assert!(
        seen.iter()
            .all(|line| *line == filler || *line == marker || dropped_in(line).is_some()),
        "each line must arrive whole"
    );
    // SAFETY: the call takes one number.
    assert_eq!(unsafe { TsnetCloseAlways(sd) }, 0, "the node must close");
    assert!(
        wait_until(CLEANUP_WAIT, || reader.is_finished()),
        "the close of the node must give the end of file"
    );
    reader.join().expect("the reader must not panic");

    let (sd, read) = start();
    fill_node_route(sd, &filler);
    let closing = std::thread::spawn(move || {
        // SAFETY: the call takes one number.
        unsafe { TsnetCloseAlways(sd) }
    });
    assert!(
        wait_until(FULL_CLOSE_LIMIT, || closing.is_finished()),
        "a full pipe must not hold the close of a node"
    );
    assert_eq!(closing.join().expect("the close must not panic"), 0);
    close_fd(read);
}

/// The count of dropped lines in the summary line of a log route.
///
/// Another line gives nothing.
fn dropped_in(line: &str) -> Option<usize> {
    line.strip_prefix("log route: dropped lines: ")?
        .parse()
        .ok()
}

/// A log route that dropped lines names their count in the log.
///
/// The reader holds the pipe and reads nothing, so the route drops
/// lines. After the reader starts to read, one line of the route names
/// a count. The node is still open at that time, and it writes no new
/// line. After the close, each written line arrived, or a summary line
/// counts it.
///
/// Falsification: let the writer of the route put no summary line after
/// a write. The wait for that line then ends at its limit.
#[test]
fn a_log_route_of_a_node_names_the_count_of_its_dropped_lines() {
    use std::io::BufRead;

    /// The lines that the full route drops after its first drop.
    const LATER: usize = 10;

    // SAFETY: the call takes no argument and makes one node.
    let sd = unsafe { tailscale_new() };
    let (read, write) = pipe_pair();
    // SAFETY: the node exists, and the write end moves to the node.
    assert_eq!(unsafe { TsnetSetLogFDTracked(sd, write) }, 0);
    let filler = "x".repeat(1_000);
    let written = fill_node_route(sd, &filler) + LATER;
    for _ in 0..LATER {
        node_log_line(sd, &filler);
    }

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        // SAFETY: the read end is open, and this thread owns it.
        let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(read) };
        for line in std::io::BufReader::new(file).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + FILL_LIMIT;
    let mut seen = Vec::new();
    while !seen.iter().any(|line: &String| dropped_in(line).is_some()) {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = rx
            .recv_timeout(left)
            .expect("a route that takes lines again must name its dropped lines");
        seen.push(line);
    }
    // SAFETY: the call takes one number.
    assert_eq!(unsafe { TsnetCloseAlways(sd) }, 0, "the node must close");
    assert!(
        wait_until(CLEANUP_WAIT, || reader.is_finished()),
        "the close of the node must give the end of file"
    );
    reader.join().expect("the reader must not panic");
    seen.extend(rx.try_iter());

    let arrived = seen.iter().filter(|line| **line == filler).count();
    let dropped: usize = seen.iter().filter_map(|line| dropped_in(line)).sum();
    assert!(dropped >= LATER, "the route dropped {dropped} lines");
    assert_eq!(
        arrived + dropped,
        written,
        "each line must arrive or stand in a count"
    );
}

/// The close of a log route names the lines that no summary counts yet.
///
/// The route dropped seven lines, and no write came after them. The
/// close puts the summary line into the pipe before the end of file.
///
/// Falsification: let the writer end at the close without the summary
/// line. The read then gives no byte.
#[test]
fn the_close_of_a_log_route_names_the_last_dropped_lines() {
    let (read, write) = pipe_pair();
    // SAFETY: the descriptor is open, and the call works on a copy.
    assert_eq!(unsafe { TsnetTestLogDrops(write, 7) }, 0);
    close_fd(write);
    let mut text = String::new();
    // SAFETY: the read end is open, and this test owns it.
    let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(read) };
    std::io::Read::read_to_string(&mut file, &mut text).expect("the pipe must read");
    assert_eq!(text, "log route: dropped lines: 7\n");
}

// SAFETY: the export of the overlay file `go/looptier_testhooks.go`
// takes no argument, and it reads a peer set of its own.
unsafe extern "C" {
    fn TsnetTestPeerRekey() -> std::os::raw::c_int;
}

/// A peer with a new node key keeps one entry in the set of a peer
/// watch.
///
/// The set takes a node, and then the same node ID with a new node
/// key. That is the input of a peer that logged in again. The set
/// must hold the new key, and no entry of the old key.
///
/// Falsification: let the set keep the entry of the old key. The set
/// then holds two keys.
#[test]
fn a_peer_with_a_new_node_key_keeps_one_entry() {
    // SAFETY: the call takes no argument.
    let count = unsafe { TsnetTestPeerRekey() };
    assert_eq!(count, 1, "the set must hold the new key alone");
}

/// Give whether the descriptor `fd` carries the close-on-exec flag.
fn close_on_exec(fd: c_int) -> bool {
    // SAFETY: the call reads the flags of one descriptor of the test.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "the flags of the descriptor {fd} must read");
    flags & libc::FD_CLOEXEC != 0
}

/// Give the descriptors that a child process of the test holds.
///
/// The child lists its own descriptor folder. Linux and macOS both show
/// the descriptors of the reading process there.
fn child_fds() -> Vec<c_int> {
    let out = std::process::Command::new("ls")
        .arg("/dev/fd/")
        .output()
        .expect("the child process must run");
    assert!(out.status.success(), "the child must list its descriptors");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect()
}

/// The descriptor of an accepted connection and of a dialed connection
/// carries the close-on-exec flag. A child process holds neither.
///
/// The overlay makes the socket set of each connection, and the accept
/// receives its own copy of the descriptor. Without the flag, each
/// child process of the host program keeps the connection open.
#[test]
fn connection_descriptors_stay_out_of_a_child_process() {
    let ld = open_test_listener().expect("the listener record must open");
    let accepted = open_test_conn(ld).expect("the accepted connection must open");
    let conn = accept_test_conn(ld).expect("the accept must deliver one descriptor");
    let dialed = open_test_dial_conn().expect("the dialed connection must open");
    let ends = [(conn, "accepted"), (dialed.host_fd, "dialed")];
    for (fd, what) in ends {
        assert!(
            close_on_exec(fd),
            "the {what} connection must carry the close-on-exec flag"
        );
    }
    let held = child_fds();
    for (fd, what) in ends {
        assert!(
            !held.contains(&fd),
            "a child process must not hold the {what} connection {fd}: {held:?}"
        );
    }
    for fd in [conn, accepted.peer_fd, dialed.host_fd, dialed.peer_fd] {
        close_fd(fd);
    }
    assert_eq!(
        close_test_listener(ld),
        0,
        "the retirement must find the record"
    );
    close_fd(ld);
}

/// The time of the child test beside the creation of connections.
#[cfg(target_os = "linux")]
const CHILD_RACE: Duration = Duration::from_secs(5);

/// The count of the threads that start child processes in the child
/// test beside the creation of connections.
#[cfg(target_os = "linux")]
const CHILD_STARTERS: usize = 2;

/// Give the count of the sockets that one child process holds.
///
/// The child lists the links of its own descriptors. The link of a
/// socket reads `socket:[N]`. The standard streams of the child are a
/// pipe and the null device. So a socket of the child came from the
/// test process.
#[cfg(target_os = "linux")]
fn child_sockets() -> usize {
    let out = std::process::Command::new("ls")
        .args(["-l", "/proc/self/fd/"])
        .output()
        .expect("the child process must run");
    assert!(out.status.success(), "the child must list its descriptors");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("socket:["))
        .count()
}

/// A child process that starts while the overlay makes or receives a
/// connection descriptor holds no such descriptor.
///
/// The host program can start a child from any thread. Rust takes no
/// lock of the Go runtime for it. The call that makes or receives a
/// descriptor must therefore set the close-on-exec flag itself. Two
/// threads start child processes in a loop. Beside them, the main
/// thread opens a listener record, an accepted connection, and a
/// dialed connection in a loop. It closes them again in each round. Each child counts its sockets.
///
/// Falsification: make the two connected sockets first and set the flag
/// after that. A child that starts between the two steps then holds a socket,
/// and the test goes red.
#[cfg(target_os = "linux")]
#[test]
fn connection_descriptors_stay_out_of_children_started_beside_their_creation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let base = child_sockets();
    let stop = Arc::new(AtomicBool::new(false));
    let starters: Vec<_> = (0..CHILD_STARTERS)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let (mut most, mut children) = (0, 0);
                while !stop.load(Ordering::Relaxed) {
                    most = most.max(child_sockets());
                    children += 1;
                }
                (most, children)
            })
        })
        .collect();
    let deadline = Instant::now() + CHILD_RACE;
    let mut rounds = 0;
    while Instant::now() < deadline {
        let ld = open_test_listener().expect("the listener record must open");
        let accepted = open_test_conn(ld).expect("the accepted connection must open");
        let conn = accept_test_conn(ld).expect("the accept must deliver one descriptor");
        let dialed = open_test_dial_conn().expect("the dialed connection must open");
        for fd in [conn, accepted.peer_fd, dialed.host_fd, dialed.peer_fd] {
            close_fd(fd);
        }
        assert_eq!(close_test_listener(ld), 0, "the retirement");
        close_fd(ld);
        rounds += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let mut most = 0;
    let mut children = 0;
    for starter in starters {
        let (held, started) = starter.join().expect("the starter must not panic");
        most = most.max(held);
        children += started;
    }
    println!("{rounds} rounds, {children} children; sockets of a child: base {base}, most {most}");
    assert!(rounds > 0 && children > 0, "the race must run");
    assert!(
        most <= base,
        "a child started beside the creation of a connection held {most} sockets, base {base}"
    );
}
