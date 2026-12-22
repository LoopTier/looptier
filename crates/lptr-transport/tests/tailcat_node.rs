#![allow(missing_docs)]
#![cfg(all(feature = "net-tailcat", unix))]
//! The tunnel of the Tailcat library beside an embedded Tailscale node.
//!
//! The Tailcat library joins the Go archive of the Tailscale stack. One
//! process then runs a Tailscale node, a tunnel server, and a tunnel
//! client. The joint test of this file proves that each of them carries
//! bytes while the others run. The other tests call each export of the
//! tunnel: one call, a second call, a call after the close, and a call
//! with a wrong handle.
//!
//! The tunnel uses the test relay server of the overlay. It runs on the
//! loopback address inside the test process, so no test reaches a public
//! relay server. A start without a region names a local server that
//! closes each connection as the address of the relay map. The
//! Tailscale nodes use the headscale fixture.

use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader as StdBufReader, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int};
use std::time::{Duration, Instant};

use lptr_transport::DEFAULT_PORT;
use lptr_transport::stack::{NetworkStack, OverlayAccept, PathKind, StackState};
use lptr_transport::tailcat::{
    DIAL_BOUND, MAP_URL_VAR, PATH_INTERVAL, TailcatConfig, TailcatNode, TailcatPeer, TailcatRelay,
};
use lptr_transport::tailscale::{TailscaleNode, server_closes};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

// The opt-in fixture log of the CLI tests serves the control server.
#[path = "../../lptr/tests/common/fixture_log.rs"]
mod fixture_log;

// The control server of the Tailscale nodes.
#[path = "support/control.rs"]
mod control;

use control::ControlFixture;

// SAFETY: these functions are the exports of the overlay files
// `go/looptier_tailcat.go`, `go/looptier_tailcat_testhooks.go`, and
// `go/looptier_testhooks.go`. Each one takes C strings that end with a
// NUL byte, or null pointers where its comment allows them. Each one
// takes buffers with their length, and it writes at most that length
// into a buffer.
unsafe extern "C" {
    fn TailcatTestRelayStart(
        listen: *const c_char,
        region_out: *mut c_char,
        region_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatNewKeys(
        key_out: *mut c_char,
        key_len: c_int,
        psk_out: *mut c_char,
        psk_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatKeyPublic(
        private_key: *const c_char,
        pub_out: *mut c_char,
        pub_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerStart(
        node_key: *const c_char,
        psk: *const c_char,
        region: *const c_char,
        region_id: c_int,
        map_url: *const c_char,
        log_fd: c_int,
        region_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerToken(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAddr(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAllow(
        server: c_int,
        keys: *const c_char,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerDrop(
        server: c_int,
        key: *const c_char,
        dropped_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerListen(
        server: c_int,
        port: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAccept(
        server: c_int,
        conn_out: *mut c_int,
        key_out: *mut c_char,
        key_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerStatus(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerClose(server: c_int) -> c_int;
    fn TailcatClientNew(
        token: *const c_char,
        node_key: *const c_char,
        log_server: c_int,
        client_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientDial(
        client: c_int,
        port: c_int,
        timeout_ms: c_int,
        conn_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientPath(
        client: c_int,
        timeout_ms: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientClose(client: c_int) -> c_int;
    fn TailcatServerOpenConns(server: c_int, key: *const c_char) -> c_int;
    fn TailcatClientOpenConns(client: c_int) -> c_int;
    fn TsnetConnCleanupHoldArm(id: std::ffi::c_ulonglong) -> c_int;
    fn TsnetConnCleanupHoldWait(bound_ms: c_int) -> c_int;
    fn TsnetConnCleanupHoldRelease() -> c_int;
    fn TailcatTokenInfo(
        token: *const c_char,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TsnetTestDroppedLogLines() -> c_int;
    fn TsnetTestScrubLine(text: *const c_char) -> c_int;
    fn TailcatTestCallHoldArm(handle: c_int) -> c_int;
    fn TailcatTestCallHoldWait(bound_ms: c_int) -> c_int;
    fn TailcatTestCallHoldRelease() -> c_int;
    fn TailcatTestRunningCalls(handle: c_int) -> c_int;
    fn TailcatTestPanicNextHandOff(point: c_int) -> c_int;
    fn TailcatTestTableSize() -> c_int;
    fn TsnetTestRouteDroppedLines() -> c_int;
    fn TailcatTestRouteLine(server: c_int, text: *const c_char) -> c_int;
    fn TailcatTestDialHoldArm() -> c_int;
    fn TailcatTestDialHoldWait(bound_ms: c_int) -> c_int;
    fn TailcatTestDialHoldRelease() -> c_int;
    fn TsnetTrackedConnCount() -> c_int;
    fn TailcatTestWaitingCloses() -> c_int;
    fn TailcatTestGoroutines() -> c_int;
    fn TailcatTestAcceptHoldArm() -> c_int;
    fn TailcatTestAcceptHoldWait(bound_ms: c_int) -> c_int;
    fn TailcatTestAcceptHoldRelease() -> c_int;
    fn TailcatTestRelaySetDown(port: c_int, down: c_int) -> c_int;
    fn TailcatTestFailNextDrops(count: c_int);
    fn TailcatTestKeptConns(server: c_int, key: *const c_char) -> c_int;
    fn TailcatTestRelayAcceptHoldArm() -> c_int;
    fn TailcatTestRelayAcceptHoldWait(bound_ms: c_int) -> c_int;
    fn TailcatTestRelayAcceptHoldRelease() -> c_int;
    fn TailcatTestCallOrder(out: *mut c_char, out_len: c_int) -> c_int;
    fn TailcatTestClientPing(
        client: c_int,
        timeout_ms: c_int,
        latency_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatTestClientForward(
        client: c_int,
        tcp_port: c_int,
        udp_port: c_int,
        timeout_ms: c_int,
        connected_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
}

/// The service port. The Tailscale node and the tunnel server each
/// listen on it, each in its own network stack.
const PORT: u16 = DEFAULT_PORT;

/// A second port. A server that listens on it refuses a dial to
/// [`PORT`].
const OTHER_PORT: u16 = DEFAULT_PORT + 17;

/// The size of each text buffer of a call.
const TEXT_BUFFER: usize = 4096;

/// The code of a wrong handle.
const EBADF: c_int = libc::EBADF;

/// The code of a buffer that is too short.
const ERANGE: c_int = libc::ERANGE;

/// The code of a second listener of one server.
const EBUSY: c_int = libc::EBUSY;

/// The code of a server start whose fetch of the relay map failed.
const MAP_FAILED: c_int = -2;

/// The region number of the test relay server.
const TEST_REGION_ID: i64 = 900;

/// The wait for one node to see the other node of the tailnet.
const PEER_WAIT: Duration = Duration::from_secs(60);

/// The wait for one live connection of the tailnet.
///
/// The first dial between two nodes of the fixture takes about 10 s.
const CONNECT_WAIT: Duration = Duration::from_secs(60);

/// The bound of the dial of one tunnel client, in milliseconds.
const TUNNEL_DIAL_BOUND_MS: c_int = 15_000;

/// The bound of a dial that the server must refuse, in milliseconds.
///
/// A server ignores a client outside its allow list, so the dial ends
/// at its bound.
const REFUSED_DIAL_BOUND_MS: c_int = 3_000;

/// The bound of one path ping of a client, in milliseconds.
const PATH_BOUND_MS: c_int = 10_000;

/// The wait for the accept of the tunnel server.
const ACCEPT_WAIT: Duration = Duration::from_secs(20);

/// The longest time of a call that a close refuses. Such a call
/// answers at once.
const QUICK_ANSWER: Duration = Duration::from_secs(5);

/// The wait for a held call to enter its hold, in milliseconds.
const HOLD_WAIT_MS: c_int = 10_000;

/// The count of echo lines on each stream.
const LINES: usize = 15;

/// The time between two echo lines of one stream.
const LINE_GAP: Duration = Duration::from_secs(1);

/// The wait for the echo of one line.
const LINE_WAIT: Duration = Duration::from_secs(5);

/// A bound of a dial that cannot succeed, in milliseconds.
const SHORT_DIAL_BOUND_MS: c_int = 1_000;

/// The longest time that a dial with [`SHORT_DIAL_BOUND_MS`] may take.
///
/// The library gives up a dial by itself after 10 s. The slack stays
/// well under that time, so a dial without its bound fails the check.
const SHORT_DIAL_LIMIT: Duration = Duration::from_secs(5);

/// The wait for the close of one node, and for the close of the server
/// of both nodes.
const CLOSE_WAIT: Duration = Duration::from_secs(30);

/// The handles that name no server and no client.
const WRONG_HANDLES: [c_int; 3] = [0, -7, 1_000_000];

/// The variable that marks the child run of the debug line test.
const CHILD_VAR: &str = "LPTR_TEST_TUNNEL_CHILD";

/// The variables that carry the keys of the debug line test to the
/// child run.
const CHILD_KEY_VAR: &str = "LPTR_TEST_TUNNEL_KEY";
const CHILD_PSK_VAR: &str = "LPTR_TEST_TUNNEL_PSK";
const CHILD_CLIENT_VAR: &str = "LPTR_TEST_TUNNEL_CLIENT";

/// The debug variable of the library that prints the address lines.
const DEBUG_ADDR_VAR: &str = "TS_DEBUG_ADDR";

/// The text of a NUL-terminated buffer.
fn text_of(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A C string of a test text.
fn c_text(text: &str) -> CString {
    CString::new(text).expect("the text holds no NUL byte")
}

/// The pointer of an optional C string, or a null pointer.
fn ptr_of(text: Option<&CString>) -> *const c_char {
    text.map_or(std::ptr::null(), |t| t.as_ptr())
}

/// Run one call that writes a text into an out buffer of `len` bytes.
///
/// The call gets the out buffer and the error buffer, each with its
/// length. It gives the text for a code of zero, or the code and the
/// error text.
fn text_call(
    len: usize,
    call: impl FnOnce(*mut c_char, c_int, *mut c_char, c_int) -> c_int,
) -> Result<String, (c_int, String)> {
    let mut out = vec![0u8; len];
    let mut err = vec![0u8; TEXT_BUFFER];
    let rc = call(
        out.as_mut_ptr().cast(),
        len as c_int,
        err.as_mut_ptr().cast(),
        TEXT_BUFFER as c_int,
    );
    if rc == 0 {
        Ok(text_of(&out))
    } else {
        Err((rc, text_of(&err)))
    }
}

/// Run one call that writes only into the error buffer.
fn plain_call(call: impl FnOnce(*mut c_char, c_int) -> c_int) -> Result<(), (c_int, String)> {
    let mut err = vec![0u8; TEXT_BUFFER];
    let rc = call(err.as_mut_ptr().cast(), TEXT_BUFFER as c_int);
    if rc == 0 {
        Ok(())
    } else {
        Err((rc, text_of(&err)))
    }
}

/// Start the test relay server, and give the JSON text of its region.
fn start_test_relay() -> String {
    // SAFETY: the address ends with a NUL byte. Both buffers are
    // writable and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatTestRelayStart(c"127.0.0.1".as_ptr(), out, len, err, err_len)
    })
    .unwrap_or_else(|(rc, e)| panic!("the test relay must start: code {rc}: {e}"))
}

/// Make one node key and one pre-shared key, as texts.
fn new_keys() -> (String, String) {
    let mut key = vec![0u8; TEXT_BUFFER];
    let mut psk = vec![0u8; TEXT_BUFFER];
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the three buffers are writable and carry their true length.
    let rc = unsafe {
        TailcatNewKeys(
            key.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
            psk.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, 0, "the keys must come: {}", text_of(&err));
    (text_of(&key), text_of(&psk))
}

/// Give the public key of a private key text.
fn key_public(private_key: &str) -> Result<String, (c_int, String)> {
    let private_key = c_text(private_key);
    // SAFETY: the key ends with a NUL byte. Both buffers are writable
    // and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatKeyPublic(private_key.as_ptr(), out, len, err, err_len)
    })
}

/// The inputs of one server start. `None` passes a null pointer.
#[derive(Default)]
struct StartArgs<'a> {
    key: Option<&'a str>,
    psk: Option<&'a str>,
    region: Option<&'a str>,
    region_id: c_int,
    map_url: Option<&'a str>,
    log_fd: Option<c_int>,
}

/// Start a tunnel server. Give its handle and the number of its
/// region, or the code and the error text.
fn try_server_start(args: &StartArgs<'_>) -> Result<(c_int, c_int), (c_int, String)> {
    let key = args.key.map(c_text);
    let psk = args.psk.map(c_text);
    let region = args.region.map(c_text);
    let map_url = args.map_url.map(c_text);
    let mut region_id: c_int = 0;
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: each text is null or ends with a NUL byte. The out value
    // and the buffer are writable, and the buffer carries its true
    // length. The log descriptor moves to the overlay.
    let handle = unsafe {
        TailcatServerStart(
            ptr_of(key.as_ref()),
            ptr_of(psk.as_ref()),
            ptr_of(region.as_ref()),
            args.region_id,
            ptr_of(map_url.as_ref()),
            args.log_fd.unwrap_or(-1),
            &mut region_id,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    if handle > 0 {
        Ok((handle, region_id))
    } else {
        Err((handle, text_of(&err)))
    }
}

/// Start a tunnel server on the region `region`, with new keys and no
/// log.
fn server_start(region: &str) -> c_int {
    try_server_start(&StartArgs {
        region: Some(region),
        ..StartArgs::default()
    })
    .map(|(handle, _)| handle)
    .unwrap_or_else(|(rc, e)| panic!("the tunnel server must start: code {rc}: {e}"))
}

/// Give the token of a server.
fn server_token(server: c_int) -> Result<String, (c_int, String)> {
    server_token_in(server, TEXT_BUFFER)
}

/// Give the token of a server through a buffer of `len` bytes.
fn server_token_in(server: c_int, len: usize) -> Result<String, (c_int, String)> {
    // SAFETY: both buffers are writable and carry their true length.
    text_call(len, |out, len, err, err_len| unsafe {
        TailcatServerToken(server, out, len, err, err_len)
    })
}

/// Give the tunnel address of a server.
fn server_addr(server: c_int) -> Result<String, (c_int, String)> {
    // SAFETY: both buffers are writable and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatServerAddr(server, out, len, err, err_len)
    })
}

/// Replace the allow list of a server with the JSON text `keys`.
fn server_allow(server: c_int, keys: &str) -> Result<(), (c_int, String)> {
    let keys = c_text(keys);
    // SAFETY: the list ends with a NUL byte. The buffer is writable and
    // carries its true length.
    plain_call(|err, err_len| unsafe { TailcatServerAllow(server, keys.as_ptr(), err, err_len) })
}

/// Replace the allow list of a server with the public keys `keys`.
fn allow_keys(server: c_int, keys: &[&str]) {
    let list = serde_json::to_string(keys).expect("a list of texts is JSON");
    server_allow(server, &list)
        .unwrap_or_else(|(rc, e)| panic!("the allow list must take: code {rc}: {e}"));
}

/// Drop one client of a server. Give whether it was connected.
fn server_drop(server: c_int, public_key: &str) -> Result<bool, (c_int, String)> {
    let public_key = c_text(public_key);
    let mut dropped: c_int = -1;
    // SAFETY: the key ends with a NUL byte. The out value and the
    // buffer are writable, and the buffer carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatServerDrop(server, public_key.as_ptr(), &mut dropped, err, err_len)
    })?;
    Ok(dropped == 1)
}

/// Open the listener of a server.
fn server_listen(server: c_int, port: c_int) -> Result<(), (c_int, String)> {
    // SAFETY: the buffer is writable and carries its true length.
    plain_call(|err, err_len| unsafe { TailcatServerListen(server, port, err, err_len) })
}

/// Accept one connection of the tunnel server. The call blocks.
///
/// It gives the descriptor and the public key of the client.
fn accept_tunnel(server: c_int) -> Result<(c_int, String), String> {
    let mut conn: c_int = -1;
    // SAFETY: the out value and both buffers are writable, and the
    // buffers carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatServerAccept(server, &mut conn, out, len, err, err_len)
    })
    .map(|key| (conn, key))
    .map_err(|(rc, e)| format!("code {rc}: {e}"))
}

/// Give the status rows of a server.
fn server_status(server: c_int) -> Result<serde_json::Value, (c_int, String)> {
    // SAFETY: both buffers are writable and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatServerStatus(server, out, len, err, err_len)
    })
    .map(|text| serde_json::from_str(&text).expect("the status is JSON"))
}

/// The count of the open connections that a server accepted from the
/// client key `public_key`.
fn server_open_conns(server: c_int, public_key: &str) -> c_int {
    let key = c_text(public_key);
    // SAFETY: the inputs are the handle `server` and the key `key`. The
    // key ends with a NUL byte and lives until the call returns. The
    // call checks the handle.
    unsafe { TailcatServerOpenConns(server, key.as_ptr()) }
}

/// The count of the open connections of the dials of a client.
fn client_open_conns(client: c_int) -> c_int {
    // SAFETY: the only input is the handle `client`, a number. The call
    // checks it.
    unsafe { TailcatClientOpenConns(client) }
}

/// Close a server, and give the code.
fn server_close(server: c_int) -> c_int {
    // SAFETY: the call takes one number.
    unsafe { TailcatServerClose(server) }
}

/// Start a tunnel server on `port`, and give its handle and its token.
fn start_tunnel_server(region: &str, port: u16) -> (c_int, String) {
    let server = server_start(region);
    server_listen(server, c_int::from(port))
        .unwrap_or_else(|(rc, e)| panic!("the listener must open: code {rc}: {e}"));
    let token = server_token(server)
        .unwrap_or_else(|(rc, e)| panic!("the token must come: code {rc}: {e}"));
    (server, token)
}

/// Make a new client key, and put its public key on the allow list of
/// the server. Give the private key text.
fn admit_new_client(server: c_int) -> String {
    let (key, _) = new_keys();
    let public_key = key_public(&key).expect("a new key has a public key");
    allow_keys(server, &[&public_key]);
    key
}

/// One dial of a tunnel client.
struct DialArgs<'a> {
    token: &'a str,
    key: Option<&'a str>,
    port: c_int,
    bound_ms: c_int,
    log_server: c_int,
}

/// Make a tunnel client for a token. Give its handle.
fn new_client(token: &str, key: Option<&str>, log_server: c_int) -> Result<c_int, String> {
    let token = c_text(token);
    let key = key.map(c_text);
    let mut client: c_int = 0;
    // SAFETY: the token and the key end with a NUL byte, or the key is
    // null. The out value and the buffer are writable, and the buffer
    // carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatClientNew(
            token.as_ptr(),
            ptr_of(key.as_ref()),
            log_server,
            &mut client,
            err,
            err_len,
        )
    })
    .map(|()| client)
    .map_err(|(rc, e)| format!("code {rc}: {e}"))
}

/// Dial one port through a live client. The call blocks. Give the
/// descriptor of the connection.
fn client_dial(client: c_int, port: c_int, bound_ms: c_int) -> Result<c_int, String> {
    let mut conn: c_int = -1;
    // SAFETY: the out value and the buffer are writable, and the buffer
    // carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatClientDial(client, port, bound_ms, &mut conn, err, err_len)
    })
    .map(|()| conn)
    .map_err(|(rc, e)| format!("code {rc}: {e}"))
}

/// Dial through a new tunnel client. The call blocks.
///
/// It gives the descriptor of the connection and the client handle. A
/// failed dial closes its client.
fn try_dial(args: &DialArgs<'_>) -> Result<(c_int, c_int), String> {
    let client = new_client(args.token, args.key, args.log_server)?;
    match client_dial(client, args.port, args.bound_ms) {
        Ok(conn) => Ok((conn, client)),
        Err(e) => {
            client_close(client);
            Err(e)
        }
    }
}

/// Dial `port` through a new tunnel client with the key `key`. The
/// call blocks.
fn dial_tunnel(token: &str, key: &str, port: u16) -> Result<c_int, String> {
    try_dial(&DialArgs {
        token,
        key: Some(key),
        port: c_int::from(port),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: 0,
    })
    .map(|(conn, _)| conn)
}

/// Give the path of a live client.
fn client_path(client: c_int) -> Result<serde_json::Value, (c_int, String)> {
    // SAFETY: both buffers are writable and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatClientPath(client, PATH_BOUND_MS, out, len, err, err_len)
    })
    .map(|text| serde_json::from_str(&text).expect("the path is JSON"))
}

/// Close a client, and give the code.
fn client_close(client: c_int) -> c_int {
    // SAFETY: the call takes one number.
    unsafe { TailcatClientClose(client) }
}

/// Give the facts of a token.
fn token_info(token: &str) -> Result<serde_json::Value, (c_int, String)> {
    let token = c_text(token);
    // SAFETY: the token ends with a NUL byte. Both buffers are writable
    // and carry their true length.
    text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
        TailcatTokenInfo(token.as_ptr(), out, len, err, err_len)
    })
    .map(|text| serde_json::from_str(&text).expect("the token facts are JSON"))
}

/// Give the count of log lines that the bridge dropped.
fn dropped_log_lines() -> i64 {
    // SAFETY: the call takes no argument and reads one counter.
    i64::from(unsafe { TsnetTestDroppedLogLines() })
}

/// Give whether the scrub of the log bridge drops the line `text`.
fn scrub_drops(text: &str) -> bool {
    let text = c_text(text);
    // SAFETY: the text ends with a NUL byte. The call only reads it.
    let rc = unsafe { TsnetTestScrubLine(text.as_ptr()) };
    assert!(
        rc == 0 || rc == 1,
        "the scrub hook must answer 0 or 1: {rc}"
    );
    rc == 1
}

/// Give the count of the calls of a handle that run now, or -1.
fn running_calls(handle: c_int) -> c_int {
    // SAFETY: the call takes one number and reads one counter.
    unsafe { TailcatTestRunningCalls(handle) }
}

/// Hold the next call of `handle` inside the gate of the handle.
fn arm_call_hold(handle: c_int) {
    // SAFETY: the call takes one number.
    assert_eq!(
        unsafe { TailcatTestCallHoldArm(handle) },
        0,
        "the hold must arm"
    );
}

/// Wait until the armed call is inside its hold.
fn wait_call_hold() -> bool {
    // SAFETY: the call takes one number.
    unsafe { TailcatTestCallHoldWait(HOLD_WAIT_MS) == 1 }
}

/// Let the held call go on.
fn release_call_hold() {
    // SAFETY: the call takes no argument.
    assert_eq!(
        unsafe { TailcatTestCallHoldRelease() },
        0,
        "the hold must release"
    );
}

/// The count of lines that the fill of a log route may write at most.
const FILL_LINES: usize = 4_000;

/// The longest time that the fill of a log route may take.
///
/// The first line after a full queue waits 100 ms. Each later line
/// costs nothing.
const FILL_LIMIT: Duration = Duration::from_secs(10);

/// The longest time that the close of a server with a full log pipe
/// may take. The route waits one second for its writer.
const FULL_CLOSE_LIMIT: Duration = Duration::from_secs(5);

/// Give the count of lines that a full log route dropped.
fn route_dropped_lines() -> i64 {
    // SAFETY: the call takes no argument and reads one counter.
    i64::from(unsafe { TsnetTestRouteDroppedLines() })
}

/// Write one line through the log route of a server.
fn route_line(server: c_int, line: &str) {
    let line = c_text(line);
    // SAFETY: the line ends with a NUL byte. The call only reads it.
    assert_eq!(unsafe { TailcatTestRouteLine(server, line.as_ptr()) }, 0);
}

/// Write lines through the route of a server until the route drops
/// one. Give the time of the fill.
///
/// The fill runs on a thread. A line that blocks its writer then fails
/// the test at [`FILL_LIMIT`].
fn fill_route(server: c_int, line: &str) -> Duration {
    let drops = route_dropped_lines();
    let filling = Instant::now();
    let line = line.to_owned();
    let writer = std::thread::spawn(move || {
        for _ in 0..FILL_LINES {
            if route_dropped_lines() > drops {
                break;
            }
            route_line(server, &line);
        }
    });
    assert!(
        wait_until(FILL_LIMIT, || writer.is_finished()),
        "a line of a full route must not block its writer"
    );
    assert!(
        route_dropped_lines() > drops,
        "a route with a full pipe must drop a line"
    );
    filling.elapsed()
}

/// The hand-off points of the panic hook.
const HAND_OFF_START: c_int = 1;
const HAND_OFF_DIAL: c_int = 2;
const HAND_OFF_ACCEPT: c_int = 3;

/// Fail the next call at the hand-off point `point` with a panic.
fn panic_next_hand_off(point: c_int) {
    // SAFETY: the call takes one number.
    assert_eq!(unsafe { TailcatTestPanicNextHandOff(point) }, 0);
}

/// Give the count of the servers and the clients of the overlay.
fn table_size() -> c_int {
    // SAFETY: the call takes no argument and reads one count.
    unsafe { TailcatTestTableSize() }
}

/// Give the count of the open descriptors of the process.
fn open_fds() -> usize {
    std::fs::read_dir("/dev/fd")
        .expect("the descriptor list must read")
        .count()
}

/// Give whether a read of the connection `fd` gives the end of file
/// inside `bound`. The descriptor stays open.
fn reads_eof(fd: c_int, bound: Duration) -> bool {
    if !readable_within(fd, bound) {
        return false;
    }
    let mut buf = [0u8; 64];
    // SAFETY: the descriptor is open, and the test owns it. The buffer
    // is writable and carries its true length.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    n == 0
}

/// Wait until the descriptor `fd` has bytes or the end of file, or
/// until `bound` passes. Give whether it is readable.
///
/// The wait uses `poll`. macOS refuses a read bound on a socket whose
/// other end closed: `set_read_timeout` then gives `EINVAL`.
fn readable_within(fd: c_int, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let ms = c_int::try_from(left.as_millis()).unwrap_or(c_int::MAX);
        let mut entry = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the entry is one valid and writable `pollfd`.
        let rc = unsafe { libc::poll(&mut entry, 1, ms) };
        if rc > 0 {
            return true;
        }
        if rc == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// Read exactly `buf.len()` bytes from the connection `fd` inside
/// `bound`. Give false at the end of file, at an error, and at the
/// bound. The descriptor stays open.
fn read_exact_within(fd: c_int, buf: &mut [u8], bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    let mut got = 0;
    while got < buf.len() {
        if !readable_within(fd, deadline.saturating_duration_since(Instant::now())) {
            return false;
        }
        let rest = &mut buf[got..];
        // SAFETY: the descriptor is open, and the test owns it. The
        // rest of the buffer is writable and carries its true length.
        let n = unsafe { libc::read(fd, rest.as_mut_ptr().cast(), rest.len()) };
        match usize::try_from(n) {
            Ok(0) => return false,
            Ok(n) => got += n,
            Err(_) if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
            }
            Err(_) => return false,
        }
    }
    true
}

/// The lower-case hex form of the bytes of a key text.
fn key_hex(text: &str, prefix: &str) -> String {
    hex_of(&key_bytes(text, prefix))
}

/// Open a pipe. Give the read end and the raw write end.
///
/// macOS has no `pipe2`, so the helper sets the close-on-exec flag of
/// each end with `fcntl`. The flag keeps the ends out of the child run
/// of the debug line test.
fn log_pipe() -> (OwnedFd, c_int) {
    let mut fds = [0 as c_int; 2];
    // SAFETY: the array holds two writable numbers.
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "the pipe must open");
    for fd in fds {
        // SAFETY: the pipe gave this open descriptor. The call sets one
        // flag of it.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_eq!(rc, 0, "the close-on-exec flag must set");
    }
    // SAFETY: the pipe gave this descriptor, and nothing else owns it.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    (read, fds[1])
}

/// Read every line of a log route on a thread, until the end of file.
fn collect_lines(read: OwnedFd) -> std::thread::JoinHandle<Vec<String>> {
    std::thread::spawn(move || {
        let reader = StdBufReader::new(std::fs::File::from(read));
        reader
            .split(b'\n')
            .map_while(Result::ok)
            .map(|line| String::from_utf8_lossy(&line).into_owned())
            .collect()
    })
}

/// A local address of the relay map whose server closes each
/// connection at once.
///
/// The listener keeps its port until the process ends, so no other
/// socket can take the port before the fetch.
fn closing_map_url() -> String {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
    let port = socket
        .local_addr()
        .expect("the socket has an address")
        .port();
    std::thread::spawn(move || {
        for stream in socket.incoming() {
            drop(stream);
        }
    });
    format!("http://127.0.0.1:{port}/derpmap.json")
}

/// Open a listener on the loopback address that accepts each
/// connection and gives no answer. Give its port.
///
/// The thread keeps each connection open, and the listener lives until
/// the process ends.
fn silent_listener_port() -> u16 {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
    let port = socket
        .local_addr()
        .expect("the socket has an address")
        .port();
    std::thread::spawn(move || {
        let held: Vec<_> = socket.incoming().map_while(Result::ok).collect();
        drop(held);
    });
    port
}

/// Serve one relay map on the loopback address, and give its address.
///
/// The map holds the region `region` under its number. The server
/// answers each request with the map, and it lives until the process
/// ends.
fn serve_relay_map(region: &str) -> String {
    let region: serde_json::Value = serde_json::from_str(region).expect("the region is JSON");
    serve_relay_map_of(&[region])
}

/// Serve one relay map of the regions `regions` on the loopback
/// address, and give its address.
///
/// The map holds each region under its number. The server answers each
/// request with the map, and it lives until the process ends.
fn serve_relay_map_of(regions: &[serde_json::Value]) -> String {
    let map: serde_json::Map<String, serde_json::Value> = regions
        .iter()
        .map(|region| (region["RegionID"].to_string(), region.clone()))
        .collect();
    let body = serde_json::json!({ "Regions": map }).to_string();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
    let port = socket
        .local_addr()
        .expect("the socket has an address")
        .port();
    std::thread::spawn(move || {
        for stream in socket.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = StdBufReader::new(stream.try_clone().expect("the stream must clone"));
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/derpmap.json")
}

/// Write `bytes` to the connection `fd` and read the same count back
/// from `peer`. The read gives up after [`LINE_WAIT`].
fn echo_round(fd: c_int, peer: c_int, bytes: &[u8]) -> bool {
    use std::os::fd::IntoRawFd;
    // SAFETY: the descriptor is open, and the test owns it. The value
    // leaves it open: `into_raw_fd` gives it back.
    let mut out = unsafe { std::fs::File::from_raw_fd(fd) };
    let wrote = out.write_all(bytes).is_ok();
    let _ = out.into_raw_fd();
    let mut buf = vec![0u8; bytes.len()];
    wrote && read_exact_within(peer, &mut buf, LINE_WAIT) && buf == bytes
}

/// Close a descriptor of the test.
fn close_fd(fd: c_int) {
    // SAFETY: the descriptor is open, and this test owns it.
    unsafe { libc::close(fd) };
}

/// The lower-case hex form of `bytes`.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The base64 form of `bytes` without padding, with the alphabet
/// `alphabet`.
fn base64_of(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The standard alphabet of base64.
const BASE64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The URL alphabet of base64.
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The bytes of a key text with a prefix and a hex part.
fn key_bytes(text: &str, prefix: &str) -> Vec<u8> {
    let hex = text
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("{text} starts with {prefix}"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("the key text is hex"))
        .collect()
}

/// Send each line back until the end of the stream.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(stream: S) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if reader.get_mut().write_all(line.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Send [`LINES`] lines, one each [`LINE_GAP`], and count the right
/// echoes.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: S, label: &str) -> usize {
    let mut reader = BufReader::new(stream);
    let mut good = 0;
    for i in 0..LINES {
        let sent = format!("{label}-{i}\n");
        let mut back = String::new();
        let round = async {
            reader.get_mut().write_all(sent.as_bytes()).await?;
            reader.read_line(&mut back).await
        };
        if let Ok(Ok(_)) = tokio::time::timeout(LINE_WAIT, round).await
            && back == sent
        {
            good += 1;
        }
        tokio::time::sleep(LINE_GAP).await;
    }
    good
}

/// Turn the descriptor of one connection into a stream.
///
/// The descriptor is the C end of a Unix socket that the overlay made.
fn stream_of(fd: c_int) -> tokio::net::UnixStream {
    // SAFETY: the overlay gave this descriptor to the caller, and no
    // other value owns it.
    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .expect("the stream must turn non-blocking");
    tokio::net::UnixStream::from_std(std_stream).expect("the stream must join the runtime")
}

/// Give whether the client and the server each name a direct path.
///
/// The client and the server run on one host, so a direct path forms
/// after some time.
fn direct_path(server: c_int, client: c_int) -> bool {
    let path = client_path(client).expect("the path");
    let rows = server_status(server).expect("the status");
    path["endpoint"].as_str().is_some_and(|e| !e.is_empty())
        && rows[0]["addr"].as_str().is_some_and(|a| !a.is_empty())
}

/// Join the thread `handle` inside `bound`. Fail the test when the
/// thread does not end or when it panics.
fn join_within<T>(handle: std::thread::JoinHandle<T>, bound: Duration, what: &str) -> T {
    assert!(
        wait_until(bound, || handle.is_finished()),
        "{what} must end inside {bound:?}"
    );
    handle
        .join()
        .unwrap_or_else(|_| panic!("{what} must not panic"))
}

/// Wait until `ready` answers true, or until the bound passes.
fn wait_until(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ready()
}

/// Return the first IPv4 address of the node.
fn node_address(node: &TailscaleNode) -> String {
    node.get_ips()
        .into_iter()
        .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .unwrap_or_else(|| panic!("the node must carry one tailnet address"))
}

/// A Tailscale node, a tunnel server, and a tunnel client pass bytes
/// at the same time, in one process.
///
/// Two Tailscale nodes join the headscale fixture. One dials the
/// other. The test then starts the test relay server and a tunnel
/// server on the same port as the Tailscale listener. A tunnel client
/// dials that server. The test sends 15 echo lines over each stream at
/// the same time, one line each second. Each stream must return 15 of
/// 15 lines.
///
/// The Tailscale node starts first. The start of a Tailcat engine turns
/// the socket rule of the platform off for the whole process. The
/// Tailscale stream therefore runs before and after that change.
///
/// Both nodes then close. The close call can hand the close of the
/// server to the overlay. The test therefore waits for the count of
/// finished server closes. Both servers must close inside the bound.
///
/// The lines of the test name each phase with the time since the start.
/// A run with `--no-capture` gives them for a socket probe beside it.
#[test]
fn lan_tailscale_node_and_a_tunnel_pass_bytes_together() {
    let started = Instant::now();
    let phase = |name: &str| eprintln!("phase {:8.3} s: {name}", started.elapsed().as_secs_f64());
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let listen_node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("listen-node"),
            &control.url,
            &control.key1,
            "listen-node",
        )
        .expect("the listening node must join the fixture tailnet"),
    );
    let dial_node = TailscaleNode::join(
        dir.path().join("dial-node"),
        &control.url,
        &control.key2,
        "dial-node",
    )
    .expect("the dialing node must join the fixture tailnet");
    let target = node_address(&listen_node);
    assert!(
        wait_until(PEER_WAIT, || dial_node
            .peers_sync()
            .iter()
            .any(|p| p.address == target)),
        "the dialing node must see the listening node"
    );
    phase("both Tailscale nodes joined");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("the runtime must start");

    // The Tailscale stream.
    let accept_node = std::sync::Arc::clone(&listen_node);
    let ts_accept = runtime.spawn(async move {
        let accepted = accept_node
            .listen(PORT)
            .await
            .expect("the Tailscale accept must give one connection");
        echo(accepted.conn).await;
    });
    let ts_stream = runtime.block_on(async {
        let deadline = Instant::now() + CONNECT_WAIT;
        loop {
            match dial_node.dial(&target, PORT).await {
                Ok(conn) => return conn,
                Err(e) => {
                    assert!(
                        Instant::now() < deadline,
                        "the Tailscale dial must reach the peer: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    });
    phase("the Tailscale stream is open");

    // The tunnel stream.
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, PORT);
    phase("the tunnel server runs");
    let client_key = admit_new_client(server);
    let accepted = std::thread::spawn(move || accept_tunnel(server).map(|(fd, _)| fd));
    let dialed =
        dial_tunnel(&token, &client_key, PORT).unwrap_or_else(|e| panic!("the tunnel dial: {e}"));
    assert!(
        wait_until(ACCEPT_WAIT, || accepted.is_finished()),
        "the tunnel accept must return inside {ACCEPT_WAIT:?}"
    );
    let accepted = accepted
        .join()
        .expect("the accept thread must not panic")
        .unwrap_or_else(|e| panic!("the tunnel accept: {e}"));
    phase("the tunnel stream is open");

    let (ts_good, tc_good) = runtime.block_on(async {
        let _tunnel_echo = tokio::spawn(echo(stream_of(accepted)));
        tokio::join!(
            exchange(ts_stream, "tailscale"),
            exchange(stream_of(dialed), "tunnel")
        )
    });
    phase("both exchanges ended");
    assert_eq!(
        (ts_good, tc_good),
        (LINES, LINES),
        "each stream must return {LINES} of {LINES} lines (Tailscale, tunnel)"
    );

    ts_accept.abort();
    let closes = server_closes();
    let closing_all = Instant::now();
    for (name, node) in [("dial", &dial_node), ("listen", listen_node.as_ref())] {
        let closing = Instant::now();
        runtime
            .block_on(async { tokio::time::timeout(CLOSE_WAIT, node.close()).await })
            .unwrap_or_else(|_| panic!("the close of the {name} node must return"));
        phase(&format!(
            "the {name} node closed in {} ms",
            closing.elapsed().as_millis()
        ));
    }
    assert!(
        wait_until(CLOSE_WAIT, || server_closes() >= closes + 2),
        "the servers of both nodes must close inside {CLOSE_WAIT:?}"
    );
    phase(&format!(
        "both servers closed {} ms after the first close call",
        closing_all.elapsed().as_millis()
    ));
    runtime.shutdown_timeout(Duration::from_millis(500));
}

/// Each tunnel call refuses bad input, and a dial keeps its bound.
///
/// The test needs no control server. It starts the test relay server
/// and gives each call one bad value at a time.
///
/// - A server start has a key, a pre-shared key, or a region that is
///   not valid.
/// - A listen has a port out of range.
/// - A token read has a buffer of exactly the token length.
/// - A dial has a port out of range or a bound of zero.
/// - A dial has a key or a token that is not valid.
///
/// A token buffer with one more byte takes the token. A dial to a
/// server whose relay server does not answer ends at its bound.
#[test]
fn lan_tailscale_tunnel_calls_refuse_bad_input_and_keep_the_dial_bound() {
    let region = start_test_relay();
    for (args, what) in [
        (
            StartArgs {
                key: Some("privkey:00"),
                region: Some(&region),
                ..StartArgs::default()
            },
            "node key",
        ),
        (
            StartArgs {
                psk: Some("psk:zz"),
                region: Some(&region),
                ..StartArgs::default()
            },
            "pre-shared key",
        ),
        (
            StartArgs {
                region: Some("{"),
                ..StartArgs::default()
            },
            "relay region",
        ),
    ] {
        let (rc, e) = try_server_start(&args).expect_err("a start with a bad value must fail");
        assert_eq!(rc, -1, "{what}: {e}");
        assert!(e.contains(what), "{what}: {e}");
    }

    let (server, token) = start_tunnel_server(&region, PORT);
    let other = server_start(&region);
    for port in [0, 65_536] {
        let (rc, e) = server_listen(other, port).expect_err("a port out of range must fail");
        assert_eq!(rc, -1);
        assert!(e.contains("out of range"), "port {port}: {e}");
    }
    let (rc, _) = server_token_in(server, token.len())
        .expect_err("a token buffer without room for the NUL byte must fail");
    assert_eq!(rc, ERANGE);
    let fitted = server_token_in(server, token.len() + 1).unwrap_or_else(|(rc, e)| {
        panic!("a token buffer with room for the NUL byte must do: code {rc}: {e}")
    });
    assert_eq!(fitted, token);

    let key = admit_new_client(server);
    let dial = |token: &str, key: Option<&str>, port: c_int, bound_ms: c_int| {
        try_dial(&DialArgs {
            token,
            key,
            port,
            bound_ms,
            log_server: 0,
        })
    };
    for port in [0, 65_536] {
        let refused = dial(&token, Some(&key), port, TUNNEL_DIAL_BOUND_MS)
            .expect_err("a dial with a port out of range must fail");
        assert!(refused.contains("out of range"), "port {port}: {refused}");
    }
    let unbounded = dial(&token, Some(&key), c_int::from(PORT), 0)
        .expect_err("a dial without a bound must fail");
    assert!(unbounded.contains("needs a bound"), "{unbounded}");
    let bad_key = dial(
        &token,
        Some("privkey:00"),
        c_int::from(PORT),
        TUNNEL_DIAL_BOUND_MS,
    )
    .expect_err("a dial with a bad key must fail");
    assert!(bad_key.contains("node key"), "{bad_key}");
    let bad_token = dial(
        "tcnot-a-token",
        Some(&key),
        c_int::from(PORT),
        TUNNEL_DIAL_BOUND_MS,
    )
    .expect_err("a dial with a bad token must fail");
    assert!(bad_token.contains("the token"), "{bad_token}");

    // A relay region on a local listener that accepts each connection
    // and gives no answer. The server starts, and no client reaches it.
    let mut dead: serde_json::Value =
        serde_json::from_str(&region).expect("the region of the test relay is JSON");
    dead["Nodes"][0]["HostName"] = serde_json::json!("127.0.0.1");
    dead["Nodes"][0]["IPv4"] = serde_json::json!("127.0.0.1");
    dead["Nodes"][0]["DERPPort"] = serde_json::json!(silent_listener_port());
    dead["Nodes"][0]["STUNPort"] = serde_json::json!(-1);
    let (dead_server, dead_token) = start_tunnel_server(&dead.to_string(), PORT);
    let dead_key = admit_new_client(dead_server);
    let dialing = Instant::now();
    let late = dial(
        &dead_token,
        Some(&dead_key),
        c_int::from(PORT),
        SHORT_DIAL_BOUND_MS,
    )
    .expect_err("a dial to a server that no relay server reaches must fail");
    let took = dialing.elapsed();
    assert!(
        took >= Duration::from_millis(SHORT_DIAL_BOUND_MS as u64) && took < SHORT_DIAL_LIMIT,
        "the dial must end at its bound of {SHORT_DIAL_BOUND_MS} ms; it took {took:?}: {late}"
    );
    for handle in [server, other, dead_server] {
        assert_eq!(server_close(handle), 0);
    }
}

/// Each new key differs, and a private key gives one public key.
///
/// The test starts no engine. It reads the forms of the texts, a short
/// buffer, and a key text that is not valid.
#[test]
fn tunnel_keys_are_new_and_give_one_public_key() {
    let (key, psk) = new_keys();
    let (second_key, second_psk) = new_keys();
    assert!(
        key.starts_with("privkey:") && second_key.starts_with("privkey:"),
        "{key}"
    );
    assert!(
        psk.starts_with("psk:") && second_psk.starts_with("psk:"),
        "{psk}"
    );
    assert_eq!(key_bytes(&key, "privkey:").len(), 32);
    assert_eq!(key_bytes(&psk, "psk:").len(), 32);
    assert_ne!(key, second_key, "two calls must give two node keys");
    assert_ne!(psk, second_psk, "two calls must give two pre-shared keys");

    let public_key = key_public(&key).expect("a new key has a public key");
    assert!(public_key.starts_with("nodekey:"), "{public_key}");
    assert_eq!(key_public(&key).expect("a second call"), public_key);
    assert_ne!(key_public(&second_key).expect("the other key"), public_key);

    let (rc, e) = key_public("privkey:00").expect_err("a bad key text must fail");
    assert_eq!(rc, -1);
    assert!(e.contains("not valid"), "{e}");
    let private_key = c_text(&key);
    // SAFETY: the key ends with a NUL byte. Both buffers are writable
    // and carry their true length.
    let short = text_call(public_key.len(), |out, len, err, err_len| unsafe {
        TailcatKeyPublic(private_key.as_ptr(), out, len, err, err_len)
    });
    assert_eq!(short.map_err(|(rc, _)| rc), Err(ERANGE));
    let mut small = [0u8; 8];
    let mut psk_out = vec![0u8; TEXT_BUFFER];
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the three buffers are writable and carry their true length.
    let rc = unsafe {
        TailcatNewKeys(
            small.as_mut_ptr().cast(),
            small.len() as c_int,
            psk_out.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, ERANGE, "a short key buffer must fail");
}

/// The test relay refuses a listen address that is no IPv4 address,
/// with the code -1. Its error text is not empty, and it does not repeat
/// the input. So the text fits the error buffer also for a long input.
/// The refusal comes before each socket.
///
/// Falsification: let the error text quote the input. The text of the
/// long input then does not fit the buffer. The call leaves the buffer
/// empty, and the test goes RED.
#[test]
fn the_test_relay_refuses_a_bad_listen_address_with_a_short_text() {
    for listen in ["a".repeat(5000), "host.example".to_owned()] {
        let address = c_text(&listen);
        // SAFETY: the address ends with a NUL byte. Both buffers are
        // writable and carry their true length.
        let refused = text_call(TEXT_BUFFER, |out, len, err, err_len| unsafe {
            TailcatTestRelayStart(address.as_ptr(), out, len, err, err_len)
        });
        let (rc, text) = refused.expect_err("a bad listen address must fail the start");
        assert_eq!(
            rc,
            -1,
            "the code of a bad address of {} bytes",
            listen.len()
        );
        assert!(!text.is_empty(), "the error text of {} bytes", listen.len());
        assert!(
            !text.contains(&listen),
            "the text repeats the input: {text}"
        );
    }
}

/// A server start gives a stable token, an address, and the facts of
/// the token. A close ends the server and its log route.
///
/// The test reads the token and the address twice, and it reads the
/// facts of the token. A second server with the same keys gives the
/// same token. A relay with the certificate flag and the port zero
/// gives the flag and the port 443. A start without a region fetches
/// the relay map from a server that closes each connection. That start
/// gets its own code. The close of a server closes each descriptor of
/// its engine. After the close, and
/// with a wrong handle, each call of a server gives EBADF.
#[test]
fn lan_tailscale_tunnel_server_start_token_and_close() {
    let region = start_test_relay();
    let relay: serde_json::Value = serde_json::from_str(&region).expect("the region is JSON");
    let (key, psk) = new_keys();
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    let args = StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    };
    let (server, region_id) = try_server_start(&args)
        .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    assert_eq!(i64::from(region_id), TEST_REGION_ID);
    let token = server_token(server).expect("the token");
    assert!(token.starts_with("tc"), "{token}");
    assert_eq!(server_token(server).expect("a second token read"), token);
    let address = server_addr(server).expect("the address");
    let parsed: std::net::Ipv6Addr = address.parse().expect("the address is IPv6");
    assert_eq!(
        parsed.segments()[..3],
        [0xfd7a, 0x115c, 0xa1e0],
        "{address}"
    );
    assert_eq!(server_addr(server).expect("a second address read"), address);

    let info = token_info(&token).expect("the token facts");
    assert_eq!(
        info["node_key"],
        key_public(&key).expect("the public key").as_str()
    );
    assert_eq!(info["address"], address.as_str());
    assert_eq!(info["insecure_for_tests"], false);
    assert_eq!(info["relays"][0]["host"], "127.0.0.1");
    assert_eq!(info["relays"][0]["port"], relay["Nodes"][0]["DERPPort"]);
    assert_eq!(
        info["relays"][0]["stun_port"],
        relay["Nodes"][0]["STUNPort"]
    );
    assert!(
        !info.to_string().contains(psk.trim_start_matches("psk:")),
        "{info}"
    );
    assert_eq!(token_info(&token).expect("a second read"), info);
    let (rc, e) = token_info("tcnot-a-token").expect_err("a bad token must fail");
    assert_eq!(rc, -1);
    assert!(e.contains("the token"), "{e}");

    // A relay that skips the check of its certificate sets the flag of
    // the token. A relay port of zero reads 443.
    let mut insecure = relay.clone();
    insecure["Nodes"][0]["InsecureForTests"] = serde_json::json!(true);
    insecure["Nodes"][0]["DERPPort"] = serde_json::json!(0);
    let flagged = server_start(&insecure.to_string());
    let flagged_info = token_info(&server_token(flagged).expect("the token of the flagged server"))
        .expect("the facts of the flagged token");
    assert_eq!(flagged_info["insecure_for_tests"], true, "{flagged_info}");
    assert_eq!(flagged_info["relays"][0]["port"], 443, "{flagged_info}");
    assert_eq!(server_close(flagged), 0);

    let (again, _) = try_server_start(&StartArgs {
        log_fd: None,
        ..args
    })
    .unwrap_or_else(|(rc, e)| panic!("a second server must start: code {rc}: {e}"));
    assert_ne!(again, server, "each server has its own handle");
    assert_eq!(
        server_token(again).expect("the token of the second server"),
        token
    );

    // A start without a region reads the relay map. The saved number
    // of the region picks the same region, so the token stays.
    let map_url = serve_relay_map(&region);
    let (mapped, mapped_id) = try_server_start(&StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region_id: TEST_REGION_ID as c_int,
        map_url: Some(&map_url),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("a start from the relay map must work: code {rc}: {e}"));
    assert_eq!(i64::from(mapped_id), TEST_REGION_ID);
    assert_eq!(
        server_token(mapped).expect("the token of the mapped server"),
        token
    );
    let (rc, e) = try_server_start(&StartArgs {
        region_id: TEST_REGION_ID as c_int + 1,
        map_url: Some(&map_url),
        ..StartArgs::default()
    })
    .expect_err("a region outside the map must fail");
    assert_eq!(rc, -1, "{e}");
    assert_eq!(server_close(mapped), 0);

    let started = Instant::now();
    let map_url = closing_map_url();
    let (rc, e) = try_server_start(&StartArgs {
        map_url: Some(&map_url),
        ..StartArgs::default()
    })
    .expect_err("a start whose relay map does not come must fail");
    assert_eq!(rc, MAP_FAILED, "{e}");
    assert!(
        started.elapsed() < CLOSE_WAIT,
        "the failed fetch took {:?}",
        started.elapsed()
    );

    assert_eq!(server_close(server), 0);
    let route = lines
        .join()
        .expect("the reader of the route must not panic");
    assert!(route.iter().all(|line| !line.contains('\0')), "{route:?}");
    assert_eq!(server_close(server), EBADF, "a second close");
    assert_eq!(server_close(again), 0);

    // The close ends the engine of the server, so each descriptor of the
    // engine closes.
    let fds = open_fds();
    let engine = server_start(&region);
    assert!(open_fds() > fds, "a running engine holds descriptors");
    assert_eq!(server_close(engine), 0);
    assert!(
        wait_until(CLOSE_WAIT, || open_fds() <= fds),
        "the close must end the engine: {} descriptors, {fds} before the start",
        open_fds()
    );
    for handle in WRONG_HANDLES.into_iter().chain([server]) {
        assert_eq!(server_token(handle).map_err(|(rc, _)| rc), Err(EBADF));
        assert_eq!(server_addr(handle).map_err(|(rc, _)| rc), Err(EBADF));
        assert_eq!(server_close(handle), EBADF);
    }
}

/// The allow list admits a client, an accept names it, and a drop ends
/// its tunnel. The status and the path name the live client.
///
/// A client outside the allow list dials until its bound. After the
/// allow, the dial reaches the listener of the server. The accept
/// gives the public key of the client. The bytes pass both ways. A
/// dial to another port fails. A new allow list keeps a connected
/// client. The status has one row of the client, with an address and
/// the region code. The path of the client is direct or relayed, never
/// both. A drop ends the tunnel and the accepted connection, and the
/// old connection passes no bytes. A second drop finds no client. The
/// close of a second client ends its connection. After the close of
/// the server, a dial of the old token gets no answer. The route holds
/// a line of the server and a line of a client. After the close, and
/// with a wrong handle, each call gives EBADF.
#[test]
fn lan_tailscale_tunnel_allow_accept_status_path_and_drop() {
    let region = start_test_relay();
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    let (server, _) = try_server_start(&StartArgs {
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    assert_eq!(
        accept_tunnel(server).map(|(fd, _)| fd),
        Err(format!("code {EBADF}: ")),
        "an accept without a listener"
    );
    server_listen(server, c_int::from(OTHER_PORT)).expect("the listener must open");
    assert_eq!(
        server_listen(server, c_int::from(OTHER_PORT)).map_err(|(rc, _)| rc),
        Err(EBUSY),
        "a second listener"
    );
    let token = server_token(server).expect("the token");
    let (key, _) = new_keys();
    let public_key = key_public(&key).expect("the public key");
    let dial = |port: u16, bound_ms: c_int| {
        try_dial(&DialArgs {
            token: &token,
            key: Some(&key),
            port: c_int::from(port),
            bound_ms,
            log_server: server,
        })
    };

    let dialing = Instant::now();
    dial(OTHER_PORT, REFUSED_DIAL_BOUND_MS)
        .expect_err("a client outside the allow list must not reach the server");
    assert!(dialing.elapsed() >= Duration::from_millis(REFUSED_DIAL_BOUND_MS as u64));

    allow_keys(server, &[&public_key]);
    dial(PORT, TUNNEL_DIAL_BOUND_MS).expect_err("a port without a listener must refuse");
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) =
        dial(OTHER_PORT, TUNNEL_DIAL_BOUND_MS).expect("an admitted client must reach the server");
    assert!(
        wait_until(ACCEPT_WAIT, || accepted.is_finished()),
        "the accept must return"
    );
    let (peer, accepted_key) = accepted
        .join()
        .expect("the accept thread")
        .expect("the accept");
    assert_eq!(accepted_key, public_key, "the accept names the client");
    assert!(
        echo_round(conn, peer, b"out"),
        "the bytes must pass from the client"
    );
    assert!(
        echo_round(peer, conn, b"back"),
        "the bytes must pass to the client"
    );

    allow_keys(server, &[]);
    assert!(
        echo_round(conn, peer, b"stays"),
        "a new allow list keeps a connected client"
    );

    // The client and the server run on one host, so a direct path
    // forms. The wait ends when both sides name it.
    let direct = || {
        let path = client_path(client).expect("the path");
        let rows = server_status(server).expect("the status");
        path["endpoint"].as_str().is_some_and(|e| !e.is_empty())
            && rows[0]["addr"].as_str().is_some_and(|a| !a.is_empty())
    };
    assert!(
        wait_until(ACCEPT_WAIT, direct),
        "the client and the server must find a direct path"
    );
    for _ in 0..2 {
        let rows = server_status(server).expect("the status");
        let rows = rows.as_array().expect("the status is a list");
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!(row["key"].as_str(), Some(public_key.as_str()), "{row}");
        let addr = row["addr"]
            .as_str()
            .expect("the address of a row is a text");
        addr.parse::<std::net::SocketAddr>()
            .unwrap_or_else(|e| panic!("the address of a row is an address: {e}: {row}"));
        assert_eq!(
            row["relay"].as_str(),
            Some("test"),
            "the relay of a row is the region code: {row}"
        );
        let path = client_path(client).expect("the path");
        let endpoint = path["endpoint"].as_str().expect("the endpoint is a text");
        let relay = path["relay"].as_str().expect("the relay is a text");
        assert!(
            endpoint.is_empty() != relay.is_empty(),
            "a path is direct or relayed, never both and never neither: {path}"
        );
        endpoint
            .parse::<std::net::SocketAddr>()
            .unwrap_or_else(|e| panic!("the endpoint of a direct path is an address: {e}: {path}"));
        assert!(
            path["latency_ms"].as_f64().is_some_and(|ms| ms >= 0.0),
            "{path}"
        );
    }

    assert_eq!(
        server_drop(server, &public_key),
        Ok(true),
        "the drop of a connected client"
    );
    assert_eq!(server_drop(server, &public_key), Ok(false), "a second drop");
    let (rc, e) = server_drop(server, "nodekey:00").expect_err("a bad key must fail");
    assert_eq!(rc, -1, "{e}");
    for list in ["[", "[\"nodekey:00\"]"] {
        let (rc, e) = server_allow(server, list).expect_err("a bad list must fail");
        assert_eq!(rc, -1, "{list}: {e}");
    }
    // The library keeps the session of a direct path after the drop.
    // The drop call therefore ends the accepted connection itself.
    assert!(
        reads_eof(peer, ACCEPT_WAIT),
        "the drop must end the accepted connection of the client"
    );
    assert!(
        !echo_round(conn, peer, b"gone"),
        "the connection of a dropped client must pass no bytes"
    );
    let dropped = dial(OTHER_PORT, REFUSED_DIAL_BOUND_MS);
    assert!(
        dropped.is_err(),
        "a dropped client outside the list must not return"
    );

    assert_eq!(client_close(client), 0);
    assert_eq!(client_close(client), EBADF, "a second close");
    close_fd(conn);
    close_fd(peer);

    // The close of a client ends its open connection.
    let (second_key, _) = new_keys();
    allow_keys(
        server,
        &[&key_public(&second_key).expect("the second public key")],
    );
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let (second_conn, second) = try_dial(&DialArgs {
        token: &token,
        key: Some(&second_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: server,
    })
    .expect("a second admitted client must reach the server");
    let (second_peer, _) =
        join_within(accepted, ACCEPT_WAIT, "the accept thread").expect("the accept");
    assert!(
        echo_round(second_conn, second_peer, b"two"),
        "the bytes must pass"
    );
    assert_eq!(client_close(second), 0);
    assert!(
        reads_eof(second_conn, ACCEPT_WAIT),
        "the close of a client must end its connection"
    );
    close_fd(second_conn);
    close_fd(second_peer);
    let blocked = std::thread::spawn(move || accept_tunnel(server));
    assert!(
        wait_until(ACCEPT_WAIT, || running_calls(server) == 1),
        "the accept must run inside its call before the close"
    );
    assert_eq!(server_close(server), 0);
    assert!(
        wait_until(ACCEPT_WAIT, || blocked.is_finished()),
        "the close must end a blocked accept"
    );
    assert!(blocked.join().expect("the accept thread").is_err());

    // The close of the server ends its engine. An admitted client of the
    // old token then gets no answer, and its dial ends at its bound. An
    // engine that still ran would refuse the port at once.
    let dialing = Instant::now();
    let late = try_dial(&DialArgs {
        token: &token,
        key: Some(&second_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: SHORT_DIAL_BOUND_MS,
        log_server: 0,
    })
    .expect_err("a dial of a closed server must fail");
    let took = dialing.elapsed();
    assert!(
        took >= Duration::from_millis(SHORT_DIAL_BOUND_MS as u64) && took < SHORT_DIAL_LIMIT,
        "a closed server must not answer; the dial took {took:?}: {late}"
    );

    let route = lines
        .join()
        .expect("the reader of the route must not panic");
    for source in ["tunnel server: ", "tunnel client: "] {
        assert!(
            route.iter().any(|line| line.starts_with(source)),
            "the route must carry a line of each source; no line starts with {source:?}: {route:?}"
        );
    }
    for handle in WRONG_HANDLES.into_iter().chain([server]) {
        assert_eq!(server_allow(handle, "[]").map_err(|(rc, _)| rc), Err(EBADF));
        assert_eq!(
            server_drop(handle, &public_key).map_err(|(rc, _)| rc),
            Err(EBADF)
        );
        assert_eq!(
            server_listen(handle, c_int::from(OTHER_PORT)).map_err(|(rc, _)| rc),
            Err(EBADF)
        );
        assert_eq!(server_status(handle).map_err(|(rc, _)| rc), Err(EBADF));
        assert_eq!(accept_tunnel(handle), Err(format!("code {EBADF}: ")));
    }
    for handle in WRONG_HANDLES.into_iter().chain([client]) {
        assert_eq!(client_path(handle).map_err(|(rc, _)| rc), Err(EBADF));
        assert_eq!(client_close(handle), EBADF);
    }
}

/// An accept refuses a connection whose key left the allow list.
///
/// The accept stands in a hold after it read the key of the client.
/// The test waits for the direct path of the client. Over that path,
/// the bytes of an open connection still pass after a drop. The test
/// then empties the allow list and drops the key. After the release,
/// the accept must not add the connection. It gives an error, and it
/// closes the connection: its record ends. An accept that added the
/// connection after the drop would keep a connection that the drop did
/// not end.
///
/// The client end gives no observation. After the drop, the server
/// sends nothing to the client, so the end of the stream does not
/// reach it.
#[test]
fn lan_tailscale_tunnel_an_accept_after_a_drop_refuses_the_connection() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let client_key = admit_new_client(server);
    let public_key = key_public(&client_key).expect("the public key");
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestAcceptHoldArm() }, 0);
    let accepting = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) = dial_args_ok(&token, &client_key);
    // SAFETY: the call takes one number.
    let held = unsafe { TailcatTestAcceptHoldWait(HOLD_WAIT_MS) } == 1;
    let direct = wait_until(ACCEPT_WAIT, || direct_path(server, client));
    // The held accept has no record yet. The record of the dial is in
    // the count.
    let records = tracked_conns();
    allow_keys(server, &[]);
    let dropped = server_drop(server, &public_key);
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestAcceptHoldRelease() }, 0);
    assert!(held, "the accept must reach the hold after its key read");
    assert!(direct, "the client and the server must find a direct path");
    assert_eq!(dropped, Ok(true), "the drop of a connected client");
    let accepted = join_within(accepting, ACCEPT_WAIT, "the accept");
    assert_eq!(
        accepted.map(|(fd, key)| (fd >= 0, key)),
        Err("code -1: looptier: the client left the allow list".to_owned()),
        "an accept after the drop of its key must refuse the connection"
    );
    assert!(
        wait_until(ACCEPT_WAIT, || tracked_conns() == records),
        "the accept must close the refused connection: {} records, {records} before",
        tracked_conns()
    );
    close_fd(conn);
    assert_eq!(client_close(client), 0);
    assert_eq!(server_close(server), 0);
}

/// Give the count of the closes that wait for the calls of their
/// handle now.
fn waiting_closes() -> c_int {
    // SAFETY: the call takes no argument and reads one count.
    unsafe { TailcatTestWaitingCloses() }
}

/// Give the count of the connection records of the overlay.
fn tracked_conns() -> c_int {
    // SAFETY: the call takes no argument and reads one count.
    unsafe { TsnetTrackedConnCount() }
}

/// A failed call leaves no server, no client, no descriptor, and no
/// secret in the scrub list.
///
/// The test gives a null out value to the start, the dial, and the
/// accept. Each call answers an error that names the out value. A
/// start with a bad key and a log route closes the route. A panic at
/// the hand-off point of the start, the dial, and the accept tests the
/// roll-back of each call. An accept with a short key buffer gives
/// ERANGE and closes the accepted connection.
#[test]
fn lan_tailscale_tunnel_a_failed_call_leaves_nothing() {
    let region = start_test_relay();
    let (key, psk) = new_keys();
    let psk_hex = key_hex(&psk, "psk:");
    let table = table_size();
    let ended = |lines: &std::thread::JoinHandle<Vec<String>>| {
        wait_until(CLOSE_WAIT, || lines.is_finished())
    };

    // A null out value of the region.
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    let (key_c, psk_c, region_c) = (c_text(&key), c_text(&psk), c_text(&region));
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: each text ends with a NUL byte. The out value is null on
    // purpose. The buffer is writable and carries its true length.
    let rc = unsafe {
        TailcatServerStart(
            key_c.as_ptr(),
            psk_c.as_ptr(),
            region_c.as_ptr(),
            0,
            std::ptr::null(),
            write,
            std::ptr::null_mut(),
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, -1, "a null region out value must fail");
    assert!(text_of(&err).contains("no out value"), "{}", text_of(&err));
    assert!(ended(&lines), "a failed start must close its log route");
    assert_eq!(table_size(), table);
    assert!(!scrub_drops(&psk_hex), "a failed start keeps no secret");

    // A bad key with a log route.
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    let (rc, e) = try_server_start(&StartArgs {
        key: Some("privkey:00"),
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .expect_err("a bad key must fail");
    assert_eq!(rc, -1, "{e}");
    assert!(
        ended(&lines),
        "a start with a bad key must close its log route"
    );

    // A panic at the hand-off of the start. The same keys give the same
    // token, so a first server gives the token.
    let keys = StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        ..StartArgs::default()
    };
    let (first, _) = try_server_start(&keys).expect("the first server must start");
    let token = server_token(first).expect("the token");
    assert_eq!(server_close(first), 0);
    assert!(!scrub_drops(&token), "a closed server keeps no token");
    let fds = open_fds();
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    panic_next_hand_off(HAND_OFF_START);
    let (rc, e) = try_server_start(&StartArgs {
        log_fd: Some(write),
        ..keys
    })
    .expect_err("a start that fails at its hand-off must fail");
    assert_eq!(rc, -1, "{e}");
    assert!(e.contains("panic in the tunnel"), "{e}");
    assert!(ended(&lines), "the roll-back must close the log route");
    assert_eq!(table_size(), table, "the roll-back must keep no server");
    assert!(!scrub_drops(&psk_hex), "the roll-back must remove the key");
    assert!(!scrub_drops(&token), "the roll-back must remove the token");
    assert!(
        wait_until(CLOSE_WAIT, || open_fds() <= fds),
        "the roll-back must close each descriptor of the engine: {} > {fds}",
        open_fds()
    );

    // Null out values of the client and the dial.
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let table = table_size();
    let client_key = admit_new_client(server);
    let (token_c, client_c) = (c_text(&token), c_text(&client_key));
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the texts end with a NUL byte. The out value is null on
    // purpose. The buffer is writable and carries its true length.
    let rc = unsafe {
        TailcatClientNew(
            token_c.as_ptr(),
            client_c.as_ptr(),
            0,
            std::ptr::null_mut(),
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, -1, "a client with a null out value must fail");
    assert!(text_of(&err).contains("no out value"), "{}", text_of(&err));
    assert_eq!(table_size(), table, "the call must keep no client");
    assert!(
        !scrub_drops(&key_hex(&client_key, "privkey:")),
        "the call must keep no secret"
    );
    let client = new_client(&token, Some(&client_key), 0).expect("the client");
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the out value is null on purpose. The buffer is writable
    // and carries its true length.
    let rc = unsafe {
        TailcatClientDial(
            client,
            c_int::from(OTHER_PORT),
            TUNNEL_DIAL_BOUND_MS,
            std::ptr::null_mut(),
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, -1, "a dial with a null out value must fail");
    assert!(text_of(&err).contains("no out value"), "{}", text_of(&err));
    assert_eq!(client_close(client), 0);
    assert_eq!(table_size(), table, "the close must remove the client");
    // Each null out value must fail before the accept waits for a
    // client. A thread keeps the test from a wait without end.
    let null_outs = std::thread::spawn(move || {
        let mut key_out = vec![0u8; TEXT_BUFFER];
        let mut err = vec![0u8; TEXT_BUFFER];
        // SAFETY: the out value is null on purpose. The buffers are
        // writable and carry their true length.
        let no_conn = unsafe {
            TailcatServerAccept(
                server,
                std::ptr::null_mut(),
                key_out.as_mut_ptr().cast(),
                TEXT_BUFFER as c_int,
                err.as_mut_ptr().cast(),
                TEXT_BUFFER as c_int,
            )
        };
        let no_conn_text = text_of(&err);
        let mut out: c_int = -1;
        // SAFETY: the key buffer is null on purpose. The out value and
        // the error buffer are writable.
        let no_key = unsafe {
            TailcatServerAccept(
                server,
                &mut out,
                std::ptr::null_mut(),
                0,
                err.as_mut_ptr().cast(),
                TEXT_BUFFER as c_int,
            )
        };
        (no_conn, no_conn_text, no_key)
    });
    assert!(
        wait_until(CLOSE_WAIT, || null_outs.is_finished()),
        "an accept with a null out value must return before it waits"
    );
    let (no_conn, no_conn_text, no_key) = null_outs.join().expect("the accept thread");
    assert_eq!(no_conn, -1, "an accept with a null descriptor out value");
    assert!(no_conn_text.contains("no out value"), "{no_conn_text}");
    assert_eq!(no_key, ERANGE, "an accept with a null key buffer");

    // A null out value of the drop.
    let public_c = c_text(&key_public(&client_key).expect("the public key"));
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the key ends with a NUL byte. The out value is null on
    // purpose. The buffer is writable and carries its true length.
    let rc = unsafe {
        TailcatServerDrop(
            server,
            public_c.as_ptr(),
            std::ptr::null_mut(),
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, -1, "a drop with a null out value must fail");
    assert!(
        text_of(&err).contains("no out value for the drop"),
        "{}",
        text_of(&err)
    );

    // A short key buffer: the accept closes the connection.
    let short = std::thread::spawn(move || {
        let mut conn: c_int = -1;
        // SAFETY: the out value and both buffers are writable, and the
        // buffers carry their true length.
        text_call(8, |out, len, err, err_len| unsafe {
            TailcatServerAccept(server, &mut conn, out, len, err, err_len)
        })
        .map_err(|(rc, _)| rc)
    });
    let (conn, client) = try_dial(&DialArgs {
        token: &token,
        key: Some(&client_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: 0,
    })
    .expect("an admitted client must reach the server");
    assert_eq!(
        join_within(short, ACCEPT_WAIT, "the accept thread"),
        Err(ERANGE),
        "a short key buffer must give ERANGE"
    );
    assert!(
        reads_eof(conn, ACCEPT_WAIT),
        "the accept must close the connection of a short key buffer"
    );
    close_fd(conn);
    assert_eq!(client_close(client), 0);

    // A panic at the hand-off of the accept.
    let client_key = admit_new_client(server);
    panic_next_hand_off(HAND_OFF_ACCEPT);
    let accepting = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) = dial_args_ok(&token, &client_key);
    let failed = join_within(accepting, ACCEPT_WAIT, "the accept thread")
        .expect_err("an accept that fails at its hand-off must fail");
    assert!(failed.contains("panic in the tunnel"), "{failed}");
    assert!(
        reads_eof(conn, ACCEPT_WAIT),
        "the roll-back of the accept must close the connection"
    );
    close_fd(conn);
    assert_eq!(client_close(client), 0);

    // A panic at the hand-off of the dial.
    let client_key = admit_new_client(server);
    let table = table_size();
    let fds = open_fds();
    panic_next_hand_off(HAND_OFF_DIAL);
    let failed = try_dial(&DialArgs {
        token: &token,
        key: Some(&client_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: 0,
    })
    .expect_err("a dial that fails at its hand-off must fail");
    assert!(failed.contains("panic in the tunnel"), "{failed}");
    assert_eq!(table_size(), table, "the roll-back must keep no client");
    assert!(
        !scrub_drops(&key_hex(&client_key, "privkey:")),
        "the roll-back must remove the key of the client"
    );
    assert!(
        wait_until(CLOSE_WAIT, || open_fds() <= fds),
        "the roll-back must close the descriptor and the engine: {} > {fds}",
        open_fds()
    );
    assert_eq!(server_close(server), 0);
}

/// Dial `OTHER_PORT` with an admitted key, and give the descriptor and
/// the client handle.
fn dial_args_ok(token: &str, key: &str) -> (c_int, c_int) {
    try_dial(&DialArgs {
        token,
        key: Some(key),
        port: c_int::from(OTHER_PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: 0,
    })
    .unwrap_or_else(|e| panic!("an admitted client must reach the server: {e}"))
}

/// A log route with a reader that reads nothing blocks no call.
///
/// The reader holds the pipe and reads nothing. The test writes lines
/// through the route until the pipe and the queue are full. The route
/// then drops lines and counts them, and later lines cost nothing. The
/// tunnel still passes bytes, and its client logs through the same
/// route. After the reader starts to read, a new line arrives whole. One
/// more line names the count of the dropped lines.
/// The close of the server returns. A second server closes inside a
/// bound with a full pipe.
#[test]
fn lan_tailscale_tunnel_a_full_log_pipe_blocks_no_call() {
    let region = start_test_relay();
    let (read, write) = log_pipe();
    let (server, _) = try_server_start(&StartArgs {
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    server_listen(server, c_int::from(OTHER_PORT)).expect("the listener must open");
    let token = server_token(server).expect("the token");
    let filler = "x".repeat(1_000);
    let took = fill_route(server, &filler);
    assert!(took < FILL_LIMIT, "the fill took {took:?}");
    let later = Instant::now();
    for _ in 0..100 {
        route_line(server, &filler);
    }
    assert!(
        later.elapsed() < Duration::from_secs(1),
        "a line of a full route must cost nothing; 100 lines took {:?}",
        later.elapsed()
    );

    let client_key = admit_new_client(server);
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) = try_dial(&DialArgs {
        token: &token,
        key: Some(&client_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: server,
    })
    .unwrap_or_else(|e| panic!("the dial must pass a full log route: {e}"));
    assert!(
        wait_until(ACCEPT_WAIT, || accepted.is_finished()),
        "the accept must return"
    );
    let (peer, _) = accepted
        .join()
        .expect("the accept thread")
        .expect("the accept");
    assert!(echo_round(conn, peer, b"full"), "the bytes must pass");
    assert!(echo_round(peer, conn, b"pipe"), "the bytes must pass back");

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        let lines = StdBufReader::new(std::fs::File::from(read));
        for line in lines.split(b'\n').map_while(Result::ok) {
            let _ = tx.send(String::from_utf8_lossy(&line).into_owned());
        }
    });
    let marker = format!("marker {}", "m".repeat(900));
    let deadline = Instant::now() + ACCEPT_WAIT;
    let mut seen = Vec::new();
    while !seen.contains(&marker) && Instant::now() < deadline {
        route_line(server, &marker);
        // The deadline stands inside the loop too. A reader that gets
        // a line each 100 ms must not keep the loop past it.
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
        seen.iter().any(|line| line
            .strip_prefix("log route: dropped lines: ")
            .is_some_and(|count| count.parse::<u32>().is_ok_and(|count| count >= 100))),
        "the route must name the count of its dropped lines"
    );
    for line in &seen {
        if line.starts_with('x') {
            assert_eq!(line, &filler, "a line of the route must arrive whole");
        } else if line.starts_with("marker") {
            assert_eq!(line, &marker, "a line of the route must arrive whole");
        }
    }

    assert_eq!(client_close(client), 0);
    close_fd(conn);
    close_fd(peer);
    let closing = Instant::now();
    assert_eq!(server_close(server), 0);
    assert!(
        closing.elapsed() < FULL_CLOSE_LIMIT,
        "{:?}",
        closing.elapsed()
    );
    assert!(
        wait_until(CLOSE_WAIT, || reader.is_finished()),
        "the reader must see the end of file"
    );

    let fds = open_fds();
    let (held, write) = log_pipe();
    let (full, _) = try_server_start(&StartArgs {
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    fill_route(full, &filler);
    let closing = std::thread::spawn(move || server_close(full));
    assert!(
        wait_until(FULL_CLOSE_LIMIT, || closing.is_finished()),
        "the close must return inside {FULL_CLOSE_LIMIT:?} with a full pipe"
    );
    assert_eq!(closing.join().expect("the close thread must not panic"), 0);
    // The close ends the waiting write, so the write end closes. The
    // read end of the test stays open.
    assert!(
        wait_until(FULL_CLOSE_LIMIT, || open_fds() <= fds + 1),
        "the close must close the write end of a full pipe: {} > {}",
        open_fds(),
        fds + 1
    );
    drop(held);
}

/// A route whose writer failed drops each line and counts it.
///
/// The test closes the read end of the log pipe. The next write of the
/// route then fails. The route must drop each later line at once and
/// count it. A route without the mark of the failed writer puts the
/// lines into its queue. The count then stays until the queue is full.
#[test]
fn lan_tailscale_tunnel_a_route_with_a_failed_writer_drops_each_line() {
    let region = start_test_relay();
    let (read, write) = log_pipe();
    let (server, _) = try_server_start(&StartArgs {
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    drop(read);
    let drops = route_dropped_lines();
    // The first line that the writer takes fails it. The probe stays
    // far below the size of the queue.
    let mut sent = 0;
    while route_dropped_lines() == drops && sent < FAILED_ROUTE_PROBES {
        route_line(server, "a line to a closed pipe");
        sent += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        route_dropped_lines() > drops,
        "a route with a failed writer must drop a line; {sent} lines gave no drop"
    );
    let before = route_dropped_lines();
    for _ in 0..10 {
        route_line(server, "a later line");
    }
    assert!(
        route_dropped_lines() - before >= 10,
        "a route with a failed writer must count each line: {} of 10",
        route_dropped_lines() - before
    );
    assert_eq!(server_close(server), 0);
}

/// The most lines that the test of a failed writer writes before the
/// first drop. The queue of a route holds 64 lines.
const FAILED_ROUTE_PROBES: usize = 8;

/// A close takes no new call, and it waits for the calls that run.
///
/// A token call of a server stands in the hold of its gate. The close
/// of the server starts beside it. Each new call then answers EBADF,
/// and the close waits. The token of the server stays in the scrub
/// list while the token call runs. After the release, the token call
/// gives the token, and the close returns. The scrub list then holds
/// the token no longer.
///
/// A listen call of a second server stands in the same hold, beside
/// the close of its server. After the release, the listen opens no
/// listener: it answers EBADF.
#[test]
fn lan_tailscale_tunnel_close_waits_for_the_calls_that_run() {
    let region = start_test_relay();
    let server = server_start(&region);
    let token = server_token(server).expect("the token");
    assert!(
        scrub_drops(&token),
        "a live server keeps its token in the list"
    );

    arm_call_hold(server);
    let reading = std::thread::spawn(move || server_token(server));
    assert!(wait_call_hold(), "the token call must reach the hold");
    assert_eq!(running_calls(server), 1, "the held call runs");
    let closing = std::thread::spawn(move || server_close(server));
    assert!(
        wait_until(CLOSE_WAIT, || server_token(server).map_err(|(rc, _)| rc)
            == Err(EBADF)),
        "a server in close must refuse a new call"
    );
    assert!(
        wait_until(CLOSE_WAIT, || waiting_closes() == 1),
        "the close must reach its wait for the call that runs"
    );
    assert!(
        !closing.is_finished(),
        "the close must wait for the call that runs"
    );
    assert!(
        scrub_drops(&token),
        "the token must stay in the list while a call runs"
    );
    release_call_hold();
    assert_eq!(
        join_within(reading, CLOSE_WAIT, "the token thread"),
        Ok(token.clone()),
        "the running call must end with its own result"
    );
    assert!(
        wait_until(CLOSE_WAIT, || closing.is_finished()),
        "the close must return after the call"
    );
    assert_eq!(closing.join().expect("the close thread must not panic"), 0);
    assert!(!scrub_drops(&token), "the close must remove the token last");
    assert_eq!(running_calls(server), -1, "the handle names nothing now");

    let other = server_start(&region);
    arm_call_hold(other);
    let listening = std::thread::spawn(move || server_listen(other, c_int::from(PORT)));
    assert!(wait_call_hold(), "the listen call must reach the hold");
    let closing = std::thread::spawn(move || server_close(other));
    assert!(
        wait_until(CLOSE_WAIT, || server_token(other).map_err(|(rc, _)| rc)
            == Err(EBADF)),
        "a server in close must refuse a new call"
    );
    release_call_hold();
    assert_eq!(
        join_within(listening, CLOSE_WAIT, "the listen thread").map_err(|(rc, _)| rc),
        Err(EBADF),
        "a listen beside the close must open no listener"
    );
    assert!(
        wait_until(CLOSE_WAIT, || closing.is_finished()),
        "the close must return after the listen"
    );
    assert_eq!(closing.join().expect("the close thread must not panic"), 0);
}

/// A drop and the other calls of a server in close answer EBADF at once.
///
/// A token call stands in the hold of its gate, and the close of the
/// server starts beside it. Each later call of the handle must answer
/// EBADF and not wait. The calls are the drop, the address, the allow
/// list, and the status. A call that entered no gate would run on the server in
/// close.
#[test]
fn lan_tailscale_tunnel_calls_beside_a_close_give_ebadf() {
    let region = start_test_relay();
    let server = server_start(&region);
    let (key, _) = new_keys();
    let public_key = key_public(&key).expect("the public key");
    arm_call_hold(server);
    let reading = std::thread::spawn(move || server_token(server));
    assert!(wait_call_hold(), "the token call must reach the hold");
    let closing = std::thread::spawn(move || server_close(server));
    assert!(
        wait_until(CLOSE_WAIT, || server_token(server).map_err(|(rc, _)| rc)
            == Err(EBADF)),
        "a server in close must refuse a new call"
    );
    let calls = std::thread::spawn(move || {
        (
            server_drop(server, &public_key).map_err(|(rc, _)| rc),
            server_addr(server).map_err(|(rc, _)| rc),
            server_allow(server, "[]").map_err(|(rc, _)| rc),
            server_status(server).map_err(|(rc, _)| rc),
        )
    });
    let quick = wait_until(QUICK_ANSWER, || calls.is_finished());
    release_call_hold();
    let _ = join_within(reading, CLOSE_WAIT, "the token thread");
    assert_eq!(join_within(closing, CLOSE_WAIT, "the close thread"), 0);
    assert!(quick, "the calls beside a close must answer at once");
    let (dropped, addr, allow, status) = join_within(calls, CLOSE_WAIT, "the call thread");
    assert_eq!(dropped, Err(EBADF), "a drop beside a close");
    assert_eq!(addr, Err(EBADF), "an address read beside a close");
    assert_eq!(allow, Err(EBADF), "an allow list beside a close");
    assert_eq!(status.map(|_| ()), Err(EBADF), "a status beside a close");
}

/// A client in close takes no new call, and its close waits for the
/// call that runs.
///
/// A path call of a client stands in the hold of its gate. The close
/// of the client starts beside it. A new path call must answer EBADF,
/// and the close must reach its wait and not return. After the
/// release, the close returns.
#[test]
fn lan_tailscale_tunnel_a_client_in_close_takes_no_call() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let client_key = admit_new_client(server);
    let (conn, client) = dial_args_ok(&token, &client_key);
    arm_call_hold(client);
    let pinging = std::thread::spawn(move || client_path(client).map(|_| ()).map_err(|(rc, _)| rc));
    assert!(wait_call_hold(), "the path call must reach the hold");
    let closing = std::thread::spawn(move || client_close(client));
    let refused = wait_until(CLOSE_WAIT, || {
        client_path(client).map(|_| ()).map_err(|(rc, _)| rc) == Err(EBADF)
    });
    let waited = wait_until(CLOSE_WAIT, || waiting_closes() == 1);
    let waits = waited && !closing.is_finished();
    release_call_hold();
    let _ = join_within(pinging, CLOSE_WAIT, "the path thread");
    assert_eq!(join_within(closing, CLOSE_WAIT, "the close thread"), 0);
    close_fd(conn);
    assert_eq!(server_close(server), 0);
    assert!(refused, "a client in close must refuse a new call");
    assert!(
        waits,
        "the close of a client must wait for the call that runs"
    );
}

/// A second close beside a close answers EBADF at once.
///
/// A token call stands in the hold of its gate, and a first close
/// waits for it. A second close must not wait too: it answers EBADF.
/// A second close that ran would remove the secrets twice.
#[test]
fn lan_tailscale_tunnel_a_second_close_beside_a_close_gives_ebadf() {
    let region = start_test_relay();
    let server = server_start(&region);
    arm_call_hold(server);
    let reading = std::thread::spawn(move || server_token(server));
    assert!(wait_call_hold(), "the token call must reach the hold");
    let closing = std::thread::spawn(move || server_close(server));
    assert!(
        wait_until(CLOSE_WAIT, || server_token(server).map_err(|(rc, _)| rc)
            == Err(EBADF)),
        "a server in close must refuse a new call"
    );
    let second = std::thread::spawn(move || server_close(server));
    let quick = wait_until(QUICK_ANSWER, || second.is_finished());
    release_call_hold();
    let _ = join_within(reading, CLOSE_WAIT, "the token thread");
    assert_eq!(join_within(closing, CLOSE_WAIT, "the close thread"), 0);
    let second_rc = join_within(second, CLOSE_WAIT, "the second close thread");
    assert!(quick, "the second close must answer at once");
    assert_eq!(second_rc, EBADF);
}

/// A drop closes each connection of its key, and no connection of
/// another key.
///
/// One client of key A dials two connections, and one client of key B
/// dials one. The test removes
/// A from the allow list and drops it. Both connections of A must read
/// the end of the stream. The connection of B must still pass bytes.
#[test]
fn lan_tailscale_tunnel_a_drop_closes_each_connection_of_its_key_only() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let (key_a, _) = new_keys();
    let (key_b, _) = new_keys();
    let pub_a = key_public(&key_a).expect("the public key of a");
    let pub_b = key_public(&key_b).expect("the public key of b");
    allow_keys(server, &[&pub_a, &pub_b]);
    let client_a = new_client(&token, Some(&key_a), 0).expect("the client of a");
    let client_b = new_client(&token, Some(&key_b), 0).expect("the client of b");
    let mut pairs = Vec::new();
    for client in [client_a, client_a, client_b] {
        let accepted = std::thread::spawn(move || accept_tunnel(server));
        let conn =
            client_dial(client, c_int::from(OTHER_PORT), TUNNEL_DIAL_BOUND_MS).expect("the dial");
        let (peer, _) =
            join_within(accepted, ACCEPT_WAIT, "the accept thread").expect("the accept");
        assert!(echo_round(conn, peer, b"one"), "the bytes must pass");
        pairs.push((conn, peer));
    }
    assert!(
        echo_round(pairs[0].0, pairs[0].1, b"first"),
        "the first connection of a key must live beside its second"
    );
    allow_keys(server, &[&pub_b]);
    assert_eq!(server_drop(server, &pub_a), Ok(true));
    assert!(
        reads_eof(pairs[0].1, ACCEPT_WAIT),
        "the drop must end the first connection of the key"
    );
    assert!(
        reads_eof(pairs[1].1, ACCEPT_WAIT),
        "the drop must end the second connection of the key"
    );
    assert!(
        echo_round(pairs[2].0, pairs[2].1, b"other"),
        "the drop must leave the connection of another key"
    );
    for (conn, peer) in pairs {
        close_fd(conn);
        close_fd(peer);
    }
    assert_eq!(client_close(client_a), 0);
    assert_eq!(client_close(client_b), 0);
    assert_eq!(server_close(server), 0);
}

/// A tunnel connection stays open after the close of its own end, until
/// the far end reads that close.
///
/// The server end of one connection closes first. The client end reads
/// the end of the stream, and the record of the server ends within 2 s.
/// On a second connection, a test hold stops the first cleanup of a
/// record. The server end closes. The record of the client reads that
/// close and enters the hold, so its tunnel connection stays open. The
/// record of the server stays open for 1 s. It ends at the bound of the
/// wait: after 4 s and before 8 s. A wrong handle and a wrong key give
/// -1.
///
/// Falsification: let a tunnel connection end at the close of its own
/// end. The cleanup of the server record then enters the hold first. The
/// record of the client ends, and the test goes RED.
#[test]
fn lan_tailscale_tunnel_a_connection_stays_open_until_the_far_end_reads_its_close() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let key = admit_new_client(server);
    let public_key = key_public(&key).expect("the public key");
    let open_tunnel = |client: c_int| {
        let accepted = std::thread::spawn(move || accept_tunnel(server));
        let conn =
            client_dial(client, c_int::from(OTHER_PORT), TUNNEL_DIAL_BOUND_MS).expect("the dial");
        let (peer, _) =
            join_within(accepted, ACCEPT_WAIT, "the accept thread").expect("the accept");
        assert!(echo_round(conn, peer, b"one"), "the bytes must pass");
        (conn, peer)
    };

    let client = new_client(&token, Some(&key), 0).expect("the client");
    let (conn, peer) = open_tunnel(client);
    assert_eq!(server_open_conns(server, &public_key), 1);
    assert_eq!(client_open_conns(client), 1);
    let clock = Instant::now();
    close_fd(peer);
    assert!(
        reads_eof(conn, ACCEPT_WAIT),
        "the client end reads the close"
    );
    let ended = wait_until(Duration::from_secs(10), || {
        server_open_conns(server, &public_key) == 0
    });
    let waited = clock.elapsed();
    assert!(
        ended,
        "the server record ends after the far end reads the close"
    );
    assert!(
        waited < Duration::from_secs(2),
        "the record ends by the far end, not by the bound: {waited:?}"
    );
    close_fd(conn);
    assert_eq!(client_close(client), 0);

    let client = new_client(&token, Some(&key), 0).expect("the second client");
    let (conn, peer) = open_tunnel(client);
    // SAFETY: the input is the id 0, a number: it arms the hold for the
    // next cleanup of any record.
    assert_eq!(unsafe { TsnetConnCleanupHoldArm(0) }, 0);
    let clock = Instant::now();
    close_fd(peer);
    // SAFETY: the input is the bound, a number.
    let held = unsafe { TsnetConnCleanupHoldWait(HOLD_WAIT_MS) } == 1;
    assert!(held, "the far record reads the close and enters the hold");
    assert_eq!(
        client_open_conns(client),
        1,
        "the held record of the far end stays open"
    );
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        server_open_conns(server, &public_key),
        1,
        "the server record waits for the far end"
    );
    let ended = wait_until(Duration::from_secs(12), || {
        server_open_conns(server, &public_key) == 0
    });
    let waited = clock.elapsed();
    // SAFETY: the call takes no input.
    assert_eq!(unsafe { TsnetConnCleanupHoldRelease() }, 0);
    assert!(ended, "the server record ends at the bound of the wait");
    assert!(
        waited >= Duration::from_secs(4) && waited < Duration::from_secs(8),
        "the bound of the wait is 5 s: {waited:?}"
    );
    assert!(
        wait_until(Duration::from_secs(10), || client_open_conns(client) == 0),
        "the released record of the far end ends"
    );
    close_fd(conn);
    assert_eq!(client_close(client), 0);

    for wrong in WRONG_HANDLES {
        assert_eq!(server_open_conns(wrong, &public_key), -1);
        assert_eq!(client_open_conns(wrong), -1);
    }
    assert_eq!(server_open_conns(server, "not a key"), -1);
    assert_eq!(server_close(server), 0);
}

/// The close of a client ends a path call that gets no answer.
///
/// The server closes, so a ping of the client gets no answer. A path
/// call runs with its bound of 10 s. The close of the client must end
/// that call at once, and return inside [`PATH_CLOSE_LIMIT`].
#[test]
fn lan_tailscale_tunnel_a_client_close_ends_a_running_path_call() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let client_key = admit_new_client(server);
    let (conn, client) = dial_args_ok(&token, &client_key);
    assert_eq!(server_close(server), 0);
    let pinging = std::thread::spawn(move || client_path(client).map_err(|(rc, _)| rc));
    assert!(
        wait_until(CLOSE_WAIT, || running_calls(client) == 1),
        "the path call must run"
    );
    let started = Instant::now();
    assert_eq!(client_close(client), 0);
    let took = started.elapsed();
    let _ = join_within(pinging, CLOSE_WAIT, "the path thread");
    close_fd(conn);
    assert!(
        took < PATH_CLOSE_LIMIT,
        "the close must end a running path call: {took:?}"
    );
}

/// The longest time of a client close beside a path call with no
/// answer. The path call has a bound of 10 s.
const PATH_CLOSE_LIMIT: Duration = Duration::from_secs(3);

/// The scrub list counts the owners of a secret, and it reads each
/// text form. It removes a secret with its last owner. It takes the
/// secrets of a client.
///
/// Two servers share one fixed pre-shared key. Its two base64 forms
/// differ. The close of the first one
/// keeps the key in the list. The close of the second one removes it.
/// While a server runs, the list holds both hex forms of the key. It
/// also holds the base64 forms of both alphabets. A client
/// of a token whose server closed adds the secrets of the token and of
/// the client key. The test reads the list while the client lives.
/// After the close of the client, the list holds none of them.
#[test]
fn lan_tailscale_tunnel_the_scrub_list_counts_owners_and_forms() {
    let region = start_test_relay();
    let (key, _) = new_keys();
    // A fixed key: each byte 0xfb gives "+/v7" in the standard form and
    // "-_v7" in the URL form. A random key can give equal forms.
    let psk = format!("psk:{}", "fb".repeat(32));
    let secret = key_bytes(&psk, "psk:");
    assert_ne!(
        base64_of(&secret, BASE64_STD),
        base64_of(&secret, BASE64_URL),
        "the two base64 forms of the key must differ"
    );
    let hex = hex_of(&secret);
    let padded = {
        let mut text = base64_of(&secret, BASE64_STD);
        while !text.len().is_multiple_of(4) {
            text.push('=');
        }
        text
    };
    let forms = [
        hex.clone(),
        hex.to_uppercase(),
        base64_of(&secret, BASE64_STD),
        base64_of(&secret, BASE64_URL),
        padded,
    ];
    let line_of = |form: &str| format!("a line with {form} inside");
    for form in &forms {
        assert!(!scrub_drops(&line_of(form)), "no server holds {form} yet");
    }
    let args = StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        ..StartArgs::default()
    };
    let (first, _) = try_server_start(&args).expect("the first server must start");
    let (second, _) = try_server_start(&args).expect("the second server must start");
    for form in &forms {
        assert!(
            scrub_drops(&line_of(form)),
            "the list must read the form {form}"
        );
    }
    let token = server_token(first).expect("the token");
    assert_eq!(server_close(first), 0);
    assert!(
        scrub_drops(&line_of(&hex)),
        "the second owner must keep the key in the list"
    );
    assert_eq!(server_close(second), 0);
    for form in &forms {
        assert!(
            !scrub_drops(&line_of(form)),
            "the last close must remove the key; the list still reads {form}"
        );
    }
    assert!(!scrub_drops(&token), "the last close must remove the token");

    let (client, _) = new_keys();
    let client_hex = key_hex(&client, "privkey:");
    let handle = new_client(&token, Some(&client), 0).expect("a client of a closed server");
    let during = (
        scrub_drops(&token),
        scrub_drops(&line_of(&hex)),
        scrub_drops(&line_of(&client_hex)),
    );
    assert_eq!(
        during,
        (true, true, true),
        "a client must add the token, its pre-shared key, and the client key"
    );
    client_dial(handle, c_int::from(PORT), SHORT_DIAL_BOUND_MS)
        .expect_err("a dial of a closed server must fail");
    assert!(
        scrub_drops(&token),
        "a failed dial keeps the secrets of its live client"
    );
    assert_eq!(client_close(handle), 0);
    assert!(
        !scrub_drops(&token),
        "the close of the client must remove the token"
    );
    assert!(
        !scrub_drops(&line_of(&client_hex)),
        "the close of the client must remove the client key"
    );
}

/// The scrub list holds the client key of each peer while the allow
/// list of a server holds it. The key leaves the scrub list with the
/// peer. The close of the server removes the keys that stay. A client
/// adds its own public key, and its close removes it. The test reads the
/// list through two lines. One holds the hex form of a key. The other
/// holds its base64 form.
///
/// The scrub also drops each line that names a node key in its text
/// form. The library writes this form in the line of a rejected client.
/// The scrub drops that line also for a key that no list holds. Two such
/// keys are the key of a removed peer and the own key of a server.
#[test]
fn lan_tailscale_tunnel_the_scrub_list_holds_the_client_keys_of_the_peers() {
    let region = start_test_relay();
    let (server_key, _) = new_keys();
    let server = try_server_start(&StartArgs {
        key: Some(&server_key),
        region: Some(&region),
        ..StartArgs::default()
    })
    .map(|(handle, _)| handle)
    .unwrap_or_else(|(rc, _)| panic!("the server must start: code {rc}"));
    let token = server_token(server).unwrap_or_else(|(rc, _)| panic!("the token: code {rc}"));
    let (first, _) = new_keys();
    let (second, _) = new_keys();
    let first_pub = key_public(&first).expect("the public key of the first peer");
    let second_pub = key_public(&second).expect("the public key of the second peer");
    let server_pub = key_public(&server_key).expect("the own public key of the server");
    let text_line = |key: &str| format!("got meow from {key}");
    let hex_line = |key: &str| format!("a line with {} inside", key_hex(key, "nodekey:"));
    let base64_line = |key: &str| {
        let bytes = key_bytes(key, "nodekey:");
        format!("a line with {} inside", base64_of(&bytes, BASE64_STD))
    };
    // The list of a key: both forms that only the list covers.
    let listed = |key: &str| (scrub_drops(&hex_line(key)), scrub_drops(&base64_line(key)));
    // The messages name the key by its role, never by its value.
    assert_eq!(
        (listed(&first_pub), listed(&second_pub)),
        ((false, false), (false, false)),
        "no allow list holds a peer key yet"
    );
    assert!(
        scrub_drops(&text_line(&first_pub)),
        "the text form of a key that no list holds is dropped"
    );
    assert!(
        scrub_drops(&format!("netmap: self {server_pub}")),
        "a line with the own public key of the server is dropped"
    );
    allow_keys(server, &[&first_pub, &second_pub]);
    assert_eq!(
        listed(&first_pub),
        (true, true),
        "the allow list adds the key of the first peer"
    );
    assert_eq!(
        listed(&second_pub),
        (true, true),
        "the allow list adds the key of the second peer"
    );
    allow_keys(server, &[&second_pub]);
    assert_eq!(
        listed(&first_pub),
        (false, false),
        "the key of the first peer leaves the list with the peer"
    );
    assert!(
        scrub_drops(&text_line(&first_pub)),
        "a line with the text form of the key of the removed peer is dropped"
    );
    assert_eq!(
        listed(&second_pub),
        (true, true),
        "the key of the second peer stays"
    );
    assert_eq!(server_close(server), 0);
    assert_eq!(
        listed(&second_pub),
        (false, false),
        "the close of the server removes the keys that stay"
    );
    assert!(
        scrub_drops(&text_line(&second_pub)),
        "a line with the text form of a key is dropped after the close"
    );

    let (own, _) = new_keys();
    let own_pub = key_public(&own).expect("the own public key");
    let client = new_client(&token, Some(&own), 0).expect("a client of the token");
    assert_eq!(
        listed(&own_pub),
        (true, true),
        "a client adds its own public key"
    );
    assert_eq!(client_close(client), 0);
    assert_eq!(
        listed(&own_pub),
        (false, false),
        "the close of the client removes its own public key"
    );
}

/// No log line holds a key, with the debug variable of the address
/// lines set.
///
/// The library writes the address of a server to the standard Go
/// logger when `TS_DEBUG_ADDR` is set. Those lines hold the pre-shared
/// key. The variable takes effect when the archive loads. The test
/// therefore runs itself again as a child process with the variable
/// set. The
/// parent makes the keys and gives them to the child.
///
/// The child starts a server with a log route, reads its token, and
/// dials it with an admitted client. It prints each line of the route.
/// The bridge must drop the address lines: the child asserts that it
/// dropped three lines or more. The parent then reads the whole output
/// of the child. No line may hold a key in its hex form or its base64
/// form. No line may hold the text of an address line.
///
/// A build without the route of the standard logger fails here. The
/// address lines then reach the error output of the child.
#[test]
fn lan_tailscale_tunnel_debug_lines_hold_no_key() {
    if std::env::var_os(CHILD_VAR).is_some() {
        debug_lines_child();
        return;
    }
    let (key, psk) = new_keys();
    let (client, _) = new_keys();
    let exe = std::env::current_exe().expect("the test binary must have a path");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "lan_tailscale_tunnel_debug_lines_hold_no_key",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD_VAR, "1")
        .env(DEBUG_ADDR_VAR, "1")
        .env(CHILD_KEY_VAR, &key)
        .env(CHILD_PSK_VAR, &psk)
        .env(CHILD_CLIENT_VAR, &client)
        .output()
        .expect("the child run must start");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "the child run failed: {}\n{text}",
        output.status
    );
    assert!(
        text.contains("route line: "),
        "the child must print the route: {text}"
    );
    assert!(
        !text.contains("tailcat address"),
        "an address line passed: {text}"
    );
    let mut forms = Vec::new();
    for secret in [
        key_bytes(&psk, "psk:"),
        key_bytes(&key, "privkey:"),
        key_bytes(&client, "privkey:"),
    ] {
        let hex = hex_of(&secret);
        forms.push(hex.to_uppercase());
        forms.push(hex);
        forms.push(base64_of(&secret, BASE64_STD));
        forms.push(base64_of(&secret, BASE64_URL));
    }
    for form in &forms {
        assert!(
            !text.contains(form.as_str()),
            "a line holds the key form {form}: {text}"
        );
    }
}

/// The body of the child run of the debug line test.
fn debug_lines_child() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("the child needs {name}"));
    let (key, psk, client) = (
        var(CHILD_KEY_VAR),
        var(CHILD_PSK_VAR),
        var(CHILD_CLIENT_VAR),
    );
    let region = start_test_relay();
    let (read, write) = log_pipe();
    let lines = collect_lines(read);
    let (server, _) = try_server_start(&StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        log_fd: Some(write),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the server must start: code {rc}: {e}"));
    server_listen(server, c_int::from(PORT)).expect("the listener must open");
    let token = server_token(server).expect("the token");
    allow_keys(server, &[&key_public(&client).expect("the client key")]);
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let (conn, handle) = try_dial(&DialArgs {
        token: &token,
        key: Some(&client),
        port: c_int::from(PORT),
        bound_ms: TUNNEL_DIAL_BOUND_MS,
        log_server: server,
    })
    .expect("the client must reach the server");
    let (peer, _) = accepted
        .join()
        .expect("the accept thread")
        .expect("the accept");
    assert!(echo_round(conn, peer, b"debug"), "the bytes must pass");
    let dropped = dropped_log_lines();
    assert!(
        dropped >= 3,
        "the bridge must drop the address lines; it dropped {dropped}"
    );
    assert_eq!(client_close(handle), 0);
    assert_eq!(server_close(server), 0);
    for line in lines
        .join()
        .expect("the reader of the route must not panic")
    {
        println!("route line: {line}");
    }
    close_fd(conn);
    close_fd(peer);
}

/// Build the config of a node on the relay region `region`, with new
/// keys.
fn node_config(region: &str) -> TailcatConfig {
    let (node_key, psk) = new_keys();
    let (check_key, _) = new_keys();
    TailcatConfig {
        node_key: node_key.into(),
        psk: psk.into(),
        check_key: check_key.into(),
        relay: TailcatRelay::Region(region.to_owned()),
    }
}

/// Start a node on the relay region `region`, with new keys.
fn start_node(region: &str) -> TailcatNode {
    TailcatNode::start(&node_config(region)).unwrap_or_else(|e| panic!("the node must start: {e}"))
}

/// The entry of the node `node` for a peer list.
///
/// `their_client_key` is the private client key that the node uses to
/// dial the owner of the list. `own_client_key` is the private client
/// key of the owner of the list for the node.
fn entry_of(
    node: &TailcatNode,
    name: &str,
    their_client_key: &str,
    own_client_key: &str,
) -> TailcatPeer {
    TailcatPeer {
        name: name.to_owned(),
        token: node.token(),
        client_key: key_public(their_client_key).expect("the public key"),
        own_client_key: own_client_key.to_owned().into(),
    }
}

/// Give each of two nodes the entry of the other.
fn link_nodes(a: &TailcatNode, b: &TailcatNode) {
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    a.set_peers(vec![entry_of(b, "b", &b_out, &a_out)])
        .expect("the peers of a must set");
    b.set_peers(vec![entry_of(a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
}

/// A runtime for the node tests.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the runtime must build")
}

/// One connection of `b` to `a`, and the accepted end of `a`.
async fn connect(
    a: &TailcatNode,
    b: &TailcatNode,
) -> (Box<dyn lptr_transport::Connection>, OverlayAccept) {
    let (accepted, dialed) = tokio::join!(
        tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT)),
        tokio::time::timeout(ACCEPT_WAIT, b.dial(a.address(), DEFAULT_PORT)),
    );
    let accepted = accepted
        .expect("the accept must end inside its bound")
        .unwrap_or_else(|e| panic!("a must accept: {e}"));
    let dialed = dialed
        .expect("the dial must end inside its bound")
        .unwrap_or_else(|e| panic!("b must reach a: {e}"));
    (dialed, accepted)
}

/// Send `bytes` on `from`, and read the same count on `to`.
async fn pass(
    from: &mut (impl AsyncWrite + Unpin + ?Sized),
    to: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
    bytes: &[u8],
) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; bytes.len()];
    let round = async {
        from.write_all(bytes).await?;
        to.read_exact(&mut buf).await
    };
    matches!(tokio::time::timeout(LINE_WAIT, round).await, Ok(Ok(_))) && buf == bytes
}

/// Give whether a read of `conn` gives the end of the stream inside
/// `bound`.
async fn ends(conn: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized), bound: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(bound, conn.read(&mut buf)).await,
        Ok(Ok(0))
    )
}

/// Two nodes in one process pass bytes both ways.
///
/// Each node gets the entry of the other. The node B dials the tunnel
/// address of A with the token of A, and A accepts. The accept names
/// the tunnel address of B.
#[test]
fn lan_tailscale_tunnel_two_nodes_pass_bytes_both_ways() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut dialed, accepted) = connect(&a, &b).await;
        assert_eq!(
            accepted.peer_address.as_deref(),
            Some(b.address()),
            "the accept names the tunnel address of the peer"
        );
        let mut conn = accepted.conn;
        assert!(pass(&mut dialed, &mut conn, b"out").await, "b to a");
        assert!(pass(&mut conn, &mut dialed, b"back").await, "a to b");
        a.close().await;
        b.close().await;
    });
}

/// The close of a node closes its server and each client of its dials.
/// A call beside or after the close gets an error, and the node does
/// not start again.
///
/// B dials A, so B owns one tunnel client. An accept of B waits beside
/// the close of B, and it must end with an error. The close of B ends
/// its client, so the dialed end of B reads the end of the stream. The
/// end of A gets no sign: the client sends nothing after its close.
/// The table of the overlay loses the server and the client of B. Each
/// later call of B gives an error, and the drop of the dialed stream
/// closes nothing twice.
#[test]
fn lan_tailscale_tunnel_a_node_close_ends_each_handle() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    // The first relay check of each node makes and closes its own
    // client. The table count waits for its end.
    assert!(
        wait_until(PEER_WAIT, || b.state_sync() == StackState::Joined
            && a.state_sync() == StackState::Joined),
        "the first relay check of each node must pass"
    );
    rt.block_on(async {
        let (mut dialed, _accepted) = connect(&a, &b).await;
        let before = table_size();
        let (blocked, ()) = tokio::join!(
            tokio::time::timeout(CLOSE_WAIT, b.listen(DEFAULT_PORT)),
            b.close()
        );
        let blocked = blocked.expect("the close must end a blocked accept");
        assert!(blocked.is_err(), "an accept beside the close must fail");
        assert!(b.is_closed(), "the node reads closed");
        assert!(
            ends(&mut dialed, ACCEPT_WAIT).await,
            "the close of the node must end the client of its dial"
        );
        assert_eq!(
            table_size(),
            before - 2,
            "the close must close the server and the client of the node"
        );
        assert!(
            b.dial(a.address(), DEFAULT_PORT).await.is_err(),
            "a dial after the close"
        );
        assert!(
            b.listen(DEFAULT_PORT).await.is_err(),
            "a listen after the close"
        );
        assert!(
            b.set_peers(Vec::new()).is_err(),
            "a peer list after the close"
        );
        assert!(b.check_relay().is_err(), "a relay check after the close");
        drop(dialed);
        assert_eq!(
            table_size(),
            before - 2,
            "the drop of a stream closes nothing twice"
        );
        a.close().await;
    });
}

/// The longest time of a dial to a peer whose client already lives.
///
/// The tunnel server knows one tunnel for each client key. A second
/// client of the same key gets no answer, or it waits 5 s for the
/// second handshake. One client for each peer needs no new handshake.
const QUICK_DIAL: Duration = Duration::from_secs(2);

/// The longest time of two first dials to one peer at one time. The
/// first dial starts the engine of the client.
const FIRST_DIALS_LIMIT: Duration = Duration::from_secs(3);

/// A second dial to one peer while the first connection lives passes
/// at once, and both streams pass bytes.
#[test]
fn lan_tailscale_tunnel_a_second_dial_beside_a_live_one_passes() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut first, accepted) = connect(&a, &b).await;
        let mut first_in = accepted.conn;
        assert!(
            pass(&mut first, &mut first_in, b"one").await,
            "the first stream"
        );
        let started = Instant::now();
        let (mut second, accepted) = connect(&a, &b).await;
        let took = started.elapsed();
        let mut second_in = accepted.conn;
        assert!(
            took < QUICK_DIAL,
            "a second dial to one peer must end inside {QUICK_DIAL:?}: {took:?}"
        );
        assert!(
            pass(&mut first, &mut first_in, b"first").await,
            "the first stream must pass bytes beside the second"
        );
        assert!(
            pass(&mut second, &mut second_in, b"second").await,
            "the second stream must pass bytes"
        );
        a.close().await;
        b.close().await;
    });
}

/// A dial at once after the close of a connection to one peer passes
/// at once.
#[test]
fn lan_tailscale_tunnel_a_redial_after_a_close_passes_at_once() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut first, accepted) = connect(&a, &b).await;
        let mut first_in = accepted.conn;
        assert!(
            pass(&mut first, &mut first_in, b"one").await,
            "the first stream"
        );
        drop(first);
        drop(first_in);
        let started = Instant::now();
        let (mut again, accepted) = connect(&a, &b).await;
        let took = started.elapsed();
        let mut again_in = accepted.conn;
        assert!(
            took < QUICK_DIAL,
            "a redial after a close must end inside {QUICK_DIAL:?}: {took:?}"
        );
        assert!(
            pass(&mut again, &mut again_in, b"again").await,
            "the new stream must pass bytes"
        );
        a.close().await;
        b.close().await;
    });
}

/// Two dials to one peer at one time both pass.
#[test]
fn lan_tailscale_tunnel_two_dials_to_one_peer_at_one_time_both_pass() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let started = Instant::now();
        let (in_one, in_two, out_one, out_two) = tokio::join!(
            tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT)),
            tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT)),
            tokio::time::timeout(ACCEPT_WAIT, b.dial(a.address(), DEFAULT_PORT)),
            tokio::time::timeout(ACCEPT_WAIT, b.dial(a.address(), DEFAULT_PORT)),
        );
        let took = started.elapsed();
        let mut out_one = out_one
            .expect("the first dial must end")
            .unwrap_or_else(|e| panic!("the first dial must pass: {e}"));
        let mut out_two = out_two
            .expect("the second dial must end")
            .unwrap_or_else(|e| panic!("the second dial must pass: {e}"));
        let in_one = in_one.expect("an accept must end").expect("an accept");
        let in_two = in_two.expect("an accept must end").expect("an accept");
        assert!(
            took < FIRST_DIALS_LIMIT,
            "two dials at one time must end inside {FIRST_DIALS_LIMIT:?}: {took:?}"
        );
        // The two accepts can take the two connections in either order.
        // Each dialed stream sends its own mark, and the test reads one
        // mark on each accepted stream.
        out_one.write_all(b"1").await.expect("a write");
        out_two.write_all(b"2").await.expect("a write");
        let mut marks = Vec::new();
        for mut conn in [in_one.conn, in_two.conn] {
            use tokio::io::AsyncReadExt;
            let mut mark = [0u8; 1];
            tokio::time::timeout(LINE_WAIT, conn.read_exact(&mut mark))
                .await
                .expect("a mark must arrive")
                .expect("a mark");
            marks.push(mark[0]);
        }
        marks.sort_unstable();
        assert_eq!(marks, b"12", "each stream must pass its bytes");
        a.close().await;
        b.close().await;
    });
}

/// Two relay checks at one time run one after the other, and both pass.
///
/// The tunnel server knows one tunnel for each client key. Two clients
/// of the check key at one time do not both pass. One lock lets one
/// check run at a time. The hold of the test build keeps the dial of
/// the first check. The second check must then wait, and it makes no
/// client. After the release, both checks pass.
#[test]
fn lan_tailscale_tunnel_two_relay_checks_at_one_time_both_pass() {
    let region = start_test_relay();
    let node = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || node.state_sync() == StackState::Joined),
        "the first relay check must pass"
    );
    let (one, two, held, before, during) = std::thread::scope(|scope| {
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldArm() }, 0);
        let one = scope.spawn(|| node.check_relay());
        // SAFETY: the call takes one number.
        let held = unsafe { TailcatTestDialHoldWait(HOLD_WAIT_MS) } == 1;
        let before = table_size();
        let two = scope.spawn(|| node.check_relay());
        std::thread::sleep(Duration::from_secs(1));
        let during = table_size();
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldRelease() }, 0);
        (
            one.join().expect("the first check must not panic"),
            two.join().expect("the second check must not panic"),
            held,
            before,
            during,
        )
    });
    assert!(held, "the first check must reach the hold");
    assert_eq!(
        during, before,
        "the second check must wait for the first one and make no client"
    );
    assert!(
        one.is_ok() && two.is_ok(),
        "both checks must pass: {one:?}, {two:?}"
    );
}

/// A dial that its caller dropped before its end leaves no descriptor
/// and no client.
///
/// The hold of the test build keeps a passed dial before its return.
/// The caller drops the dial there. After the release, the count of
/// descriptors and the table of the overlay fall back.
#[test]
fn lan_tailscale_tunnel_a_dropped_dial_leaves_no_descriptor() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || b.state_sync() == StackState::Joined
            && a.state_sync() == StackState::Joined),
        "the first relay checks must pass"
    );
    link_nodes(&a, &b);
    rt.block_on(async {
        // A first connection makes the client of the entry.
        let (first, accepted) = connect(&a, &b).await;
        drop((first, accepted));
        // The cleanup of the first connection ends before the count.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let settled = |fds: usize| wait_until(CLOSE_WAIT, || open_fds() <= fds);
        let (fds, table) = (open_fds(), table_size());
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldArm() }, 0);
        let dialing = b.dial(a.address(), DEFAULT_PORT);
        let dropped = tokio::time::timeout(Duration::from_millis(1), dialing);
        // SAFETY: the call takes one number.
        let held = tokio::task::spawn_blocking(|| unsafe { TailcatTestDialHoldWait(HOLD_WAIT_MS) });
        assert!(
            dropped.await.is_err(),
            "the dial must not end before the hold"
        );
        assert_eq!(
            held.await.expect("the wait"),
            1,
            "the dial must reach the hold"
        );
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldRelease() }, 0);
        // The connection waits in the queue of a. A listen call takes it,
        // and its drop closes the end of a.
        let taken = tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT))
            .await
            .expect("the accept must end")
            .expect("the accept");
        drop(taken);
        assert!(
            settled(fds),
            "a dropped dial must leave no descriptor: {} of {fds}",
            open_fds()
        );
        assert_eq!(table_size(), table, "a dropped dial must leave no client");
        a.close().await;
        b.close().await;
    });
}

/// A listen call that its caller dropped takes no connection. The next
/// listen call gets it.
#[test]
fn lan_tailscale_tunnel_a_dropped_listen_loses_no_connection() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let waited = tokio::time::timeout(Duration::from_millis(300), a.listen(DEFAULT_PORT)).await;
        assert!(waited.is_err(), "no connection comes before the dial");
        let mut dialed = tokio::time::timeout(ACCEPT_WAIT, b.dial(a.address(), DEFAULT_PORT))
            .await
            .expect("the dial must end")
            .unwrap_or_else(|e| panic!("b must reach a: {e}"));
        let accepted = tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT))
            .await
            .expect("the next listen call must get the connection")
            .expect("the accept");
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"kept").await,
            "the bytes must pass"
        );
        a.close().await;
        b.close().await;
    });
}

/// The count of connections that wait in the accept queue of the
/// queue test.
const QUEUED_CONNS: usize = 3;

/// Give the open descriptors of the process.
///
/// The list of the descriptor folder also names the descriptor of its
/// own read. The call drops each number that is not open after the
/// read.
fn open_fd_set() -> std::collections::BTreeSet<c_int> {
    std::fs::read_dir("/dev/fd")
        .expect("the descriptor list must read")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect::<Vec<c_int>>()
        .into_iter()
        .filter(|fd| fd_is_open(*fd))
        .collect()
}

/// Give whether the descriptor `fd` is open.
fn fd_is_open(fd: c_int) -> bool {
    // SAFETY: the call reads the flags of one descriptor number, and it
    // changes nothing.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

/// The close of a node closes each connection that waits in its accept
/// queue.
///
/// A first connection of B to A makes the client of B, and it ends.
/// B then dials A three times, and A has no listen call. The
/// connections wait in the queue of A. B drops its ends. The
/// descriptors that are open now and were not open before the three
/// dials are the queue of A. Their count is three or more. After the
/// close of A, each one of them must be closed, while the node value
/// still lives.
#[test]
fn lan_tailscale_tunnel_a_node_close_closes_its_queued_connections() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    let before = rt.block_on(async {
        let (first, accepted) = connect(&a, &b).await;
        drop((first, accepted));
        settled_counts();
        open_fd_set()
    });
    let dialed = rt.block_on(async {
        let mut dialed = Vec::new();
        for _ in 0..QUEUED_CONNS {
            let conn = tokio::time::timeout(ACCEPT_WAIT, b.dial(a.address(), DEFAULT_PORT))
                .await
                .expect("the dial must end")
                .unwrap_or_else(|e| panic!("b must reach a: {e}"));
            dialed.push(conn);
        }
        dialed
    });
    drop(dialed);
    settled_counts();
    let queued: Vec<c_int> = open_fd_set().difference(&before).copied().collect();
    assert!(
        queued.len() >= QUEUED_CONNS,
        "the queue of a must hold {QUEUED_CONNS} descriptors: {queued:?}"
    );
    rt.block_on(a.close());
    let ended = wait_until(CLOSE_WAIT, || queued.iter().all(|fd| !fd_is_open(*fd)));
    println!(
        "the close ended {} descriptors: {queued:?}",
        queued.iter().filter(|fd| !fd_is_open(**fd)).count()
    );
    assert!(
        ended,
        "the close must close each queued connection: open {:?}",
        queued
            .iter()
            .filter(|fd| fd_is_open(**fd))
            .collect::<Vec<_>>()
    );
    drop(a);
    rt.block_on(b.close());
}

/// A closed node reads the state `Stopped` and lists no path.
///
/// B dials A, so B holds a path out to A and A holds a path in from B.
/// A closes first, while the connection lives: A must drop its path in.
/// B then closes and must drop its path out.
#[test]
fn lan_tailscale_tunnel_a_closed_node_reads_stopped_and_no_path() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    let online = |node: &TailcatNode| {
        node.peers_sync()
            .first()
            .is_some_and(|peer| peer.presence == "online")
    };
    let no_path = |node: &TailcatNode| {
        node.peers_sync()
            .iter()
            .all(|peer| peer.presence == "unknown" && peer.path.is_none())
    };
    rt.block_on(async {
        let (_dialed, _accepted) = connect(&a, &b).await;
        assert!(
            wait_until(PEER_WAIT, || online(&a) && online(&b)),
            "a must list b by its path in, and b must list a by its path out: {:?} {:?}",
            a.peers_sync(),
            b.peers_sync()
        );
        a.close().await;
        assert_eq!(
            a.state_sync(),
            StackState::Stopped,
            "a closed node reads stopped"
        );
        assert!(
            no_path(&a),
            "a closed node lists no path in: {:?}",
            a.peers_sync()
        );
        b.close().await;
        assert_eq!(
            b.state_sync(),
            StackState::Stopped,
            "a closed node reads stopped"
        );
        assert!(
            no_path(&b),
            "a closed node lists no path out: {:?}",
            b.peers_sync()
        );
    });
}

/// A relay check that ends after the close of its node publishes
/// nothing.
///
/// The hold of the test build keeps the dial of the first check of a
/// new node. The node closes, and the test then releases the dial. The
/// state must stay `Stopped`.
#[test]
fn lan_tailscale_tunnel_a_watch_result_after_the_close_is_dropped() {
    let region = start_test_relay();
    let rt = runtime();
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestDialHoldArm() }, 0);
    let node = start_node(&region);
    // SAFETY: the call takes one number.
    let held = unsafe { TailcatTestDialHoldWait(HOLD_WAIT_MS) } == 1;
    rt.block_on(node.close());
    let closed = node.state_sync();
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestDialHoldRelease() }, 0);
    assert!(held, "the first check must reach the hold");
    assert_eq!(closed, StackState::Stopped, "a closed node reads stopped");
    let changed = wait_until(Duration::from_secs(3), || {
        node.state_sync() != StackState::Stopped
    });
    assert!(
        !changed,
        "a check after the close must publish nothing: {:?}",
        node.state_sync()
    );
}

/// A peer list with a bad client key changes nothing.
///
/// A and B dial each other. A then holds a client of its entry of B,
/// and an accepted connection of B. A then gets a list with two
/// entries. One is the entry of another Point C, with another address,
/// name, and key. The other entry has a client key that is not valid. The allow call refuses the
/// list. A still lists B by its old name and address. Both connections
/// still pass bytes. A dials B again at once on the old client. A new
/// connection of B names the address of B, so A still holds the old
/// client key of B.
#[test]
fn lan_tailscale_tunnel_a_refused_peer_list_keeps_the_old_entries() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    let c = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut from_b, accepted) = connect(&a, &b).await;
        let mut in_a = accepted.conn;
        let (mut from_a, accepted) = connect(&b, &a).await;
        let mut in_b = accepted.conn;
        let (c_key, _) = new_keys();
        let (own, _) = new_keys();
        let replacement = entry_of(&c, "c", &c_key, &own);
        let mut bad = entry_of(&c, "d", &own, &own);
        bad.client_key = "nodekey:zz".to_owned();
        assert!(
            a.set_peers(vec![replacement, bad]).is_err(),
            "a bad client key must fail"
        );
        let peers = a.peers_sync();
        assert_eq!(peers.len(), 1, "a must keep its entry: {peers:?}");
        assert_eq!(peers[0].name, "b", "a must keep the name of b");
        assert_eq!(peers[0].address, b.address(), "a must keep the entry of b");
        assert!(
            pass(&mut from_b, &mut in_a, b"kept in").await,
            "the connection of b to a must pass bytes"
        );
        assert!(
            pass(&mut from_a, &mut in_b, b"kept out").await,
            "the connection of a to b must pass bytes"
        );
        let started = Instant::now();
        let (_again_out, _accepted) = connect(&b, &a).await;
        let took = started.elapsed();
        assert!(
            took < QUICK_DIAL,
            "a must dial b on its old client inside {QUICK_DIAL:?}: {took:?}"
        );
        let (_again_in, accepted) = connect(&a, &b).await;
        assert_eq!(
            accepted.peer_address.as_deref(),
            Some(b.address()),
            "a must keep the client key of b"
        );
        a.close().await;
        b.close().await;
        c.close().await;
    });
}

/// Give the allow calls and the drop calls of the tunnel servers since
/// the last read, in their order. The text holds `a` for an allow call
/// and `d` for a drop call. The read clears the record.
fn call_order() -> String {
    let mut out = vec![0u8; TEXT_BUFFER];
    // SAFETY: the buffer is writable and carries its true length.
    let rc = unsafe { TailcatTestCallOrder(out.as_mut_ptr().cast(), TEXT_BUFFER as c_int) };
    assert_eq!(rc, 0, "the call order must read");
    text_of(&out)
}

/// One failed drop stops no other drop. A later call drops the key
/// again. Each call gives the allow list to the server before its
/// drops.
///
/// B and C dial A. The test build fails the next drop. A then removes
/// both. The call fails, and the connection of the other key ends. A
/// second call drops the failed key, and its connection ends too. The
/// test build records the allow calls and the drop calls of the server
/// of A in their order.
#[test]
fn lan_tailscale_tunnel_a_failed_drop_stops_no_other_drop() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    let c = start_node(&region);
    let (b_out, _) = new_keys();
    let (c_out, _) = new_keys();
    let (a_out, _) = new_keys();
    a.set_peers(vec![
        entry_of(&b, "b", &b_out, &a_out),
        entry_of(&c, "c", &c_out, &a_out),
    ])
    .expect("the peers of a must set");
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    c.set_peers(vec![entry_of(&a, "a", &a_out, &c_out)])
        .expect("the peers of c must set");
    rt.block_on(async {
        let (_from_b, in_b) = connect(&a, &b).await;
        let (_from_c, in_c) = connect(&a, &c).await;
        let mut ins = [in_b.conn, in_c.conn];
        // SAFETY: the call takes one number.
        unsafe { TailcatTestFailNextDrops(1) };
        call_order();
        assert!(
            a.set_peers(Vec::new()).is_err(),
            "a failed drop must fail the call"
        );
        assert_eq!(
            call_order(),
            "add",
            "the call gives the allow list before its two drops"
        );
        let mut open = Vec::new();
        for (index, conn) in ins.iter_mut().enumerate() {
            if !ends(conn, LINE_WAIT).await {
                open.push(index);
            }
        }
        assert_eq!(open.len(), 1, "the other drop must end its connection");
        a.set_peers(Vec::new())
            .expect("a later call must drop the failed key");
        assert_eq!(
            call_order(),
            "ad",
            "the later call gives the allow list before its drop"
        );
        assert!(
            ends(&mut ins[open[0]], LINE_WAIT).await,
            "the later drop must end the other connection"
        );
        a.close().await;
        b.close().await;
        c.close().await;
    });
}

/// A dial that ends after the removal of its peer gives an error.
///
/// The hold of the test build keeps a passed dial of B before its
/// return. B then removes A. After the release, the dial must fail.
#[test]
fn lan_tailscale_tunnel_a_dial_after_the_removal_of_its_peer_fails() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || b.state_sync() == StackState::Joined
            && a.state_sync() == StackState::Joined),
        "the first relay checks must pass"
    );
    link_nodes(&a, &b);
    rt.block_on(async {
        let (first, accepted) = connect(&a, &b).await;
        drop((first, accepted));
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldArm() }, 0);
        let dialing = b.dial(a.address(), DEFAULT_PORT);
        let removing = async {
            // SAFETY: the call takes one number.
            let held =
                tokio::task::spawn_blocking(|| unsafe { TailcatTestDialHoldWait(HOLD_WAIT_MS) })
                    .await
                    .expect("the wait");
            b.set_peers(Vec::new()).expect("b must remove a");
            // SAFETY: the call takes no argument.
            assert_eq!(unsafe { TailcatTestDialHoldRelease() }, 0);
            held
        };
        let (dialed, held) = tokio::join!(tokio::time::timeout(ACCEPT_WAIT, dialing), removing);
        assert_eq!(held, 1, "the dial must reach the hold");
        let dialed = dialed.expect("the dial must end");
        assert!(
            dialed.is_err(),
            "a dial that ends after the removal of its peer must fail"
        );
        a.close().await;
        b.close().await;
    });
}

/// A dial that ends after a new credential of its peer gives an error.
///
/// The hold of the test build keeps a passed dial of B before its
/// return. B then gets the entry of A with the same token and a new
/// own client key. The address stays the same. The entry then needs a new
/// client, so B closes the old one. After the release, the dial of the
/// old client must fail.
#[test]
fn lan_tailscale_tunnel_a_dial_after_a_new_credential_of_its_peer_fails() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || b.state_sync() == StackState::Joined
            && a.state_sync() == StackState::Joined),
        "the first relay checks must pass"
    );
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    let (b_new, _) = new_keys();
    a.set_peers(vec![
        entry_of(&b, "b", &b_out, &a_out),
        entry_of(&b, "b2", &b_new, &a_out),
    ])
    .expect("the peers of a must set");
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    rt.block_on(async {
        let (first, accepted) = connect(&a, &b).await;
        drop((first, accepted));
        // SAFETY: the call takes no argument.
        assert_eq!(unsafe { TailcatTestDialHoldArm() }, 0);
        let dialing = b.dial(a.address(), DEFAULT_PORT);
        let changing = async {
            // SAFETY: the call takes one number.
            let held =
                tokio::task::spawn_blocking(|| unsafe { TailcatTestDialHoldWait(HOLD_WAIT_MS) })
                    .await
                    .expect("the wait");
            b.set_peers(vec![entry_of(&a, "a", &a_out, &b_new)])
                .expect("b must take the new credential of a");
            // SAFETY: the call takes no argument.
            assert_eq!(unsafe { TailcatTestDialHoldRelease() }, 0);
            held
        };
        let (dialed, held) = tokio::join!(tokio::time::timeout(ACCEPT_WAIT, dialing), changing);
        assert_eq!(held, 1, "the dial must reach the hold");
        let dialed = dialed.expect("the dial must end");
        assert!(
            dialed.is_err(),
            "a dial that ends after a new credential of its peer must fail"
        );
        assert_eq!(b.peers_sync()[0].address, a.address(), "the address stays");
        a.close().await;
        b.close().await;
    });
}

/// `set_peers` drops a removed Point, and the node closes its tunnels.
///
/// B dials A. A then removes B: its allow list loses the client key of
/// B, and the drop closes the accepted connection. The accepted end
/// reads the end of the stream, as a normal close. B removes A: B closes
/// the client of its dial, and the dialed end reads the end of the
/// stream. The peer lists are empty after it.
#[test]
fn lan_tailscale_tunnel_set_peers_drops_a_removed_point() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut dialed, accepted) = connect(&a, &b).await;
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"live").await,
            "the bytes must pass"
        );
        a.set_peers(Vec::new()).expect("a must remove b");
        assert!(
            ends(&mut conn, ACCEPT_WAIT).await,
            "the drop must end the accepted connection of a removed Point"
        );
        assert!(a.peers_sync().is_empty(), "a lists no peer");
        b.set_peers(Vec::new()).expect("b must remove a");
        assert!(
            ends(&mut dialed, ACCEPT_WAIT).await,
            "the removal must end the dialed connection to a removed Point"
        );
        assert!(b.peers_sync().is_empty(), "b lists no peer");
        a.close().await;
        b.close().await;
    });
}

/// A node reads the path of each tunnel and the state of its relay.
///
/// The first relay check of a node passes, so the state reads joined.
/// After a dial of B to A, each node lists the other as online with a
/// path. The node B dialed, so it also has the latency.
#[test]
fn lan_tailscale_tunnel_a_node_reads_its_paths_and_its_relay_state() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || a.state_sync() == StackState::Joined),
        "the first relay check must pass: {:?}",
        a.state_sync()
    );
    assert_eq!(
        a.self_addrs_sync(),
        [a.address()
            .parse::<std::net::IpAddr>()
            .expect("the address")]
    );
    link_nodes(&a, &b);
    let offline = a.peers_sync();
    assert_eq!(offline.len(), 1, "{offline:?}");
    assert_eq!(offline[0].presence, "unknown", "no tunnel yet");
    assert_eq!(offline[0].address, b.address());
    rt.block_on(async {
        let (_dialed, _accepted) = connect(&a, &b).await;
        let online = |node: &TailcatNode, latency: bool| {
            node.peers_sync().first().is_some_and(|peer| {
                peer.presence == "online"
                    && peer.path.is_some()
                    && (!latency || peer.latency_ms.is_some())
            })
        };
        assert!(
            wait_until(PEER_WAIT, || online(&a, false)),
            "a must list b as online: {:?}",
            a.peers_sync()
        );
        assert!(
            wait_until(PEER_WAIT, || online(&b, true)),
            "b must list a as online with a latency: {:?}",
            b.peers_sync()
        );
        a.close().await;
        b.close().await;
    });
}

/// The wait for a path change: two path reads and the bound of a read,
/// with some margin.
const PATH_CHANGE_WAIT: Duration = Duration::from_secs(20);

/// The wait for the end of a gone tunnel out: three failed path reads.
/// In the worst case the loss comes right after a passed read. The three
/// failed reads then end 7 s, 12 s, and 17 s after it. The wait adds a
/// margin.
const TUNNEL_OUT_END_WAIT: Duration = Duration::from_secs(25);

/// The code of the relay region of the test relay server.
fn region_code(region: &str) -> String {
    let region: serde_json::Value = serde_json::from_str(region).expect("the region is JSON");
    region["RegionCode"]
        .as_str()
        .expect("the region has a code")
        .to_owned()
}

/// The one peer of `node`, as the node lists it now.
fn only_peer(node: &TailcatNode) -> lptr_transport::stack::OverlayPeer {
    let peers = node.peers_sync();
    assert_eq!(peers.len(), 1, "one peer: {peers:?}");
    peers.into_iter().next().expect("one peer")
}

/// Give whether the one peer of `node` is online on the path `path`
/// with the relay `relay`.
fn on_path(node: &TailcatNode, path: PathKind, relay: Option<&str>) -> bool {
    let peer = only_peer(node);
    peer.presence == "online" && peer.path == Some(path) && peer.relay.as_deref() == relay
}

/// A held tunnel reads the relay region at each end. A lifted hold
/// gives a direct path at the next reads. A gone tunnel leaves the list.
///
/// The test knob holds the tunnel on the test relay server. B dials A.
/// Each end then reads `relay` with the code of the test region within
/// two reads. Two more reads keep that path. The lift of the hold gives
/// `direct` with no relay at each end, so the read runs again. B has
/// the latency of its tunnel out. The close of A then ends the tunnel.
/// B lists A as `unknown` with no path after three failed reads.
///
/// Falsification: let `read_client_path` give `direct` for a relayed
/// path. The relay wait of B then goes RED. Let the watch thread read
/// the paths only once. The direct wait goes RED. Let `read_paths` keep
/// the row of a failed read. The last wait goes RED.
#[test]
fn lan_tailscale_tunnel_a_held_tunnel_reads_the_relay_and_a_lifted_one_reads_direct() {
    let region = start_test_relay();
    let code = region_code(&region);
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    lptr_transport::tailcat::set_test_force_relay(true);
    rt.block_on(async {
        let (_dialed, _accepted) = connect(&a, &b).await;
        for (node, name) in [(&b, "b"), (&a, "a")] {
            assert!(
                wait_until(PATH_CHANGE_WAIT, || on_path(
                    node,
                    PathKind::Relay,
                    Some(&code)
                )),
                "{name} must read the relay region: {:?}",
                node.peers_sync()
            );
        }
        std::thread::sleep(PATH_INTERVAL * 2);
        assert!(
            on_path(&b, PathKind::Relay, Some(&code)) && on_path(&a, PathKind::Relay, Some(&code)),
            "the hold keeps the relay: {:?} {:?}",
            b.peers_sync(),
            a.peers_sync()
        );
        lptr_transport::tailcat::set_test_force_relay(false);
        for (node, name) in [(&b, "b"), (&a, "a")] {
            assert!(
                wait_until(PATH_CHANGE_WAIT, || on_path(node, PathKind::Direct, None)),
                "{name} must read a direct path after the lift: {:?}",
                node.peers_sync()
            );
        }
        assert!(only_peer(&b).latency_ms.is_some(), "b has the latency");
        a.close().await;
        assert!(
            wait_until(TUNNEL_OUT_END_WAIT, || {
                let peer = only_peer(&b);
                peer.presence == "unknown" && peer.path.is_none()
            }),
            "the gone tunnel must leave the list: {:?}",
            b.peers_sync()
        );
        b.close().await;
    });
}

/// The row of a tunnel out ends within 25 s after the close of its
/// server node. The end comes after three failed reads, and two failed
/// reads keep the row.
///
/// B dials A, so B has a tunnel out and no tunnel in. The test reads
/// each report of B. Each report follows one path read. The close of A
/// starts right after a report, so the next read of B fails. After the
/// close, two reports keep the row `online` with its last path. Then
/// the row reads `unknown` with no path within 25 s.
///
/// Falsification: let `take_read` remove the row at the second failed
/// read in sequence. The second report after the close then reads
/// `unknown`, and the check of the two kept rows goes RED.
#[test]
fn lan_tailscale_tunnel_a_tunnel_out_ends_after_the_close_of_its_server() {
    use lptr_transport::stack::{PeerSink, PeerUpdate};
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (_dialed, _accepted) = connect(&a, &b).await;
        assert!(
            wait_until(PATH_CHANGE_WAIT, || {
                let peer = only_peer(&b);
                peer.presence == "online" && peer.latency_ms.is_some()
            }),
            "b reads its tunnel out: {:?}",
            b.peers_sync()
        );
        let (sender, reports) = std::sync::mpsc::channel::<PeerUpdate>();
        let sender = std::sync::Mutex::new(sender);
        assert!(b.watch_peers(PeerSink::new(move |update| {
            let _ = sender.lock().map(|s| s.send(update));
        })));
        while reports.try_recv().is_ok() {}
        // A report comes right after a path read. The next read starts
        // one interval later.
        let fresh = reports
            .recv_timeout(PATH_INTERVAL * 2)
            .expect("a report after a path read");
        let before = fresh.peers.first().cloned().expect("one peer");
        assert_eq!(before.presence, "online", "the last read passed");
        let closing = Instant::now();
        a.close().await;
        println!("the close of a took {:?}", closing.elapsed());
        let mut seen = Vec::new();
        while let Ok(update) =
            reports.recv_timeout(TUNNEL_OUT_END_WAIT.saturating_sub(closing.elapsed()))
        {
            let peer = update.peers.first().cloned().expect("one peer");
            let gone = peer.presence == "unknown";
            seen.push((closing.elapsed(), peer));
            if gone {
                break;
            }
        }
        let (at, gone) = seen.last().expect("a report after the close");
        assert!(
            gone.presence == "unknown" && gone.path.is_none(),
            "the row reads unknown within 25 s: {seen:?}"
        );
        let kept: Vec<_> = seen[..seen.len() - 1]
            .iter()
            .map(|(_, peer)| peer)
            .collect();
        assert!(
            kept.len() >= 2
                && kept.iter().all(|peer| peer.presence == "online"
                    && peer.path == before.path
                    && peer.relay == before.relay),
            "two failed reads keep the row with its last values: {seen:?}"
        );
        println!("the row ended {at:?} after the close start: {seen:?}");
        b.close().await;
    });
}

/// The bound of the end of a tunnel in after the close of its client.
/// It is the handshake bound of 180 s, one path read, and a margin.
const TUNNEL_IN_END_WAIT: Duration = Duration::from_secs(190);

/// The row of a tunnel in ends within 190 s after the close of its
/// client node.
///
/// B dials A, so A has a tunnel in and no tunnel out. The row of A
/// reads `online`. After the close of B, no new handshake comes. The
/// row of A then reads `unknown` with no path within 190 s.
///
/// Falsification: let `handshake_is_fresh` give true for each age. The
/// row of A then stays `online`, and the wait goes RED.
#[test]
fn lan_tailscale_tunnel_a_tunnel_in_ends_after_the_close_of_its_client() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (dialed, accepted) = connect(&a, &b).await;
        assert!(
            wait_until(PATH_CHANGE_WAIT, || {
                let peer = only_peer(&a);
                peer.presence == "online" && peer.path.is_some() && peer.latency_ms.is_none()
            }),
            "a reads its tunnel in: {:?}",
            a.peers_sync()
        );
        drop((dialed, accepted));
        b.close().await;
        let closed = Instant::now();
        assert!(
            wait_until(TUNNEL_IN_END_WAIT, || {
                let peer = only_peer(&a);
                peer.presence == "unknown" && peer.path.is_none()
            }),
            "the row of a reads unknown within 190 s: {:?}",
            a.peers_sync()
        );
        println!("the row of a ended after {:?}", closed.elapsed());
        a.close().await;
    });
}

/// With a tunnel in each direction and no Session, the row is that of
/// the tunnel of the last connection.
///
/// B dials A, then A dials B. Each node then has a tunnel in each
/// direction. Only a tunnel out has the latency. A dialed last, so its
/// row has the latency, and the row of B has none. B dials A again. The
/// rows then change sides. A list of the same peer entries again keeps
/// the row of A.
///
/// Falsification: let `overlay_peers` take the tunnel of the other
/// direction. The first wait then goes RED. Let `set_peers` drop the
/// direction of the last connection. The last check then goes RED.
#[test]
fn lan_tailscale_tunnel_with_no_session_the_row_shows_the_tunnel_of_the_last_connection() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    let set_a = || {
        a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of a must set");
    };
    set_a();
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    rt.block_on(async {
        let _first = connect(&a, &b).await;
        let _second = connect(&b, &a).await;
        let out_row = |node: &TailcatNode| only_peer(node).latency_ms.is_some();
        let in_row = |node: &TailcatNode| {
            let peer = only_peer(node);
            peer.presence == "online" && peer.path.is_some() && peer.latency_ms.is_none()
        };
        assert!(
            wait_until(PATH_CHANGE_WAIT, || out_row(&a) && in_row(&b)),
            "a dialed last: {:?} {:?}",
            a.peers_sync(),
            b.peers_sync()
        );
        let _third = connect(&a, &b).await;
        assert!(
            wait_until(PATH_CHANGE_WAIT, || out_row(&b) && in_row(&a)),
            "b dialed last: {:?} {:?}",
            a.peers_sync(),
            b.peers_sync()
        );
        set_a();
        assert!(
            in_row(&a),
            "the same entries keep the row: {:?}",
            a.peers_sync()
        );
        a.close().await;
        b.close().await;
    });
}

/// With a tunnel in each direction, the row is that of the tunnel of
/// the active Session. A later connection does not move the row, and a
/// new list of the same peer entries keeps it.
///
/// B dials A, then A dials B. A dialed last, so its row has the latency.
/// The Session of A then runs on the tunnel in, and the row of A loses
/// the latency at once. A dials B again. The row of A still has no
/// latency. A list of the same entries again keeps the row.
///
/// Falsification: let `overlay_peers` read the direction of the last
/// connection only. The first check after the Session goes RED. Let
/// `set_peers` drop the direction of the Session. The last check goes
/// RED.
#[test]
fn lan_tailscale_tunnel_the_row_shows_the_tunnel_of_the_active_session() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    let set_a = || {
        a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of a must set");
    };
    set_a();
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    rt.block_on(async {
        let _first = connect(&a, &b).await;
        let _second = connect(&b, &a).await;
        assert!(
            wait_until(PATH_CHANGE_WAIT, || only_peer(&a).latency_ms.is_some()),
            "a dialed last: {:?}",
            a.peers_sync()
        );
        let in_row = |node: &TailcatNode| {
            let peer = only_peer(node);
            peer.presence == "online" && peer.path.is_some() && peer.latency_ms.is_none()
        };
        a.carry_session(b.address(), false);
        assert!(
            in_row(&a),
            "the Session moves the row: {:?}",
            a.peers_sync()
        );
        let _third = connect(&b, &a).await;
        assert!(
            in_row(&a),
            "a later dial keeps the row: {:?}",
            a.peers_sync()
        );
        set_a();
        assert!(
            in_row(&a),
            "the same entries keep the row: {:?}",
            a.peers_sync()
        );
        a.close().await;
        b.close().await;
    });
}

/// The Session of one Point moves the row of that Point only. The row
/// of another Point on the same node stays as it is.
///
/// A links B and C. Each of B and C dials A, then A dials each. The rows
/// of B and C on A then have the latency. The test first proves both
/// directions of C. A Session of C on the tunnel in of A removes the
/// latency of the row of C. A Session of C on the tunnel out of A gives
/// the latency back. Then the Session of B runs on the tunnel in of A.
/// The row of B on A then loses the latency, and the row of C keeps it.
///
/// Falsification: let `carry_session` take each entry, not the entries
/// of the address. The last check then goes RED.
#[test]
fn lan_tailscale_tunnel_a_session_changes_the_row_of_its_point_only() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    let c = start_node(&region);
    let (a_to_b, _) = new_keys();
    let (b_to_a, _) = new_keys();
    let (a_to_c, _) = new_keys();
    let (c_to_a, _) = new_keys();
    a.set_peers(vec![
        entry_of(&b, "b", &b_to_a, &a_to_b),
        entry_of(&c, "c", &c_to_a, &a_to_c),
    ])
    .expect("the peers of a must set");
    b.set_peers(vec![entry_of(&a, "a", &a_to_b, &b_to_a)])
        .expect("the peers of b must set");
    c.set_peers(vec![entry_of(&a, "a", &a_to_c, &c_to_a)])
        .expect("the peers of c must set");
    rt.block_on(async {
        let _b_in = connect(&a, &b).await;
        let _b_out = connect(&b, &a).await;
        let _c_in = connect(&a, &c).await;
        let _c_out = connect(&c, &a).await;
        let row = |name: &str| {
            a.peers_sync()
                .into_iter()
                .find(|peer| peer.name == name)
                .expect("a must have the row")
        };
        assert!(
            wait_until(PATH_CHANGE_WAIT, || {
                row("b").latency_ms.is_some() && row("c").latency_ms.is_some()
            }),
            "a dialed b and c last: {:?}",
            a.peers_sync()
        );
        a.carry_session(c.address(), false);
        assert!(
            wait_until(PATH_CHANGE_WAIT, || row("c").latency_ms.is_none()),
            "a holds the tunnel in of c: {:?}",
            a.peers_sync()
        );
        a.carry_session(c.address(), true);
        assert!(
            wait_until(PATH_CHANGE_WAIT, || row("c").latency_ms.is_some()),
            "the row of c shows its tunnel out again: {:?}",
            a.peers_sync()
        );
        a.carry_session(b.address(), false);
        assert!(
            wait_until(PATH_CHANGE_WAIT, || row("b").latency_ms.is_none()),
            "the Session of b moves the row of b: {:?}",
            a.peers_sync()
        );
        assert!(
            row("c").latency_ms.is_some(),
            "the row of c keeps its tunnel out: {:?}",
            a.peers_sync()
        );
        a.close().await;
        b.close().await;
        c.close().await;
    });
}

/// A node of the public relay source reads the relay map of the test
/// variable.
///
/// The test serves a map with the region of the test relay. The node
/// starts on that region. A map server that closes each connection
/// makes the start fail with the cause of the failed map.
#[test]
fn lan_tailscale_tunnel_a_node_reads_the_map_of_the_test_variable() {
    let region = start_test_relay();
    let public = |url: &str| {
        // SAFETY: the test sets the variable before it starts a node.
        // The Go side keeps its own copy of the environment, and no
        // other thread of the test reads the variable.
        unsafe { std::env::set_var(MAP_URL_VAR, url) };
        TailcatNode::start(&TailcatConfig {
            relay: TailcatRelay::Public { region_id: None },
            ..node_config(&region)
        })
    };
    let node = public(&serve_relay_map(&region))
        .unwrap_or_else(|e| panic!("a node must start on the served map: {e}"));
    assert_eq!(i64::from(node.region_id()), TEST_REGION_ID);
    drop(node);
    let failed = public(&closing_map_url()).expect_err("a failed map must fail the start");
    assert!(failed.to_string().contains("relay_map_failed"), "{failed}");
}

/// A node of the public relay source lists each relay node of the map
/// that its start read. A node on a region of the caller lists the
/// relay nodes of its own token.
///
/// The map holds two regions: the region of the test relay and one more
/// region with another node. The node starts on the first region. Its
/// list still holds the node of the second region, with the five fields
/// of the map. A port of 0 reads 443.
///
/// Falsification: let `TailcatServerRelays` give the nodes of the region
/// of the server only. The node of the second region is then missing,
/// and the test goes RED.
#[test]
fn lan_tailscale_tunnel_a_public_node_lists_each_relay_node_of_its_map() {
    use lptr_transport::tailcat::{RelayNode, set_test_map_url, token_facts};
    let region: serde_json::Value = serde_json::from_str(&start_test_relay()).expect("JSON");
    let mut other = region.clone();
    other["RegionID"] = serde_json::json!(TEST_REGION_ID + 1);
    other["RegionCode"] = serde_json::json!("other");
    other["Nodes"][0]["RegionID"] = serde_json::json!(TEST_REGION_ID + 1);
    other["Nodes"][0]["HostName"] = serde_json::json!("relay-b.example.com");
    other["Nodes"][0]["IPv4"] = serde_json::json!("192.0.2.20");
    other["Nodes"][0]["IPv6"] = serde_json::json!("2001:db8::20");
    other["Nodes"][0]["DERPPort"] = serde_json::json!(0);
    other["Nodes"][0]["CertName"] = serde_json::json!("relay-b.example.com");
    set_test_map_url(&serve_relay_map_of(&[region.clone(), other.clone()]));
    let node = TailcatNode::start(&TailcatConfig {
        relay: TailcatRelay::Public {
            region_id: Some(TEST_REGION_ID as i32),
        },
        ..node_config(&region.to_string())
    })
    .unwrap_or_else(|e| panic!("a node must start on the served map: {e}"));
    assert_eq!(i64::from(node.region_id()), TEST_REGION_ID);
    let node_of = |region: &serde_json::Value, port: u16| RelayNode {
        host: region["Nodes"][0]["HostName"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        ipv4: region["Nodes"][0]["IPv4"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        ipv6: region["Nodes"][0]["IPv6"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        port,
        cert_name: region["Nodes"][0]["CertName"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    };
    let own_port = region["Nodes"][0]["DERPPort"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .expect("the region names its port");
    assert_eq!(
        node.relay_nodes(),
        [node_of(&region, own_port), node_of(&other, 443)],
        "the list holds each node of the map in the order of the regions"
    );
    drop(node);

    let own = start_node(&region.to_string());
    let facts = token_facts(&own.token()).expect("the own token reads");
    assert!(
        !facts.relays.is_empty(),
        "the own token holds its relay node"
    );
    assert_eq!(own.relay_nodes(), facts.relays, "no map: the own token");
}

/// The count of regions of the large relay map.
const LARGE_MAP_REGIONS: usize = 300;

/// A node of the public relay source starts on a relay map of 300
/// regions. The node lists each relay node of the map.
///
/// Each region holds one relay node. The answer of the library for this
/// map is larger than 64 KiB.
///
/// Falsification: set the text buffer of the library calls to 64 KiB.
/// The start then fails with ERANGE, and the test goes RED.
#[test]
fn lan_tailscale_tunnel_a_public_node_starts_on_a_map_of_300_regions() {
    use lptr_transport::tailcat::set_test_map_url;
    let region: serde_json::Value = serde_json::from_str(&start_test_relay()).expect("JSON");
    let mut regions = vec![region.clone()];
    for index in 1..LARGE_MAP_REGIONS {
        let id = TEST_REGION_ID + index as i64;
        let mut other = region.clone();
        other["RegionID"] = serde_json::json!(id);
        other["RegionCode"] = serde_json::json!(format!("rgn{index:04}"));
        other["Nodes"][0]["RegionID"] = serde_json::json!(id);
        other["Nodes"][0]["HostName"] = serde_json::json!("localhost");
        other["Nodes"][0]["IPv4"] = serde_json::json!("127.0.0.1");
        other["Nodes"][0]["IPv6"] = serde_json::json!("");
        other["Nodes"][0]["DERPPort"] = serde_json::json!(if index % 2 == 0 { 443 } else { 3478 });
        other["Nodes"][0]["CertName"] = serde_json::json!("");
        regions.push(other);
    }
    set_test_map_url(&serve_relay_map_of(&regions));
    let node = TailcatNode::start(&TailcatConfig {
        relay: TailcatRelay::Public {
            region_id: Some(TEST_REGION_ID as i32),
        },
        ..node_config(&region.to_string())
    })
    .unwrap_or_else(|e| panic!("a node must start on a map of 300 regions: {e}"));
    assert_eq!(
        node.relay_nodes().len(),
        LARGE_MAP_REGIONS,
        "the list holds the relay node of each region"
    );
    drop(node);
}

/// A failed relay check twice gives the state `error` with its cause.
/// One failed check changes no state.
///
/// One node has a relay region on a listener that accepts and gives no
/// answer: the cause is `relay_refused`. One node has a relay region on
/// a closed port: the cause is `relay_unreachable`.
#[test]
fn lan_tailscale_tunnel_failed_relay_checks_name_their_cause() {
    let region: serde_json::Value = serde_json::from_str(&start_test_relay()).expect("JSON");
    let on_port = |port: u16| {
        let mut dead = region.clone();
        dead["Nodes"][0]["DERPPort"] = serde_json::json!(port);
        dead["Nodes"][0]["STUNPort"] = serde_json::json!(-1);
        start_node(&dead.to_string())
    };
    let closed_port = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
        socket.local_addr().expect("the address").port()
    };
    let started = Instant::now();
    let refused = on_port(silent_listener_port());
    let unreachable = on_port(closed_port);
    // The first check of each node ends at its bound of 15 s. The
    // second check ends 5 s later at the earliest. One failed check
    // changes no state.
    std::thread::sleep(ONE_FAILURE_AT.saturating_sub(started.elapsed()));
    for node in [&refused, &unreachable] {
        assert_eq!(
            node.state_sync(),
            StackState::Joining,
            "one failed relay check must change no state"
        );
    }
    let error = |cause: &str| StackState::Error(cause.to_owned());
    assert!(
        wait_until(RELAY_CAUSE_WAIT, || refused.state_sync()
            == error("relay_refused")),
        "a relay that takes the connection and carries nothing: {:?}",
        refused.state_sync()
    );
    assert!(
        wait_until(RELAY_CAUSE_WAIT, || unreachable.state_sync()
            == error("relay_unreachable")),
        "a relay on a closed port: {:?}",
        unreachable.state_sync()
    );
}

/// A time between the end of the first failed check of a node and the
/// end of its second check.
const ONE_FAILURE_AT: Duration = Duration::from_secs(25);

/// The wait for the cause of two failed relay checks. Each check ends
/// at its bound of 15 s.
const RELAY_CAUSE_WAIT: Duration = Duration::from_secs(90);

/// The count of relay checks of the leak test.
const CHECK_CYCLES: usize = 500;

/// The room of the Go thread pool above a base thread count.
///
/// The Go runtime keeps each OS thread that it made, and it never ends
/// an idle one. The thread count can therefore rise by a few threads
/// after a base, and stay there. A thread for each check or each ping
/// makes the count rise by the number of checks or pings. That number
/// is far above this room.
const GO_THREAD_POOL_ROOM: usize = 16;

/// 500 relay checks leave no descriptor, no goroutine, and no thread for
/// each check.
///
/// The test reads the three counts after the first check, runs 500
/// checks, and waits until each count falls back. The descriptor and
/// goroutine counts must fall to their base. The thread count must fall
/// to its base plus [`GO_THREAD_POOL_ROOM`], because the Go runtime
/// keeps its idle threads.
#[test]
#[ignore = "long: 500 checks take about 44 minutes; each check in a row waits about 5 s \
            for the second handshake of the check key"]
fn lan_tailscale_tunnel_five_hundred_relay_checks_leave_nothing() {
    let region = start_test_relay();
    let node = start_node(&region);
    assert!(
        wait_until(PEER_WAIT, || node.state_sync() == StackState::Joined),
        "the first relay check must pass"
    );
    node.check_relay().expect("a warm check");
    let (fds, goroutines, threads) = (open_fds(), go_routines(), os_threads());
    let started = Instant::now();
    for cycle in 0..CHECK_CYCLES {
        node.check_relay()
            .unwrap_or_else(|e| panic!("check {cycle} must pass: {e}"));
    }
    let took = started.elapsed();
    let fell = wait_until(CLOSE_WAIT, || {
        open_fds() <= fds
            && go_routines() <= goroutines
            && os_threads() <= threads + GO_THREAD_POOL_ROOM
    });
    assert!(
        fell,
        "the counts must fall back after {CHECK_CYCLES} checks in {took:?}: \
         descriptors {} of {fds}, goroutines {} of {goroutines}, threads {} of {threads}",
        open_fds(),
        go_routines(),
        os_threads()
    );
    println!(
        "{CHECK_CYCLES} checks took {took:?}; descriptors {fds}, goroutines {goroutines}, threads {threads}"
    );
}

/// Give the count of the goroutines of the Go runtime.
fn go_routines() -> c_int {
    // SAFETY: the call takes no argument and reads one count.
    unsafe { TailcatTestGoroutines() }
}

/// Give the count of the threads of the process.
fn os_threads() -> usize {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/task")
            .expect("the thread list must read")
            .count()
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: the structure is plain data, so zero bytes are valid.
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as c_int;
        // SAFETY: the buffer is writable and has the size of the
        // structure that the call writes.
        let read = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTASKINFO,
                0,
                (&mut info as *mut libc::proc_taskinfo).cast(),
                size,
            )
        };
        assert_eq!(read, size, "the task facts must read");
        info.pti_threadnum as usize
    }
}

/// Take the test relay of the region `region` down, or bring it back.
fn set_relay_down(region: &str, down: bool) {
    let region: serde_json::Value = serde_json::from_str(region).expect("the region is JSON");
    let port = region["Nodes"][0]["DERPPort"]
        .as_i64()
        .and_then(|p| c_int::try_from(p).ok())
        .expect("the region names its relay port");
    // SAFETY: the call takes two numbers.
    let rc = unsafe { TailcatTestRelaySetDown(port, c_int::from(down)) };
    assert_eq!(rc, 0, "the test relay must change its state");
}

/// The wait of the take-down test for the end of the take-down while
/// the accept of the relay holds.
const TAKE_DOWN_WAIT: Duration = Duration::from_millis(500);

/// The take-down of the test relay ends a connection that its accept
/// took beside the take-down.
///
/// The hold of the test build keeps the accept of a new TCP connection.
/// The hold stands after the read of the down mark. The take-down of the relay starts
/// beside it. The test lets the accept go on, and the take-down ends.
/// The connection must then read the end of the stream.
#[test]
fn lan_tailscale_tunnel_a_take_down_of_the_test_relay_ends_an_accepted_connection() {
    use std::os::fd::AsRawFd;
    let region = start_test_relay();
    let value: serde_json::Value = serde_json::from_str(&region).expect("the region is JSON");
    let port = value["Nodes"][0]["DERPPort"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .expect("the region names its relay port");
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestRelayAcceptHoldArm() }, 0);
    let conn = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the relay connect");
    // SAFETY: the call takes one number.
    let held = unsafe { TailcatTestRelayAcceptHoldWait(HOLD_WAIT_MS) } == 1;
    let downing = {
        let region = region.clone();
        std::thread::spawn(move || set_relay_down(&region, true))
    };
    // The take-down runs until its end, or until it waits for the held
    // accept.
    wait_until(TAKE_DOWN_WAIT, || downing.is_finished());
    // SAFETY: the call takes no argument.
    assert_eq!(unsafe { TailcatTestRelayAcceptHoldRelease() }, 0);
    join_within(downing, CLOSE_WAIT, "the take-down");
    let ended = reads_eof(conn.as_raw_fd(), LINE_WAIT);
    set_relay_down(&region, false);
    assert!(held, "the accept must reach the hold");
    assert!(
        ended,
        "the take-down must end the connection of the held accept"
    );
}

/// Send one ping of the library from the client `client` to its server.
/// Give the time of the call, and the error text of a failed ping.
fn client_ping(client: c_int, bound_ms: c_int) -> (Duration, Result<(), String>) {
    let started = Instant::now();
    let mut latency: c_int = 0;
    // SAFETY: the out value and the buffer are writable, and the buffer
    // carries its true length.
    let done = plain_call(|err, err_len| unsafe {
        TailcatTestClientPing(client, bound_ms, &mut latency, err, err_len)
    })
    .map_err(|(rc, e)| format!("code {rc}: {e}"));
    (started.elapsed(), done)
}

/// The bound of one ping of the ping test.
const PING_BOUND_MS: c_int = 3_000;

/// The count of pings in a row of the ping test.
const PING_CYCLES: usize = 500;

/// A ping of a live client does not read the state of the relay.
///
/// The library closes its wait for the first answer of the server, and
/// it never opens it again. Each later ping of the same client then
/// passes at once, also while the relay is down. A relay check
/// therefore cannot be a ping of one long-lived client.
///
/// The test takes the test relay down. A new client then cannot dial,
/// which shows that the relay carries nothing. A ping of the live
/// client still passes. The relay comes back, and a new client dials
/// again. 500 pings of the live client then leave no descriptor, no
/// goroutine, and no thread for each ping. The thread count has the
/// room of [`GO_THREAD_POOL_ROOM`].
#[test]
fn lan_tailscale_tunnel_a_ping_of_a_live_client_does_not_read_the_relay() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let (key, _) = new_keys();
    let (fresh_key, _) = new_keys();
    let publics: Vec<String> = [&key, &fresh_key]
        .iter()
        .map(|k| key_public(k).expect("the public key"))
        .collect();
    allow_keys(server, &[&publics[0], &publics[1]]);
    let accepting = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) = dial_args_ok(&token, &key);
    let (peer, _) = join_within(accepting, ACCEPT_WAIT, "the accept thread").expect("the accept");
    let (took, first) = client_ping(client, PING_BOUND_MS);
    println!("ping with the relay up: {first:?} in {took:?}");
    assert!(
        first.is_ok(),
        "a ping with the relay up must pass: {first:?}"
    );

    set_relay_down(&region, true);
    let dialing = Instant::now();
    let fresh = try_dial(&DialArgs {
        token: &token,
        key: Some(&fresh_key),
        port: c_int::from(OTHER_PORT),
        bound_ms: PING_BOUND_MS,
        log_server: 0,
    });
    println!(
        "a new client with the relay down: {:?} in {:?}",
        fresh.as_ref().map(|_| ()),
        dialing.elapsed()
    );
    assert!(
        fresh.is_err(),
        "a new client must not reach a server through a relay that is down"
    );
    let mut down_pings = Vec::new();
    for _ in 0..3 {
        down_pings.push(client_ping(client, PING_BOUND_MS));
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("pings of the live client with the relay down: {down_pings:?}");

    set_relay_down(&region, false);
    let back = Instant::now();
    let mut returned = None;
    while back.elapsed() < PEER_WAIT {
        if let Ok((fresh_conn, fresh_client)) = try_dial(&DialArgs {
            token: &token,
            key: Some(&fresh_key),
            port: c_int::from(OTHER_PORT),
            bound_ms: PING_BOUND_MS,
            log_server: 0,
        }) {
            returned = Some(back.elapsed());
            close_fd(fresh_conn);
            assert_eq!(client_close(fresh_client), 0);
            break;
        }
    }
    let (took, after) = client_ping(client, PING_BOUND_MS);
    println!(
        "the relay came back: a new client dialed after {returned:?}; a ping of the live client: {after:?} in {took:?}"
    );

    let (fds, goroutines, threads) = settled_counts();
    let started = Instant::now();
    let mut failed = 0;
    for _ in 0..PING_CYCLES {
        if client_ping(client, PING_BOUND_MS).1.is_err() {
            failed += 1;
        }
    }
    let took = started.elapsed();
    let fell = wait_until(CLOSE_WAIT, || {
        open_fds() <= fds
            && go_routines() <= goroutines
            && os_threads() <= threads + GO_THREAD_POOL_ROOM
    });
    println!(
        "{PING_CYCLES} pings took {took:?}, {failed} failed; descriptors {} of {fds}, \
         goroutines {} of {goroutines}, threads {} of {threads}",
        open_fds(),
        go_routines(),
        os_threads()
    );
    close_fd(conn);
    close_fd(peer);
    assert_eq!(client_close(client), 0);
    assert_eq!(server_close(server), 0);
    assert!(
        down_pings.iter().all(|(_, done)| done.is_ok()),
        "a ping after the first answer passes with the relay down: {down_pings:?}"
    );
    assert!(
        returned.is_some(),
        "a new client must dial after the relay comes back"
    );
    assert!(after.is_ok(), "a ping after the relay came back: {after:?}");
    assert_eq!(failed, 0, "each ping of a live client passes");
    assert!(
        fell,
        "{PING_CYCLES} pings must leave no descriptor, goroutine, or thread"
    );
}

/// The result of one dial or one ping of the restart test. It holds the
/// time of the call and the error text of a failure.
type Timed = (Duration, Result<(), String>);

/// Start a tunnel server with the keys `key` and `psk` on `region`, and
/// open its listener on `OTHER_PORT`. Give the handle and the token.
fn start_keyed_server(region: &str, key: &str, psk: &str) -> (c_int, String) {
    let (server, _) = try_server_start(&StartArgs {
        key: Some(key),
        psk: Some(psk),
        region: Some(region),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the tunnel server must start: code {rc}: {e}"));
    server_listen(server, c_int::from(OTHER_PORT))
        .unwrap_or_else(|(rc, e)| panic!("the listener must open: code {rc}: {e}"));
    let token = server_token(server)
        .unwrap_or_else(|(rc, e)| panic!("the token must come: code {rc}: {e}"));
    (server, token)
}

/// Accept each connection of `server` on a thread, until the close of
/// the server. The channel gives the descriptor of each one.
fn accept_each(
    server: c_int,
) -> (
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Receiver<c_int>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        while let Ok((fd, _)) = accept_tunnel(server) {
            if tx.send(fd).is_err() {
                close_fd(fd);
            }
        }
    });
    (thread, rx)
}

/// Dial `OTHER_PORT` through `client`, and pass bytes when the dial
/// passes. Give the time of the dial and its result.
fn timed_dial(client: c_int, accepted: &std::sync::mpsc::Receiver<c_int>) -> Timed {
    let started = Instant::now();
    let dialed = client_dial(client, c_int::from(OTHER_PORT), TUNNEL_DIAL_BOUND_MS);
    let took = started.elapsed();
    let conn = match dialed {
        Ok(conn) => conn,
        Err(e) => return (took, Err(e)),
    };
    let passed = match accepted.recv_timeout(ACCEPT_WAIT) {
        Ok(peer) => {
            let echoed = echo_round(conn, peer, b"restart");
            close_fd(peer);
            echoed
        }
        Err(_) => false,
    };
    close_fd(conn);
    if passed {
        (took, Ok(()))
    } else {
        (took, Err("the connection passed no bytes".to_owned()))
    }
}

/// The steps of one run of the restart test.
struct RestartRun {
    first: Timed,
    ping: Option<Timed>,
    /// The count of the clients that the restarted server lists before
    /// the dial after the restart.
    listed: usize,
    after: Timed,
    next: Timed,
}

/// The wait of the restart test for a client in the status of the
/// restarted server.
const LIST_WAIT: Duration = Duration::from_secs(3);

/// Give the count of the clients that the server lists.
fn listed_clients(server: c_int) -> usize {
    server_status(server)
        .ok()
        .and_then(|rows| rows.as_array().map(Vec::len))
        .unwrap_or(0)
}

/// One run of the restart test. With `ping`, the old client pings its
/// server once before its dial after the restart.
///
/// One client dials a server once. The server closes, and it starts
/// again with the same keys, so its token stays. The old client then
/// dials two times in a row.
fn restart_run(region: &str, ping: bool) -> RestartRun {
    let (key, psk) = new_keys();
    let (server, token) = start_keyed_server(region, &key, &psk);
    let client_key = admit_new_client(server);
    let public = key_public(&client_key).expect("the public key");
    let client = new_client(&token, Some(&client_key), 0).expect("the client");
    let (accepting, accepted) = accept_each(server);
    let first = timed_dial(client, &accepted);
    assert_eq!(server_close(server), 0);
    join_within(accepting, CLOSE_WAIT, "the first accept thread");

    let (again, again_token) = start_keyed_server(region, &key, &psk);
    assert_eq!(
        again_token, token,
        "a start with the same keys keeps the token"
    );
    allow_keys(again, &[&public]);
    let (accepting, accepted) = accept_each(again);
    let ping = ping.then(|| client_ping(client, TUNNEL_DIAL_BOUND_MS));
    wait_until(LIST_WAIT, || listed_clients(again) > 0);
    let listed = listed_clients(again);
    let after = timed_dial(client, &accepted);
    let next = timed_dial(client, &accepted);
    assert_eq!(client_close(client), 0);
    assert_eq!(server_close(again), 0);
    join_within(accepting, CLOSE_WAIT, "the second accept thread");
    RestartRun {
        first,
        ping,
        listed,
        after,
        next,
    }
}

/// A live client and a restart of its server with the same keys.
///
/// The test records the dials of the old client after the restart. One
/// run has no ping first, and one run has one ping first. The library sends its
/// sign to the server at the first dial of a client only. A ping of a
/// live client sends the sign one time and does not wait for the
/// answer. The restarted server therefore never learns the old client,
/// and each dial of it fails at its bound. The node closes such a
/// client after a failed dial.
#[test]
fn lan_tailscale_tunnel_a_live_client_after_a_restart_of_its_server() {
    let region = start_test_relay();
    for ping in [false, true] {
        let run = restart_run(&region, ping);
        println!(
            "ping first: {ping}; first dial {:?}; ping {:?}; clients of the restarted server {}; \
             dial after the restart {:?}; next dial {:?}",
            run.first, run.ping, run.listed, run.after, run.next
        );
        assert!(run.first.1.is_ok(), "the first dial: {:?}", run.first);
        assert!(
            run.after.1.is_err() && run.next.1.is_err(),
            "the old client does not dial a restarted server: {:?} {:?}",
            run.after,
            run.next
        );
    }
}

/// The count of dials of the near node after the restart of its peer.
///
/// The first dial on the old client can fail at its bound. The next
/// dial makes a new client.
const RESTART_DIALS: usize = 2;

/// The longest time of the dials after a restart of the peer. It holds
/// one failed dial at its bound and one dial of a new client.
const RESTART_DIALS_LIMIT: Duration = Duration::from_secs(40);

/// A node dials a peer again after the peer restarted with the same
/// keys. The near node does not restart.
///
/// B dials A once, so the entry of B holds a client. B then gets the
/// same peer list again. Its entry keeps the client. A then closes, and
/// a new node starts with the same keys and the same token. The new node
/// takes the entry of B again. B keeps its node and its entry. A dial of
/// B must pass inside two dials, and its connection must pass bytes.
#[test]
fn lan_tailscale_tunnel_a_node_dials_a_peer_that_restarted_with_the_same_keys() {
    let region = start_test_relay();
    let rt = runtime();
    let (node_key, psk) = new_keys();
    let (check_key, _) = new_keys();
    let config = || TailcatConfig {
        node_key: node_key.clone().into(),
        psk: psk.clone().into(),
        check_key: check_key.clone().into(),
        relay: TailcatRelay::Region(region.clone()),
    };
    let a = TailcatNode::start(&config()).unwrap_or_else(|e| panic!("the node must start: {e}"));
    let b = start_node(&region);
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
        .expect("the peers of a must set");
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    rt.block_on(async {
        let (first, accepted) = connect(&a, &b).await;
        drop((first, accepted));
        b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
            .expect("the same peers of b must set again");
        let token = a.token();
        a.close().await;
        drop(a);
        let again =
            TailcatNode::start(&config()).unwrap_or_else(|e| panic!("the node must start: {e}"));
        assert_eq!(*again.token(), *token, "the same keys give the same token");
        again
            .set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of the new node must set");
        let started = Instant::now();
        let mut results = Vec::new();
        let mut passed = None;
        for _ in 0..RESTART_DIALS {
            let dialing = Instant::now();
            let dialed = b.dial(again.address(), DEFAULT_PORT).await;
            results.push((
                dialing.elapsed(),
                dialed.as_ref().map(|_| ()).map_err(|e| e.to_string()),
            ));
            if let Ok(conn) = dialed {
                passed = Some(conn);
                break;
            }
        }
        let took = started.elapsed();
        println!("dials after the restart: {results:?} in {took:?}");
        let mut dialed = passed.unwrap_or_else(|| {
            panic!("a dial must pass after the restart of the peer: {results:?}")
        });
        let accepted = tokio::time::timeout(ACCEPT_WAIT, again.listen(DEFAULT_PORT))
            .await
            .expect("the accept must end")
            .expect("the accept");
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"again").await,
            "the connection after the restart must pass bytes"
        );
        assert!(
            took < RESTART_DIALS_LIMIT,
            "the dials after the restart must end inside {RESTART_DIALS_LIMIT:?}: {took:?}"
        );
        again.close().await;
        b.close().await;
    });
}

/// A node whose first dial to a peer failed dials that peer after the
/// peer starts.
///
/// A starts once to give its token, and it closes. B then starts, and
/// it takes the entry of A. The first dial of B finds no server of A, so
/// it fails. The entry of B gives up the client of that dial. A then
/// starts with its stored keys and the same token, and it takes the
/// entry of B. The next dial of B is the first dial of a new client. It
/// must pass inside the dial bound, and its connection must pass bytes.
///
/// Falsification: let the failed first dial close its client, and let
/// the entry keep the handle. The next dial then fails, and its
/// assertion goes RED.
#[test]
fn lan_tailscale_tunnel_a_node_dials_a_peer_that_started_after_a_failed_first_dial() {
    let region = start_test_relay();
    let rt = runtime();
    let (node_key, psk) = new_keys();
    let (check_key, _) = new_keys();
    let config = || TailcatConfig {
        node_key: node_key.clone().into(),
        psk: psk.clone().into(),
        check_key: check_key.clone().into(),
        relay: TailcatRelay::Region(region.clone()),
    };
    let start_a =
        || TailcatNode::start(&config()).unwrap_or_else(|e| panic!("the node must start: {e}"));
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    rt.block_on(async {
        let stored = start_a();
        let entry_a = || entry_of(&stored, "a", &a_out, &b_out);
        stored.close().await;
        let b = start_node(&region);
        b.set_peers(vec![entry_a()])
            .expect("the peers of b must set");
        let dialing = Instant::now();
        let first = b.dial(stored.address(), DEFAULT_PORT).await;
        println!(
            "the first dial: {:?} in {:?}",
            first.as_ref().map(|_| ()).map_err(|e| e.to_string()),
            dialing.elapsed()
        );
        assert!(first.is_err(), "a dial to a peer that is not there fails");

        let a = start_a();
        assert_eq!(
            *a.token(),
            *stored.token(),
            "the stored keys give the same token"
        );
        a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of a must set");
        let dialing = Instant::now();
        let next = b.dial(a.address(), DEFAULT_PORT).await;
        println!("the next dial took {:?}", dialing.elapsed());
        let mut dialed =
            next.unwrap_or_else(|e| panic!("the dial after the start of a must pass: {e}"));
        let accepted = tokio::time::timeout(ACCEPT_WAIT, a.listen(DEFAULT_PORT))
            .await
            .expect("the accept must end")
            .expect("the accept");
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"late").await,
            "the connection must pass bytes"
        );
        a.close().await;
        b.close().await;
    });
}

/// A node dials a restarted peer again after a first dial that failed in
/// its connect. The peer restarts with the same keys. The near node does
/// not restart.
///
/// The first dial of B goes to a port of A with no listener. Its ping
/// passes, so the far server knows the client. The far stack then
/// refuses the connect, and the dial fails before the bound of a ping.
/// No dial of that client passed. A then closes, and a new node starts
/// with the same keys and the same token. It takes the entry of B again.
/// B keeps its node and its entry. The next dial of B must pass inside
/// the dial bound, and its connection must pass bytes.
///
/// Falsification: let a failed dial keep a client that never passed a
/// dial. The next dial then fails at its bound, and its assertion goes
/// RED.
#[test]
fn lan_tailscale_tunnel_a_node_dials_a_restarted_peer_after_a_refused_first_dial() {
    let region = start_test_relay();
    let rt = runtime();
    let (node_key, psk) = new_keys();
    let (check_key, _) = new_keys();
    let config = || TailcatConfig {
        node_key: node_key.clone().into(),
        psk: psk.clone().into(),
        check_key: check_key.clone().into(),
        relay: TailcatRelay::Region(region.clone()),
    };
    let start_a =
        || TailcatNode::start(&config()).unwrap_or_else(|e| panic!("the node must start: {e}"));
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    rt.block_on(async {
        let a = start_a();
        let b = start_node(&region);
        a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of a must set");
        b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
            .expect("the peers of b must set");
        let dialing = Instant::now();
        let first = b.dial(a.address(), OTHER_PORT).await;
        let first = first.map(|_| ()).map_err(|e| e.to_string());
        println!("the first dial: {first:?} in {:?}", dialing.elapsed());
        assert!(
            matches!(&first, Err(text) if text.contains("refused")),
            "the far stack must refuse the first dial: {first:?}"
        );

        let token = a.token();
        a.close().await;
        drop(a);
        let again = start_a();
        assert_eq!(*again.token(), *token, "the same keys give the same token");
        again
            .set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
            .expect("the peers of the new node must set");
        let dialing = Instant::now();
        let next = b.dial(again.address(), DEFAULT_PORT).await;
        println!("the next dial took {:?}", dialing.elapsed());
        let mut dialed =
            next.unwrap_or_else(|e| panic!("the dial after the restart of a must pass: {e}"));
        let accepted = tokio::time::timeout(ACCEPT_WAIT, again.listen(DEFAULT_PORT))
            .await
            .expect("the accept must end")
            .expect("the accept");
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"again").await,
            "the connection must pass bytes"
        );
        again.close().await;
        b.close().await;
    });
}

/// A first dial that entered the gate of its client before the close
/// leaves no engine after the close.
///
/// The hold of the test build keeps the first dial of a new client
/// inside the gate. The close of the client then starts, finds no
/// engine, and waits for the dial. The test releases the dial: it
/// starts the engine of the client with an ended context, and it
/// fails. After the close returns, the counts of the descriptors and
/// the goroutines fall back to their base. A live engine holds both.
#[test]
fn lan_tailscale_tunnel_a_first_dial_beside_a_close_leaves_no_engine() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let key = admit_new_client(server);
    let (fds, goroutines, _) = settled_counts();
    let client = new_client(&token, Some(&key), 0).expect("the client");
    arm_call_hold(client);
    let dialing = std::thread::spawn(move || {
        client_dial(client, c_int::from(OTHER_PORT), TUNNEL_DIAL_BOUND_MS)
    });
    assert!(wait_call_hold(), "the dial must reach the hold");
    let closing = std::thread::spawn(move || client_close(client));
    assert!(
        wait_until(QUICK_ANSWER, || waiting_closes() > 0),
        "the close must wait for the held dial"
    );
    release_call_hold();
    let closed = join_within(closing, CLOSE_WAIT, "the close");
    let dialed = join_within(dialing, CLOSE_WAIT, "the dial");
    let fell = wait_until(CLOSE_WAIT, || {
        open_fds() <= fds && go_routines() <= goroutines
    });
    println!(
        "after the close: descriptors {} of {fds}, goroutines {} of {goroutines}; dial {dialed:?}",
        open_fds(),
        go_routines()
    );
    assert_eq!(server_close(server), 0);
    assert_eq!(closed, 0, "the close must end the client");
    assert!(dialed.is_err(), "a dial beside the close must fail");
    assert!(
        fell,
        "the close must leave no engine, goroutine, or descriptor of the client"
    );
}

/// The wait between two reads of the counts of [`settled_counts`].
const SETTLE_STEP: Duration = Duration::from_secs(1);

/// Read the descriptor, goroutine, and thread counts of the process.
///
/// The call reads the counts again after each [`SETTLE_STEP`]. It gives
/// them when two reads in a row are equal, or after [`PEER_WAIT`]. A
/// live client opens its relay connection again in the background
/// after the relay comes back. A base count before that end is too low.
fn settled_counts() -> (usize, i32, usize) {
    let read = || (open_fds(), go_routines(), os_threads());
    let started = Instant::now();
    let mut last = read();
    loop {
        std::thread::sleep(SETTLE_STEP);
        let now = read();
        if now == last || started.elapsed() > PEER_WAIT {
            return now;
        }
        last = now;
    }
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

/// The descriptor of a dialed tunnel connection and of an accepted one
/// carries the close-on-exec flag. A child process holds neither.
#[test]
fn lan_tailscale_tunnel_connection_descriptors_stay_out_of_a_child_process() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let key = admit_new_client(server);
    let accepting = std::thread::spawn(move || accept_tunnel(server));
    let (conn, client) = dial_args_ok(&token, &key);
    let (peer, _) = join_within(accepting, ACCEPT_WAIT, "the accept thread").expect("the accept");
    let ends = [(conn, "dialed"), (peer, "accepted")];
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
    close_fd(conn);
    close_fd(peer);
    assert_eq!(client_close(client), 0);
    assert_eq!(server_close(server), 0);
}

/// The `Debug` text and the error texts of a node hold no key and no
/// token.
///
/// The test reads the `Debug` text of a node and five error texts. Two
/// errors come from a dial to an unknown address and a check after the
/// close. Three errors come from a bad client key, token, and node key.
#[test]
fn lan_tailscale_tunnel_node_texts_hold_no_secret() {
    let region = start_test_relay();
    let rt = runtime();
    let config = node_config(&region);
    let node = TailcatNode::start(&config).unwrap_or_else(|e| panic!("the node must start: {e}"));
    let peer = start_node(&region);
    let (own, _) = new_keys();
    let mut secrets: Vec<String> = [
        config.node_key.as_str(),
        config.psk.as_str(),
        config.check_key.as_str(),
        own.as_str(),
    ]
    .iter()
    .flat_map(|key| {
        let hex = key.split_once(':').map_or(*key, |(_, hex)| hex);
        [key.to_string(), hex.to_string()]
    })
    .collect();
    secrets.push(node.token().to_string());
    secrets.push(peer.token().to_string());
    let mut texts = vec![format!("{node:?}")];
    let unknown = rt
        .block_on(node.dial("fd7a:115c:a1e0::1", DEFAULT_PORT))
        .err()
        .expect("a dial to an unknown address must fail");
    texts.push(unknown.to_string());
    let mut bad_key = entry_of(&peer, "p", &own, &own);
    bad_key.client_key = "nodekey:zz".to_owned();
    texts.push(
        node.set_peers(vec![bad_key])
            .expect_err("a bad client key must fail")
            .to_string(),
    );
    let mut bad_token = entry_of(&peer, "p", &own, &own);
    bad_token.token = format!("{}0", peer.token().as_str()).into();
    texts.push(
        node.set_peers(vec![bad_token])
            .expect_err("a bad token must fail")
            .to_string(),
    );
    let broken = TailcatConfig {
        node_key: format!("{}0", config.node_key.as_str()).into(),
        ..node_config(&region)
    };
    texts.push(
        TailcatNode::start(&broken)
            .expect_err("a bad node key must fail")
            .to_string(),
    );
    rt.block_on(node.close());
    texts.push(
        node.check_relay()
            .expect_err("a check after the close must fail")
            .to_string(),
    );
    texts.push(format!("{node:?}"));
    for text in &texts {
        for secret in &secrets {
            assert!(
                !text.contains(secret.as_str()),
                "a text of the node holds a secret: {text}"
            );
        }
    }
    rt.block_on(peer.close());
}

/// The count of connections in a row of the prune test.
const PRUNE_ROUNDS: usize = 5;

/// A server keeps the ids of the open connections of a key only.
///
/// One client dials five connections, one after the other. Each one
/// ends before the next one starts. A sixth connection then makes the
/// server prune its list: the list of the key holds one id.
#[test]
fn lan_tailscale_tunnel_a_server_keeps_the_open_connections_of_a_key_only() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let key = admit_new_client(server);
    let public = c_text(&key_public(&key).expect("the public key"));
    let client = new_client(&token, Some(&key), 0).expect("the client");
    let base = tracked_conns();
    let mut open = None;
    for round in 0..=PRUNE_ROUNDS {
        let accepting = std::thread::spawn(move || accept_tunnel(server));
        let conn = client_dial(client, c_int::from(OTHER_PORT), TUNNEL_DIAL_BOUND_MS)
            .unwrap_or_else(|e| panic!("dial {round} must pass: {e}"));
        let (peer, _) =
            join_within(accepting, ACCEPT_WAIT, "the accept thread").expect("the accept");
        if round == PRUNE_ROUNDS {
            open = Some((conn, peer));
            break;
        }
        close_fd(conn);
        close_fd(peer);
        assert!(
            wait_until(CLOSE_WAIT, || tracked_conns() <= base),
            "connection {round} must end: {} records of {base}",
            tracked_conns()
        );
    }
    // SAFETY: the key ends with a NUL byte. The call only reads it.
    let kept = unsafe { TailcatTestKeptConns(server, public.as_ptr()) };
    if let Some((conn, peer)) = open {
        close_fd(conn);
        close_fd(peer);
    }
    assert_eq!(client_close(client), 0);
    assert_eq!(server_close(server), 0);
    assert_eq!(kept, 1, "the server must keep the open connection only");
}

/// The longest time of a failed dial of a node: its bound and one
/// second.
const FAILED_DIAL_LIMIT: Duration = DIAL_BOUND.saturating_add(Duration::from_secs(1));

/// The time that a node close gets before the release of the held
/// call. The close must not end inside it.
const HELD_CLOSE: Duration = Duration::from_secs(1);

/// A dial of one entry uses the own client key of that entry.
///
/// Two entries of the node hold one token, so they have one tunnel
/// address. A linked Point can offer the token of another Point, so
/// this state can occur. Each entry has its own client key, and the
/// server admits both keys. The entry `c` comes first in the list. A
/// dial of each entry must reach the server with the own client key of
/// that entry. The accept of the server names the key.
///
/// Falsification: let the dial take the first entry with the token
/// alone. The dial of `b` then reaches the server with the key of `c`,
/// and the key assertion goes RED.
#[test]
fn lan_tailcat_a_dial_of_an_entry_uses_the_own_key_of_that_entry() {
    let region = start_test_relay();
    let rt = runtime();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let node = start_node(&region);
    let (b_key, _) = new_keys();
    let (c_key, _) = new_keys();
    let b_public = key_public(&b_key).expect("the public key");
    let c_public = key_public(&c_key).expect("the public key");
    allow_keys(server, &[&b_public, &c_public]);
    let entry = |name: &str, own_client_key: &str| {
        let (their_key, _) = new_keys();
        TailcatPeer {
            name: name.to_owned(),
            token: token.clone().into(),
            client_key: key_public(&their_key).expect("the public key"),
            own_client_key: own_client_key.to_owned().into(),
        }
    };
    node.set_peers(vec![entry("c", &c_key), entry("b", &b_key)])
        .expect("the peers of the node must set");

    for (name, own_key, public) in [("b", &b_key, &b_public), ("c", &c_key, &c_public)] {
        let accepting = std::thread::spawn(move || accept_tunnel(server));
        let dialed = rt
            .block_on(async {
                tokio::time::timeout(ACCEPT_WAIT, node.dial_entry(&token, own_key, OTHER_PORT))
                    .await
            })
            .unwrap_or_else(|_| panic!("the dial of {name} must end inside its bound"))
            .unwrap_or_else(|e| panic!("the dial of {name} must reach the server: {e}"));
        let (peer, accepted_key) =
            join_within(accepting, ACCEPT_WAIT, "the accept thread").expect("the accept");
        // The assertion prints no key.
        assert!(
            accepted_key == *public,
            "the dial of {name} uses the own client key of {name}"
        );
        close_fd(peer);
        drop(dialed);
    }
    rt.block_on(node.close());
    assert_eq!(server_close(server), 0, "the server must close");
}

/// Start two linked nodes, and wait for the first relay check of each.
///
/// The first relay check of a node makes and closes its own client.
/// The next check comes 30 s later. The call gives the private client
/// key of A for B and that of B for A. The entry of A in the list of B
/// is `entry_of(&a, "a", a_out, b_out)`.
fn joined_pair(region: &str) -> (TailcatNode, TailcatNode, (String, String)) {
    let a = start_node(region);
    let b = start_node(region);
    let (a_out, _) = new_keys();
    let (b_out, _) = new_keys();
    a.set_peers(vec![entry_of(&b, "b", &b_out, &a_out)])
        .expect("the peers of a must set");
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the peers of b must set");
    assert!(
        wait_until(PEER_WAIT, || a.state_sync() == StackState::Joined
            && b.state_sync() == StackState::Joined),
        "the first relay check of each node must pass"
    );
    (a, b, (a_out, b_out))
}

/// Give the handles of the live tunnel clients of the process.
///
/// The table never gives a handle twice. A new probe client therefore
/// gets a handle above each handle of the process. A handle that the
/// table holds and that names no server names a client.
fn live_clients(token: &str) -> Vec<c_int> {
    let (probe_key, _) = new_keys();
    let top = new_client(token, Some(&probe_key), 0).expect("the probe client");
    assert_eq!(client_close(top), 0, "the probe client must close");
    let (other, _) = new_keys();
    let public = c_text(&key_public(&other).expect("the public key"));
    (1..top)
        .filter(|&handle| {
            // SAFETY: the key ends with a NUL byte. The call only reads
            // it.
            let kept = unsafe { TailcatTestKeptConns(handle, public.as_ptr()) };
            running_calls(handle) >= 0 && kept < 0
        })
        .collect()
}

/// Give the handle of the one live tunnel client of the process.
///
/// A relay check makes a client for a short time. The call therefore
/// reads again until one client is left. A check can run up to its dial
/// bound, so the wait has the bound of the peer wait.
fn the_live_client(token: &str) -> c_int {
    let deadline = Instant::now() + PEER_WAIT;
    loop {
        let clients = live_clients(token);
        if let [client] = clients[..] {
            return client;
        }
        assert!(
            Instant::now() < deadline,
            "one live client must be left: {clients:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Hold one call of the client `client` inside its gate.
///
/// The test starts a path read of the client. The watch thread of the
/// node can take the hold first with its own path read. In both cases
/// one call stays inside the gate, and a close of the client waits for
/// it. The thread gives the result of the path read of the test.
fn hold_a_call_of(client: c_int) -> std::thread::JoinHandle<bool> {
    arm_call_hold(client);
    let reading = std::thread::spawn(move || client_path(client).is_ok());
    assert!(wait_call_hold(), "a call of the client must reach the hold");
    reading
}

/// A failed dial on a client that passed before returns its error
/// while the close of the client still waits.
///
/// A first client of B makes A list the client key of B as a peer. A
/// removal of the entry of A closes that client, and the same entry
/// comes back. The base counts then hold that peer of A and no client
/// of B. B dials A once, so the entry of B holds a client that passed. A
/// call of that client then stays inside its gate. B dials a port of A
/// with no listener, and the far stack refuses the dial. The dial gives
/// its error inside its bound and one second. The close of the given-up
/// client still waits for the held call. It already ended the
/// connection of the first dial. After the release, the client leaves
/// the table. The counts of the descriptors, the goroutines, and the
/// connection records fall back to their base before the first dial.
#[test]
fn lan_tailscale_tunnel_a_failed_dial_returns_while_the_close_of_its_client_waits() {
    let region = start_test_relay();
    let rt = runtime();
    let (a, b, (a_out, b_out)) = joined_pair(&region);
    rt.block_on(async {
        let (dialed, accepted) = connect(&a, &b).await;
        drop((dialed, accepted));
    });
    b.set_peers(Vec::new())
        .expect("the removal of the entry must pass");
    b.set_peers(vec![entry_of(&a, "a", &a_out, &b_out)])
        .expect("the same entry must come back");
    let (fds, goroutines, _) = settled_counts();
    let conns = tracked_conns();
    rt.block_on(async {
        let (mut dialed, accepted) = connect(&a, &b).await;
        let client = the_live_client(&a.token());
        let held = hold_a_call_of(client);
        let started = Instant::now();
        let failed = tokio::time::timeout(FAILED_DIAL_LIMIT, b.dial(a.address(), OTHER_PORT)).await;
        let took = started.elapsed();
        let close_waits = wait_until(CLOSE_WAIT, || waiting_closes() > 0);
        let listed = running_calls(client) >= 0;
        let ended = ends(&mut dialed, ACCEPT_WAIT).await;
        release_call_hold();
        join_within(held, CLOSE_WAIT, "the held call");
        let gone = wait_until(CLOSE_WAIT, || running_calls(client) < 0);
        drop((dialed, accepted));
        let fell = wait_until(CLOSE_WAIT, || {
            open_fds() <= fds && go_routines() <= goroutines && tracked_conns() <= conns
        });
        println!(
            "failed dial {:?} in {took:?}; descriptors {} of {fds}, goroutines {} of \
             {goroutines}, records {} of {conns}",
            failed
                .as_ref()
                .map(|r| r.as_ref().map(|_| ()).map_err(|e| e.to_string())),
            open_fds(),
            go_routines(),
            tracked_conns()
        );
        assert!(
            matches!(failed, Ok(Err(_))),
            "the failed dial must give its error inside {FAILED_DIAL_LIMIT:?}: {took:?}"
        );
        assert!(
            close_waits && listed,
            "the close of the given-up client must wait for the held call"
        );
        assert!(ended, "the close must end the connection of the client");
        assert!(gone, "the given-up client must leave the table");
        assert!(
            fell,
            "the close must leave no engine, goroutine, descriptor, or connection of the client"
        );
        a.close().await;
        b.close().await;
    });
}

/// A node close waits for the close of a client that a failed dial
/// gave up.
///
/// The steps of the test before the close are those of the test above.
/// The close of the given-up client waits for a held call. A close of
/// node B then starts, and it must not end before the release. After it
/// ends, the client is out of the table at once. The connection of the
/// client reads the end of the stream, and its record is gone.
#[test]
fn lan_tailscale_tunnel_a_node_close_waits_for_a_given_up_client() {
    let region = start_test_relay();
    let rt = runtime();
    let (a, b, _) = joined_pair(&region);
    let conns = tracked_conns();
    rt.block_on(async move {
        let (mut dialed, accepted) = connect(&a, &b).await;
        drop(accepted);
        let client = the_live_client(&a.token());
        let held = hold_a_call_of(client);
        let failed = tokio::time::timeout(FAILED_DIAL_LIMIT, b.dial(a.address(), OTHER_PORT)).await;
        assert!(
            matches!(failed, Ok(Err(_))),
            "the failed dial must give its error inside {FAILED_DIAL_LIMIT:?}"
        );
        assert!(
            wait_until(CLOSE_WAIT, || waiting_closes() > 0),
            "the close of the given-up client must wait for the held call"
        );
        let closing = std::thread::spawn(move || drop(b));
        std::thread::sleep(HELD_CLOSE);
        let early = closing.is_finished();
        release_call_hold();
        join_within(closing, CLOSE_WAIT, "the node close");
        let listed = running_calls(client) >= 0;
        let ended = ends(&mut dialed, QUICK_ANSWER).await;
        join_within(held, CLOSE_WAIT, "the held call");
        drop(dialed);
        let records = wait_until(CLOSE_WAIT, || tracked_conns() <= conns);
        assert!(!early, "the node close must wait for the given-up client");
        assert!(
            !listed,
            "no client of the node may live after the node close"
        );
        assert!(ended, "the connection of the client must end");
        assert!(
            records,
            "no connection record may live after the node close: {} of {conns}",
            tracked_conns()
        );
        a.close().await;
    });
}

/// Two dials that fail together on a client that passed before each
/// give their own dial error.
///
/// B dials A once, so the entry of B holds a client that passed. Two
/// calls of that client then stay inside its gate. Two dials of B then
/// go to a port of A with no listener. The watch thread of B can
/// take one of the two holds with a path read. After the release, the
/// first failed dial gives the client up. The entry then no longer
/// owns the client at the end of the other dial. Each dial must still
/// give the error of its export.
#[test]
fn lan_tailscale_tunnel_two_failed_dials_on_one_client_keep_their_errors() {
    let region = start_test_relay();
    let rt = runtime();
    let (a, b, _) = joined_pair(&region);
    rt.block_on(async {
        let (dialed, accepted) = connect(&a, &b).await;
        drop((dialed, accepted));
        let client = the_live_client(&a.token());
        arm_call_hold(client);
        arm_call_hold(client);
        let releasing = std::thread::spawn(|| {
            let held = wait_call_hold();
            release_call_hold();
            release_call_hold();
            held
        });
        let (first, second) = tokio::join!(
            tokio::time::timeout(FAILED_DIAL_LIMIT, b.dial(a.address(), OTHER_PORT)),
            tokio::time::timeout(FAILED_DIAL_LIMIT, b.dial(a.address(), OTHER_PORT)),
        );
        let held = join_within(releasing, CLOSE_WAIT, "the release thread");
        let texts: Vec<String> = [first, second]
            .into_iter()
            .map(|dialed| match dialed {
                Ok(Err(e)) => e.to_string(),
                Ok(Ok(_)) => "the dial passed".to_owned(),
                Err(_) => "the dial passed its bound".to_owned(),
            })
            .collect();
        println!("two failed dials: {texts:?}");
        assert!(held, "two calls of the client must reach the hold");
        for text in &texts {
            assert!(
                text.starts_with("dial: code "),
                "each failed dial must give the error of its export: {texts:?}"
            );
        }
        a.close().await;
        b.close().await;
    });
}

/// Give the handle of the one live tunnel client of the process other
/// than `known`.
///
/// A relay check makes a client for a short time. The call therefore
/// reads again until one other client is left.
fn the_other_live_client(token: &str, known: c_int) -> c_int {
    let deadline = Instant::now() + PEER_WAIT;
    loop {
        let others: Vec<c_int> = live_clients(token)
            .into_iter()
            .filter(|&client| client != known)
            .collect();
        if let [client] = others[..] {
            return client;
        }
        assert!(
            Instant::now() < deadline,
            "one other live client must be left: {others:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A node close waits for the close of each client that one peer list
/// call removed.
///
/// Node B holds two peer entries, A and C, and it dials each one once.
/// A call of each client of B then stays inside its gate. One peer list
/// call of B removes both entries, and it returns at once. A close of B
/// then starts. After the release of the first held call, the close
/// must still wait for the second client. After the second release, the
/// close ends, and neither client is left.
#[test]
fn lan_tailscale_tunnel_a_node_close_waits_for_two_removed_clients() {
    let region = start_test_relay();
    let rt = runtime();
    let (a, b, c) = (
        start_node(&region),
        start_node(&region),
        start_node(&region),
    );
    let (a_to_b, _) = new_keys();
    let (b_to_a, _) = new_keys();
    let (c_to_b, _) = new_keys();
    let (b_to_c, _) = new_keys();
    a.set_peers(vec![entry_of(&b, "b", &b_to_a, &a_to_b)])
        .expect("the peers of a must set");
    c.set_peers(vec![entry_of(&b, "b", &b_to_c, &c_to_b)])
        .expect("the peers of c must set");
    b.set_peers(vec![
        entry_of(&a, "a", &a_to_b, &b_to_a),
        entry_of(&c, "c", &c_to_b, &b_to_c),
    ])
    .expect("the peers of b must set");
    assert!(
        wait_until(PEER_WAIT, || [&a, &b, &c]
            .iter()
            .all(|node| node.state_sync() == StackState::Joined)),
        "the first relay check of each node must pass"
    );
    rt.block_on(async move {
        let (to_a, from_b) = connect(&a, &b).await;
        drop((to_a, from_b));
        let first = the_live_client(&a.token());
        let (to_c, from_b) = connect(&c, &b).await;
        drop((to_c, from_b));
        let second = the_other_live_client(&a.token(), first);
        let held = [hold_a_call_of(first), hold_a_call_of(second)];

        let started = Instant::now();
        b.set_peers(Vec::new())
            .expect("the removal of both entries must pass");
        let took = started.elapsed();
        let both_wait = wait_until(CLOSE_WAIT, || waiting_closes() >= 2);
        let closing = std::thread::spawn(move || drop(b));
        std::thread::sleep(HELD_CLOSE);
        let early_first = closing.is_finished();
        release_call_hold();
        std::thread::sleep(HELD_CLOSE);
        let early_second = closing.is_finished();
        release_call_hold();
        join_within(closing, CLOSE_WAIT, "the node close");
        let listed = [first, second].map(|client| running_calls(client) >= 0);
        for reading in held {
            join_within(reading, CLOSE_WAIT, "a held call");
        }
        assert!(
            took < QUICK_ANSWER,
            "the peer list call must not wait for the client closes: {took:?}"
        );
        assert!(both_wait, "the close of each removed client must wait");
        assert!(
            !early_first,
            "the node close must wait for both removed clients"
        );
        assert!(
            !early_second,
            "the node close must wait for the second removed client"
        );
        assert_eq!(
            listed,
            [false, false],
            "no client of the node may live after the node close"
        );
        a.close().await;
        c.close().await;
    });
}

/// The variable that names the folder of the key file for the child run
/// of the token test.
const TOKEN_CHILD_DIR_VAR: &str = "LPTR_TEST_TUNNEL_TOKEN_DIR";

/// The name of the key file of the token test.
const TOKEN_KEY_FILE: &str = "keys.json";

/// The name of the file that takes the token of the child run.
const TOKEN_OUT_FILE: &str = "token";

/// A first process writes a key file. The file holds a node key, a
/// pre-shared key, and the region of the test relay server. It starts a tunnel server
/// from these values and reads its token. A second process reads the
/// key file and starts a tunnel server from it. The token of the second
/// process has the same bytes. The output of the child holds no token.
///
/// The child writes its token into a file of mode 0600 in the folder of
/// the key file.
///
/// Falsification: let the child make new keys in place of the read of
/// the key file. The token then differs, and the test goes RED.
#[test]
fn lan_tailscale_tunnel_the_token_is_the_same_in_a_second_process() {
    if let Some(dir) = std::env::var_os(TOKEN_CHILD_DIR_VAR) {
        token_child(std::path::Path::new(&dir));
        return;
    }
    let region = start_test_relay();
    let (key, psk) = new_keys();
    let (server, _) = try_server_start(&StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, e)| panic!("the first server must start: code {rc}: {e}"));
    let token = server_token(server).expect("the token of the first server");
    assert_eq!(server_close(server), 0);

    let dir = tempfile::TempDir::new().expect("the key folder must exist");
    let keys = serde_json::json!({ "key": key, "psk": psk, "region": region });
    write_private(
        &dir.path().join(TOKEN_KEY_FILE),
        keys.to_string().as_bytes(),
    );
    let exe = std::env::current_exe().expect("the test binary must have a path");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "lan_tailscale_tunnel_the_token_is_the_same_in_a_second_process",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(TOKEN_CHILD_DIR_VAR, dir.path())
        .output()
        .expect("the child run must start");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !text.contains(&token),
        "the output of the child holds no token"
    );
    assert!(
        output.status.success(),
        "the child run failed: {}",
        output.status
    );
    let second = std::fs::read(dir.path().join(TOKEN_OUT_FILE)).expect("the child wrote a token");
    assert!(
        second == token.as_bytes(),
        "the token of the second process has the same bytes"
    );
}

/// Write `bytes` into a new file of mode 0600 at `path`.
fn write_private(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("the private file must open");
    file.write_all(bytes)
        .expect("the private file must take the bytes");
}

/// The body of the child run of the token test. It reads the key file in
/// `dir`, starts a tunnel server, and writes the token into `dir`.
fn token_child(dir: &std::path::Path) {
    let text = std::fs::read(dir.join(TOKEN_KEY_FILE)).expect("the child reads the key file");
    let keys: serde_json::Value = serde_json::from_slice(&text).expect("the key file is JSON");
    let field = |name: &str| {
        keys[name]
            .as_str()
            .unwrap_or_else(|| panic!("the key file holds {name}"))
            .to_string()
    };
    let (key, psk, region) = (field("key"), field("psk"), field("region"));
    let (server, _) = try_server_start(&StartArgs {
        key: Some(&key),
        psk: Some(&psk),
        region: Some(&region),
        ..StartArgs::default()
    })
    .unwrap_or_else(|(rc, _)| panic!("the second server must start: code {rc}"));
    let token = server_token(server).unwrap_or_else(|(rc, _)| panic!("no token: code {rc}"));
    write_private(&dir.join(TOKEN_OUT_FILE), token.as_bytes());
    assert_eq!(server_close(server), 0);
}

/// A tunnel server with an empty allow list admits nobody.
///
/// A dial with the valid token and a new key gets no answer. It fails
/// at the limit of the library, not at a refusal. The accept does not
/// return, and the status of the server lists no client. An allow list
/// with another key gives the same.
///
/// Falsification: let the server take each key while its allow list is
/// empty. The dial then reaches the listener, and the test goes RED.
#[test]
fn lan_tailscale_tunnel_an_empty_allow_list_admits_nobody() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, PORT);
    allow_keys(server, &[]);
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let (key, _) = new_keys();
    let dial = |bound_ms: c_int| {
        let dialing = Instant::now();
        let dialed = try_dial(&DialArgs {
            token: &token,
            key: Some(&key),
            port: c_int::from(PORT),
            bound_ms,
            log_server: server,
        });
        if let Ok((conn, client)) = dialed {
            close_fd(conn);
            client_close(client);
            panic!("a key outside the allow list must get no tunnel");
        }
        dialing.elapsed()
    };

    let elapsed = dial(TUNNEL_DIAL_BOUND_MS);
    assert!(
        elapsed >= Duration::from_secs(9),
        "the dial fails at the limit of the library, not at a refusal: {elapsed:?}"
    );
    let rows = server_status(server).expect("the status");
    assert_eq!(rows.as_array().map(Vec::len), Some(0), "{rows}");

    let (other, _) = new_keys();
    let other_public = key_public(&other).expect("the public key");
    allow_keys(server, &[&other_public]);
    let elapsed = dial(REFUSED_DIAL_BOUND_MS);
    assert!(
        elapsed >= Duration::from_millis(REFUSED_DIAL_BOUND_MS as u64),
        "a list with another key gives no answer either: {elapsed:?}"
    );
    let rows = server_status(server).expect("the status");
    assert_eq!(rows.as_array().map(Vec::len), Some(0), "{rows}");
    assert!(!accepted.is_finished(), "the accept takes no connection");

    assert_eq!(server_close(server), 0, "the close of the server");
    assert!(
        wait_until(CLOSE_WAIT, || accepted.is_finished()),
        "the close ends the accept"
    );
    assert!(
        accepted.join().expect("the accept thread").is_err(),
        "the accept ends without a connection"
    );
}

/// The tunnel serves one TCP port: 47100.
///
/// B dials port 47100 of A, and the bytes pass. A dial of port 47101
/// is refused at once. A host listener stands on a port of 40000 or
/// higher. A dial of that port through the tunnel does not reach it.
/// A listen of A on another port fails.
///
/// Falsification: let the node open its listener on a port other than
/// the asked one. The dial of port 47100 then fails, and the test goes
/// RED.
#[test]
fn lan_tailscale_tunnel_another_port_of_the_tunnel_is_refused() {
    let region = start_test_relay();
    let rt = runtime();
    let a = start_node(&region);
    let b = start_node(&region);
    link_nodes(&a, &b);
    rt.block_on(async {
        let (mut dialed, accepted) = connect(&a, &b).await;
        let mut conn = accepted.conn;
        assert!(
            pass(&mut dialed, &mut conn, b"port").await,
            "port 47100 connects"
        );

        let dialing = Instant::now();
        let other = tokio::time::timeout(DIAL_BOUND, b.dial(a.address(), PORT + 1)).await;
        assert!(
            matches!(other, Ok(Err(_))),
            "a dial of port 47101 must fail"
        );
        assert!(
            dialing.elapsed() < QUICK_ANSWER,
            "port 47101 refuses at once: {:?}",
            dialing.elapsed()
        );

        let host = (40_000..41_000)
            .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
            .expect("a host listener on a port of 40000 or higher");
        host.set_nonblocking(true)
            .expect("the host listener must not block");
        let host_port = host.local_addr().expect("the host address").port();
        let forward = tokio::time::timeout(DIAL_BOUND, b.dial(a.address(), host_port)).await;
        assert!(
            matches!(forward, Ok(Err(_))),
            "a dial of the host port through the tunnel must fail"
        );
        assert!(
            matches!(host.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the host listener gets no connection"
        );

        let listened = tokio::time::timeout(QUICK_ANSWER, a.listen(PORT + 1)).await;
        assert!(
            matches!(listened, Ok(Err(_))),
            "a listen on another port must fail"
        );
        a.close().await;
        b.close().await;
    });
}

/// Ask the server of the client `client` to forward to the host. The
/// client sends one UDP datagram to `udp_port` and dials `tcp_port`,
/// both on 127.0.0.1. Give whether the dial connected.
fn client_forward(client: c_int, tcp_port: u16, udp_port: u16) -> Result<bool, String> {
    let mut connected: c_int = -1;
    // SAFETY: the out value and the buffer are writable, and the buffer
    // carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatTestClientForward(
            client,
            c_int::from(tcp_port),
            c_int::from(udp_port),
            PING_BOUND_MS,
            &mut connected,
            err,
            err_len,
        )
    })
    .map(|()| connected == 1)
    .map_err(|(rc, e)| format!("code {rc}: {e}"))
}

/// The wait for a late datagram or connection at the host.
const FORWARD_WAIT: Duration = Duration::from_secs(2);

/// A host listener and a host UDP socket stand on ports of 40000 or
/// higher on loopback. A live client of the tunnel sends one datagram
/// to the UDP port through the server. It then dials the TCP port
/// through the server.
///
/// The ping of the client passes, so the tunnel works. The dial gets no
/// connection. The host listener gets 0 connections, and the host UDP
/// socket gets 0 datagrams.
///
/// Falsification: let the tunnel server forward each TCP connection and
/// each UDP datagram to the host. The host then gets both, and the test
/// goes RED.
#[test]
fn lan_tailscale_tunnel_a_forward_reaches_no_host_listener() {
    let region = start_test_relay();
    let (server, token) = start_tunnel_server(&region, OTHER_PORT);
    let key = admit_new_client(server);
    let client = new_client(&token, Some(&key), 0).expect("the client");
    let (_, pinged) = client_ping(client, PING_BOUND_MS);
    assert!(pinged.is_ok(), "the ping of the client passes: {pinged:?}");

    let listener = (40_000..41_000)
        .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
        .expect("a host listener on a port of 40000 or higher");
    listener
        .set_nonblocking(true)
        .expect("the host listener must not block");
    let udp = (40_000..41_000)
        .find_map(|port| std::net::UdpSocket::bind(("127.0.0.1", port)).ok())
        .expect("a host UDP socket on a port of 40000 or higher");
    udp.set_nonblocking(true)
        .expect("the host UDP socket must not block");
    let tcp_port = listener.local_addr().expect("the listener address").port();
    let udp_port = udp.local_addr().expect("the socket address").port();

    let connected = client_forward(client, tcp_port, udp_port).expect("the forward call");
    std::thread::sleep(FORWARD_WAIT);
    assert!(!connected, "the dial through the tunnel gets no connection");
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the host listener gets 0 connections"
    );
    let mut datagram = [0u8; 64];
    assert!(
        matches!(udp.recv_from(&mut datagram), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the host UDP socket gets 0 datagrams"
    );
    assert_eq!(client_close(client), 0, "the close of the client");
    assert_eq!(server_close(server), 0, "the close of the server");
}
