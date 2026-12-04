#![allow(missing_docs)]
#![cfg(all(feature = "net-tailcat", unix))]
//! The tunnel of the Tailcat library beside an embedded Tailscale node.
//!
//! The Tailcat library joins the Go archive of the Tailscale stack. One
//! process then runs a Tailscale node, a tunnel server, and a tunnel
//! client. The test of this file proves that each of them carries bytes
//! while the others run.
//!
//! The tunnel uses the test relay server of the overlay. It runs on the
//! loopback address inside the test process, so no test reaches a public
//! relay server. The Tailscale nodes use the headscale fixture.

use std::ffi::{CStr, CString};
use std::os::fd::FromRawFd;
use std::os::raw::{c_char, c_int};
use std::time::{Duration, Instant};

use lptr_transport::DEFAULT_PORT;
use lptr_transport::stack::NetworkStack;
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
// `go/looptier_tailcat.go` and `go/looptier_tailcat_testhooks.go`.
// Each one takes C strings that end with a NUL byte and buffers with
// their length. Each one writes at most that length into a buffer.
unsafe extern "C" {
    fn TailcatTestRelayStart(
        region_out: *mut c_char,
        region_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerStart(
        region: *const c_char,
        port: c_int,
        token_out: *mut c_char,
        token_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAccept(
        server: c_int,
        conn_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatDial(
        token: *const c_char,
        port: c_int,
        timeout_ms: c_int,
        conn_out: *mut c_int,
        client_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
}

/// The service port. The Tailscale node and the tunnel server each
/// listen on it, each in its own network stack.
const PORT: u16 = DEFAULT_PORT;

/// The size of each text buffer of a call.
const TEXT_BUFFER: usize = 4096;

/// The wait for one node to see the other node of the tailnet.
const PEER_WAIT: Duration = Duration::from_secs(60);

/// The wait for one live connection of the tailnet.
///
/// The first dial between two nodes of the fixture takes about 10 s.
const CONNECT_WAIT: Duration = Duration::from_secs(60);

/// The bound of the dial of one tunnel client, in milliseconds.
const TUNNEL_DIAL_BOUND_MS: c_int = 15_000;

/// The wait for the accept of the tunnel server.
const ACCEPT_WAIT: Duration = Duration::from_secs(20);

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

/// The text of a NUL-terminated buffer.
fn text_of(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Start the test relay server, and give the JSON text of its region.
fn start_test_relay() -> String {
    let mut region = vec![0u8; TEXT_BUFFER];
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: both buffers are writable and carry their true length.
    let rc = unsafe {
        TailcatTestRelayStart(
            region.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    assert_eq!(rc, 0, "the test relay must start: {}", text_of(&err));
    text_of(&region)
}

/// Start a tunnel server on `port`, and give its handle and its token.
fn start_tunnel_server(region: &str, port: u16) -> (c_int, String) {
    let region = CString::new(region).expect("the region holds no NUL byte");
    try_start_tunnel_server(Some(&region), c_int::from(port), TEXT_BUFFER)
        .unwrap_or_else(|e| panic!("the tunnel server must start: {e}"))
}

/// Start a tunnel server, and give its handle and its token, or the
/// error text.
///
/// `region` of `None` passes a null pointer. The token buffer has
/// `token_len` bytes.
fn try_start_tunnel_server(
    region: Option<&CStr>,
    port: c_int,
    token_len: usize,
) -> Result<(c_int, String), String> {
    let mut token = vec![0u8; token_len];
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the region is null or ends with a NUL byte. Both buffers
    // are writable and carry their true length.
    let handle = unsafe {
        TailcatServerStart(
            region.map_or(std::ptr::null(), CStr::as_ptr),
            port,
            token.as_mut_ptr().cast(),
            token_len as c_int,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    if handle > 0 {
        Ok((handle, text_of(&token)))
    } else {
        Err(format!("code {handle}: {}", text_of(&err)))
    }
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

/// Accept one connection of the tunnel server. The call blocks.
fn accept_tunnel(server: c_int) -> Result<c_int, String> {
    let mut conn: c_int = -1;
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the out value and the buffer are writable, and the
    // buffer carries its true length.
    let rc = unsafe {
        TailcatServerAccept(
            server,
            &mut conn,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    if rc == 0 {
        Ok(conn)
    } else {
        Err(format!("code {rc}: {}", text_of(&err)))
    }
}

/// Dial `port` through a new tunnel client of `token`. The call blocks.
fn dial_tunnel(token: &str, port: u16) -> Result<c_int, String> {
    try_dial_tunnel(token, c_int::from(port), TUNNEL_DIAL_BOUND_MS)
}

/// Dial `port` through a new tunnel client of `token`, with a bound of
/// `bound_ms` milliseconds. The call blocks.
fn try_dial_tunnel(token: &str, port: c_int, bound_ms: c_int) -> Result<c_int, String> {
    let token = CString::new(token).expect("the token holds no NUL byte");
    let mut conn: c_int = -1;
    let mut client: c_int = 0;
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the token ends with a NUL byte. The out values and the
    // buffer are writable, and the buffer carries its true length.
    let rc = unsafe {
        TailcatDial(
            token.as_ptr(),
            port,
            bound_ms,
            &mut conn,
            &mut client,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    if rc == 0 {
        Ok(conn)
    } else {
        Err(format!("code {rc}: {}", text_of(&err)))
    }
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
    let accepted = std::thread::spawn(move || accept_tunnel(server));
    let dialed = dial_tunnel(&token, PORT).unwrap_or_else(|e| panic!("the tunnel dial: {e}"));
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
/// - A server start has no region.
/// - A server start has a port out of range.
/// - A server start has a token buffer of exactly the token length.
/// - A dial has a port out of range.
/// - A dial has a bound of zero.
///
/// A token buffer with one more byte takes the token. A dial to a
/// server whose relay server does not answer ends at its bound.
#[test]
fn lan_tailscale_tunnel_calls_refuse_bad_input_and_keep_the_dial_bound() {
    let region = start_test_relay();
    let region_text = CString::new(region.as_str()).expect("the region holds no NUL byte");

    let no_region = try_start_tunnel_server(None, c_int::from(PORT), TEXT_BUFFER)
        .expect_err("a start without a region must fail");
    assert!(no_region.contains("no relay region"), "{no_region}");
    for port in [0, 65_536] {
        let refused = try_start_tunnel_server(Some(&region_text), port, TEXT_BUFFER)
            .expect_err("a start with a port out of range must fail");
        assert!(refused.contains("out of range"), "port {port}: {refused}");
    }

    // The token of a server with the same region has the same length.
    let (_, token) = start_tunnel_server(&region, PORT);
    let exact = try_start_tunnel_server(Some(&region_text), c_int::from(PORT), token.len())
        .expect_err("a token buffer without room for the NUL byte must fail");
    assert!(exact.contains("too short"), "{exact}");
    let (handle, fitted) =
        try_start_tunnel_server(Some(&region_text), c_int::from(PORT), token.len() + 1)
            .unwrap_or_else(|e| panic!("a token buffer with room for the NUL byte must do: {e}"));
    assert!(handle > 0);
    assert_eq!(fitted.len(), token.len());

    for port in [0, 65_536] {
        let refused = try_dial_tunnel(&token, port, TUNNEL_DIAL_BOUND_MS)
            .expect_err("a dial with a port out of range must fail");
        assert!(refused.contains("out of range"), "port {port}: {refused}");
    }
    let unbounded = try_dial_tunnel(&token, c_int::from(PORT), 0)
        .expect_err("a dial without a bound must fail");
    assert!(unbounded.contains("needs a bound"), "{unbounded}");

    // A relay region on a port with no listener: the server starts, and
    // no client reaches it.
    let mut dead: serde_json::Value =
        serde_json::from_str(&region).expect("the region of the test relay is JSON");
    dead["Nodes"][0]["DERPPort"] = serde_json::json!(1);
    dead["Nodes"][0]["STUNPort"] = serde_json::json!(-1);
    let (_, dead_token) = start_tunnel_server(&dead.to_string(), PORT);
    let dialing = Instant::now();
    let late = try_dial_tunnel(&dead_token, c_int::from(PORT), SHORT_DIAL_BOUND_MS)
        .expect_err("a dial to a server that no relay server reaches must fail");
    let took = dialing.elapsed();
    assert!(
        took >= Duration::from_millis(SHORT_DIAL_BOUND_MS as u64) && took < SHORT_DIAL_LIMIT,
        "the dial must end at its bound of {SHORT_DIAL_BOUND_MS} ms; it took {took:?}: {late}"
    );
}
