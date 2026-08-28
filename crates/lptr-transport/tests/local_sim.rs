//! Simulation tests for the Local transport.
//!
//! These tests exercise the connect/listen paths with real loopback TCP
//! connections. They verify bounded failure on vanished peers, IPv4/IPv6
//! connectivity, and the pre-handshake connection cap.

use lptr_identity::DeviceId;
use lptr_transport::local::LocalListener;
use lptr_transport::{DiscoveredPoint, PRE_HANDSHAKE_CAP, PRE_HANDSHAKE_IDLE_SECS};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Helper: build a DiscoveredPoint for the given address and port.
fn make_peer(addr: IpAddr, port: u16) -> DiscoveredPoint {
    DiscoveredPoint {
        device_id: DeviceId::from_public_key(&[42u8; 32]),
        addrs: vec![addr],
        port,
        target_capable: true,
        seen_at: Instant::now(),
    }
}

/// Connect to a peer reachable over IPv4 and IPv6.
#[tokio::test]
async fn connects_v4_and_v6() {
    // IPv4 connect.
    let listener_v4 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind v4 must succeed");
    let addr_v4 = listener_v4.local_addr().unwrap();

    let peer_v4 = make_peer(addr_v4.ip(), addr_v4.port());

    use lptr_transport::Transport;
    let transport = lptr_transport::local::LocalTransport;
    let result_v4 = transport.connect(&peer_v4).await;
    assert!(result_v4.is_ok(), "IPv4 connect must succeed");

    // IPv6 connect (loopback).
    let listener_v6 = match tokio::net::TcpListener::bind("[::1]:0").await {
        Ok(l) => l,
        Err(_) => {
            // IPv6 is not available on this host; the test passes trivially.
            return;
        }
    };
    let addr_v6 = listener_v6.local_addr().unwrap();
    let peer_v6 = make_peer(addr_v6.ip(), addr_v6.port());
    let result_v6 = transport.connect(&peer_v6).await;
    assert!(result_v6.is_ok(), "IPv6 connect must succeed");
}

/// A vanished peer fails in bounded time.
#[tokio::test]
async fn vanished_peer_bounded_error() {
    // Bind a listener, record the address, then drop it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind must succeed");
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let peer = make_peer(addr.ip(), addr.port());

    use lptr_transport::Transport;
    let transport = lptr_transport::local::LocalTransport;

    let start = Instant::now();
    let result = transport.connect(&peer).await;
    let elapsed = start.elapsed();

    assert!(result.is_err(), "connect must fail for a vanished peer");
    assert!(
        elapsed < Duration::from_secs(10),
        "connect must fail within 10 seconds, took {:?}",
        elapsed
    );
}

/// The pre-handshake connection cap holds.
///
/// Opens MORE connections than the cap through the real accept path.
/// Verifies:
/// 1. Under-cap connections are accepted and stay open.
/// 2. Over-cap connections are dropped promptly.
/// 3. The idle drop closes sockets (read returns EOF).
#[tokio::test]
async fn pre_handshake_cap() {
    let listener = LocalListener::bind(0).await.expect("bind must succeed");
    let port = listener.port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Spawn the accept loop in a background task. Each accepted connection
    // gets the idle-drop treatment (stream + guard owned by the idle task).
    let accept_handle = tokio::spawn(async move {
        while let Ok((stream, _addr, guard)) = listener.accept().await {
            lptr_transport::local::spawn_idle_drop(stream, guard);
        }
    });

    // Open PRE_HANDSHAKE_CAP connections (these fill the cap).
    let mut under_cap_streams = Vec::new();
    for _ in 0..PRE_HANDSHAKE_CAP {
        let stream = TcpStream::connect(addr)
            .await
            .expect("under-cap connect must succeed");
        under_cap_streams.push(stream);
    }

    // Wait for all accepts to register.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Open one more connection (over-cap). The connection at the TCP level
    // succeeds, but the server drops the stream immediately. Verify the
    // server closes it promptly by reading: we must get EOF (0 bytes).
    let mut over_cap = TcpStream::connect(addr)
        .await
        .expect("TCP connect must succeed even at cap");

    // The over-cap stream should be closed by the server within a short time.
    let mut buf = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(2), over_cap.read(&mut buf)).await;

    match read_result {
        Ok(Ok(0)) => { /* EOF: server closed the connection. Correct. */ }
        Ok(Ok(_n)) => panic!("over-cap connection must receive EOF, got data"),
        Ok(Err(_)) => { /* Connection reset: also correct. */ }
        Err(_) => panic!("over-cap connection must be closed within 2 seconds"),
    }

    // Under-cap connections must still be open (no EOF yet, idle timer has
    // not fired). Verify by checking that a non-blocking read would block.
    let mut buf2 = [0u8; 1];
    let under_read = tokio::time::timeout(
        Duration::from_millis(200),
        under_cap_streams[0].read(&mut buf2),
    )
    .await;
    assert!(
        under_read.is_err(),
        "under-cap connection must still be open (read must time out)"
    );

    // Now verify the idle drop actually closes sockets. Wait for the idle
    // timeout to fire, then read from an under-cap stream. It must get EOF.
    tokio::time::sleep(Duration::from_secs(PRE_HANDSHAKE_IDLE_SECS + 1)).await;

    let mut buf3 = [0u8; 1];
    let idle_read =
        tokio::time::timeout(Duration::from_secs(2), under_cap_streams[0].read(&mut buf3)).await;

    match idle_read {
        Ok(Ok(0)) => { /* EOF: idle drop closed the socket. Correct. */ }
        Ok(Ok(_n)) => panic!("idle-dropped connection must receive EOF, got data"),
        Ok(Err(_)) => { /* Connection reset: also correct. */ }
        Err(_) => panic!("idle-dropped connection must be closed within 2 seconds"),
    }

    // Clean up.
    drop(under_cap_streams);
    accept_handle.abort();
}
