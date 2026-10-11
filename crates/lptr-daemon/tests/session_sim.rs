//! Simulation tests for the linked session task, the ping round trip, the
//! simultaneous-connect tie-break, and the peer-rejected error mapping.
//!
//! These tests run over tokio duplex streams. No real network traffic.

mod common;

use common::{Party, accept_as, accept_as_refusing_late, dial_as, seed_trust, set_reset_on_close};
use lptr_daemon::{
    AdmissionError, Daemon, SessionCmd, SessionRequest, run_session, run_session_with_policy,
};
use lptr_identity::DeviceId;
use lptr_secure::SessionMode;
use lptr_secure::session::{Session, SessionId, SessionTable, write_frame};
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, duplex};
use tokio_rustls::{client, server};

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// Build a Device ID from a seed byte.
fn test_id(seed: u8) -> DeviceId {
    DeviceId::from_spki(&[seed; 91])
}

/// The two ends of one linked handshake over a duplex stream.
struct LinkedEnds {
    /// The stream of the dialer.
    dial_stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The stream of the listener.
    listen_stream: server::TlsStream<tokio::io::DuplexStream>,
    /// The session record of the dialer.
    dial_session: Session,
    /// The session record of the listener.
    listen_session: Session,
    /// The Device ID of the dialer.
    id_a: DeviceId,
    /// The Device ID of the listener.
    id_b: DeviceId,
}

/// Run one linked handshake and build a session record on each end.
async fn linked_ends() -> LinkedEnds {
    let dialer = Party::new();
    let listener = Party::new();
    let id_a = dialer.device_id();
    let id_b = listener.device_id();

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let known = vec![dialer.spki.clone()];
    let listen = tokio::spawn(async move {
        let party = listener;
        let result = accept_as(server_io, &party, known, false).await;
        (result, party)
    });
    let (dial_stream, dial_outcome) = dial_as(client_io, &dialer, id_b.clone())
        .await
        .expect("the dial must complete");
    let (listened, _listener) = listen.await.expect("the listen task must finish");
    let (listen_stream, listen_outcome) = listened.expect("the listen must complete");

    assert_eq!(dial_outcome.mode(), SessionMode::Linked);
    assert_eq!(listen_outcome.peer_device_id(), &id_a);

    LinkedEnds {
        dial_stream,
        listen_stream,
        dial_session: Session::new(id_b.clone(), SessionMode::Linked, true),
        listen_session: Session::new(id_a.clone(), SessionMode::Linked, false),
        id_a,
        id_b,
    }
}

/// Outbound dial + ping round trip: 4 PING probes measure RTTs and the
/// summary math is correct.
///
/// Falsification: drop the PONG reply (do not spawn the responder task)
/// -> the probes time out -> RED (received == 0).
#[tokio::test]
async fn outbound_ping_measures_four_rtts() {
    let link = linked_ends().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    // Set up the initiator side (simulates the dialer).
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let session_id_init = link.dial_session.id();
    let established_init = link.dial_session.established_at();
    init_sessions.lock().unwrap().insert(link.dial_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    init_channels
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx.clone());

    // Spawn the initiator session task.
    let task_sessions = Arc::clone(&init_sessions);
    let task_channels = Arc::clone(&init_channels);
    let task_peer = id_b.clone();
    tokio::spawn(async move {
        run_session(
            link.dial_stream,
            task_peer,
            (session_id_init, established_init),
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // Set up the responder side with its own session task.
    let resp_sessions = Arc::new(Mutex::new(SessionTable::new(id_b.clone())));
    let resp_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let session_id_resp = link.listen_session.id();
    let established_resp = link.listen_session.established_at();
    resp_sessions.lock().unwrap().insert(link.listen_session);

    let (resp_cmd_tx, resp_cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    resp_channels
        .lock()
        .unwrap()
        .insert(id_a.clone(), resp_cmd_tx);

    let resp_task_sessions = Arc::clone(&resp_sessions);
    let resp_task_channels = Arc::clone(&resp_channels);
    let resp_task_peer = id_a.clone();
    tokio::spawn(async move {
        run_session(
            link.listen_stream,
            resp_task_peer,
            (session_id_resp, established_resp),
            resp_task_sessions,
            resp_task_channels,
            resp_cmd_rx,
        )
        .await;
    });

    // Send 4 ping probes from the initiator.
    let mut rtts = Vec::new();
    for _ in 1..=4u64 {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        cmd_tx
            .send(SessionCmd::PingProbe { reply: reply_tx })
            .await
            .expect("send ping probe");

        let rtt = tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .expect("ping must not time out")
            .expect("reply channel must not be dropped")
            .expect("the probe must carry a round trip time");
        rtts.push(rtt);
    }

    // All 4 probes must have received a reply.
    assert_eq!(rtts.len(), 4, "all 4 probes must receive a reply");
    for (i, rtt) in rtts.iter().enumerate() {
        assert!(
            rtt.as_micros() > 0,
            "probe {} RTT must be positive, got {:?}",
            i + 1,
            rtt
        );
    }

    // Summary math.
    let min = rtts.iter().min().unwrap();
    let max = rtts.iter().max().unwrap();
    let sum: Duration = rtts.iter().sum();
    let avg = sum / rtts.len() as u32;
    assert!(
        min <= &avg && avg <= *max,
        "min <= avg <= max must hold: min={min:?} avg={avg:?} max={max:?}"
    );
}

/// Tie-break: both ends dial each other concurrently. Both must
/// keep the same session (the one whose initiator has the smaller Device
/// ID) and close the other.
///
/// Falsification: invert the comparison on one side (change < to >) ->
/// the two ends disagree on which session to keep -> RED.
#[tokio::test]
async fn simultaneous_connect_tiebreak_agrees() {
    let id_a = test_id(110);
    let id_b = test_id(111);

    // Determine which initiator has the smaller Device ID.
    let a_is_smaller = id_a.as_bytes() < id_b.as_bytes();

    // A's view: A initiated to B (session_ab), B initiated to A (session_ba).
    let session_ab = Session::new(id_b.clone(), SessionMode::Linked, true);
    let session_ba_on_a = Session::new(id_b.clone(), SessionMode::Linked, false);

    let mut table_a = SessionTable::new(id_a.clone());
    let evicted_1 = table_a.insert(session_ab);
    assert!(evicted_1.is_none(), "first insert must succeed");
    let evicted_2 = table_a.insert(session_ba_on_a);
    assert!(evicted_2.is_some(), "second insert must evict one session");

    // Check which session survived on A's table.
    let surviving_a = table_a.get(&id_b).unwrap();

    // When A is the smaller ID: the A->B session (initiator = A) survives.
    // When B is the smaller ID: the B->A session (initiator = B) survives.
    if a_is_smaller {
        assert!(
            surviving_a.is_initiator(),
            "A is smaller: the session where A is initiator must survive"
        );
    } else {
        assert!(
            !surviving_a.is_initiator(),
            "B is smaller: the session where B is initiator must survive on A"
        );
    }

    // B's view: same logic, mirror.
    let session_ba_on_b = Session::new(id_a.clone(), SessionMode::Linked, true);
    let session_ab_on_b = Session::new(id_a.clone(), SessionMode::Linked, false);

    let mut table_b = SessionTable::new(id_b.clone());
    table_b.insert(session_ba_on_b);
    let _ = table_b.insert(session_ab_on_b);

    let surviving_b = table_b.get(&id_a).unwrap();

    // Both ends must agree: the surviving session on both sides has the
    // same initiator — the one with the smaller Device ID.
    if a_is_smaller {
        // A's initiator session survives on A; on B the session where
        // A is the initiator (where B is the responder) survives.
        assert!(
            !surviving_b.is_initiator(),
            "A is smaller: B must keep the session where A (smaller) initiated"
        );
    } else {
        assert!(
            surviving_b.is_initiator(),
            "B is smaller: B must keep the session where B (smaller) initiated"
        );
    }
}

/// A closed connection maps to the dial failure, not to a peer refusal.
///
/// A listener of the retired protocol version reads the preamble and
/// closes the connection before any TLS byte. The dialer meets an I/O
/// failure, not an alert, so it must report the dial failure.
///
/// Falsification: map `SecureError::Io` back to `DialError::PeerRejected`
/// in `dial_secure_error` (lib.rs). The match on the dial failure then
/// goes RED.
#[tokio::test]
async fn closed_connection_maps_to_the_dial_failure() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // The peer is linked on our side. Its listener speaks the retired
    // version, so it sends no TLS byte.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-v1"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stub = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut preamble = [0u8; lptr_proto::PREAMBLE_LEN];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut preamble)
            .await
            .expect("the preamble must arrive");
        drop(stream);
        preamble
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let result = lptr_daemon::dial_peer_by_id(&daemon, &peer_id).await;
    match result {
        Err(lptr_daemon::DialError::ConnectFailed(_)) => {}
        other => panic!("the dial must report the dial failure, got: {other:?}"),
    }
    let preamble = stub.await.expect("the stub listener must finish");
    assert_eq!(
        preamble[4],
        lptr_proto::PROTOCOL_VERSION,
        "the dialer must send the preamble of the current version first"
    );
    assert!(
        daemon.sessions().lock().unwrap().is_empty(),
        "a failed dial must leave no session in the table"
    );

    // The router maps the failure to the catalog key of the dial failure.
    let ipc_msg = lptr_daemon::router::dial_error_to_msg(lptr_daemon::DialError::ConnectFailed(
        "closed".to_string(),
    ));
    match ipc_msg {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => {
            assert_eq!(
                e.code,
                lptr_ipc::ERR_DIAL_FAILED,
                "error code must be dial_failed, got: {}",
                e.code
            );
            assert_eq!(
                e.key, "error-dial-failed",
                "catalog key must be error-dial-failed, got: {}",
                e.key
            );
        }
        other => panic!("expected error final, got: {other:?}"),
    }
}

/// Run one command against a listener that refuses this device.
///
/// The listener knows no key and keeps its link gate closed. Its trust
/// lookup waits `delay` before it answers. The caller can therefore move
/// the refusal behind any fixed window of the dialer. The returned
/// directory keeps the data of the daemon alive for the assertions.
async fn route_to_a_refusing_listener(
    cmd: &str,
    delay: Duration,
) -> (
    lptr_ipc::ServerMsg,
    Arc<lptr_daemon::Daemon>,
    tempfile::TempDir,
) {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // The peer is linked on our side, but it knows no key of ours.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refuse = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let result = accept_as_refusing_late(stream, &peer, delay).await;
        assert!(result.is_err(), "the listener must refuse the dialer");
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.full(),
        network: None,
    })
    .expect("the command params must encode");
    let reply = lptr_daemon::router::route(&daemon, cmd, &params).await;
    refuse.await.expect("the listener task must finish");
    (reply, daemon, tmp)
}

/// Check that a reply carries the peer refusal of the message catalog.
fn assert_peer_rejected(reply: lptr_ipc::ServerMsg) {
    match reply {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => {
            assert_eq!(
                e.code,
                lptr_ipc::ERR_PEER_REJECTED,
                "error code must be peer_rejected, got: {}",
                e.code
            );
            assert_eq!(
                e.key, "error-peer-rejected",
                "catalog key must be error-peer-rejected, got: {}",
                e.key
            );
        }
        other => panic!("expected the peer refusal, got: {other:?}"),
    }
}

/// The time that a Session task gets to remove its row after a reply.
const TABLE_CLEANUP_BOUND: Duration = Duration::from_secs(2);

/// Wait until the Session table holds no row, or until the bound passes.
///
/// A Session task publishes its terminal result before it removes its
/// row. A request in that gap takes the result at once. Its reply can
/// therefore reach the test before the removal. The call returns the
/// last read of the table.
///
/// Falsification: skip `remove_if_id` at the end of the Session task
/// (lib.rs). The row stays, and the assertion after this wait goes RED.
async fn table_empty_within(daemon: &Daemon, bound: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    while tokio::time::Instant::now() < deadline {
        if daemon.sessions().lock().unwrap().is_empty() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    daemon.sessions().lock().unwrap().is_empty()
}

/// Check that a reply carries the failed dial of the message catalog.
fn assert_dial_failed(reply: lptr_ipc::ServerMsg) {
    match reply {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => {
            assert_eq!(
                e.code,
                lptr_ipc::ERR_DIAL_FAILED,
                "error code must be dial_failed, got: {}",
                e.code
            );
            assert_eq!(
                e.key, "error-dial-failed",
                "catalog key must be error-dial-failed, got: {}",
                e.key
            );
        }
        other => panic!("expected the failed dial, got: {other:?}"),
    }
}

/// Run one command against a listener that admits and then ends the
/// connection.
///
/// The listener knows our key, so it admits the dial. It sends no frame.
/// With `reset` the socket answers with a TCP reset; without it the
/// socket closes. The returned directory keeps the data of the daemon
/// alive for the assertions.
async fn route_to_an_ending_listener(
    cmd: &str,
    reset: bool,
) -> (lptr_ipc::ServerMsg, tempfile::TempDir) {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Both ends know each other, so the listener admits the dial.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));
    let our_key = daemon.identity().public_key().clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let admit = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        if reset {
            set_reset_on_close(&stream);
        }
        let held = accept_as(stream, &peer, vec![our_key], false)
            .await
            .expect("the listener must admit the dialer");
        // End the connection with no alert and no frame.
        drop(held);
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.full(),
        network: None,
    })
    .expect("the command params must encode");
    let reply = lptr_daemon::router::route(&daemon, cmd, &params).await;
    admit.await.expect("the listener task must finish");
    (reply, tmp)
}

/// A `point ping` to a peer that closes before its frame reports the
/// failed dial.
///
/// The listener admits the dialer and drops the connection. No frame and
/// no alert arrive. The probe carries no answer, so the user must read a
/// failed dial and not a list of lost probes.
///
/// Falsification: drop the dial-failure arm of the read branch in
/// `run_session` (lib.rs), so only the alert answers the waiting probe.
/// The ping then reports four lost probes and the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ping_to_a_closing_peer_reports_the_dial_failure() {
    let (reply, _tmp) = route_to_an_ending_listener(lptr_ipc::CMD_PING, false).await;
    assert_dial_failed(reply);
}

/// A `point ping` to a peer that resets before its frame reports the
/// failed dial.
///
/// Falsification: drop the dial-failure arm of the read branch in
/// `run_session` (lib.rs). The ping then reports four lost probes and the
/// match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ping_to_a_resetting_peer_reports_the_dial_failure() {
    let (reply, _tmp) = route_to_an_ending_listener(lptr_ipc::CMD_PING, true).await;
    assert_dial_failed(reply);
}

/// A `point paths` to a peer that closes before its frame reports the
/// failed dial.
///
/// The path list without a latency would hide the dead connection from
/// the user. The reply names the failed dial instead.
///
/// Falsification: drop the dial-failure arm of the read branch in
/// `run_session` (lib.rs). The reply is then a successful path list and
/// the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paths_request_to_a_closing_peer_reports_the_dial_failure() {
    let (reply, _tmp) = route_to_an_ending_listener(lptr_ipc::CMD_PATHS, false).await;
    assert_dial_failed(reply);
}

/// A `point paths` to a peer that resets before its frame reports the
/// failed dial.
///
/// Falsification: drop the dial-failure arm of the read branch in
/// `run_session` (lib.rs). The reply is then a successful path list and
/// the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paths_request_to_a_resetting_peer_reports_the_dial_failure() {
    let (reply, _tmp) = route_to_an_ending_listener(lptr_ipc::CMD_PATHS, true).await;
    assert_dial_failed(reply);
}

/// A removed peer refuses the linked dial and admits a new link.
///
/// The peer ran `point remove`, so its trust store holds no record of this
/// device. Its link gate is open, because the user waits for a new
/// link. The linked dial of the ping must still fail. The dialer asked
/// for a linked session, and the peer holds no record. The user then reads
/// the refusal with the recovery hint. The new link dial passes the open
/// gate. That dial is the recovery of the link feature.
///
/// Falsification: admit an `Unknown` key on the linked arm of
/// `verify_client_cert` (lptr-secure). The listener then admits the ping
/// dial as a link-only session, the ping reports lost probes, and
/// `assert_peer_rejected` goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_peer_refuses_the_ping_and_links_again() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Our store still holds the peer. The peer removed us.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = tokio::spawn(async move {
        // First connection: the linked dial of the ping.
        let (linked_io, _) = listener.accept().await.unwrap();
        let refused = accept_as(linked_io, &peer, Vec::new(), true).await;
        assert!(
            refused.is_err(),
            "an open gate must not admit the linked dial of a removed peer"
        );
        // Second connection: the link dial of the recovery.
        let (link_io, _) = listener.accept().await.unwrap();
        let (_held, outcome) = accept_as(link_io, &peer, Vec::new(), true)
            .await
            .expect("the open gate must admit the new link dial");
        assert_eq!(outcome.mode(), SessionMode::LinkOnly);
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.full(),
        network: None,
    })
    .expect("the command params must encode");
    let reply = lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PING, &params).await;
    assert_peer_rejected(reply);

    // The recovery: the same peer admits a new link dial.
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("the recovery dial must connect");
    let config =
        lptr_secure::client_config(daemon.identity().signer(), lptr_secure::ClientPolicy::Learn)
            .expect("the dialer configuration must build");
    let (_stream, outcome) = lptr_secure::connect(tcp, config, lptr_secure::DialKind::Link)
        .await
        .expect("the link dial must complete");
    assert_eq!(outcome.mode(), SessionMode::LinkOnly);
    assert!(
        outcome.sas_material().is_some(),
        "a link dial must carry the SAS material"
    );

    serve.await.expect("the listener task must finish");
}

/// A listener refusal maps to `error-peer-rejected`.
///
/// The listener knows no key and keeps the link gate closed. The dialer
/// finishes its own handshake first, so the `access_denied` alert reaches
/// the session task on its first read. The task answers the waiting ping
/// with the refusal, and the ping reports the catalog key.
///
/// Falsification: map `SecureError::PeerRejected` to a plain I/O error in
/// `stream_failure` (lptr-secure). The ping then reports a lost connection
/// and the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_rejected_maps_to_catalog_key() {
    let (reply, daemon, _tmp) =
        route_to_a_refusing_listener(lptr_ipc::CMD_PING, Duration::ZERO).await;
    assert_peer_rejected(reply);
    // The reply can arrive before the task removes its row.
    assert!(
        table_empty_within(&daemon, TABLE_CLEANUP_BOUND).await,
        "a refused dial must leave no session in the table"
    );
}

/// A refused `point paths` reports the peer refusal.
///
/// The listener refuses this device after the handshake. No path answers,
/// so the reply must name the refusal and carry the recovery hint. A
/// successful path reply would hide the refusal from the user.
///
/// Falsification: map the refusal of the latency probe to `None` again in
/// `handle_paths` (router.rs). The reply is then a successful path list
/// and the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_paths_request_names_the_peer() {
    let (reply, _daemon, _tmp) =
        route_to_a_refusing_listener(lptr_ipc::CMD_PATHS, Duration::ZERO).await;
    assert_peer_rejected(reply);
}

/// A stream that reports the refusal alert after some frames of this end.
///
/// The adapter counts the frames that this end writes. After the limit
/// every read answers with the `access_denied` alert. A listener sends
/// that alert after its own handshake, so the test injects it here.
struct AlertAfterWrites {
    /// The stream under the adapter.
    inner: tokio::io::DuplexStream,
    /// How many frames of this end pass before the alert.
    limit: usize,
    /// How many frames of this end passed.
    frames: usize,
    /// The bytes of the frame in progress.
    pending: Vec<u8>,
}

impl AlertAfterWrites {
    /// Wrap a stream and let `limit` frames of this end pass.
    ///
    /// The adapter carries no TLS state, so the session task needs the
    /// key refresh answer of `NoTrafficKeys`. That trait is sealed, and
    /// the wrapper answers every refresh with an error.
    fn new(inner: tokio::io::DuplexStream, limit: usize) -> lptr_secure::NoTrafficKeys<Self> {
        lptr_secure::NoTrafficKeys::new(Self {
            inner,
            limit,
            frames: 0,
            pending: Vec::new(),
        })
    }

    /// Count the complete frames in the new bytes.
    fn count(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
        while self.pending.len() >= 2 {
            let len = u16::from_be_bytes([self.pending[0], self.pending[1]]) as usize;
            if self.pending.len() < len + 2 {
                return;
            }
            self.pending.drain(..len + 2);
            self.frames += 1;
        }
    }
}

impl tokio::io::AsyncRead for AlertAfterWrites {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if me.frames >= me.limit {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                tokio_rustls::rustls::Error::AlertReceived(
                    tokio_rustls::rustls::AlertDescription::AccessDenied,
                ),
            )));
        }
        std::pin::Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for AlertAfterWrites {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let result = std::pin::Pin::new(&mut me.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            let written = buf[..*n].to_vec();
            me.count(&written);
        }
        result
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Two `point paths` requests at once both name the peer.
///
/// The two requests share one session, and each one waits for its own
/// probe. Every probe therefore needs its own wire token. With one fixed
/// token the second probe replaces the waiter of the first. The first
/// request then answers with a path list that hides the refusal.
///
/// The listener of this test answers both probes with the `access_denied`
/// alert. No frame of the peer arrives before it, so the refusal ends the
/// dial for both requests.
///
/// Falsification: give every probe the same wire token in `run_session`
/// (lib.rs), for example `let token = 1;`. The first request then reports
/// a successful path list and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_paths_requests_at_once_both_name_the_peer() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // The peer is linked on our side. This end dialed the session, so a
    // refusal of the listener can still arrive on it.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));

    let (peer_io, our_io) = duplex(DUPLEX_SIZE);
    let session = Session::new(peer_id.clone(), SessionMode::Linked, true);
    let session_id = session.id();
    let established = session.established_at();
    daemon.sessions().lock().unwrap().insert(session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    daemon
        .session_channels()
        .lock()
        .unwrap()
        .insert(peer_id.clone(), cmd_tx);

    // The alert follows the two probes of the two requests.
    let stream = AlertAfterWrites::new(our_io, 2);
    let task_daemon = Arc::clone(&daemon);
    let task_peer = peer_id.clone();
    tokio::spawn(async move {
        run_session(
            stream,
            task_peer,
            (session_id, established),
            Arc::clone(task_daemon.sessions()),
            Arc::clone(task_daemon.session_channels()),
            cmd_rx,
        )
        .await;
    });

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.full(),
        network: None,
    })
    .expect("the command params must encode");
    let (first, second) = tokio::join!(
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PATHS, &params),
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PATHS, &params),
    );
    drop(peer_io);

    assert_peer_rejected(first);
    assert_peer_rejected(second);
}

/// A refusal that arrives late still reports the peer refusal.
///
/// The retired code waited 200 ms for the alert and treated a later alert
/// as a session failure. The listener here answers its trust lookup after
/// 400 ms, so the alert arrives well behind that window.
///
/// Falsification: classify the first read failure as a plain session close
/// in `run_session` (lib.rs). The ping then reports a probe failure and
/// the match goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_refusal_still_reports_the_peer_refusal() {
    let (reply, daemon, _tmp) =
        route_to_a_refusing_listener(lptr_ipc::CMD_PING, Duration::from_millis(400)).await;
    assert_peer_rejected(reply);
    // The reply can arrive before the task removes its row.
    assert!(
        table_empty_within(&daemon, TABLE_CLEANUP_BOUND).await,
        "a refused dial must leave no session in the table"
    );
}

/// An admitted dial returns with no fixed wait.
///
/// The retired refusal probe added 200 ms to every linked dial. The dial
/// now returns as soon as the handshake completes.
///
/// Falsification: put a fixed wait back into `dial_peer_by_id` (lib.rs).
/// The bound on the dial then goes RED.
#[tokio::test]
async fn an_admitted_dial_returns_without_a_wait() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Both ends know each other, so the listener admits the dial.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));
    let our_key = daemon.identity().public_key().clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let admit = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (held, _) = accept_as(stream, &peer, vec![our_key], false)
            .await
            .expect("the listener must admit the dialer");
        // Hold the connection open while the dialer measures.
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(held);
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let start = std::time::Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &peer_id).await;
    let elapsed = start.elapsed();
    assert!(result.is_ok(), "the dial must succeed: {result:?}");
    assert!(
        elapsed < Duration::from_millis(100),
        "the dial must not wait for a refusal: {elapsed:?}"
    );
    admit.await.expect("the listener task must finish");
}

/// An admitted peer that closes without an alert is no refusal.
///
/// The listener admits the dialer and then drops the connection before
/// any frame. The dialer meets an end of file, not the `access_denied`
/// alert. The probe therefore reports a lost connection, and the user
/// reads a failed dial instead of a refusal.
///
/// Falsification: promote `UnexpectedEof`, `ConnectionReset`, and
/// `BrokenPipe` to the refusal again in `run_session` (lib.rs). The probe
/// then carries `PeerRejected` and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_peer_close_is_no_refusal() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Both ends know each other, so the listener admits the dial.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));
    let our_key = daemon.identity().public_key().clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let admit = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let held = accept_as(stream, &peer, vec![our_key], false)
            .await
            .expect("the listener must admit the dialer");
        // Close the connection with no alert and no frame.
        drop(held);
    });

    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    let cmd_tx = lptr_daemon::dial_peer_by_id(&daemon, &peer_id)
        .await
        .expect("the dial must complete");
    admit.await.expect("the listener task must finish");

    // Probe the dead session. The task answers with a dropped channel or
    // it has already left. Neither form is a refusal.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let outcome = match cmd_tx.try_send(SessionCmd::PingProbe { reply: reply_tx }) {
        Err(_) => None, // The session task already left.
        Ok(()) => match tokio::time::timeout(Duration::from_secs(5), reply_rx).await {
            Ok(Ok(probe)) => Some(probe),
            Ok(Err(_)) => None, // The task dropped the reply channel.
            Err(_) => panic!("the probe must answer within five seconds"),
        },
    };
    assert!(
        !matches!(outcome, Some(Err(lptr_daemon::ProbeFailure::PeerRejected))),
        "a plain close must report a lost connection, not the refusal: {outcome:?}"
    );
}

/// When the responder has no session task (no auto-PONG), all probes
/// time out or the channel closes. Verifies that the ping measurement
/// requires active PONGs.
#[tokio::test]
async fn ping_without_pong_times_out() {
    let link = linked_ends().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    // Set up the initiator side only. The responder stream is dropped,
    // which causes the initiator's reads to fail after the send.
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let session_id_init = link.dial_session.id();
    let established_init = link.dial_session.established_at();
    init_sessions.lock().unwrap().insert(link.dial_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    init_channels
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx.clone());

    let task_sessions = Arc::clone(&init_sessions);
    let task_channels = Arc::clone(&init_channels);
    let task_peer = id_b.clone();
    tokio::spawn(async move {
        run_session(
            link.dial_stream,
            task_peer,
            (session_id_init, established_init),
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // Drop the responder stream so the initiator gets EOF.
    drop(link.listen_stream);
    // Give the session task a moment to detect the closed stream.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Send one ping probe. The session task should have exited due to
    // the dropped stream, so the send or reply must fail.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let send_result = cmd_tx.send(SessionCmd::PingProbe { reply: reply_tx }).await;

    // Either the send fails (channel closed), or the reply never arrives,
    // or the task answers with a failure.
    if send_result.is_ok() {
        let result = tokio::time::timeout(Duration::from_millis(500), reply_rx).await;
        assert!(
            !matches!(result, Ok(Ok(Ok(_)))),
            "the probe must report no round trip time when no PONG is possible"
        );
    }
    // If send_result is Err, the session task already exited. Either way,
    // the probe did not succeed — RED condition confirmed.
}

/// When one side uses the wrong comparison direction for the
/// simultaneous-connect tie-break, the two ends disagree on which
/// session to keep. This test inverts the local ID on one side to
/// simulate the wrong comparison.
#[tokio::test]
async fn tiebreak_disagrees_when_one_side_inverts() {
    let id_a = test_id(130);
    let id_b = test_id(131);
    let a_is_smaller = id_a.as_bytes() < id_b.as_bytes();

    // A's table: correct tie-break.
    let s_ab = Session::new(id_b.clone(), SessionMode::Linked, true); // A initiated
    let s_ba_on_a = Session::new(id_b.clone(), SessionMode::Linked, false); // B initiated
    let mut table_a = SessionTable::new(id_a.clone());
    table_a.insert(s_ab);
    let _ = table_a.insert(s_ba_on_a);
    let surviving_a_is_initiator = table_a.get(&id_b).unwrap().is_initiator();

    // B's table: INVERTED tie-break. We swap the local ID to the wrong
    // peer to invert the comparison direction.
    // With the correct id_b as local_id, tiebreak_keep_initiator(id_b, id_a)
    // returns id_b < id_a. By using id_a instead, we get id_a < id_a = false,
    // which is the opposite outcome when a_is_smaller.
    let inverted_local = id_a.clone(); // WRONG: should be id_b
    let mut table_b_inverted = SessionTable::new(inverted_local);

    // B sees: B initiated to A, and A initiated to B.
    let s_ba_on_b = Session::new(id_a.clone(), SessionMode::Linked, true);
    let s_ab_on_b = Session::new(id_a.clone(), SessionMode::Linked, false);
    table_b_inverted.insert(s_ba_on_b);
    let _ = table_b_inverted.insert(s_ab_on_b);
    let surviving_b_is_initiator = table_b_inverted.get(&id_a).unwrap().is_initiator();

    // With the correct tie-break, both ends keep the session whose
    // initiator has the smaller ID. With the inverted comparison, the
    // two ends DISAGREE: one keeps the initiator session, the other
    // keeps the responder session.
    let agree = if a_is_smaller {
        surviving_a_is_initiator && !surviving_b_is_initiator
    } else {
        !surviving_a_is_initiator && surviving_b_is_initiator
    };

    assert!(
        !agree,
        "FALSIFICATION: with the inverted comparison the two ends must DISAGREE, \
         but they agreed. a_init={surviving_a_is_initiator}, b_init={surviving_b_is_initiator}, \
         a_is_smaller={a_is_smaller}"
    );
}

/// Shared setup for the ping-teardown tests. Creates a Daemon, links
/// it with a peer, establishes a session where the peer never answers
/// PONGs, and returns the handles needed by both test cases.
struct PingTeardownHarness {
    daemon: Arc<lptr_daemon::Daemon>,
    id_b: DeviceId,
    peer: Party,
    established: std::time::Instant,
    /// The peer stream stays alive so the session task keeps reading.
    ///
    /// A test can read the frames that the session task writes.
    peer_stream: client::TlsStream<tokio::io::DuplexStream>,
    _tmp: tempfile::TempDir,
}

/// Run one handshake between the daemon identity and a test peer.
///
/// The daemon acts as the listener. The peer dials it. The caller gives
/// the two ends of the connection, so it can put an adapter under the
/// listener. The two handshakes run together in one task.
async fn link_daemon_with_peer_over<S>(
    daemon: &Arc<lptr_daemon::Daemon>,
    peer: &Party,
    client_io: tokio::io::DuplexStream,
    server_io: S,
) -> (
    client::TlsStream<tokio::io::DuplexStream>,
    server::TlsStream<S>,
)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let own_id = daemon.identity().device_id().clone();
    let signer = daemon.identity().signer();
    let trust: Arc<dyn lptr_secure::TrustLookup> = Arc::new(common::TestTrust {
        known: vec![peer.spki.clone()],
    });
    let gate: Arc<dyn lptr_secure::LinkGate> = Arc::new(common::TestGate(false));
    let configs = lptr_secure::ServerConfigs::new(signer, trust, gate)
        .expect("the listener configurations must build");

    let (listened, dialed) = tokio::join!(
        lptr_secure::accept(server_io, &configs),
        dial_as(client_io, peer, own_id),
    );
    let (listen_stream, _listen_outcome) = listened.expect("the listen must complete");
    let (dial_stream, _dial_outcome) = dialed.expect("the peer dial must complete");
    (dial_stream, listen_stream)
}

/// Run one handshake between the daemon identity and a test peer.
///
/// The connection is a plain duplex stream.
async fn link_daemon_with_peer(
    daemon: &Arc<lptr_daemon::Daemon>,
    peer: &Party,
) -> (
    client::TlsStream<tokio::io::DuplexStream>,
    server::TlsStream<tokio::io::DuplexStream>,
) {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    link_daemon_with_peer_over(daemon, peer, client_io, server_io).await
}

async fn setup_ping_teardown_harness() -> PingTeardownHarness {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).expect("daemon"));

    let peer = Party::new();
    let id_b = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("Peer B"));

    let (peer_stream, our_stream) = link_daemon_with_peer(&daemon, &peer).await;

    let session = Session::new(id_b.clone(), SessionMode::Linked, false);
    let session_id = session.id();
    let established = session.established_at();
    daemon.sessions().lock().unwrap().insert(session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    daemon
        .session_channels()
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx);

    let d2 = Arc::clone(&daemon);
    let id_b2 = id_b.clone();
    tokio::spawn(async move {
        run_session(
            our_stream,
            id_b2,
            (session_id, established),
            Arc::clone(d2.sessions()),
            Arc::clone(d2.session_channels()),
            cmd_rx,
        )
        .await;
    });

    PingTeardownHarness {
        daemon,
        id_b,
        peer,
        established,
        peer_stream,
        _tmp: tmp,
    }
}

/// True when the raw stream of the peer reads its end now.
///
/// The read drains the bytes that wait on the stream. It never blocks.
fn reads_end_now(raw: &mut tokio::io::DuplexStream) -> bool {
    use std::task::{Context, Poll, Waker};
    use tokio::io::AsyncRead;
    let mut context = Context::from_waker(Waker::noop());
    let mut buffer = [0u8; 4096];
    loop {
        let mut read = tokio::io::ReadBuf::new(&mut buffer);
        match std::pin::Pin::new(&mut *raw).poll_read(&mut context, &mut read) {
            Poll::Ready(Ok(())) if read.filled().is_empty() => return true,
            Poll::Ready(Ok(())) => continue,
            Poll::Ready(Err(_)) | Poll::Pending => return false,
        }
    }
}

/// The hook of the Service stop runs after every Session task ended and
/// before the rejoin wait. `service run` hands its discovery handles to
/// their teardown thread in that hook. The peer of the Session therefore
/// reads the end of the connection before the discovery unregistration
/// starts. The teardown runs beside the later stop steps.
///
/// The Session comes through the admission of the Service. The drop of
/// its transport waits until 300 ms after the Session table clears. The
/// hook then must find the transport released and the end of the
/// connection readable at the peer.
///
/// Falsification: drop the wait for the Session tasks in
/// `Daemon::shutdown_then`. The hook then runs while the transport still
/// stands, and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_hook_runs_after_the_sessions_close() {
    let fixture = HandoverFixture::new();
    let candidate = fixture.incoming().await;
    let (open_gate, gate) = std::sync::mpsc::channel();
    *candidate.state.drop_gate.lock().unwrap() = Some(gate);
    let live = fixture.admit(candidate).await;
    let daemon = Arc::clone(&fixture.daemon);
    assert!(
        !daemon.sessions().lock().unwrap().is_empty(),
        "one Session is open before the stop"
    );

    // The gate opens 300 ms after the Session table clears.
    let watched = Arc::clone(&daemon);
    let opener = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !watched.sessions().lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the stop clears the table"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(300));
        let _ = open_gate.send(());
    });

    let rejoin_done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&rejoin_done);
    let rejoin = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        flag.store(true, Ordering::SeqCst);
    });

    let seen = Arc::new(Mutex::new(None));
    let record = Arc::clone(&seen);
    let hook_daemon = Arc::clone(&daemon);
    let hook_rejoin = Arc::clone(&rejoin_done);
    let state = Arc::clone(&live.state);
    let mut peer = live.peer;
    daemon
        .shutdown_then(Some(rejoin), move || {
            let (raw, _) = peer.get_mut();
            *record.lock().unwrap() = Some((
                reads_end_now(raw),
                state.dropped.load(Ordering::SeqCst),
                hook_daemon.sessions().lock().unwrap().is_empty(),
                hook_daemon.session_channels().lock().unwrap().is_empty(),
                hook_rejoin.load(Ordering::SeqCst),
            ));
        })
        .await;
    opener.join().unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some((true, true, true, true, false)),
        "the hook sees the peer read the end, the transport released, no Session, \
         and no channel, before the rejoin task ends"
    );
    assert!(
        rejoin_done.load(Ordering::SeqCst),
        "the stop waits for the rejoin task after the hook"
    );
}

/// A hook that blocks holds the later stop steps until the shared
/// deadline only. With no Session the hook gets the whole bound.
///
/// Falsification: call `sessions_closed` inline in
/// `Daemon::shutdown_then`. The stop then waits for the whole block, and
/// the time assertion goes RED.
#[tokio::test]
async fn a_blocking_stop_hook_holds_the_stop_for_its_bound() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
    let (release, released) = std::sync::mpsc::channel::<()>();
    let started = std::time::Instant::now();
    daemon
        .shutdown_then(None, move || {
            let _ = released.recv_timeout(Duration::from_secs(30));
        })
        .await;
    let elapsed = started.elapsed();
    let _ = release.send(());
    assert!(
        elapsed >= lptr_daemon::SESSION_STOP_WAIT && elapsed < Duration::from_secs(15),
        "the stop waits for the hook bound and no longer: {elapsed:?}"
    );
}

/// A Session task that does not end by itself is cancelled at the shared
/// deadline of the stop. Its stream drops before the hook runs. The
/// peer thus reads the end of the connection before the discovery
/// teardown starts. The Session task wait and the hook share one
/// deadline. The stop thus ends within that deadline and the cancel wait.
///
/// The task holds its stream at a test pause before its loop. The pause
/// lasts longer than the deadline. The hook blocks after its record, so
/// the stop waits for it until the shared deadline only.
///
/// Falsification: drop the abort loop of `SessionTasks::end_by`. The hook
/// then runs while the stream stands, and the order assertion goes RED.
/// Run the hook before `end_by` in `Daemon::shutdown_then`. The same
/// assertion goes RED. Give the hook a bound of its own. The stop then
/// waits for the blocked hook, and the time assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overdue_session_task_is_cancelled_before_the_stop_hook() {
    let fixture = HandoverFixture::new();
    let daemon = Arc::clone(&fixture.daemon);
    let hold = daemon.hold_next_session_task_for_test().unwrap();
    let candidate = fixture.incoming().await;
    let live = fixture.admit(candidate).await;
    let reached = std::time::Instant::now() + Duration::from_secs(10);
    while !hold.is_reached() {
        assert!(
            std::time::Instant::now() < reached,
            "the task reaches its pause"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let (record, seen) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let state = Arc::clone(&live.state);
    let mut peer = live.peer;
    let started = std::time::Instant::now();
    daemon
        .shutdown_then(None, move || {
            let (raw, _) = peer.get_mut();
            let _ = record.send((
                reads_end_now(raw),
                state.dropped.load(Ordering::SeqCst),
                started.elapsed(),
            ));
            let _ = released.recv_timeout(Duration::from_secs(30));
        })
        .await;
    let stopped = started.elapsed();
    let _ = release.send(());
    let (peer_read_end, released, hook_at) = seen
        .recv_timeout(Duration::from_secs(10))
        .expect("the stop runs its hook");
    drop(hold);
    assert!(
        peer_read_end && released,
        "the hook sees the peer read the end and the transport released: \
         end {peer_read_end}, released {released}"
    );
    let bound = lptr_daemon::SESSION_STOP_WAIT + lptr_daemon::SESSION_CANCEL_WAIT;
    assert!(
        hook_at >= lptr_daemon::SESSION_STOP_WAIT && hook_at < bound,
        "the hook starts after the cancel at the deadline: {hook_at:?}"
    );
    assert!(
        stopped < bound,
        "the stop ends within the deadline and the cancel wait: {stopped:?}"
    );
}

/// When every probe times out and NO replacement session exists, the
/// teardown must remove the session and its channel from the daemon.
///
/// Falsification: delete the teardown block in `handle_ping`
/// (router.rs). The session survives. The assertion "session must be
/// removed after all-timeout teardown" goes RED.
#[tokio::test]
async fn all_probes_timeout_removes_session_no_replacement() {
    use lptr_ipc::{PingResultReply, ServerMsg};

    let h = setup_ping_teardown_harness().await;

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.id_b.short(),
        network: None,
    })
    .unwrap();
    let reply = lptr_daemon::router::route(&h.daemon, "ping", &params).await;

    match &reply {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            let pr: PingResultReply = lptr_ipc::decode_body(body).unwrap();
            assert_eq!(pr.summary.received, 0, "all probes must time out");
        }
        other => panic!("expected ok result, got: {other:?}"),
    }

    let has_session = h.daemon.sessions().lock().unwrap().get(&h.id_b).is_some();
    assert!(
        !has_session,
        "session must be removed after all-timeout teardown"
    );

    let has_channel = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&h.id_b);
    assert!(
        !has_channel,
        "channel must be removed after all-timeout teardown"
    );
}

/// When a replacement session arrives mid-probe, the guarded teardown
/// must remove the OLD session but preserve the NEW one.
///
/// Falsification: use plain `st.remove` and unconditional `ch.remove`
/// in the teardown. The new session is evicted. The assertion
/// "replacement session must survive the guarded teardown" goes RED.
#[tokio::test]
async fn all_probes_timeout_replacement_survives() {
    use lptr_ipc::{PingResultReply, ServerMsg};

    let h = setup_ping_teardown_harness().await;

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.id_b.short(),
        network: None,
    })
    .unwrap();
    let d_route = Arc::clone(&h.daemon);
    let route_handle =
        tokio::spawn(async move { lptr_daemon::router::route(&d_route, "ping", &params).await });

    // Wait 2 s, then insert a replacement session and channel.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let (peer2, our2) = link_daemon_with_peer(&h.daemon, &h.peer).await;

    let new_session = Session::new(h.id_b.clone(), SessionMode::Linked, false);
    let new_established = new_session.established_at();
    assert_ne!(h.established, new_established);
    h.daemon.sessions().lock().unwrap().insert(new_session);

    let (new_tx, new_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    h.daemon
        .session_channels()
        .lock()
        .unwrap()
        .insert(h.id_b.clone(), new_tx);
    let _keep2 = (peer2, our2, new_rx);

    let reply = route_handle.await.unwrap();

    match &reply {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            let pr: PingResultReply = lptr_ipc::decode_body(body).unwrap();
            assert_eq!(pr.summary.received, 0, "all probes must time out");
        }
        other => panic!("expected ok result, got: {other:?}"),
    }

    let surviving = h
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&h.id_b)
        .map(|s| s.established_at());
    assert_eq!(
        surviving,
        Some(new_established),
        "replacement session must survive the guarded teardown"
    );

    let has_channel = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&h.id_b);
    assert!(
        has_channel,
        "replacement channel must survive the guarded teardown"
    );
}

/// A probe that no caller reads leaves no waiter behind.
///
/// The peer of this test keeps the connection open and answers no PONG.
/// A `point paths` caller drops its receiver at the probe timeout. The
/// session task must drop that sender, so its map holds only the probes
/// in flight. Without the prune the map grows with every request.
///
/// The test sends the probes on the session channel. The five-second
/// caller timeout is the only step it leaves out. It drops each
/// receiver at once, which is the state after that timeout.
///
/// The task writes the frame of a probe before it stores the waiter. The
/// last frame at the peer therefore proves that the task stored at least
/// `PROBES - 1` waiters.
///
/// Falsification: remove the `retain` line from `insert_pong_waiter`
/// (lib.rs). The peak then reaches the probe count and the assertion
/// goes RED.
#[tokio::test]
async fn a_probe_without_a_reader_leaves_no_waiter() {
    /// The number of probes of this test. Every probe frame stays in the
    /// duplex buffer, so the count keeps the frames well under its size.
    const PROBES: usize = 64;

    let mut h = setup_ping_teardown_harness().await;
    let cmd_tx = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.id_b)
        .cloned()
        .expect("the harness must register the session channel");

    for seq in 1..=PROBES {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        cmd_tx
            .send(SessionCmd::PingProbe { reply: reply_tx })
            .await
            .unwrap_or_else(|_| panic!("the session task must take probe {seq}"));
        // The caller stops waiting. This is the state after its timeout.
        drop(reply_rx);
    }

    for seq in 1..=PROBES {
        lptr_secure::session::read_frame(&mut h.peer_stream)
            .await
            .unwrap_or_else(|e| panic!("the peer must read probe {seq}: {e}"));
    }

    let peak = lptr_daemon::pong_waiter_peak(&h.id_b);
    assert_eq!(
        peak, 1,
        "the session task must hold one waiter at a time, but it held {peak}"
    );
}

/// A linked peer that sends a frame with the reserved type byte 0x06
/// causes the session loop to break. The session loop drops the
/// stream (the peer reads EOF) and then removes the session table
/// entry and the channel entry.
///
/// Violation type: the reserved byte 0x06 on the control stream. The
/// type registry has no such type, so the mux refuses the frame. The
/// frame is a hand-built inner header, because `encode_inner_header`
/// takes a known type only.
///
/// Falsification: change `Err(_) => break` to `Err(_) => continue`
/// in the process_frame match in run_session (lib.rs). The loop
/// keeps the connection alive, so the EOF read times out (Elapsed)
/// and "peer must read EOF after the violation" goes RED.
#[tokio::test]
async fn linked_session_violation_tears_down_session_and_connection() {
    use tokio::io::AsyncReadExt;

    let link = linked_ends().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());
    let mut peer_stream = link.listen_stream;

    // Set up the initiator side as the VICTIM: insert session, wire
    // the channel, and spawn the session loop.
    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let session_id = link.dial_session.id();
    let established = link.dial_session.established_at();
    sessions.lock().unwrap().insert(link.dial_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels.lock().unwrap().insert(id_b.clone(), cmd_tx);

    let task_sessions = Arc::clone(&sessions);
    let task_channels = Arc::clone(&channels);
    let task_peer = id_b.clone();
    tokio::spawn(async move {
        run_session(
            link.dial_stream,
            task_peer,
            (session_id, established),
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // From the PEER side, build and send the violation frame. The frame
    // is a 5-byte inner header with no payload. It holds the reserved
    // type byte 0x06 on the control stream.
    let mut violation = [0u8; lptr_proto::INNER_HEADER_LEN];
    violation[0] = 0x06;
    violation[1..5].copy_from_slice(&lptr_proto::CONTROL_STREAM.to_be_bytes());
    write_frame(&mut peer_stream, &violation)
        .await
        .expect("the write must succeed");

    // Connection teardown: the peer's next read must return EOF or an
    // error. This is the race-free barrier: the cleanup of run_session
    // (Mutex locks, no .await) runs strictly before the owned stream is
    // dropped, so observing the closed connection proves the cleanup
    // already completed.
    let mut eof_buf = [0u8; 1];
    let read_result =
        tokio::time::timeout(Duration::from_secs(5), peer_stream.read(&mut eof_buf)).await;
    match read_result {
        Ok(Ok(0)) => {}  // EOF: the connection closed
        Ok(Err(_)) => {} // I/O error: also acceptable (broken pipe)
        other => panic!("peer must read EOF after the violation, got: {other:?}"),
    }

    // Session teardown: the table and channel map must not hold
    // the peer. These assertions are race-free because the closed
    // connection above proves the session task finished its cleanup.
    let has_session = sessions.lock().unwrap().get(&id_b).is_some();
    assert!(
        !has_session,
        "session must be removed after a protocol violation"
    );
    let has_channel = channels.lock().unwrap().contains_key(&id_b);
    assert!(
        !has_channel,
        "channel must be removed after a protocol violation"
    );
}

// ---------------------------------------------------------------------------
// The frame read of the session loop is cancel safe
// ---------------------------------------------------------------------------

/// The wire token of the ping that the peer of these cases sends.
const PEER_PING_TOKEN: u64 = 7;

/// One session task with the peer end in the hand of the test.
///
/// The test writes the bytes of the peer itself, so it can deliver one
/// frame in two parts.
struct SplitReadLink {
    /// The command channel of the session task.
    cmd_tx: tokio::sync::mpsc::Sender<SessionCmd>,
    /// The raw stream of the peer.
    peer: server::TlsStream<tokio::io::DuplexStream>,
    /// The session record of the peer, for its multiplexer.
    peer_session: Session,
}

/// Start the session task of the dial end and keep the peer end raw.
async fn split_read_link() -> SplitReadLink {
    split_read_link_with_policy(lptr_secure::KeyUpdatePolicy::new()).await
}

/// Start the session task with a chosen key update policy.
///
/// The triggers of the specification need a gigabyte or an hour. A case
/// that drives the key update of the real task therefore hands the task a
/// policy with lowered triggers.
async fn split_read_link_with_policy(policy: lptr_secure::KeyUpdatePolicy) -> SplitReadLink {
    let link = linked_ends().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a)));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let session_id = link.dial_session.id();
    let established = link.dial_session.established_at();
    sessions.lock().unwrap().insert(link.dial_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx.clone());

    tokio::spawn(async move {
        run_session_with_policy(
            link.dial_stream,
            id_b,
            (session_id, established),
            sessions,
            channels,
            cmd_rx,
            policy,
        )
        .await;
    });

    SplitReadLink {
        cmd_tx,
        peer: link.listen_stream,
        peer_session: link.listen_session,
    }
}

/// Let the session task reach its next wait.
///
/// The clock of these cases stands still. The runtime moves it only when
/// every task waits. The sleep therefore returns after the session task
/// took the bytes of the stream and parked again.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// Read the frames of the session task until its answer arrives.
///
/// The task also sends a ping of its own. That frame comes first, and
/// this helper steps over it.
async fn wait_for_pong(link: &mut SplitReadLink) {
    loop {
        let frame = match lptr_secure::session::read_frame(&mut link.peer).await {
            Ok(frame) => frame,
            Err(error) => panic!("the session must stay in step with the codec: {error}"),
        };
        let event = link
            .peer_session
            .mux_mut()
            .process_frame(&frame)
            .expect("the frame of the session must pass the multiplexer");
        if let Some(lptr_secure::mux::MuxEvent::Pong(result)) = event {
            assert_eq!(
                result.token, PEER_PING_TOKEN,
                "the answer must echo the token"
            );
            return;
        }
    }
}

/// Deliver one ping of the peer in two parts and interrupt the read.
///
/// The peer writes the first `split` bytes of the frame. The command then
/// wins the select of the session task, which drops the read future. The
/// peer writes the rest, and the session must still answer the ping.
async fn a_ping_survives_an_interrupted_read(split: usize) {
    let mut link = split_read_link().await;
    let ping = link
        .peer_session
        .mux_mut()
        .build_ping(PEER_PING_TOKEN)
        .expect("the ping frame must build");
    let mut wire = lptr_proto::encode_frame_len(ping.len() as u16).to_vec();
    wire.extend_from_slice(&ping);
    assert!(split < wire.len(), "the split must leave a rest");

    link.peer
        .write_all(&wire[..split])
        .await
        .expect("the first part must go out");
    link.peer
        .flush()
        .await
        .expect("the first part must reach the session");
    settle().await;

    // The command arm wins, because the read of the session waits for the
    // rest of the frame. The select drops that read.
    let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
    link.cmd_tx
        .send(SessionCmd::PingProbe { reply: reply_tx })
        .await
        .expect("the command must reach the session");
    settle().await;

    link.peer
        .write_all(&wire[split..])
        .await
        .expect("the rest must go out");
    link.peer
        .flush()
        .await
        .expect("the rest must reach the session");

    let answered = tokio::time::timeout(Duration::from_secs(5), wait_for_pong(&mut link)).await;
    assert!(
        answered.is_ok(),
        "the session must answer the ping after the interrupted read"
    );
}

/// A command inside the length prefix does not break the codec.
///
/// The peer sends one byte of the two-byte prefix. The command then wins
/// the select and drops the read future of the session task.
///
/// Falsification: read the frame with the free `read_frame` in
/// `run_session` (lib.rs). That call holds the bytes in its own future,
/// so the drop loses the first byte of the prefix. The session then reads
/// a body byte as a length, the ping gets no answer, and the case goes
/// RED.
#[tokio::test(start_paused = true)]
async fn a_command_inside_the_prefix_keeps_the_codec_in_step() {
    a_ping_survives_an_interrupted_read(1).await;
}

/// Poll a future once in the task of the case.
///
/// The answer is the output when the future ended. The future runs only
/// when the case calls this, so the case decides when it wakes.
async fn poll_once<F>(future: &mut std::pin::Pin<Box<F>>) -> Option<F::Output>
where
    F: std::future::Future,
{
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        })
    })
    .await
}

/// A late wake reads the frames that wait before it judges the silence.
///
/// The clock stands still, and the session task runs only when the case
/// polls it. The task sends its PINGs after 15 and 30 seconds of silence.
/// At 44 seconds the peer writes one PING. The clock then passes the close
/// of the silence at 45 seconds. Only then the case polls the task again. That poll finds the frame and the passed deadline at the same
/// time. The task reads the frame first: the Session stays, and it answers
/// the PING. The select picks among its ready arms at random, so the case
/// runs 24 rounds.
///
/// Falsification: drop the read without a wait from the timer arm of
/// `run_session_with_policy_inner` (lib.rs). The select then takes the
/// timer arm in about one round of four. The Session closes with
/// `peer_silent`, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn a_late_wake_reads_waiting_frames_first() {
    for round in 0..24 {
        let link = linked_ends().await;
        let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());
        let sessions = Arc::new(Mutex::new(SessionTable::new(id_a)));
        let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let session_id = link.dial_session.id();
        let established = link.dial_session.established_at();
        sessions.lock().unwrap().insert(link.dial_session);
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
        channels
            .lock()
            .unwrap()
            .insert(id_b.clone(), cmd_tx.clone());
        let mut task = Box::pin(run_session_with_policy(
            link.dial_stream,
            id_b,
            (session_id, established),
            sessions,
            channels,
            cmd_rx,
            lptr_secure::KeyUpdatePolicy::new(),
        ));
        let mut peer = SplitReadLink {
            cmd_tx,
            peer: link.listen_stream,
            peer_session: link.listen_session,
        };

        assert!(poll_once(&mut task).await.is_none(), "the task starts");
        // The two PINGs of the silence, at 15 and 30 seconds.
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(15)).await;
            assert!(
                poll_once(&mut task).await.is_none(),
                "round {round}: a PING"
            );
        }
        tokio::time::sleep(Duration::from_secs(14)).await;
        let ping = peer
            .peer_session
            .mux_mut()
            .build_ping(PEER_PING_TOKEN)
            .expect("the ping frame must build");
        lptr_secure::session::write_frame(&mut peer.peer, &ping)
            .await
            .expect("the ping must go out");
        // The clock passes the close of the silence before the task wakes.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut ended = poll_once(&mut task).await.is_some();
        for _ in 0..10 {
            if ended {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            ended = poll_once(&mut task).await.is_some();
        }
        assert!(!ended, "round {round}: the Session must stay");
        let answered = tokio::time::timeout(Duration::from_secs(5), wait_for_pong(&mut peer)).await;
        assert!(
            answered.is_ok(),
            "round {round}: the Session answers the PING"
        );
    }
}

/// A command inside the body does not break the codec.
///
/// The peer sends the whole prefix and one byte of the body. The command
/// then wins the select and drops the read future of the session task.
///
/// Falsification: read the frame with the free `read_frame` in
/// `run_session` (lib.rs). The drop loses the prefix and the first body
/// byte. The session then reads the stream identifier as a length, sees
/// an empty frame, and ends the session. The case goes RED.
#[tokio::test(start_paused = true)]
async fn a_command_inside_the_body_keeps_the_codec_in_step() {
    a_ping_survives_an_interrupted_read(lptr_proto::FRAME_LEN_SIZE + 1).await;
}

/// A failed key update ends the session.
///
/// The stream of this case carries no TLS state, so it refuses the key
/// refresh. One probe puts an application record on the stream, which
/// arms the time trigger. The clock of the case stands still, so the
/// runtime moves it to that trigger. The specification closes the
/// session at once on a TLS failure. The task must therefore end, and
/// the table must lose the session.
///
/// Falsification: restore the two parts of the old behaviour in
/// production. Let `update_traffic_keys` (lib.rs) log the failure and
/// return nothing, and call `install` before the refresh in
/// `update_if_due` (keyupdate.rs). The session then stays open and the
/// case goes RED. The first part alone leaves the trigger armed, and the
/// loop then spins.
#[tokio::test(start_paused = true)]
async fn a_failed_key_update_ends_the_session() {
    let (_peer_io, our_io) = duplex(DUPLEX_SIZE);
    let stream = AlertAfterWrites::new(our_io, 100);
    let id_a = test_id(130);
    let id_b = test_id(131);

    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a)));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let session = Session::new(id_b.clone(), SessionMode::Linked, true);
    let session_id = session.id();
    let established = session.established_at();
    sessions.lock().unwrap().insert(session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx.clone());

    let task_sessions = Arc::clone(&sessions);
    let task_channels = Arc::clone(&channels);
    let task_peer = id_b.clone();
    let task = tokio::spawn(async move {
        run_session(
            stream,
            task_peer,
            (session_id, established),
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // The probe writes one frame, which arms the time trigger.
    let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
    cmd_tx
        .send(SessionCmd::PingProbe { reply: reply_tx })
        .await
        .expect("the command must reach the session");

    let ended = tokio::time::timeout(lptr_secure::TIME_TRIGGER * 2, task).await;
    assert!(
        ended.is_ok(),
        "the failed key update must end the session task"
    );
    assert!(
        sessions.lock().unwrap().get(&id_b).is_none(),
        "the failed key update must remove the session"
    );
    assert!(
        !channels.lock().unwrap().contains_key(&id_b),
        "the failed key update must remove the command channel"
    );
}

// ---------------------------------------------------------------------------
// The loss of a key update record
// ---------------------------------------------------------------------------

/// The volume trigger of the loss case. One frame arms the update.
const ONE_BYTE_TRIGGER: u64 = 1;

/// How long the loss case waits for the session task to end.
const TEARDOWN_BOUND: Duration = Duration::from_secs(10);

/// The shared state of the wire cutter.
#[derive(Default)]
struct CutterState {
    /// Whether the cutter counts the flush windows.
    armed: AtomicBool,
    /// The completed flush windows since the arm.
    windows: AtomicUsize,
    /// The bytes that the cutter discarded.
    lost: AtomicUsize,
}

impl CutterState {
    /// Start the count of the flush windows.
    ///
    /// The window after the next flush goes nowhere. The caller arms the
    /// cutter while the stream is idle.
    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Report whether the write of this moment goes nowhere.
    fn discards_now(&self) -> bool {
        self.armed.load(Ordering::SeqCst) && self.windows.load(Ordering::SeqCst) == 1
    }

    /// Count one completed flush.
    fn count_flush(&self) {
        if self.armed.load(Ordering::SeqCst) {
            self.windows.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Count discarded bytes.
    fn count_lost(&self, bytes: usize) {
        self.lost.fetch_add(bytes, Ordering::SeqCst);
    }

    /// Return the bytes that the cutter discarded.
    fn lost(&self) -> usize {
        self.lost.load(Ordering::SeqCst)
    }
}

/// A stream that loses the writes of one flush window.
///
/// The frame writer flushes after every frame. The key update flushes
/// after its own record. The window that follows the first flush
/// therefore holds the key update record and nothing else. The cutter
/// reports those bytes as written and puts none of them on the wire. A
/// network that loses one segment behaves the same way.
struct WireCutter {
    /// The stream under the cutter.
    inner: tokio::io::DuplexStream,
    /// The state that the case reads and arms.
    state: Arc<CutterState>,
}

impl tokio::io::AsyncRead for WireCutter {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for WireCutter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        if me.state.discards_now() {
            me.state.count_lost(buf.len());
            return std::task::Poll::Ready(Ok(buf.len()));
        }
        std::pin::Pin::new(&mut me.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        let result = std::pin::Pin::new(&mut me.inner).poll_flush(cx);
        if matches!(result, std::task::Poll::Ready(Ok(()))) {
            me.state.count_flush();
        }
        result
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Start one session task and return its command channel.
fn start_session<S>(
    stream: S,
    peer: DeviceId,
    sessions: &Arc<Mutex<SessionTable>>,
    channels: &Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    is_initiator: bool,
    policy: Option<lptr_secure::KeyUpdatePolicy>,
) -> tokio::sync::mpsc::Sender<SessionCmd>
where
    S: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + Unpin
        + lptr_secure::TrafficKeys
        + Send
        + 'static,
{
    let session = Session::new(peer.clone(), SessionMode::Linked, is_initiator);
    let session_id = session.id();
    let established = session.established_at();
    sessions.lock().unwrap().insert(session);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels
        .lock()
        .unwrap()
        .insert(peer.clone(), cmd_tx.clone());
    let task_sessions = Arc::clone(sessions);
    let task_channels = Arc::clone(channels);
    tokio::spawn(async move {
        match policy {
            Some(policy) => {
                run_session_with_policy(
                    stream,
                    peer,
                    (session_id, established),
                    task_sessions,
                    task_channels,
                    cmd_rx,
                    policy,
                )
                .await
            }
            None => {
                run_session(
                    stream,
                    peer,
                    (session_id, established),
                    task_sessions,
                    task_channels,
                    cmd_rx,
                )
                .await
            }
        }
    });
    cmd_tx
}

/// Send one probe and return its answer.
async fn probe_once(cmd_tx: &tokio::sync::mpsc::Sender<SessionCmd>) -> Option<Duration> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if cmd_tx
        .send(SessionCmd::PingProbe { reply: reply_tx })
        .await
        .is_err()
    {
        return None;
    }
    match tokio::time::timeout(Duration::from_secs(10), reply_rx).await {
        Ok(Ok(Ok(rtt))) => Some(rtt),
        _ => None,
    }
}

/// A lost key update record ends the session, and the next link pings.
///
/// The session task of the service writes one probe frame and then its
/// key update record. The cutter loses that record, so the peer keeps the
/// old read key. The next frame of the service carries the new key. The
/// peer cannot read it, so its own session task ends and drops the
/// connection. The service then reads the end of the transport.
///
/// The case observes the close of the production task. The session table
/// and the command channel of the service must lose the peer. No test
/// code closes that session.
///
/// The case then sends one ping request to the service. The service must
/// select a path, dial the peer, and build the session again. No test
/// code builds that link. The reply must report a full round trip for
/// every probe, and both maps must hold the peer again. That is the
/// recovery of the specification: a broken session ends, and the next
/// request builds a new one.
///
/// Falsification: remove the `stream.flush()` from
/// `KeyUpdatePolicy::update_if_due` (`lptr-secure/src/keyupdate.rs`). The
/// record then stays in the buffer of the TLS stack. The cutter loses
/// nothing, and the assertion on the lost bytes goes RED. Delete the
/// cleanup block at the end of `run_session_with_policy_inner`
/// (`lptr-daemon/src/lib.rs`). The table then keeps the session and the
/// wait for the teardown goes RED. Delete the local candidate block of
/// `dial_peer_by_id` (`lptr-daemon/src/lib.rs`). The dial then finds no
/// address, the reply carries an error, and the match goes RED. Delete
/// the `ch.insert` of the same function. The ping still answers, and the
/// assertion on the command channel goes RED.
#[tokio::test]
async fn a_lost_key_update_record_ends_the_session_and_the_next_link_pings() {
    let tmp = tempfile::TempDir::new().expect("the data directory must open");
    let daemon = Arc::new(
        lptr_daemon::Daemon::start(tmp.path().to_path_buf()).expect("the service must start"),
    );
    let own_id = daemon.identity().device_id().clone();
    let our_key = daemon.identity().public_key().clone();

    // The peer is linked on both sides, so every dial passes the trust.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("Peer B"));

    // The first link. The cutter sits under the service.
    let state: Arc<CutterState> = Arc::new(CutterState::default());
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let cut = WireCutter {
        inner: server_io,
        state: Arc::clone(&state),
    };
    let (peer_stream, our_stream) =
        link_daemon_with_peer_over(&daemon, &peer, client_io, cut).await;

    let cmd_tx = start_session(
        our_stream,
        peer_id.clone(),
        daemon.sessions(),
        daemon.session_channels(),
        false,
        Some(lptr_secure::KeyUpdatePolicy::with_triggers(
            ONE_BYTE_TRIGGER,
            lptr_secure::TIME_TRIGGER,
        )),
    );
    // The peer keeps its own tables. Its session task answers the probe.
    let peer_sessions = Arc::new(Mutex::new(SessionTable::new(peer_id.clone())));
    let peer_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let _peer_tx = start_session(
        peer_stream,
        own_id.clone(),
        &peer_sessions,
        &peer_channels,
        true,
        None,
    );

    // The next flush window of the service holds the key update record.
    state.arm();
    let rtt = probe_once(&cmd_tx).await;
    assert!(
        rtt.is_some_and(|rtt| rtt.as_nanos() > 0),
        "the peer must answer the probe before the loss"
    );
    assert!(
        state.lost() > 0,
        "the loss must take the key update record off the wire"
    );

    // The next frame carries the new key. The peer cannot read it.
    let _lost_probe = probe_once(&cmd_tx).await;

    // The production task must end and clear both entries.
    let deadline = tokio::time::Instant::now() + TEARDOWN_BOUND;
    while tokio::time::Instant::now() < deadline {
        if daemon.sessions().lock().unwrap().get(&peer_id).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        daemon.sessions().lock().unwrap().get(&peer_id).is_none(),
        "the lost key update must remove the session"
    );
    assert!(
        !daemon
            .session_channels()
            .lock()
            .unwrap()
            .contains_key(&peer_id),
        "the lost key update must remove the command channel"
    );

    // The peer waits on a loopback port that the system picks. The
    // discovery cache of the service names that port, so the dial of the
    // request has one local candidate.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the peer must bind a port");
    let port = listener
        .local_addr()
        .expect("the port must read back")
        .port();
    let peer_answer_id = own_id.clone();
    let answer = tokio::spawn(async move {
        let (stream, _addr) = listener.accept().await.expect("the peer must accept");
        let (admitted, _outcome) = accept_as(stream, &peer, vec![our_key], false)
            .await
            .expect("the peer must admit the service");
        // The session task of the peer answers every probe of the request.
        let sessions = Arc::new(Mutex::new(SessionTable::new(peer.device_id())));
        let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        start_session(admitted, peer_answer_id, &sessions, &channels, false, None);
    });
    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: peer_id.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    // One request must rebuild the session and ping over it.
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.short(),
        network: None,
    })
    .expect("the command parameters must encode");
    let reply = lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PING, &params).await;

    match &reply {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            let result: lptr_ipc::PingResultReply =
                lptr_ipc::decode_body(body).expect("the reply must decode");
            assert_eq!(
                result.summary.sent,
                lptr_secure::PING_PROBE_COUNT,
                "the request must send every probe"
            );
            assert_eq!(
                result.summary.received,
                lptr_secure::PING_PROBE_COUNT,
                "the new session must carry every probe"
            );
        }
        other => panic!("the request must rebuild the session and ping: {other:?}"),
    }
    // The peer task ends when it starts its session task. A bound keeps a
    // dial that never arrives out of an endless wait.
    tokio::time::timeout(TEARDOWN_BOUND, answer)
        .await
        .expect("the peer must take the dial of the request")
        .expect("the peer task must finish");
    assert!(
        daemon.sessions().lock().unwrap().get(&peer_id).is_some(),
        "the request must put the new session in the table"
    );
    assert!(
        daemon
            .session_channels()
            .lock()
            .unwrap()
            .contains_key(&peer_id),
        "the request must put the new command channel in the map"
    );
}

// ---------------------------------------------------------------------------
// The key update of the session task
// ---------------------------------------------------------------------------

/// The debug line of one key update.
const UPDATE_LINE: &str = "key update sent";

/// One value visited through its actual tracing type.
#[derive(Clone, Debug, PartialEq)]
enum CapturedValue {
    Debug(String),
    F64(f64),
    I64(i64),
    U64(u64),
    I128(i128),
    U128(u128),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Error(String),
}

/// One event with its declared schema, visited values, and formatted line.
#[derive(Clone, Debug)]
struct CapturedEvent {
    declared_fields: Vec<String>,
    values: Vec<(String, CapturedValue)>,
    line: String,
}

/// The captured lines and typed events of one case.
#[derive(Clone, Default)]
struct Capture {
    lines: Arc<Mutex<Vec<String>>>,
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl Capture {
    fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Vec<String>>> {
        self.lines.lock()
    }

    fn push(&self, event: CapturedEvent) {
        let Ok(mut events) = self.events.lock() else {
            return;
        };
        let Ok(mut lines) = self.lines.lock() else {
            return;
        };
        events.push(event.clone());
        lines.push(event.line);
    }
}

/// A subscriber that keeps the text and typed fields of every event.
///
/// The case reads the debug line of the key update. The line comes from
/// the session task, which runs on the thread of the case.
struct CaptureSubscriber {
    capture: Capture,
    observer: Option<EventObserver>,
}

/// Observe a production event without replacing the production action.
type EventObserver = Arc<dyn Fn(&str) + Send + Sync>;

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

/// A field visitor that retains the method used to record each value.
#[derive(Default)]
struct ValueVisitor(Vec<(String, CapturedValue)>);

impl ValueVisitor {
    fn push(&mut self, field: &tracing::field::Field, value: CapturedValue) {
        self.0.push((field.name().to_string(), value));
    }
}

impl tracing::field::Visit for ValueVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.push(field, CapturedValue::Debug(format!("{value:?}")));
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.push(field, CapturedValue::F64(value));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.push(field, CapturedValue::I64(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.push(field, CapturedValue::U64(value));
    }

    fn record_i128(&mut self, field: &tracing::field::Field, value: i128) {
        self.push(field, CapturedValue::I128(value));
    }

    fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
        self.push(field, CapturedValue::U128(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.push(field, CapturedValue::Bool(value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.push(field, CapturedValue::Str(value.to_string()));
    }

    fn record_bytes(&mut self, field: &tracing::field::Field, value: &[u8]) {
        self.push(field, CapturedValue::Bytes(value.to_vec()));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.push(field, CapturedValue::Error(value.to_string()));
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut line);
        let mut values = ValueVisitor::default();
        event.record(&mut values);
        let declared_fields = event
            .metadata()
            .fields()
            .iter()
            .map(|field| field.name().to_string())
            .collect();
        if let Some(observer) = &self.observer {
            observer(&line.0);
        }
        self.capture.push(CapturedEvent {
            declared_fields,
            values: values.0,
            line: line.0,
        });
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Count the captured lines that hold the given text.
fn count_lines(capture: &Capture, needle: &str) -> usize {
    capture
        .lock()
        .expect("the capture lock must hold")
        .iter()
        .filter(|line| line.contains(needle))
        .count()
}

/// Read the ping of the session task and answer it.
///
/// The peer end of these cases holds no session task, so the case builds
/// the answer itself.
async fn answer_the_ping(link: &mut SplitReadLink) {
    let frame = lptr_secure::session::read_frame(&mut link.peer)
        .await
        .expect("the ping of the session must arrive");
    let event = link
        .peer_session
        .mux_mut()
        .process_frame(&frame)
        .expect("the ping must pass the multiplexer");
    let token = match event {
        Some(lptr_secure::mux::MuxEvent::Ping { token }) => token,
        other => panic!("the session must send a ping: {other:?}"),
    };
    let pong = link
        .peer_session
        .mux()
        .build_pong(token)
        .expect("the answer must build");
    lptr_secure::session::write_frame(&mut link.peer, &pong)
        .await
        .expect("the answer must go out");
}

/// The session task updates the keys on the time trigger.
///
/// The case runs the real session task over a real TLS stream. One probe
/// puts an application record on the stream, which arms the time trigger.
/// The clock of the case stands still, so the case moves it past that
/// trigger. The task must then write one key update line. A ping of the
/// peer after the update proves that the frames still flow.
///
/// The task gets a time trigger of 10 seconds. The jump past it thus
/// stays below the idle time of the liveness probe. The peer sends no
/// frame in the jump. A jump of one hour would thus pass the close of a
/// silent peer.
///
/// Falsification: remove the timer arm from the select of `run_session`
/// (lib.rs). No update follows the trigger and the case goes RED. A
/// second mutation: drop the `record_sent` call after the write of the
/// probe. The trigger then stays unarmed and the case goes RED again.
#[tokio::test(start_paused = true)]
async fn the_session_task_updates_the_keys_on_the_timer() {
    let store = Capture::default();
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        capture: store.clone(),
        observer: None,
    });

    let time_trigger = Duration::from_secs(10);
    let policy =
        lptr_secure::KeyUpdatePolicy::with_triggers(lptr_secure::BYTES_TRIGGER, time_trigger);
    let mut link = split_read_link_with_policy(policy).await;

    // The probe writes one frame, which arms the time trigger.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    link.cmd_tx
        .send(SessionCmd::PingProbe { reply: reply_tx })
        .await
        .expect("the command must reach the session");
    answer_the_ping(&mut link).await;
    let probe = tokio::time::timeout(Duration::from_secs(5), reply_rx)
        .await
        .expect("the probe must answer")
        .expect("the answer channel must stay open");
    assert!(probe.is_ok(), "the first probe must measure a round trip");
    assert_eq!(
        count_lines(&store, UPDATE_LINE),
        0,
        "no key update may run before the trigger"
    );

    // The clock stands still. The case moves it past the time trigger.
    tokio::time::advance(time_trigger + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
        count_lines(&store, UPDATE_LINE),
        1,
        "the time trigger must send one key update"
    );

    // The frames still flow after the key install.
    let ping = link
        .peer_session
        .mux_mut()
        .build_ping(PEER_PING_TOKEN)
        .expect("the ping frame must build");
    lptr_secure::session::write_frame(&mut link.peer, &ping)
        .await
        .expect("the ping must go out");
    let answered = tokio::time::timeout(Duration::from_secs(5), wait_for_pong(&mut link)).await;
    assert!(
        answered.is_ok(),
        "the session must answer a ping after the key update"
    );
    assert_eq!(
        count_lines(&store, UPDATE_LINE),
        1,
        "the trigger must send one key update only"
    );
    drop(guard);
}

// ---------------------------------------------------------------------------
// The session task counts the wire bytes of every frame that it writes
// ---------------------------------------------------------------------------

/// How many frames the counting cases of the session task write.
///
/// The trigger of each case is the wire volume of exactly this many
/// frames. The last frame therefore fires it.
const COUNT_ROUNDS: usize = 10;

/// Return the wire size of one frame: the length prefix and the frame.
fn wire_size(frame: &[u8]) -> usize {
    lptr_proto::FRAME_LEN_SIZE + frame.len()
}

/// Return a policy whose volume trigger is the given number of bytes.
fn volume_policy(trigger: usize) -> lptr_secure::KeyUpdatePolicy {
    lptr_secure::KeyUpdatePolicy::with_triggers(trigger as u64, lptr_secure::TIME_TRIGGER)
}

/// Start a log capture for one case and return the store and its guard.
fn capture() -> (Capture, tracing::subscriber::DefaultGuard) {
    let capture = Capture::default();
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        capture: capture.clone(),
        observer: None,
    });
    (capture, guard)
}

/// Captured events shared by multi-thread tests in one test process.
static GLOBAL_CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();

/// Capture events from every worker of one multi-thread test process.
fn capture_across_threads() -> Capture {
    GLOBAL_CAPTURE
        .get_or_init(|| {
            let capture = Capture::default();
            tracing::subscriber::set_global_default(CaptureSubscriber {
                capture: capture.clone(),
                observer: None,
            })
            .expect("the test process must have no global tracing subscriber");
            capture
        })
        .clone()
}

/// The probe arm of the session task counts the length prefix.
///
/// The command arm of the task writes one PING frame for each probe. The
/// codec puts a two-byte length prefix before that frame, and the prefix
/// travels inside the TLS records. The trigger of this case is the exact
/// wire volume of ten probes, so the tenth probe must fire it. A count
/// without the prefix stays 20 bytes under the trigger.
///
/// Each probe answers only after the task returns to its select. The task
/// runs the key update before that return. The answer of a probe
/// therefore proves that the key update of that probe finished.
///
/// Falsification: count `frame.len()` in place of the wire count in
/// `KeyUpdatePolicy::write_frame` (lptr-secure `keyupdate.rs`). The tenth
/// probe then leaves the trigger unarmed, the task writes no key update
/// line, and the case goes RED.
#[tokio::test]
async fn the_probe_write_counts_the_frame_prefix() {
    let (store, guard) = capture();

    let mut reference = Session::new(test_id(1), SessionMode::Linked, true);
    let first = reference
        .mux_mut()
        .build_ping(1)
        .expect("the first probe frame must build");
    let last = reference
        .mux_mut()
        .build_ping(COUNT_ROUNDS as u64)
        .expect("the last probe frame must build");
    assert_eq!(
        first.len(),
        last.len(),
        "every probe of the case must have one size"
    );
    let trigger = COUNT_ROUNDS * wire_size(&first);

    let mut link = split_read_link_with_policy(volume_policy(trigger)).await;

    for round in 1..=COUNT_ROUNDS {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        link.cmd_tx
            .send(SessionCmd::PingProbe { reply: reply_tx })
            .await
            .expect("the command must reach the session");
        answer_the_ping(&mut link).await;
        let probe = tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .expect("the probe must answer")
            .expect("the answer channel must stay open");
        assert!(probe.is_ok(), "probe {round} must measure a round trip");

        let expected = usize::from(round == COUNT_ROUNDS);
        assert_eq!(
            count_lines(&store, UPDATE_LINE),
            expected,
            "the wire count must fire the trigger on probe {COUNT_ROUNDS}, seen at probe {round}"
        );
    }
    drop(guard);
}

/// The answer arm of the session task counts the length prefix.
///
/// The peer pings the task ten times. The task answers each ping with one
/// PONG frame on the same stream. The trigger of this case is the exact
/// wire volume of those ten answers. The tenth answer must fire it.
///
/// The peer can read an answer before the task writes its key update
/// line. The case therefore reads the count after the answer of the next
/// round, which the task writes after that line.
///
/// Falsification: count `frame.len()` in place of the wire count in
/// `KeyUpdatePolicy::write_frame` (lptr-secure `keyupdate.rs`). The ten
/// answers then stay 20 bytes under the trigger. The task writes no key
/// update line, and the case goes RED.
#[tokio::test]
async fn the_answer_write_counts_the_frame_prefix() {
    let (store, guard) = capture();

    let reference = Session::new(test_id(1), SessionMode::Linked, false);
    let answer = reference
        .mux()
        .build_pong(PEER_PING_TOKEN)
        .expect("the answer frame must build");
    let trigger = COUNT_ROUNDS * wire_size(&answer);
    assert!(
        answer.len() < 2 * COUNT_ROUNDS,
        "one extra answer must stay under the missing prefixes"
    );

    let mut link = split_read_link_with_policy(volume_policy(trigger)).await;

    // One round more than the trigger needs. The extra answer proves that
    // the task finished the key update of the tenth answer.
    for round in 1..=COUNT_ROUNDS + 1 {
        let ping = link
            .peer_session
            .mux_mut()
            .build_ping(PEER_PING_TOKEN)
            .expect("the ping frame must build");
        lptr_secure::session::write_frame(&mut link.peer, &ping)
            .await
            .expect("the ping must go out");
        tokio::time::timeout(Duration::from_secs(5), wait_for_pong(&mut link))
            .await
            .unwrap_or_else(|_| panic!("the session must answer ping {round}"));

        if round < COUNT_ROUNDS {
            assert_eq!(
                count_lines(&store, UPDATE_LINE),
                0,
                "no key update may run before answer {COUNT_ROUNDS}, seen at answer {round}"
            );
        }
    }
    assert_eq!(
        count_lines(&store, UPDATE_LINE),
        1,
        "the wire count of ten answers must fire the trigger once"
    );
    drop(guard);
}

// ---------------------------------------------------------------------------
// Session closure releases the transport before its close record
// ---------------------------------------------------------------------------

/// The fault that the adapter applies below the real TLS stream.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum CloseFault {
    None,
    ReadReset,
    WriteFailed,
    WritePending,
    FlushPending,
    KeyUpdateFlushPending,
    FlushFailed,
}

/// The adapter state stays readable after the TLS stream drops.
#[derive(Default)]
struct CloseIoState {
    id: Mutex<Option<SessionId>>,
    track_reads: AtomicBool,
    read_pending: tokio::sync::Notify,
    established: Mutex<Option<std::time::Instant>>,
    fault: AtomicUsize,
    pending: tokio::sync::Notify,
    dropped: AtomicBool,
    written: AtomicUsize,
    /// A gate for the drop of the adapter. When it is set, the drop waits
    /// for one message on it, 10 s at most. Then it releases the stream.
    drop_gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl CloseIoState {
    fn set(&self, fault: CloseFault) {
        self.fault.store(fault as usize, Ordering::SeqCst);
    }

    fn is(&self, fault: CloseFault) -> bool {
        self.fault.load(Ordering::SeqCst) == fault as usize
    }

    fn written(&self) -> usize {
        self.written.load(Ordering::SeqCst)
    }
}

/// A transport adapter under TLS, with an observable release of its real stream.
struct CloseIo {
    inner: Option<tokio::io::DuplexStream>,
    state: Arc<CloseIoState>,
}

impl Drop for CloseIo {
    fn drop(&mut self) {
        let gate = self.state.drop_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            let _ = gate.recv_timeout(Duration::from_secs(10));
        }
        drop(self.inner.take());
        self.state.dropped.store(true, Ordering::SeqCst);
        tracing::debug!(session = ?*self.state.established.lock().unwrap(),
            session_id = self.state.id.lock().unwrap().map(SessionId::as_u64), "test transport released");
    }
}

impl tokio::io::AsyncRead for CloseIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.state.is(CloseFault::ReadReset) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        let result = std::pin::Pin::new(this.inner.as_mut().unwrap()).poll_read(cx, buf);
        if result.is_pending() && this.state.track_reads.load(Ordering::SeqCst) {
            this.state.read_pending.notify_one();
        }
        result
    }
}

/// Error text must not enter the close record.
const PRIVATE_IO_DETAIL: &str = "private transport error detail";

impl tokio::io::AsyncWrite for CloseIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.state.is(CloseFault::WriteFailed) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                PRIVATE_IO_DETAIL,
            )));
        }
        if this.state.is(CloseFault::WritePending) {
            this.state.pending.notify_one();
            return std::task::Poll::Pending;
        }
        match std::pin::Pin::new(this.inner.as_mut().unwrap()).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(written)) => {
                this.state.written.fetch_add(written, Ordering::SeqCst);
                std::task::Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.state.is(CloseFault::FlushFailed) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                PRIVATE_IO_DETAIL,
            )));
        }
        if this.state.is(CloseFault::FlushPending)
            || this.state.is(CloseFault::KeyUpdateFlushPending)
        {
            this.state.pending.notify_one();
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(this.inner.as_mut().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(self.get_mut().inner.as_mut().unwrap()).poll_shutdown(cx)
    }
}

/// Complete a real handshake without any listener or discovery service.
async fn close_link(
    dialer: &Party,
    listener: &Party,
    state: &Arc<CloseIoState>,
) -> (
    client::TlsStream<tokio::io::DuplexStream>,
    server::TlsStream<CloseIo>,
) {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let observed = CloseIo {
        inner: Some(server_io),
        state: Arc::clone(state),
    };
    let (dialed, accepted) = tokio::join!(
        dial_as(client_io, dialer, listener.device_id()),
        accept_as(observed, listener, vec![dialer.spki.clone()], false),
    );
    (dialed.unwrap().0, accepted.unwrap().0)
}

/// One running task, with the same table and channel registration as its callers.
struct CloseTask {
    id: SessionId,
    established: std::time::Instant,
    cmd_tx: tokio::sync::mpsc::Sender<SessionCmd>,
    task: tokio::task::JoinHandle<()>,
}

fn start_close_task(
    stream: server::TlsStream<CloseIo>,
    peer: &DeviceId,
    sessions: &Arc<Mutex<SessionTable>>,
    channels: &Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
) -> CloseTask {
    let session = Session::new(peer.clone(), SessionMode::Linked, false);
    let id = session.id();
    let established = session.established_at();
    *stream.get_ref().0.state.id.lock().unwrap() = Some(id);
    *stream.get_ref().0.state.established.lock().unwrap() = Some(established);
    sessions.lock().unwrap().insert(session);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(16);
    channels
        .lock()
        .unwrap()
        .insert(peer.clone(), cmd_tx.clone());
    let task = tokio::spawn(run_session(
        stream,
        peer.clone(),
        (id, established),
        Arc::clone(sessions),
        Arc::clone(channels),
        cmd_rx,
    ));
    CloseTask {
        id,
        established,
        cmd_tx,
        task,
    }
}

/// The completion barrier is the actual task join, not a map entry or a log line.
async fn join_close_task(task: tokio::task::JoinHandle<()>, state: &CloseIoState) {
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the old session task must complete with the peer transport retained")
        .expect("the old session task must not panic");
    assert!(
        state.dropped.load(Ordering::SeqCst),
        "the task must release its real transport"
    );
}

/// Check the close schema, reason, and order against the real transport release.
fn assert_close_record(
    capture: &Capture,
    established: std::time::Instant,
    peer: &DeviceId,
    session_id: Option<SessionId>,
    reason: &str,
) {
    let expected_session = format!("{established:?}");
    let mut expected_values = vec![
        (
            "message".to_string(),
            CapturedValue::Debug("linked session closed".to_string()),
        ),
        ("peer".to_string(), CapturedValue::Debug(peer.short())),
        (
            "session".to_string(),
            CapturedValue::Debug(expected_session.clone()),
        ),
        ("reason".to_string(), CapturedValue::Str(reason.to_string())),
        (
            "table_cleanup_complete".to_string(),
            CapturedValue::Bool(true),
        ),
        (
            "channel_cleanup_complete".to_string(),
            CapturedValue::Bool(true),
        ),
    ];
    if let Some(id) = session_id {
        expected_values.push(("session_id".to_string(), CapturedValue::U64(id.as_u64())));
    }
    expected_values.sort_by(|left, right| left.0.cmp(&right.0));

    let events = capture.events.lock().unwrap();
    let closes: Vec<_> = events
        .iter()
        .filter(|event| {
            event.values.iter().any(|(field, value)| {
                field == "message"
                    && value == &CapturedValue::Debug("linked session closed".to_string())
            }) && event.values.iter().any(|(field, value)| {
                field == "session" && value == &CapturedValue::Debug(expected_session.clone())
            }) && session_id.is_none_or(|id| {
                event.values.iter().any(|(field, value)| {
                    field == "session_id" && value == &CapturedValue::U64(id.as_u64())
                })
            })
        })
        .collect();
    assert_eq!(
        closes.len(),
        1,
        "one typed close record must name this session: {events:?}"
    );
    let event = closes[0];
    let mut declared_fields = event.declared_fields.clone();
    declared_fields.sort();
    let mut expected_fields = vec![
        "channel_cleanup_complete".to_string(),
        "message".to_string(),
        "peer".to_string(),
        "reason".to_string(),
        "session".to_string(),
        "session_id".to_string(),
        "table_cleanup_complete".to_string(),
    ];
    expected_fields.sort();
    assert_eq!(
        declared_fields, expected_fields,
        "the close event must declare only the approved fields: {event:?}"
    );
    let mut actual_values = event.values.clone();
    actual_values.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        actual_values, expected_values,
        "the close event must keep the approved typed values: {event:?}"
    );
    drop(events);

    let lines = capture.lock().unwrap();
    let closes: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            line.contains("linked session closed")
                && line.contains(&expected_session)
                && session_id.is_none_or(|id| has_session_field(line, "session_id", id))
        })
        .collect();
    assert_eq!(
        closes.len(),
        1,
        "one close record must name this session: {lines:?}"
    );
    let (close_at, line) = closes[0];
    assert!(
        line.contains(&format!("reason=\"{reason}\"")),
        "the close must retain its actual reason: {line}"
    );
    assert!(
        line.contains(&peer.short()),
        "the close must name the non-secret peer identifier"
    );
    let release_at = lines
        .iter()
        .position(|line| {
            line.contains("test transport released")
                && line.contains(&expected_session)
                && session_id.is_none_or(|id| has_session_field(line, "session_id", id))
        })
        .expect("the real transport release must be observed");
    assert!(
        release_at < close_at,
        "transport release must precede the close record"
    );
    assert!(
        line.contains("table_cleanup_complete=true"),
        "the close must follow table cleanup"
    );
    assert!(
        line.contains("channel_cleanup_complete=true"),
        "the close must follow channel cleanup"
    );
    assert!(
        !line.contains(PRIVATE_IO_DETAIL),
        "the close must not format the transport error"
    );
}

/// Drive a frame through the real task, then verify the peer's PONG token.
async fn close_round_trip<S>(peer: &mut S, mux: &mut Session)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ping = mux.mux_mut().build_ping(PEER_PING_TOKEN).unwrap();
    write_frame(peer, &ping).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        lptr_secure::session::read_frame(peer),
    )
    .await
    .expect("the live task must answer the peer")
    .unwrap();
    let event = mux.mux_mut().process_frame(&frame).unwrap();
    assert!(
        matches!(event, Some(lptr_secure::mux::MuxEvent::Pong(ref result)) if result.token == PEER_PING_TOKEN)
    );
}

/// The action that ends a linked session.
enum CloseAction {
    Eof,
    ReadFailure,
    Probe,
    PeerPing,
    ProtocolViolation,
    EmptyFrame,
    CommandChannelClosed,
}

/// Exercise ordinary exits with real TLS and an independently retained peer.
async fn close_on_fault(fault: CloseFault, reason: &str, action: CloseAction) {
    let (lines, _guard) = capture();
    let dialer = Party::new();
    let listener = Party::new();
    let peer_id = dialer.device_id();
    let state = Arc::new(CloseIoState::default());
    let (mut peer, stream) = close_link(&dialer, &listener, &state).await;
    let sessions = Arc::new(Mutex::new(SessionTable::new(listener.device_id())));
    let channels = Arc::new(Mutex::new(HashMap::new()));
    state.set(fault);
    let running = start_close_task(stream, &peer_id, &sessions, &channels);
    let established = running.established;
    let mut mux = Session::new(listener.device_id(), SessionMode::Linked, true);

    match action {
        CloseAction::CommandChannelClosed => {
            // A round trip proves that the task captured its channel before its senders drop.
            close_round_trip(&mut peer, &mut mux).await;
            channels.lock().unwrap().remove(&peer_id);
            drop(running.cmd_tx);
        }
        CloseAction::ProtocolViolation => {
            let mut violation = [0u8; lptr_proto::INNER_HEADER_LEN];
            violation[0] = 0x06;
            write_frame(&mut peer, &violation).await.unwrap();
        }
        CloseAction::EmptyFrame => {
            peer.write_all(&[0, 0]).await.unwrap();
            peer.flush().await.unwrap();
        }
        CloseAction::PeerPing => {
            let ping = mux.mux_mut().build_ping(PEER_PING_TOKEN).unwrap();
            write_frame(&mut peer, &ping).await.unwrap();
        }
        CloseAction::Probe => {
            let (reply, _rx) = tokio::sync::oneshot::channel();
            running
                .cmd_tx
                .send(SessionCmd::PingProbe { reply })
                .await
                .unwrap();
        }
        CloseAction::Eof => peer.shutdown().await.unwrap(),
        CloseAction::ReadFailure => {}
    }
    join_close_task(running.task, &state).await;
    assert!(
        sessions.lock().unwrap().get(&peer_id).is_none(),
        "closure must remove the matching session"
    );
    assert!(
        !channels.lock().unwrap().contains_key(&peer_id),
        "closure must remove the matching channel"
    );
    assert_close_record(&lines, established, &peer_id, Some(running.id), reason);
}

#[tokio::test]
async fn session_close_read_eof_releases_tls_before_reporting() {
    close_on_fault(CloseFault::None, "read_eof", CloseAction::Eof).await;
}

#[tokio::test]
async fn session_close_read_reset_releases_tls_before_reporting() {
    close_on_fault(
        CloseFault::ReadReset,
        "read_reset",
        CloseAction::ReadFailure,
    )
    .await;
}

#[tokio::test]
async fn session_close_probe_write_failure_releases_tls_before_reporting() {
    close_on_fault(CloseFault::WriteFailed, "write_failed", CloseAction::Probe).await;
}

#[tokio::test]
async fn session_close_pong_write_failure_releases_tls_before_reporting() {
    close_on_fault(
        CloseFault::WriteFailed,
        "write_failed",
        CloseAction::PeerPing,
    )
    .await;
}

#[tokio::test]
async fn session_close_flush_failure_releases_tls_before_reporting() {
    close_on_fault(CloseFault::FlushFailed, "write_failed", CloseAction::Probe).await;
}

#[tokio::test]
async fn session_close_protocol_failure_releases_tls_before_reporting() {
    close_on_fault(
        CloseFault::None,
        "protocol_violation",
        CloseAction::ProtocolViolation,
    )
    .await;
}

#[tokio::test]
async fn session_close_empty_frame_releases_tls_before_reporting() {
    close_on_fault(
        CloseFault::None,
        "protocol_violation",
        CloseAction::EmptyFrame,
    )
    .await;
}

#[tokio::test]
async fn session_close_command_channel_releases_tls_before_reporting() {
    close_on_fault(
        CloseFault::None,
        "command_channel_closed",
        CloseAction::CommandChannelClosed,
    )
    .await;
}

/// Replacement must cancel the whole old loop, including a pending write or flush.
async fn close_on_replacement(fault: CloseFault) {
    let (lines, _guard) = capture();
    let dialer = Party::new();
    let listener = Party::new();
    let peer_id = dialer.device_id();
    let state = Arc::new(CloseIoState::default());
    let (mut old_peer, stream) = close_link(&dialer, &listener, &state).await;
    let sessions = Arc::new(Mutex::new(SessionTable::new(listener.device_id())));
    let channels = Arc::new(Mutex::new(HashMap::new()));
    let old = start_close_task(stream, &peer_id, &sessions, &channels);
    let mut mux = Session::new(listener.device_id(), SessionMode::Linked, true);
    close_round_trip(&mut old_peer, &mut mux).await;
    state.set(fault);
    if fault != CloseFault::None {
        if fault == CloseFault::KeyUpdateFlushPending {
            tokio::time::advance(lptr_secure::TIME_TRIGGER + Duration::from_secs(1)).await;
        } else {
            let (reply, _rx) = tokio::sync::oneshot::channel();
            old.cmd_tx
                .send(SessionCmd::PingProbe { reply })
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), state.pending.notified())
            .await
            .expect("the actual transport write or flush must reach Pending");
    }
    assert!(
        !old.task.is_finished(),
        "the retained old transport must keep the task alive before replacement"
    );
    assert!(!state.dropped.load(Ordering::SeqCst));
    assert_eq!(count_lines(&lines, "linked session closed"), 0);

    // Keep the transport, command sender, and evicted metadata alive during the join.
    let new_state = Arc::new(CloseIoState::default());
    let (mut new_peer, new_stream) = close_link(&dialer, &listener, &new_state).await;
    assert_eq!(
        count_lines(&lines, "linked session closed"),
        0,
        "the new handshake alone must not claim closure of the retained old transport"
    );
    let new_session = Session::new(peer_id.clone(), SessionMode::Linked, false);
    let new_session_id = new_session.id();
    let new_established = new_session.established_at();
    *new_state.id.lock().unwrap() = Some(new_session_id);
    *new_state.established.lock().unwrap() = Some(new_established);
    let evicted = sessions.lock().unwrap().insert(new_session).unwrap();
    assert_eq!(evicted.established_at(), old.established);
    let (new_tx, new_rx) = tokio::sync::mpsc::channel(16);
    channels
        .lock()
        .unwrap()
        .insert(peer_id.clone(), new_tx.clone());
    let new_task = tokio::spawn(run_session(
        new_stream,
        peer_id.clone(),
        (new_session_id, new_established),
        Arc::clone(&sessions),
        Arc::clone(&channels),
        new_rx,
    ));
    join_close_task(old.task, &state).await;
    assert!(
        old.cmd_tx.is_closed(),
        "the old task must release its command receiver"
    );
    assert_close_record(
        &lines,
        old.established,
        &peer_id,
        Some(old.id),
        "session_replaced",
    );
    assert_eq!(
        sessions
            .lock()
            .unwrap()
            .get(&peer_id)
            .unwrap()
            .established_at(),
        new_established
    );
    assert!(
        channels
            .lock()
            .unwrap()
            .get(&peer_id)
            .unwrap()
            .same_channel(&new_tx)
    );
    assert!(!new_state.dropped.load(Ordering::SeqCst));
    let mut new_mux = Session::new(listener.device_id(), SessionMode::Linked, true);
    close_round_trip(&mut new_peer, &mut new_mux).await;
    new_peer.shutdown().await.unwrap();
    join_close_task(new_task, &new_state).await;
    assert!(sessions.lock().unwrap().is_empty());
    assert!(channels.lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        new_established,
        &peer_id,
        Some(new_session_id),
        "read_eof",
    );
    drop((evicted, old_peer));
}

#[tokio::test]
async fn session_close_replacement_cancels_a_retained_transport() {
    close_on_replacement(CloseFault::None).await;
}

#[tokio::test]
async fn session_close_replacement_cancels_a_pending_write() {
    close_on_replacement(CloseFault::WritePending).await;
}

#[tokio::test]
async fn session_close_replacement_cancels_a_pending_flush() {
    close_on_replacement(CloseFault::FlushPending).await;
}

/// Removal must wake a task even when its caller retains the metadata and command sender.
#[tokio::test]
async fn session_close_removal_cancels_a_pending_write_and_cleans_its_channel() {
    let (lines, _guard) = capture();
    let dialer = Party::new();
    let listener = Party::new();
    let peer_id = dialer.device_id();
    let state = Arc::new(CloseIoState::default());
    let (mut peer, stream) = close_link(&dialer, &listener, &state).await;
    let sessions = Arc::new(Mutex::new(SessionTable::new(listener.device_id())));
    let channels = Arc::new(Mutex::new(HashMap::new()));
    let running = start_close_task(stream, &peer_id, &sessions, &channels);
    let mut mux = Session::new(listener.device_id(), SessionMode::Linked, true);
    close_round_trip(&mut peer, &mut mux).await;
    state.set(CloseFault::WritePending);
    let (reply, reply_rx) = tokio::sync::oneshot::channel();
    running
        .cmd_tx
        .send(SessionCmd::PingProbe { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), state.pending.notified())
        .await
        .unwrap();
    let removed = sessions.lock().unwrap().remove(&peer_id).unwrap();
    assert_eq!(removed.established_at(), running.established);
    // This task did not yield after invalidation. Removal alone proves no transport release.
    assert!(!state.dropped.load(Ordering::SeqCst));
    assert!(!running.task.is_finished());
    assert_eq!(count_lines(&lines, "linked session closed"), 0);
    join_close_task(running.task, &state).await;
    assert!(
        reply_rx.await.is_err(),
        "cancellation must release the pending probe reply"
    );
    assert!(running.cmd_tx.is_closed());
    assert!(sessions.lock().unwrap().is_empty());
    assert!(
        channels.lock().unwrap().is_empty(),
        "cleanup must remove its channel after external table removal"
    );
    assert_close_record(
        &lines,
        running.established,
        &peer_id,
        Some(running.id),
        "session_removed",
    );
    drop((peer, removed));
}

/// A failed key update flush must use the same cleanup and close record.
#[tokio::test(start_paused = true)]
async fn session_close_key_update_failure_releases_tls_before_reporting() {
    let (lines, _guard) = capture();
    let dialer = Party::new();
    let listener = Party::new();
    let peer_id = dialer.device_id();
    let state = Arc::new(CloseIoState::default());
    let (mut peer, stream) = close_link(&dialer, &listener, &state).await;
    let sessions = Arc::new(Mutex::new(SessionTable::new(listener.device_id())));
    let channels = Arc::new(Mutex::new(HashMap::new()));
    let running = start_close_task(stream, &peer_id, &sessions, &channels);
    let mut mux = Session::new(listener.device_id(), SessionMode::Linked, true);
    close_round_trip(&mut peer, &mut mux).await;
    state.set(CloseFault::FlushFailed);
    tokio::time::advance(lptr_secure::TIME_TRIGGER + Duration::from_secs(1)).await;
    join_close_task(running.task, &state).await;
    assert!(sessions.lock().unwrap().is_empty());
    assert!(channels.lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        running.established,
        &peer_id,
        Some(running.id),
        "key_update_failed",
    );
}

/// The early dial failure keeps its late reply behavior without retaining TLS.
#[tokio::test]
async fn session_close_dial_failure_releases_tls_before_a_late_probe() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let candidate = h.outgoing().await;
    let established = candidate.session.established_at();
    let mut live = h.admit(candidate).await;
    let retained = live.request.clone();
    live.peer.shutdown().await.unwrap();
    wait_task(&live.request).await;
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "read_eof",
    );
    let (reply, reply_rx) = tokio::sync::oneshot::channel();
    retained.try_send(SessionCmd::PingProbe { reply }).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), reply_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(lptr_daemon::ProbeFailure::DialFailed { .. })),
        "a late probe must receive the original dial failure after actual task completion"
    );
    assert!(retained.task_is_finished());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "read_eof",
    );
}

/// Table invalidation also cancels the pending flush of a timer-driven key update.
#[tokio::test(start_paused = true)]
async fn session_close_replacement_cancels_a_pending_key_update_flush() {
    close_on_replacement(CloseFault::KeyUpdateFlushPending).await;
}

/// Peer removal retires a retained managed request before its task completes.
#[tokio::test]
async fn point_remove_closes_a_retained_managed_request_before_task_completion() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let mut live = h.admit(h.incoming().await).await;
    close_round_trip(&mut live.peer, &mut live.peer_mux).await;
    let established = live.state.established.lock().unwrap().unwrap();
    let hold = live.request.hold_completion_for_test().unwrap();
    let retained = live.request.clone();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.peer.device_id().short(),
        network: None,
    })
    .unwrap();

    let response = lptr_daemon::router::route(&h.daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await;
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    assert!(
        retained.is_closed(),
        "successful removal must retire a retained request before task cleanup"
    );
    let (reply, _reply_rx) = tokio::sync::oneshot::channel();
    assert!(matches!(
        retained.try_send(SessionCmd::PingProbe { reply }),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
    ));
    assert!(
        !retained.task_is_finished(),
        "peer removal must not await old task completion"
    );

    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "session_removed",
    );
    assert!(!retained.task_is_finished());

    hold.release();
    wait_task(&retained).await;
    assert!(retained.task_is_finished());
}

/// Peer removal retires a retained request after natural table cleanup starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn point_remove_closes_a_retained_request_when_its_table_row_is_already_gone() {
    let lines = capture_across_threads();
    let h = HandoverFixture::new();
    let mut live = h.admit(h.incoming().await).await;
    close_round_trip(&mut live.peer, &mut live.peer_mux).await;
    let established = live.state.established.lock().unwrap().unwrap();
    let hold = live.request.hold_completion_for_test().unwrap();
    let retained = live.request.clone();

    let channels = Arc::clone(h.daemon.session_channels());
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let blocker = std::thread::spawn(move || {
        let _channels = channels.lock().unwrap();
        let _ = locked_tx.send(());
        let _ = release_rx.recv();
    });
    locked_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the channel-map blocker must take the lock");

    live.peer.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let table_absent = h
                .daemon
                .sessions()
                .lock()
                .unwrap()
                .get(&h.peer.device_id())
                .is_none();
            if table_absent {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("natural cleanup must remove the table row");
    assert!(!retained.task_is_finished());

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.peer.device_id().short(),
        network: None,
    })
    .unwrap();
    let response = lptr_daemon::router::route(&h.daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await;
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    let is_closed = retained.is_closed();
    let (reply, _reply_rx) = tokio::sync::oneshot::channel();
    let rejects_work = matches!(
        retained.try_send(SessionCmd::PingProbe { reply }),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
    );
    assert!(
        is_closed && rejects_work,
        "table-absent removal must close retained work immediately: is_closed={is_closed}, rejects_work={rejects_work}"
    );
    assert!(!retained.task_is_finished());

    let _ = release_tx.send(());
    blocker.join().unwrap();
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "read_eof",
    );
    assert!(!retained.task_is_finished());

    hold.release();
    wait_task(&retained).await;
    assert!(retained.task_is_finished());
}

async fn caller_managed_removal(register_channel: bool, hold_admission: bool) {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let admission = if hold_admission {
        Some(
            fixture
                .daemon
                .hold_admission_for_test(peer_id.clone())
                .await
                .unwrap(),
        )
    } else {
        None
    };
    let pending = register_caller_session(&fixture, fixture.incoming().await, register_channel);
    let no_eviction = pending.evicted.is_none();
    let mut live = pending.start(&fixture.daemon);
    let activity = observe_caller_activity(&mut live.peer, &mut live.peer_mux).await;
    let removal = start_point_remove(&fixture);
    let trust_removed_before_release = if admission.is_some() {
        wait_for_trust_absence_without_assertion(&fixture.daemon, &peer_id).await
    } else {
        true
    };
    drop(admission);
    let removal_result = join_or_abort(removal).await;
    let invalidation = observe_invalidation(&mut live.invalidation).await;
    let trust_removed = fixture
        .daemon
        .trust_store()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_none();
    let table_removed = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_none();
    let channel_removed = !fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&peer_id);
    let task = observe_task_completion(live.task, &live.state, &live.cmd_tx).await;
    cleanup_caller_registration(&fixture.daemon, &peer_id, live.id, &live.cmd_tx);
    drop((live.peer, live.peer_mux, live.cmd_tx, live.evicted));

    assert!(
        no_eviction,
        "the caller registration must start without a prior row"
    );
    assert!(
        activity,
        "the caller-managed task must carry a real TLS round trip"
    );
    assert!(
        trust_removed_before_release,
        "trust removal must finish before the admission wait"
    );
    assert!(
        point_remove_succeeded(&removal_result),
        "the real remove command must succeed: {removal_result:?}"
    );
    assert!(trust_removed, "the remove command must delete trust");
    assert_eq!(
        invalidation,
        Some(lptr_secure::session::SessionInvalidation::Removed),
        "removal must signal the captured Session allocation"
    );
    assert!(
        table_removed,
        "removal must delete the captured Session row"
    );
    assert!(
        channel_removed,
        "removal must delete only the captured command channel"
    );
    assert!(
        task.cleanup_joined,
        "task cleanup must join after any abort"
    );
    assert!(
        task.completed,
        "removal must complete the caller-owned task"
    );
    assert!(task.joined_cleanly, "the caller-owned task must not panic");
    assert!(
        task.stream_released,
        "task completion must release the real TLS stream"
    );
    assert!(
        task.receiver_closed,
        "task completion must close the retained command sender"
    );
    assert_close_record(
        &capture,
        live.established,
        &peer_id,
        Some(live.id),
        "session_removed",
    );
}

/// Removal cancels a caller-managed Session with no admission slot.
#[tokio::test]
async fn point_remove_cancels_a_caller_managed_session_without_an_admission_owner() {
    caller_managed_removal(true, false).await;
}

/// Removal cancels a caller-managed Session when its channel map has no sender.
#[tokio::test]
async fn point_remove_cancels_a_caller_managed_session_without_a_registered_channel() {
    caller_managed_removal(false, false).await;
}

/// Removal falls back to the captured registration after an empty owner wait.
#[tokio::test]
async fn point_remove_cancels_a_caller_managed_session_with_an_empty_admission_owner() {
    caller_managed_removal(true, true).await;
}

/// Removal before the first task poll still cancels the captured registration.
#[tokio::test]
async fn point_remove_before_first_poll_cancels_a_caller_managed_session() {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let mut pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let no_eviction = pending.evicted.is_none();
    let handshake_writes = pending.state.written();
    let stream_live_before_removal = !pending.state.dropped.load(Ordering::SeqCst);
    let removal_result = join_or_abort(start_point_remove(&fixture)).await;
    let invalidation = observe_invalidation(&mut pending.invalidation).await;
    let table_removed = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_none();
    let channel_removed = !fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&peer_id);
    let live = pending.start(&fixture.daemon);
    let task = observe_task_completion(live.task, &live.state, &live.cmd_tx).await;
    let writes_after_task = live.state.written();
    cleanup_caller_registration(&fixture.daemon, &peer_id, live.id, &live.cmd_tx);
    drop((live.peer, live.peer_mux, live.cmd_tx, live.evicted));

    assert!(
        no_eviction,
        "the first registration must not evict a Session"
    );
    assert!(
        handshake_writes > 0 && stream_live_before_removal,
        "the real TLS handshake must be active before removal"
    );
    assert!(
        point_remove_succeeded(&removal_result),
        "the real remove command must succeed: {removal_result:?}"
    );
    assert_eq!(
        invalidation,
        Some(lptr_secure::session::SessionInvalidation::Removed),
        "removal must signal the unpolled Session allocation"
    );
    assert!(
        table_removed,
        "removal must delete the unpolled Session row"
    );
    assert!(
        channel_removed,
        "removal must delete the unpolled Session channel"
    );
    assert!(
        task.cleanup_joined,
        "task cleanup must join after any abort"
    );
    assert!(
        task.completed && task.joined_cleanly,
        "the first poll must complete without network work"
    );
    assert_eq!(
        writes_after_task, handshake_writes,
        "the removed task must write no application data on its first poll"
    );
    assert!(
        task.stream_released && task.receiver_closed,
        "first-poll exit must release the stream and receiver"
    );
    assert_close_record(
        &capture,
        live.established,
        &peer_id,
        Some(live.id),
        "session_removed",
    );
}

/// The first poll captures one registration while replacement waits at the table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caller_first_poll_captures_matching_session_and_channel() {
    let capture = capture_across_threads();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let old_pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let mut candidate = fixture.incoming().await;
    candidate
        .session
        .set_established_at_for_test(old_pending.established + Duration::from_secs(1));
    *candidate.state.established.lock().unwrap() = Some(candidate.session.established_at());
    let hold = fixture
        .daemon
        .hold_session_context_capture_for_test(peer_id.clone(), old_pending.established)
        .unwrap();
    let old = old_pending.start(&fixture.daemon);
    let boundary_reached = hold.reached().await;

    // Try exactly once after the old identity capture. Release the worker on both paths.
    let attempt = boundary_reached.then(|| fixture.daemon.sessions().try_lock());
    let (pending, table_available_at_boundary) = match attempt {
        Some(Ok(mut table)) => {
            let pending = register_caller_session_with_table(&fixture, candidate, true, &mut table);
            drop(table);
            hold.release();
            (pending, true)
        }
        _ => {
            hold.release();
            (register_caller_session(&fixture, candidate, true), false)
        }
    };
    let evicted_id = pending.evicted.as_ref().map(Session::id);
    let old_task = observe_task_completion(old.task, &old.state, &old.cmd_tx).await;
    let row_preserved = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|session| session.id() == pending.id);
    let mapped_channel_preserved = fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|sender| sender.same_channel(&pending.cmd_tx));
    let request = fixture.daemon.session_request(&peer_id).unwrap();
    let mut replacement = pending.start(&fixture.daemon);
    let traffic = match &request {
        Some(request) => {
            observe_caller_request(request, &mut replacement.peer, &mut replacement.peer_mux).await
        }
        None => false,
    };
    cleanup_caller_registration(
        &fixture.daemon,
        &peer_id,
        replacement.id,
        &replacement.cmd_tx,
    );
    let replacement_task =
        observe_task_completion(replacement.task, &replacement.state, &replacement.cmd_tx).await;
    drop((
        old.peer,
        old.peer_mux,
        old.evicted,
        replacement.peer,
        replacement.peer_mux,
        replacement.evicted,
    ));

    assert!(
        boundary_reached,
        "the old task must reach the private capture boundary"
    );
    assert!(
        !table_available_at_boundary,
        "matching identity and channel capture must keep the table locked"
    );
    assert_ne!(
        old.established, replacement.established,
        "this case must use distinct timestamps"
    );
    assert_eq!(
        evicted_id,
        Some(old.id),
        "replacement must evict the captured Session"
    );
    assert!(
        old_task.cleanup_joined && old_task.completed && old_task.joined_cleanly,
        "the old task must complete and join after boundary release"
    );
    assert!(
        old_task.stream_released && old_task.receiver_closed,
        "old completion must release its stream and command receiver"
    );
    assert!(
        row_preserved,
        "old completion must preserve the replacement row"
    );
    assert!(
        mapped_channel_preserved,
        "old completion must preserve the exact replacement channel in the map"
    );
    assert!(
        traffic,
        "the mapped replacement request must carry a real TLS probe and reply"
    );
    assert!(
        replacement_task.cleanup_joined
            && replacement_task.completed
            && replacement_task.joined_cleanly
            && replacement_task.stream_released
            && replacement_task.receiver_closed,
        "replacement cleanup must join and release its resources"
    );
    assert_close_record(
        &capture,
        old.established,
        &peer_id,
        Some(old.id),
        "session_replaced",
    );
    assert_close_record(
        &capture,
        replacement.established,
        &peer_id,
        Some(replacement.id),
        "session_removed",
    );
}

/// Router removal closes independently obtained requests before the task first runs.
#[tokio::test]
async fn point_remove_closes_independent_caller_requests_before_first_poll() {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let requests = [
        fixture.daemon.session_request(&peer_id).unwrap().unwrap(),
        fixture.daemon.session_request(&peer_id).unwrap().unwrap(),
    ];
    let initially_active = requests.each_ref().map(|request| !request.is_closed());
    let request_ids = requests.each_ref().map(|request| request.id());
    let capacity_before = pending.cmd_tx.capacity();
    let handshake_writes = pending.state.written();
    let removal_result = join_or_abort(start_point_remove(&fixture)).await;
    let observations = requests
        .each_ref()
        .map(|request| observe_caller_request_rejection(request, &pending.cmd_tx, &pending.state));
    let queue_empty = pending.cmd_rx.is_empty();
    let receiver_still_open = !pending.cmd_tx.is_closed();
    let stream_still_live = !pending.state.dropped.load(Ordering::SeqCst);
    let table_removed = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_none();
    let channel_removed = !fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&peer_id);
    let live = pending.start(&fixture.daemon);
    let task = observe_task_completion(live.task, &live.state, &live.cmd_tx).await;
    let writes_after_completion = live.state.written();
    cleanup_caller_registration(&fixture.daemon, &peer_id, live.id, &live.cmd_tx);
    drop((live.peer, live.peer_mux, live.evicted));

    assert_eq!(
        initially_active,
        [true, true],
        "both separately obtained handles must start active"
    );
    assert_eq!(
        request_ids,
        [live.id, live.id],
        "both handles must name the original Session"
    );
    assert!(
        point_remove_succeeded(&removal_result),
        "the real router removal must succeed: {removal_result:?}"
    );
    assert!(
        receiver_still_open && stream_still_live,
        "availability must change before receiver or transport closure"
    );
    for observation in observations {
        assert_caller_request_rejection(observation, capacity_before, handshake_writes);
    }
    assert!(
        queue_empty,
        "removal must leave the unpolled command queue empty"
    );
    assert!(
        table_removed && channel_removed,
        "router removal must clean both registrations"
    );
    assert!(
        task.cleanup_joined
            && task.completed
            && task.joined_cleanly
            && task.stream_released
            && task.receiver_closed,
        "the later first poll must complete and release all resources"
    );
    assert_eq!(
        writes_after_completion, handshake_writes,
        "the removed task must add no application writes"
    );
    assert_close_record(
        &capture,
        live.established,
        &peer_id,
        Some(live.id),
        "session_removed",
    );
}

/// Replacement closes old requests but leaves its own request available for traffic.
#[tokio::test]
async fn replacement_closes_independent_caller_requests_before_first_poll() {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let old_pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let requests = [
        fixture.daemon.session_request(&peer_id).unwrap().unwrap(),
        fixture.daemon.session_request(&peer_id).unwrap().unwrap(),
    ];
    let initially_active = requests.each_ref().map(|request| !request.is_closed());
    let capacity_before = old_pending.cmd_tx.capacity();
    let handshake_writes = old_pending.state.written();
    let mut candidate = fixture.incoming().await;
    candidate
        .session
        .set_established_at_for_test(old_pending.established + Duration::from_secs(1));
    *candidate.state.established.lock().unwrap() = Some(candidate.session.established_at());
    let pending = register_caller_session(&fixture, candidate, true);
    let evicted_id = pending.evicted.as_ref().map(Session::id);
    let invalidation = *old_pending.invalidation.borrow();
    let watch_still_open = old_pending.invalidation.has_changed().is_ok();
    let new_request = fixture.daemon.session_request(&peer_id).unwrap().unwrap();
    let new_request_active = !new_request.is_closed();
    let observations = requests.each_ref().map(|request| {
        observe_caller_request_rejection(request, &old_pending.cmd_tx, &old_pending.state)
    });
    let queue_empty = old_pending.cmd_rx.is_empty();
    let old_receiver_still_open = !old_pending.cmd_tx.is_closed();
    let new_capacity_after_rejections = pending.cmd_tx.capacity();
    let old = old_pending.start(&fixture.daemon);
    let old_task = observe_task_completion(old.task, &old.state, &old.cmd_tx).await;
    let old_writes_after_completion = old.state.written();
    let mapped_channel_preserved = fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|sender| sender.same_channel(&pending.cmd_tx));
    let new_request_active_after_old_completion = !new_request.is_closed();
    let mut replacement = pending.start(&fixture.daemon);
    let traffic = observe_caller_request(
        &new_request,
        &mut replacement.peer,
        &mut replacement.peer_mux,
    )
    .await;
    cleanup_caller_registration(
        &fixture.daemon,
        &peer_id,
        replacement.id,
        &replacement.cmd_tx,
    );
    let replacement_task =
        observe_task_completion(replacement.task, &replacement.state, &replacement.cmd_tx).await;
    drop((
        old.peer,
        old.peer_mux,
        old.evicted,
        replacement.peer,
        replacement.peer_mux,
        replacement.evicted,
    ));

    assert_eq!(
        initially_active,
        [true, true],
        "both independent old requests must start active"
    );
    assert_ne!(
        old.established, replacement.established,
        "this case must use distinct timestamps"
    );
    assert_eq!(
        evicted_id,
        Some(old.id),
        "replacement must retain the exact evicted Session"
    );
    assert_eq!(
        invalidation,
        Some(lptr_secure::session::SessionInvalidation::Replaced)
    );
    assert!(
        watch_still_open && old_receiver_still_open,
        "the retained Session and unpolled task must keep both channels open"
    );
    for observation in observations {
        assert_caller_request_rejection(observation, capacity_before, handshake_writes);
    }
    assert!(
        queue_empty,
        "replacement must leave the old command queue empty"
    );
    assert_eq!(
        new_capacity_after_rejections, capacity_before,
        "old requests must not consume the replacement queue"
    );
    assert_eq!(
        old_writes_after_completion, handshake_writes,
        "the replaced task must add no application writes"
    );
    assert!(
        old_task.cleanup_joined
            && old_task.completed
            && old_task.joined_cleanly
            && old_task.stream_released
            && old_task.receiver_closed,
        "old first-poll cleanup must complete and release its resources"
    );
    assert_eq!(
        new_request.id(),
        replacement.id,
        "the new request must name the replacement allocation"
    );
    assert!(
        new_request_active && new_request_active_after_old_completion,
        "old retirement must not close the new request"
    );
    assert!(
        mapped_channel_preserved,
        "old completion must preserve the mapped replacement channel"
    );
    assert!(
        traffic,
        "the replacement request must complete a real TLS probe and reply"
    );
    assert!(
        replacement_task.cleanup_joined
            && replacement_task.completed
            && replacement_task.joined_cleanly
            && replacement_task.stream_released
            && replacement_task.receiver_closed,
        "replacement cleanup must join and release its resources"
    );
    assert_close_record(
        &capture,
        old.established,
        &peer_id,
        Some(old.id),
        "session_replaced",
    );
    assert_close_record(
        &capture,
        replacement.established,
        &peer_id,
        Some(replacement.id),
        "session_removed",
    );
}

async fn startup_preserves_equal_timestamp_replacement(
    policy: Option<lptr_secure::KeyUpdatePolicy>,
) {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let old_pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let old_id = old_pending.id;
    let established = old_pending.established;
    let handshake_writes = old_pending.state.written();

    let mut candidate = fixture.incoming().await;
    candidate.session.set_established_at_for_test(established);
    *candidate.state.established.lock().unwrap() = Some(established);
    let replacement_pending = register_caller_session(&fixture, candidate, true);
    let replacement_id = replacement_pending.id;
    let equal_timestamps = replacement_pending.established == established;
    let distinct_ids = replacement_id != old_id;
    let evicted_id = replacement_pending.evicted.as_ref().map(Session::id);
    let old_invalidation = *old_pending.invalidation.borrow();
    let old_sender_retained = !old_pending.cmd_tx.is_closed();
    let old_stream_live_before_start = !old_pending.state.dropped.load(Ordering::SeqCst);
    let replacement_request = fixture.daemon.session_request(&peer_id).unwrap();

    let old = old_pending.start_with_policy(&fixture.daemon, policy);
    let old_task = observe_task_completion(old.task, &old.state, &old.cmd_tx).await;
    let old_writes_after_completion = old.state.written();
    let row_preserved = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|session| session.id() == replacement_id);
    let channel_preserved = fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|sender| sender.same_channel(&replacement_pending.cmd_tx));
    let replacement_invalidation = *replacement_pending.invalidation.borrow();
    let replacement_watch_open = replacement_pending.invalidation.has_changed().is_ok();
    let replacement_request_id = replacement_request.as_ref().map(SessionRequest::id);
    let replacement_request_active = replacement_request
        .as_ref()
        .is_some_and(|request| !request.is_closed());

    let mut replacement = replacement_pending.start(&fixture.daemon);
    let replacement_traffic = match &replacement_request {
        Some(request) => {
            observe_caller_request(request, &mut replacement.peer, &mut replacement.peer_mux).await
        }
        None => false,
    };
    cleanup_caller_registration(
        &fixture.daemon,
        &peer_id,
        replacement.id,
        &replacement.cmd_tx,
    );
    let replacement_task =
        observe_task_completion(replacement.task, &replacement.state, &replacement.cmd_tx).await;
    drop((
        old.peer,
        old.peer_mux,
        old.cmd_tx,
        old.evicted,
        replacement.peer,
        replacement.peer_mux,
        replacement.cmd_tx,
        replacement.evicted,
    ));

    assert!(
        equal_timestamps && distinct_ids,
        "the replacement must share the timestamp but have another Session ID"
    );
    assert_eq!(
        evicted_id,
        Some(old_id),
        "the replacement must evict the original Session allocation"
    );
    assert_eq!(
        old_invalidation,
        Some(lptr_secure::session::SessionInvalidation::Replaced),
        "replacement must invalidate only the original allocation"
    );
    assert!(
        old_sender_retained && old_stream_live_before_start,
        "the old sender and peer transport must remain live before the first poll"
    );
    assert!(
        old_task.cleanup_joined && old_task.completed && old_task.joined_cleanly,
        "the old task must complete and join while its sender and peer remain retained"
    );
    assert!(
        old_task.stream_released && old_task.receiver_closed,
        "old completion must release its stream and command receiver"
    );
    assert_eq!(
        old_writes_after_completion, handshake_writes,
        "the old task must write no application data"
    );
    assert!(
        row_preserved,
        "old cleanup must preserve the exact replacement row"
    );
    assert!(
        channel_preserved,
        "old cleanup must preserve the exact replacement channel"
    );
    assert!(
        replacement_watch_open && replacement_invalidation.is_none(),
        "old cleanup must not invalidate the replacement"
    );
    assert_eq!(
        replacement_request_id,
        Some(replacement_id),
        "the mapped request must name the replacement allocation"
    );
    assert!(
        replacement_request_active,
        "the replacement request must remain active after old cleanup"
    );
    assert!(
        replacement_traffic,
        "the replacement must complete a real TLS probe and reply"
    );
    assert!(
        replacement_task.cleanup_joined
            && replacement_task.completed
            && replacement_task.joined_cleanly
            && replacement_task.stream_released
            && replacement_task.receiver_closed,
        "replacement cleanup must join and release its resources"
    );
    assert_close_record(
        &capture,
        established,
        &peer_id,
        Some(old_id),
        "session_replaced",
    );
    assert_close_record(
        &capture,
        replacement.established,
        &peer_id,
        Some(replacement_id),
        "session_removed",
    );
}

/// The standard startup keeps an equal-timestamp replacement intact.
#[tokio::test]
async fn caller_startup_preserves_equal_timestamp_replacement() {
    startup_preserves_equal_timestamp_replacement(None).await;
}

/// The policy startup keeps an equal-timestamp replacement intact.
#[tokio::test]
async fn caller_policy_startup_preserves_equal_timestamp_replacement() {
    startup_preserves_equal_timestamp_replacement(Some(lptr_secure::KeyUpdatePolicy::new())).await;
}

struct CallerRequestRejection {
    closed: bool,
    rejected: bool,
    capacity: usize,
    writes: usize,
}

fn observe_caller_request_rejection(
    request: &SessionRequest,
    sender: &tokio::sync::mpsc::Sender<SessionCmd>,
    state: &CloseIoState,
) -> CallerRequestRejection {
    let closed = request.is_closed();
    let (reply, _response) = tokio::sync::oneshot::channel();
    let rejected = matches!(
        request.try_send(SessionCmd::PingProbe { reply }),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
    );
    CallerRequestRejection {
        closed,
        rejected,
        capacity: sender.capacity(),
        writes: state.written(),
    }
}

fn assert_caller_request_rejection(
    observation: CallerRequestRejection,
    capacity: usize,
    writes: usize,
) {
    assert!(
        observation.closed,
        "each retained fallback request must report closed before task polling"
    );
    assert!(
        observation.rejected,
        "each retained fallback request must immediately reject new work"
    );
    assert_eq!(
        observation.capacity, capacity,
        "a rejected fallback request must not consume queue capacity"
    );
    assert_eq!(
        observation.writes, writes,
        "a rejected fallback request must not add application writes"
    );
}

async fn observe_caller_request(
    request: &SessionRequest,
    peer: &mut DialPeerStream,
    mux: &mut Session,
) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (reply, response) = tokio::sync::oneshot::channel();
        if request.try_send(SessionCmd::PingProbe { reply }).is_err() {
            return false;
        }
        let Ok(frame) = lptr_secure::session::read_frame(peer).await else {
            return false;
        };
        let Ok(Some(lptr_secure::mux::MuxEvent::Ping { token })) =
            mux.mux_mut().process_frame(&frame)
        else {
            return false;
        };
        let Ok(pong) = mux.mux_mut().build_pong(token) else {
            return false;
        };
        if write_frame(peer, &pong).await.is_err() {
            return false;
        }
        matches!(response.await, Ok(Ok(_)))
    })
    .await
    .unwrap_or(false)
}

async fn request_completed_without_assertion(request: &SessionRequest) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !request.task_is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok()
}

/// Removal falls back when another Session still owns the admission slot.
#[tokio::test]
async fn point_remove_cancels_a_caller_managed_session_with_a_mismatched_admission_owner() {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let mut managed = fixture.admit(fixture.incoming().await).await;
    let managed_id = managed.request.id();
    let managed_established = managed.state.established.lock().unwrap().unwrap();
    let managed_activity = observe_caller_activity(&mut managed.peer, &mut managed.peer_mux).await;
    let admission = fixture
        .daemon
        .hold_admission_for_test(peer_id.clone())
        .await
        .unwrap();
    let shutdown_ok = managed.peer.shutdown().await.is_ok();
    let mut managed_completed = request_completed_without_assertion(&managed.request).await;
    if !managed_completed {
        let _ = fixture.daemon.invalidate_session(&managed.request);
        managed_completed = request_completed_without_assertion(&managed.request).await;
    }
    let managed_released = managed.state.dropped.load(Ordering::SeqCst);

    let pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let no_eviction = pending.evicted.is_none();
    let mut live = pending.start(&fixture.daemon);
    let activity = observe_caller_activity(&mut live.peer, &mut live.peer_mux).await;
    let removal = start_point_remove(&fixture);
    let trust_removed_before_release =
        wait_for_trust_absence_without_assertion(&fixture.daemon, &peer_id).await;
    drop(admission);
    let removal_result = join_or_abort(removal).await;
    let invalidation = observe_invalidation(&mut live.invalidation).await;
    let table_removed = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_none();
    let channel_removed = !fixture
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .contains_key(&peer_id);
    let task = observe_task_completion(live.task, &live.state, &live.cmd_tx).await;
    cleanup_caller_registration(&fixture.daemon, &peer_id, live.id, &live.cmd_tx);
    drop((live.peer, live.peer_mux, live.cmd_tx, live.evicted));

    assert!(
        managed_activity,
        "the managed owner must carry a TLS round trip"
    );
    assert!(shutdown_ok, "the managed peer transport must shut down");
    assert!(
        managed_completed,
        "the managed owner task must complete first"
    );
    assert!(
        managed_released,
        "the managed owner must release its TLS stream"
    );
    assert!(
        no_eviction,
        "managed cleanup must remove its old Session row"
    );
    assert!(
        activity,
        "the caller-managed task must carry a TLS round trip"
    );
    assert!(
        trust_removed_before_release,
        "trust removal must finish before the mismatched owner wait"
    );
    assert!(
        point_remove_succeeded(&removal_result),
        "the real remove command must succeed: {removal_result:?}"
    );
    assert_eq!(
        invalidation,
        Some(lptr_secure::session::SessionInvalidation::Removed),
        "a mismatched owner must not suppress exact caller invalidation"
    );
    assert!(table_removed, "removal must delete the caller Session row");
    assert!(channel_removed, "removal must delete the caller channel");
    assert!(
        task.cleanup_joined,
        "task cleanup must join after any abort"
    );
    assert!(
        task.completed && task.joined_cleanly,
        "removal must complete the caller-owned task"
    );
    assert!(
        task.stream_released && task.receiver_closed,
        "completion must release the stream and receiver"
    );
    assert_close_record(
        &capture,
        managed_established,
        &peer_id,
        Some(managed_id),
        "read_eof",
    );
    assert_close_record(
        &capture,
        live.established,
        &peer_id,
        Some(live.id),
        "session_removed",
    );
}

async fn stale_point_remove(replace_channel_before_release: bool) {
    let (capture, _guard) = capture();
    let fixture = HandoverFixture::new();
    let peer_id = fixture.peer.device_id();
    let admission = fixture
        .daemon
        .hold_admission_for_test(peer_id.clone())
        .await
        .unwrap();
    let replacement_candidate = fixture.incoming().await;
    let old_pending = register_caller_session(&fixture, fixture.incoming().await, true);
    let mut old = old_pending.start(&fixture.daemon);
    let old_activity = observe_caller_activity(&mut old.peer, &mut old.peer_mux).await;
    let removal = start_point_remove(&fixture);
    let trust_removed_before_release =
        wait_for_trust_absence_without_assertion(&fixture.daemon, &peer_id).await;

    let replacement_pending = register_caller_session(
        &fixture,
        replacement_candidate,
        replace_channel_before_release,
    );
    let evicted_id = replacement_pending.evicted.as_ref().map(Session::id);
    let old_invalidation = observe_invalidation(&mut old.invalidation).await;
    let old_task = observe_task_completion(old.task, &old.state, &old.cmd_tx).await;
    if !replace_channel_before_release {
        fixture
            .daemon
            .session_channels()
            .lock()
            .unwrap()
            .insert(peer_id.clone(), old.cmd_tx.clone());
    }
    drop(admission);
    let removal_result = join_or_abort(removal).await;

    let replacement_invalidation_after_remove = *replacement_pending.invalidation.borrow();
    let replacement_id = replacement_pending.id;
    let replacement_established = replacement_pending.established;
    let table_preserved = fixture
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .get(&peer_id)
        .is_some_and(|session| session.id() == replacement_id);
    let channel_state_preserved = {
        let channels = fixture.daemon.session_channels().lock().unwrap();
        if replace_channel_before_release {
            channels
                .get(&peer_id)
                .is_some_and(|sender| sender.same_channel(&replacement_pending.cmd_tx))
        } else {
            !channels.contains_key(&peer_id)
        }
    };
    if !replace_channel_before_release {
        fixture
            .daemon
            .session_channels()
            .lock()
            .unwrap()
            .insert(peer_id.clone(), replacement_pending.cmd_tx.clone());
    }
    let mut replacement = replacement_pending.start(&fixture.daemon);
    let replacement_live_before_cleanup = !replacement.task.is_finished()
        && !replacement.state.dropped.load(Ordering::SeqCst)
        && !replacement.cmd_tx.is_closed();
    let replacement_activity =
        observe_caller_activity(&mut replacement.peer, &mut replacement.peer_mux).await;
    let replacement_removed = fixture.daemon.sessions().lock().unwrap().invalidate_if_id(
        &peer_id,
        replacement.id,
        lptr_secure::session::SessionInvalidation::Removed,
    );
    let replacement_cleanup_invalidation =
        observe_invalidation(&mut replacement.invalidation).await;
    let replacement_task =
        observe_task_completion(replacement.task, &replacement.state, &replacement.cmd_tx).await;
    cleanup_caller_registration(
        &fixture.daemon,
        &peer_id,
        replacement.id,
        &replacement.cmd_tx,
    );
    drop((
        old.peer,
        old.peer_mux,
        old.cmd_tx,
        old.evicted,
        replacement.peer,
        replacement.peer_mux,
        replacement.cmd_tx,
        replacement.evicted,
    ));

    assert!(
        old_activity,
        "the captured old task must carry a TLS round trip"
    );
    assert!(
        trust_removed_before_release,
        "trust removal must finish before the held admission slot"
    );
    assert_eq!(
        evicted_id,
        Some(old.id),
        "the replacement must evict the captured old Session"
    );
    assert_eq!(
        old_invalidation,
        Some(lptr_secure::session::SessionInvalidation::Replaced),
        "the table replacement must signal only the old Session"
    );
    assert!(
        old_task.cleanup_joined,
        "old task cleanup must join after any abort"
    );
    assert!(
        old_task.completed && old_task.joined_cleanly,
        "the old caller-owned task must complete"
    );
    assert!(
        old_task.stream_released && old_task.receiver_closed,
        "old completion must release the stream and receiver"
    );
    assert!(
        point_remove_succeeded(&removal_result),
        "the stale remove command must succeed: {removal_result:?}"
    );
    assert_eq!(
        replacement_invalidation_after_remove, None,
        "stale removal must not invalidate the replacement Session"
    );
    assert!(
        table_preserved,
        "stale removal must preserve the replacement row"
    );
    assert!(
        channel_state_preserved,
        "stale removal must preserve a new channel or remove the captured old channel"
    );
    assert!(
        replacement_live_before_cleanup,
        "stale removal must leave the replacement task live"
    );
    assert!(
        replacement_activity,
        "the replacement must carry traffic after stale removal"
    );
    assert!(
        replacement_removed,
        "test cleanup must remove the replacement row"
    );
    assert_eq!(
        replacement_cleanup_invalidation,
        Some(lptr_secure::session::SessionInvalidation::Removed),
        "test cleanup must signal the replacement"
    );
    assert!(
        replacement_task.completed
            && replacement_task.joined_cleanly
            && replacement_task.stream_released
            && replacement_task.receiver_closed,
        "replacement cleanup must complete and release its resources"
    );
    assert_close_record(
        &capture,
        old.established,
        &peer_id,
        Some(old.id),
        "session_replaced",
    );
    assert_close_record(
        &capture,
        replacement_established,
        &peer_id,
        Some(replacement_id),
        "session_removed",
    );
}

/// A stale remove operation preserves a newer Session and command channel.
#[tokio::test]
async fn stale_point_remove_preserves_a_replacement_session_and_channel() {
    stale_point_remove(true).await;
}

/// A stale remove operation still removes its captured old channel.
#[tokio::test]
async fn stale_point_remove_cleans_its_channel_after_session_replacement() {
    stale_point_remove(false).await;
}

/// A known dial failure stays available while cleanup blocks before finalization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_preserves_known_dial_failure_before_finish() {
    let lines = capture_across_threads();
    let h = HandoverFixture::new();
    let mut live = h.admit(h.outgoing().await).await;
    let established = live.state.established.lock().unwrap().unwrap();
    let hold = live.request.hold_completion_for_test().unwrap();
    let retained = live.request.clone();
    let raw_sender = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    let blocker = block_channel_cleanup(&h.daemon);

    live.peer.shutdown().await.unwrap();
    wait_for_table_absence(&h.daemon, &h.peer.device_id()).await;
    retained.retire_for_test(None);
    assert_known_retirement_failure(
        &retained,
        &raw_sender,
        &live.state,
        ExpectedRetirementFailure::DialFailed,
    );
    assert!(!retained.task_is_finished());

    blocker.release();
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "read_eof",
    );
    assert!(!retained.task_is_finished());

    hold.release();
    wait_task(&retained).await;
    assert_known_retirement_failure(
        &retained,
        &raw_sender,
        &live.state,
        ExpectedRetirementFailure::DialFailed,
    );
}

/// A known peer refusal stays available while cleanup blocks before finalization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_preserves_known_peer_refusal_before_finish() {
    let lines = capture_across_threads();
    let h = HandoverFixture::new();
    let (candidate, refusal) = h.outgoing_refused().await;
    let live = h.admit(candidate).await;
    let established = live.state.established.lock().unwrap().unwrap();
    let hold = live.request.hold_completion_for_test().unwrap();
    let retained = live.request.clone();
    let raw_sender = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    let blocker = block_channel_cleanup(&h.daemon);

    tokio::time::timeout(Duration::from_secs(2), refusal)
        .await
        .unwrap()
        .unwrap();
    wait_for_table_absence(&h.daemon, &h.peer.device_id()).await;
    retained.retire_for_test(None);
    assert_known_retirement_failure(
        &retained,
        &raw_sender,
        &live.state,
        ExpectedRetirementFailure::PeerRejected,
    );
    assert!(!retained.task_is_finished());

    blocker.release();
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert_close_record(
        &lines,
        established,
        &h.peer.device_id(),
        Some(retained.id()),
        "peer_rejected",
    );
    assert!(!retained.task_is_finished());

    hold.release();
    wait_task(&retained).await;
    assert_known_retirement_failure(
        &retained,
        &raw_sender,
        &live.state,
        ExpectedRetirementFailure::PeerRejected,
    );
}

/// The first terminal choice survives later retirement and finalization attempts.
#[tokio::test]
async fn retirement_preserves_the_first_terminal_choice() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let typed = h.admit(h.incoming().await).await;
    let typed_established = typed.state.established.lock().unwrap().unwrap();
    let typed_raw = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    typed
        .request
        .retire_for_test(Some(lptr_daemon::ProbeFailure::DialFailed {
            detail: "first choice".to_string(),
        }));
    typed
        .request
        .retire_for_test(Some(lptr_daemon::ProbeFailure::PeerRejected));
    typed.request.retire_for_test(None);
    assert_known_retirement_failure(
        &typed.request,
        &typed_raw,
        &typed.state,
        ExpectedRetirementFailure::DialFailed,
    );
    h.daemon.invalidate_session(&typed.request).unwrap();
    wait_task(&typed.request).await;
    assert_known_retirement_failure(
        &typed.request,
        &typed_raw,
        &typed.state,
        ExpectedRetirementFailure::DialFailed,
    );

    let explicit = h.admit(h.incoming().await).await;
    let explicit_established = explicit.state.established.lock().unwrap().unwrap();
    let explicit_raw = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    explicit.request.retire_for_test(None);
    explicit
        .request
        .retire_for_test(Some(lptr_daemon::ProbeFailure::PeerRejected));
    explicit
        .request
        .retire_for_test(Some(lptr_daemon::ProbeFailure::DialFailed {
            detail: "later choice".to_string(),
        }));
    assert_explicit_retirement(&explicit.request, &explicit_raw, &explicit.state);
    h.daemon.invalidate_session(&explicit.request).unwrap();
    wait_task(&explicit.request).await;
    assert_explicit_retirement(&explicit.request, &explicit_raw, &explicit.state);
    assert_close_record(
        &lines,
        typed_established,
        &h.peer.device_id(),
        Some(typed.request.id()),
        "session_removed",
    );
    assert_close_record(
        &lines,
        explicit_established,
        &h.peer.device_id(),
        Some(explicit.request.id()),
        "session_removed",
    );
}

// ---------------------------------------------------------------------------
// Authenticated admission and the real local completion barrier
// ---------------------------------------------------------------------------

type HandshakeResult<S> = Result<(S, lptr_secure::HandshakeOutcome), lptr_secure::SecureError>;
type InboundStream = server::TlsStream<CloseIo>;
type DialPeerStream = client::TlsStream<tokio::io::DuplexStream>;
type OutboundStream = client::TlsStream<CloseIo>;
type ListenPeerStream = server::TlsStream<tokio::io::DuplexStream>;

/// Real daemon state and signers, without discovery or a network listener.
struct HandoverFixture {
    daemon: Arc<Daemon>,
    peer: Party,
    _directory: tempfile::TempDir,
}

struct HandoverCandidate<S, P> {
    stream: S,
    peer: P,
    outcome: lptr_secure::HandshakeOutcome,
    session: Session,
    state: Arc<CloseIoState>,
}

struct LiveSession<P> {
    request: SessionRequest,
    peer: P,
    peer_mux: Session,
    state: Arc<CloseIoState>,
}

impl HandoverFixture {
    fn new() -> Self {
        let directory = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(directory.path().to_path_buf()).unwrap());
        let peer = Party::new();
        seed_trust(daemon.trust_store(), peer.record("peer"));
        Self {
            daemon,
            peer,
            _directory: directory,
        }
    }

    fn configs(&self) -> lptr_secure::ServerConfigs {
        lptr_secure::ServerConfigs::new(
            self.daemon.identity().signer(),
            Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                self.daemon.trust_store(),
            ))),
            Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                self.daemon.link_manager(),
            ))),
        )
        .unwrap()
    }

    /// Run the existing local verification over duplex TLS. No admission occurs on a failed handshake.
    async fn incoming_attempt(
        &self,
        peer: &Party,
        kind: lptr_secure::DialKind,
    ) -> (
        HandshakeResult<InboundStream>,
        HandshakeResult<DialPeerStream>,
        Arc<CloseIoState>,
    ) {
        let state = Arc::new(CloseIoState::default());
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let observed = CloseIo {
            inner: Some(server_io),
            state: Arc::clone(&state),
        };
        let configs = self.configs();
        let config = lptr_secure::client_config(
            peer.signer(),
            lptr_secure::ClientPolicy::Target(self.daemon.identity().device_id().clone()),
        )
        .unwrap();
        let (local, remote) = tokio::join!(
            lptr_secure::accept(observed, &configs),
            lptr_secure::connect(client_io, config, kind),
        );
        (local, remote, state)
    }

    async fn incoming(&self) -> HandoverCandidate<InboundStream, DialPeerStream> {
        self.incoming_from(&self.peer, lptr_secure::DialKind::Linked)
            .await
    }

    async fn incoming_from(
        &self,
        peer: &Party,
        kind: lptr_secure::DialKind,
    ) -> HandoverCandidate<InboundStream, DialPeerStream> {
        let (local, remote, state) = self.incoming_attempt(peer, kind).await;
        let (stream, outcome) = local.expect("local authentication must complete");
        make_candidate(stream, remote.unwrap().0, outcome, state, false)
    }

    async fn outgoing(&self) -> HandoverCandidate<OutboundStream, ListenPeerStream> {
        let state = Arc::new(CloseIoState::default());
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let observed = CloseIo {
            inner: Some(client_io),
            state: Arc::clone(&state),
        };
        let config = lptr_secure::client_config(
            self.daemon.identity().signer(),
            lptr_secure::ClientPolicy::Target(self.peer.device_id()),
        )
        .unwrap();
        let (local, remote) = tokio::join!(
            lptr_secure::connect(observed, config, lptr_secure::DialKind::Linked),
            accept_as(
                server_io,
                &self.peer,
                vec![self.daemon.identity().public_key().clone()],
                false
            ),
        );
        let (stream, outcome) = local.unwrap();
        make_candidate(stream, remote.unwrap().0, outcome, state, true)
    }

    async fn outgoing_refused(
        &self,
    ) -> (
        HandoverCandidate<OutboundStream, ()>,
        tokio::task::JoinHandle<()>,
    ) {
        let state = Arc::new(CloseIoState::default());
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let observed = CloseIo {
            inner: Some(client_io),
            state: Arc::clone(&state),
        };
        let trust: Arc<dyn lptr_secure::TrustLookup> = Arc::new(common::SlowTrust {
            delay: Duration::from_millis(400),
        });
        let gate: Arc<dyn lptr_secure::LinkGate> = Arc::new(common::TestGate(false));
        let configs = lptr_secure::ServerConfigs::new(self.peer.signer(), trust, gate).unwrap();
        let refusal = tokio::spawn(async move {
            let result = lptr_secure::accept(server_io, &configs).await;
            assert!(result.is_err(), "the listener must refuse the dialer");
        });
        let config = lptr_secure::client_config(
            self.daemon.identity().signer(),
            lptr_secure::ClientPolicy::Target(self.peer.device_id()),
        )
        .unwrap();
        let (stream, outcome) =
            lptr_secure::connect(observed, config, lptr_secure::DialKind::Linked)
                .await
                .expect("the dialer must finish before the delayed refusal");
        (make_candidate(stream, (), outcome, state, true), refusal)
    }

    async fn admit<S, P>(&self, candidate: HandoverCandidate<S, P>) -> LiveSession<P>
    where
        S: tokio::io::AsyncRead
            + tokio::io::AsyncWrite
            + Unpin
            + lptr_secure::TrafficKeys
            + Send
            + 'static,
    {
        let id = candidate.session.id();
        let peer_mux = Session::new(
            self.daemon.identity().device_id().clone(),
            candidate.session.mode(),
            !candidate.session.is_initiator(),
        );
        let request = self
            .daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
            .unwrap();
        assert_eq!(
            request.id(),
            id,
            "this candidate must become the active session"
        );
        LiveSession {
            request,
            peer: candidate.peer,
            peer_mux,
            state: candidate.state,
        }
    }
}

fn make_candidate<S, P>(
    stream: S,
    peer: P,
    outcome: lptr_secure::HandshakeOutcome,
    state: Arc<CloseIoState>,
    initiator: bool,
) -> HandoverCandidate<S, P> {
    let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), initiator);
    *state.id.lock().unwrap() = Some(session.id());
    *state.established.lock().unwrap() = Some(session.established_at());
    state.track_reads.store(true, Ordering::SeqCst);
    HandoverCandidate {
        stream,
        peer,
        outcome,
        session,
        state,
    }
}

/// A caller-managed registration that has not started its public task.
struct PendingCallerSession {
    id: SessionId,
    peer_id: DeviceId,
    established: std::time::Instant,
    invalidation: tokio::sync::watch::Receiver<Option<lptr_secure::session::SessionInvalidation>>,
    cmd_tx: tokio::sync::mpsc::Sender<SessionCmd>,
    cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
    stream: InboundStream,
    peer: DialPeerStream,
    peer_mux: Session,
    state: Arc<CloseIoState>,
    evicted: Option<Session>,
}

/// A running caller-managed task whose caller still owns its join handle.
struct CallerSession {
    id: SessionId,
    established: std::time::Instant,
    invalidation: tokio::sync::watch::Receiver<Option<lptr_secure::session::SessionInvalidation>>,
    cmd_tx: tokio::sync::mpsc::Sender<SessionCmd>,
    task: tokio::task::JoinHandle<()>,
    peer: DialPeerStream,
    peer_mux: Session,
    state: Arc<CloseIoState>,
    evicted: Option<Session>,
}

impl PendingCallerSession {
    fn start(self, daemon: &Arc<Daemon>) -> CallerSession {
        self.start_with_policy(daemon, None)
    }

    fn start_with_policy(
        self,
        daemon: &Arc<Daemon>,
        policy: Option<lptr_secure::KeyUpdatePolicy>,
    ) -> CallerSession {
        let Self {
            id,
            peer_id,
            established,
            invalidation,
            cmd_tx,
            cmd_rx,
            stream,
            peer,
            peer_mux,
            state,
            evicted,
        } = self;
        let task = match policy {
            Some(policy) => tokio::spawn(run_session_with_policy(
                stream,
                peer_id,
                (id, established),
                Arc::clone(daemon.sessions()),
                Arc::clone(daemon.session_channels()),
                cmd_rx,
                policy,
            )),
            None => tokio::spawn(run_session(
                stream,
                peer_id,
                (id, established),
                Arc::clone(daemon.sessions()),
                Arc::clone(daemon.session_channels()),
                cmd_rx,
            )),
        };
        CallerSession {
            id,
            established,
            invalidation,
            cmd_tx,
            task,
            peer,
            peer_mux,
            state,
            evicted,
        }
    }
}

fn register_caller_session(
    fixture: &HandoverFixture,
    candidate: HandoverCandidate<InboundStream, DialPeerStream>,
    register_channel: bool,
) -> PendingCallerSession {
    let mut table = fixture.daemon.sessions().lock().unwrap();
    register_caller_session_with_table(fixture, candidate, register_channel, &mut table)
}

fn register_caller_session_with_table(
    fixture: &HandoverFixture,
    candidate: HandoverCandidate<InboundStream, DialPeerStream>,
    register_channel: bool,
    table: &mut SessionTable,
) -> PendingCallerSession {
    let HandoverCandidate {
        stream,
        peer,
        outcome: _,
        session,
        state,
    } = candidate;
    let id = session.id();
    let established = session.established_at();
    let invalidation = session.invalidation_receiver();
    let evicted = table.insert(session);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(16);
    if register_channel {
        fixture
            .daemon
            .session_channels()
            .lock()
            .unwrap()
            .insert(fixture.peer.device_id(), cmd_tx.clone());
    }
    let peer_mux = Session::new(
        fixture.daemon.identity().device_id().clone(),
        SessionMode::Linked,
        true,
    );
    PendingCallerSession {
        id,
        peer_id: fixture.peer.device_id(),
        established,
        invalidation,
        cmd_tx,
        cmd_rx,
        stream,
        peer,
        peer_mux,
        state,
        evicted,
    }
}

/// Drive one bounded peer round trip without asserting before task cleanup.
async fn observe_caller_activity(peer: &mut DialPeerStream, mux: &mut Session) -> bool {
    let Ok(ping) = mux.mux_mut().build_ping(PEER_PING_TOKEN) else {
        return false;
    };
    if write_frame(peer, &ping).await.is_err() {
        return false;
    }
    let Ok(Ok(frame)) = tokio::time::timeout(
        Duration::from_secs(2),
        lptr_secure::session::read_frame(peer),
    )
    .await
    else {
        return false;
    };
    matches!(
        mux.mux_mut().process_frame(&frame),
        Ok(Some(lptr_secure::mux::MuxEvent::Pong(result)))
            if result.token == PEER_PING_TOKEN
    )
}

fn start_point_remove(fixture: &HandoverFixture) -> tokio::task::JoinHandle<lptr_ipc::ServerMsg> {
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: fixture.peer.device_id().short(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&fixture.daemon);
    tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await
    })
}

async fn join_or_abort<T>(mut task: tokio::task::JoinHandle<T>) -> Result<T, String> {
    match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(format!("task join failed: {error}")),
        Err(_) => {
            task.abort();
            match task.await {
                Err(error) if error.is_cancelled() => {
                    Err("task reached its deadline and was aborted".to_string())
                }
                Err(error) => Err(format!("task cleanup failed after its deadline: {error}")),
                Ok(_) => Err("task completed only after its deadline".to_string()),
            }
        }
    }
}

async fn wait_for_trust_absence_without_assertion(daemon: &Daemon, peer: &DeviceId) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if daemon.trust_store().lock().unwrap().get(peer).is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok()
}

async fn observe_invalidation(
    invalidation: &mut tokio::sync::watch::Receiver<
        Option<lptr_secure::session::SessionInvalidation>,
    >,
) -> Option<lptr_secure::session::SessionInvalidation> {
    match tokio::time::timeout(Duration::from_millis(250), invalidation.changed()).await {
        Ok(Ok(())) => *invalidation.borrow(),
        _ => None,
    }
}

struct TaskObservation {
    completed: bool,
    joined_cleanly: bool,
    stream_released: bool,
    receiver_closed: bool,
    cleanup_joined: bool,
}

async fn observe_task_completion(
    mut task: tokio::task::JoinHandle<()>,
    state: &CloseIoState,
    sender: &tokio::sync::mpsc::Sender<SessionCmd>,
) -> TaskObservation {
    match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
        Ok(result) => TaskObservation {
            completed: true,
            joined_cleanly: result.is_ok(),
            stream_released: state.dropped.load(Ordering::SeqCst),
            receiver_closed: sender.is_closed(),
            cleanup_joined: true,
        },
        Err(_) => {
            let stream_released = state.dropped.load(Ordering::SeqCst);
            let receiver_closed = sender.is_closed();
            task.abort();
            let cleanup_joined = task.await.is_err_and(|error| error.is_cancelled());
            TaskObservation {
                completed: false,
                joined_cleanly: false,
                stream_released,
                receiver_closed,
                cleanup_joined,
            }
        }
    }
}

fn cleanup_caller_registration(
    daemon: &Daemon,
    peer: &DeviceId,
    id: SessionId,
    sender: &tokio::sync::mpsc::Sender<SessionCmd>,
) {
    if let Ok(mut sessions) = daemon.sessions().lock() {
        sessions.invalidate_if_id(peer, id, lptr_secure::session::SessionInvalidation::Removed);
    }
    if let Ok(mut channels) = daemon.session_channels().lock()
        && channels
            .get(peer)
            .is_some_and(|current| current.same_channel(sender))
    {
        channels.remove(peer);
    }
}

fn point_remove_succeeded(result: &Result<lptr_ipc::ServerMsg, String>) -> bool {
    matches!(result, Ok(lptr_ipc::ServerMsg::Final { ok: true, .. }))
}

/// A separate thread that holds the channel map during task cleanup.
struct ChannelCleanupBlocker {
    release: std::sync::mpsc::Sender<()>,
    task: std::thread::JoinHandle<()>,
}

impl ChannelCleanupBlocker {
    fn release(self) {
        let _ = self.release.send(());
        self.task.join().unwrap();
    }
}

fn block_channel_cleanup(daemon: &Daemon) -> ChannelCleanupBlocker {
    let channels = Arc::clone(daemon.session_channels());
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let task = std::thread::spawn(move || {
        let _channels = channels.lock().unwrap();
        let _ = locked_tx.send(());
        let _ = released.recv();
    });
    locked_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the channel-map blocker must take the lock");
    ChannelCleanupBlocker { release, task }
}

async fn wait_for_table_absence(daemon: &Daemon, peer: &DeviceId) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let absent = daemon.sessions().lock().unwrap().get(peer).is_none();
            if absent {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("task cleanup must remove the Session table row");
}

#[derive(Clone, Copy)]
enum ExpectedRetirementFailure {
    DialFailed,
    PeerRejected,
}

fn assert_known_retirement_failure(
    request: &SessionRequest,
    raw_sender: &tokio::sync::mpsc::Sender<SessionCmd>,
    state: &CloseIoState,
    expected: ExpectedRetirementFailure,
) {
    assert!(
        request.is_closed(),
        "a retiring request must be unavailable"
    );
    let capacity = raw_sender.capacity();
    let written = state.written();
    let (reply, mut reply_rx) = tokio::sync::oneshot::channel();
    assert!(
        request.try_send(SessionCmd::PingProbe { reply }).is_ok(),
        "a known failure must answer through the local reply channel"
    );
    let result = reply_rx
        .try_recv()
        .expect("the known failure must answer without an await");
    match (expected, result) {
        (
            ExpectedRetirementFailure::DialFailed,
            Err(lptr_daemon::ProbeFailure::DialFailed { .. }),
        )
        | (ExpectedRetirementFailure::PeerRejected, Err(lptr_daemon::ProbeFailure::PeerRejected)) =>
            {}
        (_, other) => panic!("the local retirement reply has the wrong result: {other:?}"),
    }
    assert_eq!(
        raw_sender.capacity(),
        capacity,
        "a local retirement reply must queue no Session command"
    );
    assert_eq!(
        state.written(),
        written,
        "a local retirement reply must write no transport byte"
    );
}

fn assert_explicit_retirement(
    request: &SessionRequest,
    raw_sender: &tokio::sync::mpsc::Sender<SessionCmd>,
    state: &CloseIoState,
) {
    assert!(
        request.is_closed(),
        "explicit retirement must close requests"
    );
    let capacity = raw_sender.capacity();
    let written = state.written();
    let (reply, _reply_rx) = tokio::sync::oneshot::channel();
    assert!(matches!(
        request.try_send(SessionCmd::PingProbe { reply }),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
    ));
    assert_eq!(raw_sender.capacity(), capacity);
    assert_eq!(state.written(), written);
}

/// Poll Tokio's completion flag while allowing the test clock to advance.
async fn wait_task(request: &SessionRequest) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !request.task_is_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the actual network task must finish with retained request handles");
}

async fn wait_for_admission_references(daemon: &Daemon, peer: &DeviceId, minimum: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let count = daemon
                .admission_slot_reference_count_for_test(peer)
                .unwrap()
                .unwrap_or_default();
            if count >= minimum {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the admission future must retain the peer slot");
}

async fn stop_live<P>(daemon: &Daemon, live: &LiveSession<P>) {
    daemon.invalidate_session(&live.request).unwrap();
    wait_task(&live.request).await;
    assert!(
        live.state.dropped.load(Ordering::SeqCst),
        "actual completion must include transport release"
    );
}

fn has_session_field(line: &str, field: &str, id: SessionId) -> bool {
    let expected = format!("{field}={}", id.as_u64());
    line.split_ascii_whitespace().any(|part| part == expected)
}

fn event_position(lines: &Capture, event: &str, id: SessionId) -> usize {
    let lines = lines.lock().unwrap();
    let positions: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains(event) && has_session_field(line, "session_id", id))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "one {event} record must name session {id}: {lines:?}"
    );
    positions[0]
}

fn assert_handover_order(lines: &Capture, old: SessionId, new: SessionId) {
    let release = event_position(lines, "test transport released", old);
    let closed = event_position(lines, "linked session closed", old);
    let ready = event_position(lines, "linked session ready", new);
    assert!(
        release < closed && closed < ready,
        "release and closure must precede replacement readiness"
    );
    assert!(
        has_session_field(&lines.lock().unwrap()[ready], "retired_session_id", old),
        "readiness must identify the retired session"
    );
}

/// Observe actual old-task completion at the instant the production ready record appears.
#[derive(Default)]
struct ReadyObservation {
    target: Mutex<Option<(SessionId, SessionRequest, Arc<CloseIoState>)>>,
    seen: AtomicBool,
    complete: AtomicBool,
}

fn capture_readiness(
    observation: &Arc<ReadyObservation>,
) -> (Capture, tracing::subscriber::DefaultGuard) {
    let lines = Capture::default();
    let observation = Arc::clone(observation);
    let observer: EventObserver = Arc::new(move |line| {
        if !line.contains("linked session ready") {
            return;
        }
        let target = observation.target.lock().unwrap();
        if let Some((id, old, state)) = target.as_ref()
            && has_session_field(line, "session_id", *id)
        {
            observation.seen.store(true, Ordering::SeqCst);
            observation.complete.store(
                old.task_is_finished() && state.dropped.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
        }
    });
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        capture: lines.clone(),
        observer: Some(observer),
    });
    (lines, guard)
}

async fn completion_before_ready(fault: CloseFault) {
    let observation = Arc::new(ReadyObservation::default());
    let (lines, _guard) = capture_readiness(&observation);
    let h = HandoverFixture::new();
    let mut old = h.admit(h.incoming().await).await;
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    tokio::time::timeout(Duration::from_secs(2), old.state.read_pending.notified())
        .await
        .unwrap();
    let raw_sender = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    let hold = old.request.hold_completion_for_test().unwrap();
    old.state.set(fault);
    if fault != CloseFault::None {
        if fault == CloseFault::KeyUpdateFlushPending {
            tokio::time::advance(lptr_secure::TIME_TRIGGER + Duration::from_secs(1)).await;
        } else {
            let (reply, _rx) = tokio::sync::oneshot::channel();
            old.request
                .try_send(SessionCmd::PingProbe { reply })
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), old.state.pending.notified())
            .await
            .unwrap();
    }
    let candidate = h.incoming().await;
    let new_id = candidate.session.id();
    let new_state = Arc::clone(&candidate.state);
    *observation.target.lock().unwrap() =
        Some((new_id, old.request.clone(), Arc::clone(&old.state)));
    let mut new_peer = candidate.peer;
    let mut new_mux = Session::new(
        h.daemon.identity().device_id().clone(),
        SessionMode::Linked,
        true,
    );
    let daemon = Arc::clone(&h.daemon);
    let admission = tokio::spawn(async move {
        daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(old.state.dropped.load(Ordering::SeqCst));
    assert!(
        !old.request.task_is_finished(),
        "the hold must delay actual task completion, not transport release"
    );
    assert!(
        !admission.is_finished(),
        "replacement admission must wait for actual old-task completion"
    );
    assert!(
        h.daemon.session_channels().lock().unwrap().is_empty(),
        "no replacement channel before old task completion"
    );
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(
        h.daemon
            .session_request(&h.peer.device_id())
            .unwrap()
            .is_none()
    );
    let (reply, _rx) = tokio::sync::oneshot::channel();
    assert!(
        old.request
            .try_send(SessionCmd::PingProbe { reply })
            .is_err(),
        "retirement must stop new old-session requests"
    );
    let ping = new_mux.mux_mut().build_ping(PEER_PING_TOKEN).unwrap();
    write_frame(&mut new_peer, &ping).await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::ZERO,
            lptr_secure::session::read_frame(&mut new_peer)
        )
        .await
        .is_err(),
        "replacement application processing must wait for old task completion"
    );
    assert!(!observation.seen.load(Ordering::SeqCst));
    hold.release();
    let request = tokio::time::timeout(Duration::from_secs(2), admission)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(old.request.task_is_finished());
    assert!(
        raw_sender.is_closed(),
        "retained raw senders must not retain the old task"
    );
    assert!(observation.seen.load(Ordering::SeqCst));
    assert!(
        observation.complete.load(Ordering::SeqCst),
        "the ready event must observe actual old-task completion and stream release"
    );
    let answer = tokio::time::timeout(
        Duration::from_secs(2),
        lptr_secure::session::read_frame(&mut new_peer),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(new_mux.mux_mut().process_frame(&answer).unwrap(), Some(lptr_secure::mux::MuxEvent::Pong(ref result)) if result.token == PEER_PING_TOKEN)
    );
    assert_handover_order(&lines, old.request.id(), request.id());
    close_round_trip(&mut new_peer, &mut new_mux).await;
    h.daemon.invalidate_session(&request).unwrap();
    wait_task(&request).await;
    assert!(new_state.dropped.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn handover_waits_for_old_session_completion() {
    for fault in [
        CloseFault::None,
        CloseFault::WritePending,
        CloseFault::FlushPending,
        CloseFault::KeyUpdateFlushPending,
    ] {
        completion_before_ready(fault).await;
    }
}

/// Replacement keeps its typed close reason when it starts before the old task runs.
#[tokio::test]
async fn handover_reports_an_immediate_replacement() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let old_candidate = h.incoming().await;
    let replacement_candidate = h.incoming().await;
    let old = h.admit(old_candidate).await;
    let old_established = old.state.established.lock().unwrap().unwrap();
    let mut replacement = h.admit(replacement_candidate).await;
    let replacement_established = replacement.state.established.lock().unwrap().unwrap();

    assert!(old.request.task_is_finished());
    assert!(old.state.dropped.load(Ordering::SeqCst));
    assert_handover_order(&lines, old.request.id(), replacement.request.id());
    {
        let lines = lines.lock().unwrap();
        let close = lines
            .iter()
            .find(|line| {
                line.contains("linked session closed")
                    && has_session_field(line, "session_id", old.request.id())
            })
            .expect("the old session must have one close record");
        assert!(
            close.contains("reason=\"session_replaced\""),
            "immediate replacement must keep its typed reason: {close}"
        );
    }

    close_round_trip(&mut replacement.peer, &mut replacement.peer_mux).await;
    stop_live(&h.daemon, &replacement).await;
    assert_close_record(
        &lines,
        old_established,
        &h.peer.device_id(),
        Some(old.request.id()),
        "session_replaced",
    );
    assert_close_record(
        &lines,
        replacement_established,
        &h.peer.device_id(),
        Some(replacement.request.id()),
        "session_removed",
    );
}

#[tokio::test]
async fn handover_preserves_a_winner_after_authentication_failure() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let mut old = h.admit(h.incoming().await).await;
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    let unknown = Party::new();
    let (local, remote, failed) = h
        .incoming_attempt(&unknown, lptr_secure::DialKind::Linked)
        .await;
    assert!(
        local.is_err(),
        "an unknown key must fail actual local authentication"
    );
    assert!(failed.dropped.load(Ordering::SeqCst));
    drop(remote);
    // An incomplete handshake holds its peer transport instead of forcing EOF.
    let (_held, io) = duplex(DUPLEX_SIZE);
    let incomplete = Arc::new(CloseIoState::default());
    let configs = h.configs();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1),
            lptr_secure::accept(
                CloseIo {
                    inner: Some(io),
                    state: Arc::clone(&incomplete)
                },
                &configs
            )
        )
        .await
        .is_err()
    );
    assert!(incomplete.dropped.load(Ordering::SeqCst));
    let (io, peer_io) = duplex(DUPLEX_SIZE);
    let wrong_target = lptr_secure::client_config(
        h.daemon.identity().signer(),
        lptr_secure::ClientPolicy::Target(unknown.device_id()),
    )
    .unwrap();
    let (dialed, _) = tokio::join!(
        lptr_secure::connect(io, wrong_target, lptr_secure::DialKind::Linked),
        accept_as(
            peer_io,
            &h.peer,
            vec![h.daemon.identity().public_key().clone()],
            false
        ),
    );
    assert!(
        matches!(dialed, Err(lptr_secure::SecureError::PeerBindingMismatch)),
        "target binding must fail before admission"
    );
    assert_eq!(
        h.daemon
            .sessions()
            .lock()
            .unwrap()
            .get(&h.peer.device_id())
            .unwrap()
            .id(),
        old.request.id()
    );
    assert!(!old.request.is_closed());
    assert!(!old.state.dropped.load(Ordering::SeqCst));
    assert_eq!(count_lines(&lines, "linked session ready"), 1);
    assert_eq!(count_lines(&lines, "linked session closed"), 0);
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    stop_live(&h.daemon, &old).await;
}

async fn losing_candidate<S, P, T, Q>(
    h: &HandoverFixture,
    winner: HandoverCandidate<S, P>,
    loser: HandoverCandidate<T, Q>,
    lines: &Capture,
) where
    S: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + Unpin
        + lptr_secure::TrafficKeys
        + Send
        + 'static,
    T: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + Unpin
        + lptr_secure::TrafficKeys
        + Send
        + 'static,
    P: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut old = h.admit(winner).await;
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    let state = Arc::clone(&loser.state);
    let id = loser.session.id();
    let result = h
        .daemon
        .admit_session(loser.stream, loser.outcome, loser.session)
        .await
        .unwrap();
    assert_eq!(
        result.id(),
        old.request.id(),
        "a losing authenticated candidate must keep the winner"
    );
    assert_ne!(id, result.id());
    assert!(state.dropped.load(Ordering::SeqCst));
    assert!(!old.state.dropped.load(Ordering::SeqCst));
    assert!(!old.request.is_closed());
    assert_eq!(
        h.daemon
            .sessions()
            .lock()
            .unwrap()
            .get(&h.peer.device_id())
            .unwrap()
            .id(),
        old.request.id()
    );
    assert_eq!(count_lines(lines, "linked session ready"), 1);
    assert_eq!(count_lines(lines, "linked session closed"), 0);
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    stop_live(&h.daemon, &old).await;
}

#[tokio::test]
async fn handover_preserves_a_winner_after_losing_tiebreak() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    if lptr_secure::session::tiebreak_keep_initiator(
        h.daemon.identity().device_id(),
        &h.peer.device_id(),
    ) {
        losing_candidate(&h, h.outgoing().await, h.incoming().await, &lines).await;
    } else {
        losing_candidate(&h, h.incoming().await, h.outgoing().await, &lines).await;
    }
}

#[tokio::test]
async fn handover_preserves_a_linked_session_during_a_link() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let mut old = h.admit(h.incoming().await).await;
    let candidate = h.incoming_from(&h.peer, lptr_secure::DialKind::Link).await;
    assert_eq!(candidate.outcome.mode(), SessionMode::LinkOnly);
    let state = Arc::clone(&candidate.state);
    let result = h
        .daemon
        .admit_session(candidate.stream, candidate.outcome, candidate.session)
        .await;
    assert!(matches!(result, Err(AdmissionError::WrongMode)));
    assert!(state.dropped.load(Ordering::SeqCst));
    assert_eq!(
        h.daemon
            .sessions()
            .lock()
            .unwrap()
            .get(&h.peer.device_id())
            .unwrap()
            .id(),
        old.request.id()
    );
    assert!(!old.state.dropped.load(Ordering::SeqCst));
    assert_eq!(count_lines(&lines, "linked session ready"), 1);
    assert_eq!(count_lines(&lines, "linked session closed"), 0);
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    stop_live(&h.daemon, &old).await;
}

async fn stale_callbacks(equal_timestamps: bool) {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let mut old = h.admit(h.incoming().await).await;
    close_round_trip(&mut old.peer, &mut old.peer_mux).await;
    let old_at = *old.state.established.lock().unwrap();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.peer.device_id().short(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&h.daemon);
    let failed_probes = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PING, &params).await
    });
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        lptr_secure::session::read_frame(&mut old.peer),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        old.peer_mux.mux_mut().process_frame(&frame).unwrap(),
        Some(lptr_secure::mux::MuxEvent::Ping { .. })
    ));
    let mut candidate = h.incoming().await;
    if equal_timestamps {
        candidate
            .session
            .set_established_at_for_test(old_at.unwrap());
        *candidate.state.established.lock().unwrap() = old_at;
        assert_eq!(Some(candidate.session.established_at()), old_at);
    }
    assert_ne!(
        candidate.session.id(),
        old.request.id(),
        "equal timestamps must not alias session identifiers"
    );
    candidate
        .session
        .set_connected_via("test-profile".into(), "127.0.0.1".into(), 12345);
    let mut new = h.admit(candidate).await;
    assert!(old.request.task_is_finished());
    assert!(old.state.dropped.load(Ordering::SeqCst));
    let raw = h
        .daemon
        .session_channels()
        .lock()
        .unwrap()
        .get(&h.peer.device_id())
        .unwrap()
        .clone();
    let (reply, mut pending) = tokio::sync::oneshot::channel();
    new.request
        .try_send(SessionCmd::PingProbe { reply })
        .unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        lptr_secure::session::read_frame(&mut new.peer),
    )
    .await
    .unwrap()
    .unwrap();
    let token = match new.peer_mux.mux_mut().process_frame(&frame).unwrap() {
        Some(lptr_secure::mux::MuxEvent::Ping { token }) => token,
        other => panic!("the replacement must send its pending probe: {other:?}"),
    };
    let response = tokio::time::timeout(Duration::from_secs(5), failed_probes)
        .await
        .unwrap()
        .unwrap();
    match response {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            let result: lptr_ipc::PingResultReply = lptr_ipc::decode_body(&body).unwrap();
            assert_eq!(result.summary.received, 0);
        }
        other => panic!("the old probe failure must keep its original result: {other:?}"),
    }
    assert!(
        !h.daemon.invalidate_session(&old.request).unwrap(),
        "a stale callback must not invalidate the replacement"
    );
    {
        let table = h.daemon.sessions().lock().unwrap();
        let session = table
            .get(&h.peer.device_id())
            .expect("stale cleanup must preserve the replacement");
        assert_eq!(session.id(), new.request.id());
        assert_eq!(session.connected_profile(), Some("test-profile"));
        assert_eq!(session.connected_addr(), Some(("127.0.0.1", 12345)));
        assert!(session.invalidation_receiver().borrow().is_none());
    }
    assert!(
        h.daemon
            .session_channels()
            .lock()
            .unwrap()
            .get(&h.peer.device_id())
            .unwrap()
            .same_channel(&raw)
    );
    assert!(!new.request.is_closed());
    assert!(!new.state.dropped.load(Ordering::SeqCst));
    assert!(
        matches!(
            pending.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "old failures must not fail a replacement's pending request"
    );
    let pong = new.peer_mux.mux_mut().build_pong(token).unwrap();
    write_frame(&mut new.peer, &pong).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap()
            .is_ok()
    );
    close_round_trip(&mut new.peer, &mut new.peer_mux).await;
    assert_handover_order(&lines, old.request.id(), new.request.id());
    stop_live(&h.daemon, &new).await;
}

#[tokio::test(start_paused = true)]
async fn handover_ignores_late_cleanup_and_probe_failure() {
    stale_callbacks(false).await;
}

#[tokio::test(start_paused = true)]
async fn handover_distinguishes_sessions_with_equal_timestamps() {
    stale_callbacks(true).await;
}

#[tokio::test]
async fn handover_cancels_candidate_after_peer_removal() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let old = h.admit(h.incoming().await).await;
    let hold = old.request.hold_completion_for_test().unwrap();
    let candidate = h.incoming().await;
    let candidate_id = candidate.session.id();
    let candidate_state = Arc::clone(&candidate.state);
    let daemon = Arc::clone(&h.daemon);
    let admission = tokio::spawn(async move {
        daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: h.peer.device_id().short(),
        network: None,
    })
    .unwrap();
    let removal_daemon = Arc::clone(&h.daemon);
    let removal = tokio::spawn(async move {
        lptr_daemon::router::route(&removal_daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let removed = h
                .daemon
                .trust_store()
                .lock()
                .unwrap()
                .get(&h.peer.device_id())
                .is_none();
            if removed {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("trust removal must precede the busy owner wait");
    // The removal cancels the candidate. The candidate ends while the old
    // task still waits at its completion hold.
    let result = tokio::time::timeout(Duration::from_secs(2), admission)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(AdmissionError::TrustChanged)));
    assert!(
        !old.request.task_is_finished(),
        "the removal must end the candidate before the old task ends"
    );
    // A link with the same key again must not authorize the cancelled candidate.
    seed_trust(h.daemon.trust_store(), h.peer.record("linked again"));
    hold.release();
    let response = tokio::time::timeout(Duration::from_secs(2), removal)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    wait_task(&old.request).await;
    assert!(old.request.task_is_finished());
    assert!(old.state.dropped.load(Ordering::SeqCst));
    assert!(candidate_state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert!(
        !lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("linked session ready")
                && has_session_field(line, "session_id", candidate_id))
    );
    let mut fresh = h.admit(h.incoming().await).await;
    close_round_trip(&mut fresh.peer, &mut fresh.peer_mux).await;
    stop_live(&h.daemon, &fresh).await;
}

#[tokio::test]
async fn handover_for_one_peer_does_not_block_another_peer() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let old = h.admit(h.incoming().await).await;
    let hold = old.request.hold_completion_for_test().unwrap();
    let candidate = h.incoming().await;
    let alpha_id = candidate.session.id();
    let alpha_state = Arc::clone(&candidate.state);
    let mut alpha_peer = candidate.peer;
    let daemon = Arc::clone(&h.daemon);
    let alpha = tokio::spawn(async move {
        daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    let beta = Party::new();
    seed_trust(h.daemon.trust_store(), beta.record("other peer"));
    let candidate = h.incoming_from(&beta, lptr_secure::DialKind::Linked).await;
    let mut other = tokio::time::timeout(Duration::from_secs(2), h.admit(candidate))
        .await
        .expect("one peer's completion hold must not block another peer's admission");
    close_round_trip(&mut other.peer, &mut other.peer_mux).await;
    assert!(!old.request.task_is_finished());
    assert!(!alpha.is_finished());
    assert!(
        !h.daemon
            .session_channels()
            .lock()
            .unwrap()
            .contains_key(&h.peer.device_id())
    );
    assert!(
        !lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("linked session ready")
                && has_session_field(line, "session_id", alpha_id))
    );
    hold.release();
    let request = tokio::time::timeout(Duration::from_secs(2), alpha)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(old.request.task_is_finished());
    let mut mux = Session::new(
        h.daemon.identity().device_id().clone(),
        SessionMode::Linked,
        true,
    );
    close_round_trip(&mut alpha_peer, &mut mux).await;
    assert_handover_order(&lines, old.request.id(), request.id());
    h.daemon.invalidate_session(&request).unwrap();
    wait_task(&request).await;
    assert!(alpha_state.dropped.load(Ordering::SeqCst));
    stop_live(&h.daemon, &other).await;
}

/// Dropping an admission future must not drop the old task's completion owner.
#[tokio::test]
async fn handover_keeps_completion_after_candidate_cancellation() {
    let (lines, _guard) = capture();
    let h = HandoverFixture::new();
    let old = h.admit(h.incoming().await).await;
    let hold = old.request.hold_completion_for_test().unwrap();
    let candidate = h.incoming().await;
    let abandoned_id = candidate.session.id();
    let abandoned_state = Arc::clone(&candidate.state);
    let daemon = Arc::clone(&h.daemon);
    let cancelled = tokio::spawn(async move {
        daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert!(abandoned_state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    let candidate = h.incoming().await;
    let mut peer = candidate.peer;
    let state = Arc::clone(&candidate.state);
    let daemon = Arc::clone(&h.daemon);
    let next = tokio::spawn(async move {
        daemon
            .admit_session(candidate.stream, candidate.outcome, candidate.session)
            .await
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        !next.is_finished(),
        "a later candidate must still wait for the retained old completion handle"
    );
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    hold.release();
    let request = tokio::time::timeout(Duration::from_secs(2), next)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(old.request.task_is_finished());
    assert!(
        !lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("linked session ready")
                && has_session_field(line, "session_id", abandoned_id))
    );
    let mut mux = Session::new(
        h.daemon.identity().device_id().clone(),
        SessionMode::Linked,
        true,
    );
    close_round_trip(&mut peer, &mut mux).await;
    assert_handover_order(&lines, old.request.id(), request.id());
    h.daemon.invalidate_session(&request).unwrap();
    wait_task(&request).await;
    assert!(state.dropped.load(Ordering::SeqCst));
}

/// Later lifecycle access reclaims completed owners for distinct removed peers.
#[tokio::test]
async fn completed_removed_admission_slots_are_reclaimed_on_lifecycle_access() {
    let h = HandoverFixture::new();
    let first_peer = h.peer.device_id();
    let first = h.admit(h.incoming().await).await;
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: first_peer.short(),
        network: None,
    })
    .unwrap();
    let response = lptr_daemon::router::route(&h.daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await;
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    wait_task(&first.request).await;
    assert!(first.state.dropped.load(Ordering::SeqCst));
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);

    let second_peer = Party::new();
    let second_id = second_peer.device_id();
    seed_trust(h.daemon.trust_store(), second_peer.record("second peer"));
    let second_candidate = h
        .incoming_from(&second_peer, lptr_secure::DialKind::Linked)
        .await;
    let second = h.admit(second_candidate).await;
    assert_eq!(
        h.daemon.admission_slot_count_for_test().unwrap(),
        1,
        "a later admission must reclaim the completed first owner"
    );

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: second_id.short(),
        network: None,
    })
    .unwrap();
    let response = lptr_daemon::router::route(&h.daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await;
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    wait_task(&second.request).await;
    assert!(second.state.dropped.load(Ordering::SeqCst));
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);

    let absent_peer = Party::new().device_id();
    assert!(h.daemon.session_request(&absent_peer).unwrap().is_none());
    assert_eq!(
        h.daemon.admission_slot_count_for_test().unwrap(),
        0,
        "request lookup must reclaim every completed historical owner"
    );
    let (reply, _reply_rx) = tokio::sync::oneshot::channel();
    assert!(matches!(
        first.request.try_send(SessionCmd::PingProbe { reply }),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
    ));
}

/// Reclamation drops its map owner without dropping a retained terminal reply.
#[tokio::test]
async fn reclamation_preserves_a_retained_terminal_reply() {
    let h = HandoverFixture::new();
    let mut live = h.admit(h.outgoing().await).await;
    let retained = live.request.clone();
    live.peer.shutdown().await.unwrap();
    wait_task(&retained).await;
    assert!(live.state.dropped.load(Ordering::SeqCst));
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);

    let absent_peer = Party::new().device_id();
    assert!(h.daemon.session_request(&absent_peer).unwrap().is_none());
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 0);

    let (reply, reply_rx) = tokio::sync::oneshot::channel();
    retained.try_send(SessionCmd::PingProbe { reply }).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), reply_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        result,
        Err(lptr_daemon::ProbeFailure::DialFailed { .. })
    ));
}

/// Reclamation preserves a queued same-key relink after another admission is cancelled.
///
/// The Service holds one candidate of a Point in admission. The second
/// candidate of the case therefore finds no place while the first one
/// waits. The cancel of the first candidate frees that place, and the
/// next candidate takes it.
#[tokio::test]
async fn reclamation_preserves_queued_same_key_relink_after_admission_cancellation() {
    let h = HandoverFixture::new();
    let peer = h.peer.device_id();
    let old = h.admit(h.incoming().await).await;
    let hold = old.request.hold_completion_for_test().unwrap();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.short(),
        network: None,
    })
    .unwrap();
    let response = lptr_daemon::router::route(&h.daemon, lptr_ipc::CMD_POINT_REMOVE, &params).await;
    assert!(matches!(
        response,
        lptr_ipc::ServerMsg::Final { ok: true, .. }
    ));
    tokio::time::timeout(Duration::from_secs(2), hold.reached())
        .await
        .unwrap();
    assert!(old.state.dropped.load(Ordering::SeqCst));
    assert!(!old.request.task_is_finished());
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);

    seed_trust(h.daemon.trust_store(), h.peer.record("linked again"));
    let first_candidate = h.incoming().await;
    let first_id = first_candidate.session.id();
    let first_state = Arc::clone(&first_candidate.state);
    let first_daemon = Arc::clone(&h.daemon);
    let first = tokio::spawn(async move {
        first_daemon
            .admit_session(
                first_candidate.stream,
                first_candidate.outcome,
                first_candidate.session,
            )
            .await
    });
    wait_for_admission_references(&h.daemon, &peer, 2).await;
    assert!(!first.is_finished());

    // The waiting candidate holds the one admission place of the
    // Point. A candidate beside it finds no place and ends at once.
    let crowd = h.incoming().await;
    let refused = h
        .daemon
        .admit_session(crowd.stream, crowd.outcome, crowd.session)
        .await;
    assert!(
        matches!(refused, Err(AdmissionError::NoAdmissionPlace)),
        "a second candidate of the Point must find no place: {refused:?}"
    );

    let absent_peer = Party::new().device_id();
    assert!(h.daemon.session_request(&absent_peer).unwrap().is_none());
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(first_state.dropped.load(Ordering::SeqCst));

    // The cancel of the first candidate frees the place of the Point.
    let second_candidate = h.incoming().await;
    let second_id = second_candidate.session.id();
    let second_state = Arc::clone(&second_candidate.state);
    let mut second_peer = second_candidate.peer;
    let mut second_mux = Session::new(
        h.daemon.identity().device_id().clone(),
        SessionMode::Linked,
        true,
    );
    let second_daemon = Arc::clone(&h.daemon);
    let second = tokio::spawn(async move {
        second_daemon
            .admit_session(
                second_candidate.stream,
                second_candidate.outcome,
                second_candidate.session,
            )
            .await
    });
    wait_for_admission_references(&h.daemon, &peer, 2).await;
    assert!(!second.is_finished());
    assert!(!old.request.task_is_finished());
    assert!(h.daemon.sessions().lock().unwrap().is_empty());
    assert!(h.daemon.session_channels().lock().unwrap().is_empty());
    assert!(h.daemon.session_request(&absent_peer).unwrap().is_none());

    hold.release();
    let request = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(old.request.task_is_finished());
    assert_eq!(request.id(), second_id);
    assert_ne!(request.id(), first_id);
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 1);
    let current = h.daemon.session_request(&peer).unwrap().unwrap();
    assert_eq!(current.id(), request.id());

    close_round_trip(&mut second_peer, &mut second_mux).await;
    h.daemon.invalidate_session(&request).unwrap();
    wait_task(&request).await;
    assert!(second_state.dropped.load(Ordering::SeqCst));
    assert!(h.daemon.session_request(&absent_peer).unwrap().is_none());
    assert_eq!(h.daemon.admission_slot_count_for_test().unwrap(), 0);
}

// ---------------------------------------------------------------------------
// The drain of a simultaneous dial: two Services that control each other
// ---------------------------------------------------------------------------

/// The bound of one step of a drain case.
const DRAIN_STEP: Duration = Duration::from_secs(10);

/// The number of echo rounds on each stream.
const ECHO_ROUNDS: usize = 10;

/// Two Services that control each other.
///
/// Each Service holds a record of the other with a grant and a control
/// link. Each serves a terminal stream with an echo, so a case reads
/// the bytes of a stream back.
struct DrainServices {
    /// The Service whose dial wins the tie-break: the smaller Device ID.
    winner: Arc<Daemon>,
    /// The other Service.
    loser: Arc<Daemon>,
    /// The data directories of the two Services.
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    /// The data directory of the winner.
    winner_dir: std::path::PathBuf,
}

/// The two ends of one linked connection after admission.
struct DrainLink {
    /// The request of the dialer end.
    dialer: SessionRequest,
    /// The Session ID of the dialer end.
    dialer_id: SessionId,
    /// The request of the listener end.
    listener: SessionRequest,
    /// The Session ID of the listener end.
    listener_id: SessionId,
}

/// One handshake that waits for its admission.
struct DrainCandidate<S> {
    stream: S,
    outcome: lptr_secure::HandshakeOutcome,
    session: Session,
}

impl DrainServices {
    /// Start two Services that control each other.
    fn start() -> Self {
        let dir_one = tempfile::TempDir::new().unwrap();
        let dir_two = tempfile::TempDir::new().unwrap();
        let one = Arc::new(Daemon::start(dir_one.path().to_path_buf()).unwrap());
        let two = Arc::new(Daemon::start(dir_two.path().to_path_buf()).unwrap());
        for (owner, other, name) in [(&one, &two, "two"), (&two, &one, "one")] {
            seed_trust(
                owner.trust_store(),
                PeerRecord {
                    device_id: other.identity().device_id().clone(),
                    public_key_spki: other.identity().public_key().clone(),
                    display_name: name.to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: Some(ControlGrant {
                        controller_id: other.identity().device_id().clone(),
                        granted_at: 1000,
                        capabilities: Vec::new(),
                    }),
                    control_link: Some(ControlLink { since: 1000 }),
                },
            );
            owner.echo_streams_for_test();
        }
        let one_id = one.identity().device_id().clone();
        let two_id = two.identity().device_id().clone();
        let (winner, loser, winner_dir) =
            if lptr_secure::session::tiebreak_keep_initiator(&one_id, &two_id) {
                (one, two, dir_one.path().to_path_buf())
            } else {
                (two, one, dir_two.path().to_path_buf())
            };
        Self {
            winner,
            loser,
            _dirs: (dir_one, dir_two),
            winner_dir,
        }
    }

    /// Run one linked handshake from `dialer` to `listener`.
    async fn handshake(
        dialer: &Arc<Daemon>,
        listener: &Arc<Daemon>,
    ) -> (
        DrainCandidate<client::TlsStream<tokio::io::DuplexStream>>,
        DrainCandidate<server::TlsStream<tokio::io::DuplexStream>>,
    ) {
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        Self::handshake_over(dialer, listener, client_io, server_io).await
    }

    /// Run one linked handshake from `dialer` to `listener` over two given ends.
    async fn handshake_over(
        dialer: &Arc<Daemon>,
        listener: &Arc<Daemon>,
        client_io: tokio::io::DuplexStream,
        server_io: tokio::io::DuplexStream,
    ) -> (
        DrainCandidate<client::TlsStream<tokio::io::DuplexStream>>,
        DrainCandidate<server::TlsStream<tokio::io::DuplexStream>>,
    ) {
        let configs = lptr_secure::ServerConfigs::new(
            listener.identity().signer(),
            Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                listener.trust_store(),
            ))),
            Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                listener.link_manager(),
            ))),
        )
        .unwrap();
        let config = lptr_secure::client_config(
            dialer.identity().signer(),
            lptr_secure::ClientPolicy::Target(listener.identity().device_id().clone()),
        )
        .unwrap();
        let (accepted, dialed) = tokio::join!(
            lptr_secure::accept(server_io, &configs),
            lptr_secure::connect(client_io, config, lptr_secure::DialKind::Linked),
        );
        let (listen_stream, listen_outcome) = accepted.expect("the listener must admit");
        let (dial_stream, dial_outcome) = dialed.expect("the dial must complete");
        let dial_session = Session::new(
            dial_outcome.peer_device_id().clone(),
            SessionMode::Linked,
            true,
        );
        let listen_session = Session::new(
            listen_outcome.peer_device_id().clone(),
            SessionMode::Linked,
            false,
        );
        (
            DrainCandidate {
                stream: dial_stream,
                outcome: dial_outcome,
                session: dial_session,
            },
            DrainCandidate {
                stream: listen_stream,
                outcome: listen_outcome,
                session: listen_session,
            },
        )
    }

    /// Dial from `dialer` to `listener` and admit both ends at once.
    async fn link(dialer: &Arc<Daemon>, listener: &Arc<Daemon>) -> DrainLink {
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        Self::link_over(dialer, listener, client_io, server_io).await
    }

    /// Dial from `dialer` to `listener` through a relay, and admit both ends.
    ///
    /// The relay carries the bytes of each direction. When the returned
    /// flag is set, the relay drops every later byte of the dialer to the
    /// listener. The listener end then reads no frame of the dialer: no
    /// PONG and no other frame. The other direction stays.
    async fn link_with_mute(
        dialer: &Arc<Daemon>,
        listener: &Arc<Daemon>,
    ) -> (DrainLink, Arc<AtomicBool>) {
        let (client_io, relay_client) = duplex(DUPLEX_SIZE);
        let (relay_server, server_io) = duplex(DUPLEX_SIZE);
        let (client_read, client_write) = tokio::io::split(relay_client);
        let (server_read, server_write) = tokio::io::split(relay_server);
        let mute = Arc::new(AtomicBool::new(false));
        tokio::spawn(relay_bytes(
            client_read,
            server_write,
            Some(Arc::clone(&mute)),
        ));
        tokio::spawn(relay_bytes(server_read, client_write, None));
        let link = Self::link_over(dialer, listener, client_io, server_io).await;
        (link, mute)
    }

    /// Dial from `dialer` to `listener` over two given ends, and admit both ends.
    async fn link_over(
        dialer: &Arc<Daemon>,
        listener: &Arc<Daemon>,
        client_io: tokio::io::DuplexStream,
        server_io: tokio::io::DuplexStream,
    ) -> DrainLink {
        let (dial, listen) = Self::handshake_over(dialer, listener, client_io, server_io).await;
        let dialer_id = dial.session.id();
        let listener_id = listen.session.id();
        let (dialed, listened) = tokio::join!(
            dialer.admit_session(dial.stream, dial.outcome, dial.session),
            listener.admit_session(listen.stream, listen.outcome, listen.session),
        );
        DrainLink {
            dialer: dialed.expect("the dialer must admit"),
            dialer_id,
            listener: listened.expect("the listener must admit"),
            listener_id,
        }
    }
}

/// Carry the bytes of one direction of a relay until the source ends.
///
/// While `mute` is set, the relay reads each byte and drops it. The end
/// of the source closes the write side.
async fn relay_bytes(
    mut from: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut to: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    mute: Option<Arc<AtomicBool>>,
) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = match tokio::io::AsyncReadExt::read(&mut from, &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if mute
            .as_ref()
            .is_some_and(|mute| mute.load(Ordering::SeqCst))
        {
            continue;
        }
        if to.write_all(&buffer[..read]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// Open one terminal stream through a request and read its admission.
async fn open_echo(request: &SessionRequest) -> lptr_daemon::StreamHandle {
    let (reply, answer) = tokio::sync::oneshot::channel();
    request
        .try_send(SessionCmd::OpenStream {
            purpose: "terminal".to_string(),
            reply,
        })
        .expect("the Session must take the open");
    let mut handle = tokio::time::timeout(DRAIN_STEP, answer)
        .await
        .expect("the open must answer in time")
        .expect("the Session must answer")
        .expect("the stream must open");
    read_admission(&mut handle).await;
    handle
}

/// Read the gate answer of an opened stream and expect the admission.
async fn read_admission(handle: &mut lptr_daemon::StreamHandle) {
    match tokio::time::timeout(DRAIN_STEP, handle.recv()).await {
        Ok(Some(lptr_daemon::StreamEvent::Data(body))) => assert_eq!(
            lptr_daemon::decode_stream_msg(&body).expect("the answer must decode"),
            lptr_daemon::StreamMsg::admit(),
            "the gate of the peer must admit the stream"
        ),
        other => panic!("the stream must carry the gate answer: {other:?}"),
    }
}

/// Send one body and read it back from the echo of the peer.
async fn echo_round(handle: &mut lptr_daemon::StreamHandle, round: usize) -> bool {
    let body = format!("round {round}").into_bytes();
    if handle.send(body.clone()).await.is_err() {
        return false;
    }
    loop {
        match tokio::time::timeout(DRAIN_STEP, handle.recv()).await {
            Ok(Some(lptr_daemon::StreamEvent::Data(back))) => {
                let len = u32::try_from(back.len()).unwrap_or(u32::MAX);
                let _ = handle.grant_credit(len).await;
                return back == body;
            }
            Ok(Some(lptr_daemon::StreamEvent::Credit(_))) => continue,
            _ => return false,
        }
    }
}

/// The active and the draining Session ID of one peer in one table.
fn slots(daemon: &Daemon, peer: &DeviceId) -> (Option<SessionId>, Option<SessionId>) {
    let table = daemon.sessions().lock().unwrap();
    (
        table.get(peer).map(Session::id),
        table.draining(peer).map(Session::id),
    )
}

/// The open data streams of one Session of one table.
fn stream_count(daemon: &Daemon, peer: &DeviceId, id: SessionId) -> Option<usize> {
    let table = daemon.sessions().lock().unwrap();
    table
        .get_by_id(peer, id)
        .map(|session| session.mux().data_stream_count())
}

/// Close every data stream of the draining Session of a peer on its mux.
///
/// The task of the Session reads nothing of it until its next turn. A
/// case thus holds a draining Session with no stream in the table.
fn empty_the_draining_session(daemon: &Daemon, peer: &DeviceId) {
    let mut table = daemon.sessions().lock().unwrap();
    let id = table.draining(peer).expect("the loser drains").id();
    let session = table.get_by_id_mut(peer, id).unwrap();
    for stream in session.mux().data_stream_ids() {
        session.mux_mut().close_stream(stream);
    }
    assert_eq!(session.mux().data_stream_count(), 0);
}

/// Wait until the draining slot of one peer is empty.
async fn drain_ends_within(daemon: &Daemon, peer: &DeviceId, bound: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    while tokio::time::Instant::now() < deadline {
        if slots(daemon, peer).1.is_none() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Run the `paths` command of one Service for one peer.
///
/// The Local row needs a discovery entry of the peer. The call seeds one
/// with the loopback address first. The peer has a Session, so the
/// command dials nothing.
async fn paths_of(daemon: &Arc<Daemon>, peer: &DeviceId) -> Vec<lptr_ipc::PathInfo> {
    daemon
        .discovery_cache()
        .lock()
        .unwrap()
        .insert(lptr_transport::DiscoveredPoint {
            device_id: peer.clone(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port: 9,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    let dir = tempfile::TempDir::new().unwrap();
    let socket = dir.path().join("paths.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    // SAFETY: `getuid` reads the real user of this process. It takes no
    // argument and touches no memory.
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(daemon), uid);
    let mut client = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    server.handle_connection(accepted).await;
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .unwrap();
    lptr_ipc::write_msg(
        &mut client,
        &lptr_ipc::ClientMsg::Request {
            v: lptr_ipc::PROTOCOL_VERSION,
            cmd: lptr_ipc::CMD_PATHS.to_string(),
            params,
        },
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(DRAIN_STEP, lptr_ipc::read_msg(&mut client))
        .await
        .expect("the paths command must answer in time")
        .expect("the answer must decode");
    match reply {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            lptr_ipc::decode_body::<lptr_ipc::PathsResult>(&body)
                .expect("the paths must decode")
                .paths
        }
        other => panic!("the paths command must succeed: {other:?}"),
    }
}

/// The `active` and `draining` flags of every path row.
fn path_flags(paths: &[lptr_ipc::PathInfo]) -> Vec<(bool, bool)> {
    paths.iter().map(|row| (row.active, row.draining)).collect()
}

/// The drain of a simultaneous dial with streams on both Sessions.
struct DrainRace {
    services: DrainServices,
    /// The connection that the loser dialed: it drains.
    lost: DrainLink,
    /// The connection that the winner dialed: it is active.
    won: DrainLink,
    /// The streams of the loser on the Session that it dialed.
    loser_streams: Vec<lptr_daemon::StreamHandle>,
    /// The stream of the winner on the Session that it dialed.
    winner_stream: Option<lptr_daemon::StreamHandle>,
    /// The stream of the winner on the Session that the loser dialed.
    winner_on_lost: Option<lptr_daemon::StreamHandle>,
}

impl DrainRace {
    /// Run the race: each end opens streams on its own Session first.
    ///
    /// The loser dials first and opens `loser_streams` streams. The
    /// winner then dials. A hold keeps the admission of the loser end.
    /// The winner admits its Session and opens one stream when
    /// `winner_stream` is set. The hold then releases.
    async fn run(loser_streams: usize, winner_stream: bool) -> Self {
        Self::run_with(loser_streams, false, winner_stream).await
    }

    /// Run the race with streams of both directions on the loser Session.
    ///
    /// The winner also opens a stream on the Session that the loser
    /// dialed when `winner_on_lost` is set. It opens that stream before
    /// its own dial.
    async fn run_with(loser_streams: usize, winner_on_lost: bool, winner_stream: bool) -> Self {
        let services = DrainServices::start();
        let lost = DrainServices::link(&services.loser, &services.winner).await;
        Self::run_on(services, lost, loser_streams, winner_on_lost, winner_stream).await
    }

    /// Run the race over a loser connection that the caller made.
    async fn run_on(
        services: DrainServices,
        lost: DrainLink,
        loser_streams: usize,
        winner_on_lost: bool,
        winner_stream: bool,
    ) -> Self {
        let winner_id = services.winner.identity().device_id().clone();
        let mut opened = Vec::new();
        for _ in 0..loser_streams {
            opened.push(open_echo(&lost.dialer).await);
        }
        let on_lost = if winner_on_lost {
            Some(open_echo(&lost.listener).await)
        } else {
            None
        };
        let (dial, listen) = DrainServices::handshake(&services.winner, &services.loser).await;
        let dialer_id = dial.session.id();
        let listener_id = listen.session.id();
        let hold = services
            .loser
            .hold_admission_for_test(winner_id.clone())
            .await
            .unwrap();
        let loser = Arc::clone(&services.loser);
        let held = tokio::spawn(async move {
            loser
                .admit_session(listen.stream, listen.outcome, listen.session)
                .await
        });
        let dialer = services
            .winner
            .admit_session(dial.stream, dial.outcome, dial.session)
            .await
            .expect("the winner must admit its Session");
        assert_eq!(dialer.id(), dialer_id, "the winner Session is active");
        // The open reaches the loser before its admission ends.
        let mut stream = None;
        if winner_stream {
            let (reply, answer) = tokio::sync::oneshot::channel();
            dialer
                .try_send(SessionCmd::OpenStream {
                    purpose: "terminal".to_string(),
                    reply,
                })
                .unwrap();
            stream = Some(answer.await.unwrap().expect("the stream must open"));
        }
        drop(hold);
        let listener = tokio::time::timeout(DRAIN_STEP, held)
            .await
            .expect("the held admission must end")
            .unwrap()
            .expect("the loser end must admit the winner Session");
        assert_eq!(listener.id(), listener_id, "the winner Session is active");
        if let Some(stream) = stream.as_mut() {
            read_admission(stream).await;
        }
        Self {
            services,
            lost,
            won: DrainLink {
                dialer,
                dialer_id,
                listener,
                listener_id,
            },
            loser_streams: opened,
            winner_stream: stream,
            winner_on_lost: on_lost,
        }
    }

    fn winner_id(&self) -> DeviceId {
        self.services.winner.identity().device_id().clone()
    }

    fn loser_id(&self) -> DeviceId {
        self.services.loser.identity().device_id().clone()
    }
}

/// A simultaneous dial keeps the streams of both Sessions.
///
/// Each Service opens a terminal stream on the Session that it dialed
/// before the second admission ends. Both streams then echo for ten
/// rounds. Neither Session closes, and each table holds one active and
/// one draining Session: the loser drains on both ends.
///
/// Falsification: in `admit_tracked`, retire the old Session as before
/// when it carries streams (skip `start_drain`). The stream of the loser
/// then ends, and its echo goes RED.
#[tokio::test]
async fn a_simultaneous_dial_keeps_both_streams() {
    let mut race = DrainRace::run(1, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    for round in 0..ECHO_ROUNDS {
        assert!(
            echo_round(&mut race.loser_streams[0], round).await,
            "the stream of the loser must echo round {round}"
        );
        let stream = race.winner_stream.as_mut().unwrap();
        assert!(
            echo_round(stream, round).await,
            "the stream of the winner must echo round {round}"
        );
    }
    // Neither Session closed while its stream lives.
    assert!(
        !race.lost.dialer.is_closed(),
        "the loser Session stays open"
    );
    assert!(!race.lost.listener.is_closed());
    assert!(
        !race.won.dialer.is_closed(),
        "the winner Session stays open"
    );
    assert!(!race.won.listener.is_closed());
    // Each table holds one active and one draining Session.
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "the winner end: the winner active, the loser draining"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), Some(race.lost.dialer_id)),
        "the loser end: the winner active, the loser draining"
    );
    assert_eq!(race.services.winner.sessions().lock().unwrap().len(), 1);
    assert_eq!(race.services.loser.sessions().lock().unwrap().len(), 1);
}

/// Both ends name the same winner, and new streams go to it.
///
/// After the race each Service opens one new stream toward the peer.
/// The local open takes the active Session. Both new streams run on the
/// Session that the smaller Device ID dialed. No new stream runs on the
/// draining loser.
///
/// Falsification: leave the channel of the loser in place in
/// `admit_tracked` and skip the channel insert of the winner. The new
/// streams then go to the loser, and the counts go RED.
#[tokio::test]
async fn both_ends_name_the_same_winner() {
    let mut race = DrainRace::run(1, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    assert!(
        winner.as_bytes() < loser.as_bytes(),
        "the smaller ID dialed the winner"
    );
    // A local open of each end takes the active Session of the peer.
    let mut fresh = Vec::new();
    for (daemon, peer) in [
        (&race.services.winner, &loser),
        (&race.services.loser, &winner),
    ] {
        let sender = daemon
            .session_channels()
            .lock()
            .unwrap()
            .get(peer)
            .cloned()
            .expect("the active Session must take new streams");
        let (reply, answer) = tokio::sync::oneshot::channel();
        sender
            .try_send(SessionCmd::OpenStream {
                purpose: "terminal".to_string(),
                reply,
            })
            .unwrap();
        let mut handle = answer.await.unwrap().expect("the new stream must open");
        read_admission(&mut handle).await;
        assert!(echo_round(&mut handle, 0).await, "the new stream must echo");
        fresh.push(handle);
    }
    // The winner is active on both ends, and it is the Session that the
    // smaller ID dialed.
    {
        let table = race.services.winner.sessions().lock().unwrap();
        let active = table.get(&loser).unwrap();
        assert_eq!(active.id(), race.won.dialer_id);
        assert!(active.is_initiator(), "the smaller ID dialed it");
    }
    {
        let table = race.services.loser.sessions().lock().unwrap();
        let active = table.get(&winner).unwrap();
        assert_eq!(active.id(), race.won.listener_id);
        assert!(!active.is_initiator());
    }
    // The winner carries its first stream and the two new ones.
    assert_eq!(
        stream_count(&race.services.winner, &loser, race.won.dialer_id),
        Some(3)
    );
    assert_eq!(
        stream_count(&race.services.loser, &winner, race.won.listener_id),
        Some(3)
    );
    // No new stream runs on the loser.
    assert_eq!(
        stream_count(&race.services.winner, &loser, race.lost.listener_id),
        Some(1)
    );
    assert_eq!(
        stream_count(&race.services.loser, &winner, race.lost.dialer_id),
        Some(1)
    );
    assert!(echo_round(&mut race.loser_streams[0], 1).await);
    // The path list of each end: the winner row is active, and the
    // loser row drains.
    for (daemon, peer) in [
        (&race.services.winner, &loser),
        (&race.services.loser, &winner),
    ] {
        let paths = paths_of(daemon, peer).await;
        assert_eq!(
            path_flags(&paths),
            vec![(true, false), (false, true)],
            "one active row and one draining row: {paths:?}"
        );
    }
}

/// A loser with streams closes after its last stream, on both ends.
///
/// The loser carries two streams. The first ends, and the loser stays
/// open on both ends. The second ends, and the loser closes on both ends
/// inside the liveness interval. The close reason is `drained`.
///
/// Falsification: remove the drained check at the top of the session
/// loop. The loser then stays open, and the wait goes RED.
#[tokio::test]
async fn a_streamed_loser_closes_after_its_last_stream() {
    let capture = capture_across_threads();
    let mut race = DrainRace::run(2, false).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    let second = race.loser_streams.pop().unwrap();
    let first = race.loser_streams.pop().unwrap();
    first.close().await;
    drop(first);
    // One stream still lives: the loser stays on both ends.
    assert!(
        !drain_ends_within(&race.services.winner, &loser, Duration::from_millis(300)).await,
        "the loser stays open while one stream lives"
    );
    assert_eq!(
        slots(&race.services.loser, &winner).1,
        Some(race.lost.dialer_id)
    );
    assert!(!race.lost.dialer.is_closed());
    second.close().await;
    drop(second);
    // The liveness interval of a Session is 15 seconds.
    let bound = Duration::from_secs(15);
    assert!(
        drain_ends_within(&race.services.loser, &winner, bound).await,
        "the loser closes on the end that ended the stream"
    );
    assert!(
        drain_ends_within(&race.services.winner, &loser, bound).await,
        "the loser closes on the other end"
    );
    wait_task(&race.lost.dialer).await;
    wait_task(&race.lost.listener).await;
    for id in [race.lost.dialer_id, race.lost.listener_id] {
        let closed = capture
            .lock()
            .unwrap()
            .iter()
            .filter(|line| {
                line.contains("linked session closed") && has_session_field(line, "session_id", id)
            })
            .cloned()
            .collect::<Vec<_>>();
        assert!(
            closed
                .iter()
                .any(|line| line.contains("reason=\"drained\"")),
            "the close reason of Session {id} is drained: {closed:?}"
        );
    }
    // The winner stays active on both ends.
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), None)
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), None)
    );
}

/// A loser with no stream closes at once, as before.
///
/// No stream opens before the second admission. The loser closes with
/// the released reason, and one Session remains on each Service. No
/// Session drains.
///
/// Falsification: in `admit_tracked`, move every old Session to the
/// draining slot, with or without streams. The loser then drains, and
/// the slot assertion goes RED.
#[tokio::test]
async fn a_loser_with_no_stream_closes_at_once() {
    let capture = capture_across_threads();
    let race = DrainRace::run(0, false).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), None)
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), None)
    );
    // The admission waited for the end of the old task.
    assert!(
        race.lost.dialer.task_is_finished(),
        "the loser closed at once"
    );
    assert!(race.lost.listener.task_is_finished());
    assert_eq!(race.services.winner.sessions().lock().unwrap().len(), 1);
    assert_eq!(race.services.loser.sessions().lock().unwrap().len(), 1);
    // One end retires the loser with the released reason. The other end
    // retires it too, or reads the close of its peer first.
    let mut replaced = 0;
    for id in [race.lost.dialer_id, race.lost.listener_id] {
        let closed = capture
            .lock()
            .unwrap()
            .iter()
            .filter(|line| {
                line.contains("linked session closed") && has_session_field(line, "session_id", id)
            })
            .cloned()
            .collect::<Vec<_>>();
        assert!(
            closed.iter().any(|line| {
                line.contains("reason=\"session_replaced\"") || line.contains("reason=\"read_eof\"")
            }),
            "a released reason of Session {id}: {closed:?}"
        );
        if closed
            .iter()
            .any(|line| line.contains("reason=\"session_replaced\""))
        {
            replaced += 1;
        }
    }
    assert!(
        replaced >= 1,
        "the tie-break retires the loser on one end at least"
    );
}

/// A stale reverse-grant open does not end a draining Session.
///
/// A grant request takes the request of a Session and sends its open
/// later. The Session can start to drain in that gap. The open then
/// meets the drain. The Session must stay, and its stream must echo.
///
/// Falsification: in the session loop, end the task on every error of
/// the grant open (the wildcard arm only). The task then closes as a
/// protocol violation, and the echo goes RED.
#[tokio::test]
async fn a_stale_grant_open_does_not_end_a_draining_session() {
    let capture = capture_across_threads();
    let mut race = DrainRace::run(1, true).await;
    let winner = race.winner_id();
    let (reply, answer) = tokio::sync::oneshot::channel();
    race.lost
        .dialer
        .try_send(SessionCmd::OpenGrantStream { reply })
        .expect("the draining Session task takes the command");
    let answered = tokio::time::timeout(DRAIN_STEP, answer)
        .await
        .expect("the open must answer in time")
        .expect("the Session must answer");
    assert!(
        matches!(answered, lptr_daemon::GrantStreamAnswer::SessionEnded),
        "the caller reads that the Session takes no stream: {answered:?}"
    );
    let mut alive = true;
    for round in 0..3 {
        alive &= echo_round(&mut race.loser_streams[0], round).await;
    }
    let closed = capture
        .lock()
        .unwrap()
        .iter()
        .filter(|line| {
            line.contains("linked session closed")
                && has_session_field(line, "session_id", race.lost.dialer_id)
        })
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        alive,
        "the stream of the draining Session must echo; close lines: {closed:?}"
    );
    assert!(closed.is_empty(), "the draining Session stays: {closed:?}");
    assert!(
        !race.lost.dialer.is_closed(),
        "the draining Session stays open"
    );
    assert_eq!(
        slots(&race.services.loser, &winner).1,
        Some(race.lost.dialer_id),
        "the Session still drains"
    );
}

/// A same-direction reconnect replaces the old Session at once.
///
/// One Service dials, opens a stream, and dials again. Both Sessions
/// have the same dialer, so no tie-break runs. The old Session closes
/// at once with the released reason on both ends, and its stream ends.
/// No Session drains. The case runs for each Service as the dialer.
///
/// Falsification: in `admit_tracked`, drain a streamed old Session for
/// any dialer. The old Session then drains, and the slot assertion goes
/// RED.
#[tokio::test]
async fn a_same_direction_reconnect_replaces_at_once() {
    for winner_dials in [true, false] {
        let capture = capture_across_threads();
        let services = DrainServices::start();
        let (dialer, listener) = if winner_dials {
            (&services.winner, &services.loser)
        } else {
            (&services.loser, &services.winner)
        };
        let (dialer_peer, listener_peer) = (
            listener.identity().device_id().clone(),
            dialer.identity().device_id().clone(),
        );
        let old = DrainServices::link(dialer, listener).await;
        let mut stream = open_echo(&old.dialer).await;
        assert!(echo_round(&mut stream, 0).await, "the old stream echoes");
        let fresh = DrainServices::link(dialer, listener).await;
        assert_eq!(
            slots(dialer, &dialer_peer),
            (Some(fresh.dialer_id), None),
            "the dialer end: the new Session active, no drain"
        );
        assert_eq!(
            slots(listener, &listener_peer),
            (Some(fresh.listener_id), None),
            "the listener end: the new Session active, no drain"
        );
        wait_task(&old.dialer).await;
        wait_task(&old.listener).await;
        assert!(
            !echo_round(&mut stream, 1).await,
            "the stream of the old Session ends with it"
        );
        for id in [old.dialer_id, old.listener_id] {
            let closed = capture
                .lock()
                .unwrap()
                .iter()
                .filter(|line| {
                    line.contains("linked session closed")
                        && has_session_field(line, "session_id", id)
                })
                .cloned()
                .collect::<Vec<_>>();
            assert!(
                closed.iter().any(|line| {
                    line.contains("reason=\"session_replaced\"")
                        || line.contains("reason=\"read_eof\"")
                }),
                "a released reason of Session {id}: {closed:?}"
            );
            assert!(
                !closed
                    .iter()
                    .any(|line| line.contains("reason=\"drained\"")),
                "the old Session never drains: {closed:?}"
            );
        }
        assert!(echo_round(&mut open_echo(&fresh.dialer).await, 2).await);
    }
}

// ---------------------------------------------------------------------------
// The retry of a stream open that meets the drain. Two Services run
// over loopback. Each has a listener, a session holder, and an IPC socket.
// ---------------------------------------------------------------------------

/// One Service of a command race.
struct ExecService {
    /// The daemon state of the Service.
    daemon: Arc<Daemon>,
    /// The IPC socket of the Service.
    socket: std::path::PathBuf,
    /// The inbound gate. A write hold of the case keeps each inbound
    /// connection before its admission.
    inbound: Arc<tokio::sync::RwLock<()>>,
    /// The accept gate. A write hold of the case keeps each inbound
    /// connection before its handshake.
    pre_accept: Arc<tokio::sync::RwLock<()>>,
    /// The number of inbound connections that reached the accept gate.
    arrivals: Arc<AtomicUsize>,
    /// The tasks of the listener and of the IPC socket.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The stop of the session holder.
    _holder: tokio::sync::oneshot::Sender<()>,
    /// The data directory.
    _dir: tempfile::TempDir,
}

impl Drop for ExecService {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Two Services that control each other and run real commands.
struct ExecPoints {
    /// The Service with the smaller Device ID: its dial wins.
    winner: ExecService,
    /// The other Service.
    loser: ExecService,
}

impl ExecPoints {
    /// Start both Services, their listeners, holders, and sockets.
    async fn start() -> Self {
        let mut one = Self::service().await;
        let mut two = Self::service().await;
        let (port_one, port_two) = (Self::listen(&mut one).await, Self::listen(&mut two).await);
        for (owner, other, port, name) in
            [(&one, &two, port_two, "two"), (&two, &one, port_one, "one")]
        {
            seed_trust(
                owner.daemon.trust_store(),
                PeerRecord {
                    device_id: other.daemon.identity().device_id().clone(),
                    public_key_spki: other.daemon.identity().public_key().clone(),
                    display_name: name.to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: Some(ControlGrant {
                        controller_id: other.daemon.identity().device_id().clone(),
                        granted_at: 1000,
                        capabilities: Vec::new(),
                    }),
                    control_link: Some(ControlLink { since: 1000 }),
                },
            );
            owner.daemon.discovery_cache().lock().unwrap().insert(
                lptr_transport::DiscoveredPoint {
                    device_id: other.daemon.identity().device_id().clone(),
                    addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                    port,
                    target_capable: true,
                    seen_at: std::time::Instant::now(),
                },
            );
        }
        let one_id = one.daemon.identity().device_id().clone();
        let two_id = two.daemon.identity().device_id().clone();
        if lptr_secure::session::tiebreak_keep_initiator(&one_id, &two_id) {
            Self {
                winner: one,
                loser: two,
            }
        } else {
            Self {
                winner: two,
                loser: one,
            }
        }
    }

    /// Start one Service with its holder and its IPC socket.
    async fn service() -> ExecService {
        let dir = tempfile::TempDir::new().unwrap();
        lptr_daemon::ipc_server::ensure_dir_permissions(dir.path()).unwrap();
        let daemon = Arc::new(Daemon::start(dir.path().to_path_buf()).unwrap());
        let holder = common::exec::start_holder(dir.path()).await;
        let socket = dir.path().join("race.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let ipc = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                server.handle_connection(stream).await;
            }
        });
        ExecService {
            daemon,
            socket,
            inbound: Arc::new(tokio::sync::RwLock::new(())),
            pre_accept: Arc::new(tokio::sync::RwLock::new(())),
            arrivals: Arc::new(AtomicUsize::new(0)),
            tasks: vec![ipc],
            _holder: holder,
            _dir: dir,
        }
    }

    /// Start the loopback listener of one Service and return its port.
    ///
    /// The listener admits each linked dial as the listener of the
    /// Service does. Each connection waits at the inbound gate first.
    async fn listen(service: &mut ExecService) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let daemon = Arc::clone(&service.daemon);
        let inbound = Arc::clone(&service.inbound);
        let pre_accept = Arc::clone(&service.pre_accept);
        let arrivals = Arc::clone(&service.arrivals);
        let configs = Arc::new(
            lptr_secure::ServerConfigs::new(
                daemon.identity().signer(),
                Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                    daemon.trust_store(),
                ))),
                Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                    daemon.link_manager(),
                ))),
            )
            .unwrap(),
        );
        service.tasks.push(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let daemon = Arc::clone(&daemon);
                let configs = Arc::clone(&configs);
                let inbound = Arc::clone(&inbound);
                let pre_accept = Arc::clone(&pre_accept);
                let arrivals = Arc::clone(&arrivals);
                tokio::spawn(async move {
                    arrivals.fetch_add(1, Ordering::SeqCst);
                    drop(pre_accept.read().await);
                    let Ok((stream, outcome)) = lptr_secure::accept(stream, configs.as_ref()).await
                    else {
                        return;
                    };
                    let _open = inbound.read().await;
                    let session =
                        Session::new(outcome.peer_device_id().clone(), SessionMode::Linked, false);
                    let _ = daemon.admit_session(stream, outcome, session).await;
                });
            }
        }));
        port
    }
}

impl ExecService {
    /// The Device ID of this Service.
    fn id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// Run `terminal exec` toward a peer and read the final answer.
    ///
    /// The answer is the exit code and the standard output, or the
    /// error of the Service.
    async fn exec(&self, peer: &DeviceId, words: &[&str]) -> Result<(i32, String), String> {
        let mut client = tokio::net::UnixStream::connect(&self.socket).await.unwrap();
        let params = lptr_ipc::encode_body(&lptr_ipc::TerminalExecParams {
            point: peer.full(),
            words: words.iter().map(|word| word.to_string()).collect(),
            cwd: None,
            session: None,
            run_async: false,
            network: None,
        })
        .unwrap();
        lptr_ipc::write_msg(
            &mut client,
            &lptr_ipc::ClientMsg::Request {
                v: lptr_ipc::PROTOCOL_VERSION,
                cmd: lptr_ipc::CMD_TERMINAL_EXEC.to_string(),
                params,
            },
        )
        .await
        .unwrap();
        let mut stdout = Vec::new();
        loop {
            let message =
                tokio::time::timeout(Duration::from_secs(60), lptr_ipc::read_msg(&mut client))
                    .await
                    .expect("the command must answer in time")
                    .expect("the answer must decode");
            match message {
                lptr_ipc::ServerMsg::Update { body } => {
                    if let Ok(lptr_ipc::TerminalExecUpdate::Output { fd: 1, data }) =
                        lptr_ipc::decode_body(&body)
                    {
                        stdout.extend_from_slice(&data);
                    }
                }
                lptr_ipc::ServerMsg::Final {
                    ok: true, result, ..
                } => {
                    let result: lptr_ipc::TerminalExecResult = result
                        .map(|body| lptr_ipc::decode_body(&body).unwrap())
                        .unwrap();
                    return Ok((
                        result.code.unwrap_or(-1),
                        String::from_utf8_lossy(&stdout).into_owned(),
                    ));
                }
                lptr_ipc::ServerMsg::Final { error, .. } => {
                    return Err(error.map(|error| error.code).unwrap_or_default());
                }
            }
        }
    }

    /// The active and the draining Session ID of a peer.
    fn slots(&self, peer: &DeviceId) -> (Option<SessionId>, Option<SessionId>) {
        slots(&self.daemon, peer)
    }

    /// The open data streams of the active Session of a peer.
    fn active_streams(&self, peer: &DeviceId) -> usize {
        let table = self.daemon.sessions().lock().unwrap();
        table
            .get(peer)
            .map_or(0, |session| session.mux().data_stream_count())
    }
}

/// Wait until a condition holds, within one drain step.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + DRAIN_STEP;
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The retry lines of one Session in the log.
fn retry_lines(capture: &Capture, id: SessionId) -> Vec<String> {
    capture
        .lock()
        .unwrap()
        .iter()
        .filter(|line| {
            line.contains("retries once on the active session")
                && has_session_field(line, "session_id", id)
        })
        .cloned()
        .collect()
}

/// Return whether every retry line of one Session names one trigger.
fn retries_name(capture: &Capture, id: SessionId, trigger: &str) -> bool {
    let lines = retry_lines(capture, id);
    let field = format!("trigger=\"{trigger}\"");
    !lines.is_empty() && lines.iter().all(|line| line.contains(&field))
}

/// Simultaneous commands from fresh Sessions both pass.
///
/// Each Service runs one command toward the other at the same moment.
/// Neither has a Session first, so each dials its own. The tie-break
/// then closes the Session that the loser dialed on the winner end at
/// once. The command of the loser retries on the winner and passes.
/// The case runs five times, each time with fresh Services.
///
/// Falsification: in `open_gated_stream`, never retry (the retry
/// closure gives nothing). The command of the loser then fails with a
/// dial or Session error, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_commands_from_fresh_sessions_both_pass() {
    let capture = capture_across_threads();
    for trial in 0..5 {
        let points = ExecPoints::start().await;
        let (winner, loser) = (points.winner.id(), points.loser.id());
        let (from_loser, from_winner) = tokio::join!(
            points.loser.exec(&winner, &["echo", "from-loser"]),
            points.winner.exec(&loser, &["echo", "from-winner"]),
        );
        let lines: Vec<String> = capture
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains("session") || line.contains("stream"))
            .cloned()
            .collect();
        assert_eq!(
            from_loser,
            Ok((0, "from-loser\n".to_string())),
            "trial {trial}: the command of the loser passes; log: {lines:#?}"
        );
        assert_eq!(
            from_winner,
            Ok((0, "from-winner\n".to_string())),
            "trial {trial}: the command of the winner passes; log: {lines:#?}"
        );
    }
}

/// The lines of the log that report a drained close of a Session.
fn drained_close_lines(capture: &Capture, from: usize) -> Vec<String> {
    capture
        .lock()
        .unwrap()
        .iter()
        .skip(from)
        .filter(|line| {
            line.contains("linked session closed") && line.contains("reason=\"drained\"")
        })
        .cloned()
        .collect()
}

/// A drained Session keeps the last frames of its stream readable.
///
/// The listener of the loser holds the dial of the winner before its
/// handshake. The command of the loser starts after that dial reached
/// the hold, so the winner dials for certain. The command of the loser
/// runs on the winner over the Session that the loser dialed. The hold
/// then ends, and the tie-break
/// makes that Session the loser at both ends. It carries the stream of
/// the command, so both ends drain. The dialer of that Session holds its
/// credit write. The Target end therefore ends the stream and its drain
/// before that write. The command of the loser still reads its exit, and
/// both ends log the drained close.
///
/// Falsification: drop the socket of a drained Session at once. Skip the
/// shutdown and the read of the frames of the peer. The reset of the
/// Target end then fails the credit write of the Controller end. The
/// exit of the command stays unread. The command of the loser goes RED
/// with `session_lost`, and the log holds one drained close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drained_session_keeps_the_last_frames_of_its_stream() {
    let capture = capture_across_threads();
    let from = capture.lock().unwrap().len();
    let points = ExecPoints::start().await;
    let (winner, loser) = (points.winner.id(), points.loser.id());
    points
        .loser
        .daemon
        .set_dialer_credit_hold_for_test(Duration::from_millis(500));
    let hold = points.loser.pre_accept.write().await;
    let loser_command = async {
        wait_until("the dial of the winner reaches the hold", || {
            points.loser.arrivals.load(Ordering::SeqCst) == 1
        })
        .await;
        points
            .loser
            .exec(&winner, &["sh", "-c", "sleep 0.3; echo from-loser"])
            .await
    };
    let release = async {
        wait_until(
            "the winner admits the stream of the command of the loser",
            || {
                points.loser.active_streams(&winner) == 1
                    && points.winner.active_streams(&loser) == 1
            },
        )
        .await;
        drop(hold);
    };
    let (from_winner, from_loser, ()) = tokio::join!(
        points.winner.exec(&loser, &["echo", "from-winner"]),
        loser_command,
        release,
    );
    let lines: Vec<String> = capture
        .lock()
        .unwrap()
        .iter()
        .skip(from)
        .filter(|line| line.contains("session") || line.contains("stream"))
        .cloned()
        .collect();
    assert_eq!(
        from_loser,
        Ok((0, "from-loser\n".to_string())),
        "the command of the loser reads its exit over the drained Session; log: {lines:#?}"
    );
    assert_eq!(
        from_winner,
        Ok((0, "from-winner\n".to_string())),
        "the command of the winner passes; log: {lines:#?}"
    );
    let deadline = tokio::time::Instant::now() + DRAIN_STEP;
    while drained_close_lines(&capture, from).len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let closes: Vec<String> = capture
        .lock()
        .unwrap()
        .iter()
        .skip(from)
        .filter(|line| line.contains("linked session closed"))
        .cloned()
        .collect();
    assert_eq!(
        drained_close_lines(&capture, from).len(),
        2,
        "both ends log the drained close; closes: {closes:#?}; log: {lines:#?}"
    );
}

/// A dial of each end reaches the tie-break, even in one admission.
///
/// The winner holds its admission slot. A dial of the loser waits in
/// it. A dial of the winner then arrives at the same Service. Each
/// dialer has its own admission place, so the second candidate waits
/// too, and the tie-break names the winner Session.
///
/// Falsification: in `reserve_admission_place`, key the place by the
/// Point only. The dial of the winner then finds no place and ends,
/// and the admission assertion goes RED.
#[tokio::test]
async fn a_dial_of_each_end_reaches_the_tie_break() {
    let services = DrainServices::start();
    let loser_id = services.loser.identity().device_id().clone();
    let hold = services
        .winner
        .hold_admission_for_test(loser_id.clone())
        .await
        .unwrap();
    // The dial of the loser waits in the admission of the winner.
    let (lost_dial, lost_listen) =
        DrainServices::handshake(&services.loser, &services.winner).await;
    let winner = Arc::clone(&services.winner);
    let inbound = tokio::spawn(async move {
        winner
            .admit_session(lost_listen.stream, lost_listen.outcome, lost_listen.session)
            .await
    });
    wait_for_admission_references(&services.winner, &loser_id, 3).await;
    // The dial of the winner arrives at the same moment.
    let (won_dial, won_listen) = DrainServices::handshake(&services.winner, &services.loser).await;
    let won_id = won_dial.session.id();
    let winner = Arc::clone(&services.winner);
    let outbound = tokio::spawn(async move {
        winner
            .admit_session(won_dial.stream, won_dial.outcome, won_dial.session)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !outbound.is_finished(),
        "the dial of the winner waits for the slot and is not refused"
    );
    drop(hold);
    let inbound = tokio::time::timeout(DRAIN_STEP, inbound)
        .await
        .unwrap()
        .unwrap();
    let outbound = tokio::time::timeout(DRAIN_STEP, outbound)
        .await
        .unwrap()
        .unwrap();
    assert!(inbound.is_ok(), "the dial of the loser is admitted first");
    assert_eq!(
        outbound.map(|request| request.id()).ok(),
        Some(won_id),
        "the dial of the winner is admitted and wins the tie-break"
    );
    assert_eq!(slots(&services.winner, &loser_id), (Some(won_id), None));
    drop((lost_dial, won_listen));
}

impl ExecService {
    /// The number of streams that the gate of this Service gave to a provider.
    fn admitted_streams(&self) -> u64 {
        self.daemon.providers().lock().unwrap().admitted_streams()
    }
}

impl ExecService {
    /// Run `grant add` toward a peer and read the final answer.
    ///
    /// The answer is the state of the result, or the error code of the
    /// Service.
    async fn grant_add(&self, peer: &DeviceId) -> Result<String, String> {
        let mut client = tokio::net::UnixStream::connect(&self.socket).await.unwrap();
        let params = lptr_ipc::encode_body(&lptr_ipc::GrantAddParams {
            point: peer.full(),
            network: None,
            peer: None,
        })
        .unwrap();
        lptr_ipc::write_msg(
            &mut client,
            &lptr_ipc::ClientMsg::Request {
                v: lptr_ipc::PROTOCOL_VERSION,
                cmd: lptr_ipc::CMD_GRANT_ADD.to_string(),
                params,
            },
        )
        .await
        .unwrap();
        loop {
            let message =
                tokio::time::timeout(Duration::from_secs(60), lptr_ipc::read_msg(&mut client))
                    .await
                    .expect("the command must answer in time")
                    .expect("the answer must decode");
            match message {
                lptr_ipc::ServerMsg::Update { .. } => {}
                lptr_ipc::ServerMsg::Final {
                    ok: true, result, ..
                } => {
                    let result: lptr_ipc::GrantAddResult = result
                        .map(|body| lptr_ipc::decode_body(&body).unwrap())
                        .unwrap();
                    return Ok(result.state);
                }
                lptr_ipc::ServerMsg::Final { error, .. } => {
                    return Err(error.map(|error| error.code).unwrap_or_default());
                }
            }
        }
    }
}

/// A dial that the peer refuses reports the refusal at once from both ends.
///
/// The peer forgets the caller, so its listener refuses the dial after
/// the handshake. The command reads `peer_rejected` within one second
/// from each end. The end with the larger Device ID waits for no winner
/// of a tie-break. Its Session recorded the refusal of the peer.
///
/// Falsification: in `lost_to_the_other_dialer`, skip the read of the
/// recorded refusal. The larger end then waits three seconds, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_dial_reports_at_once_from_both_ends() {
    for from_loser in [true, false] {
        let points = ExecPoints::start().await;
        let (winner, loser) = (points.winner.id(), points.loser.id());
        let (caller, target, callee, forgotten) = if from_loser {
            (&points.loser, &points.winner, winner.clone(), loser.clone())
        } else {
            (&points.winner, &points.loser, loser.clone(), winner.clone())
        };
        // The target forgets the caller, so its listener refuses the dial.
        let _ = target
            .daemon
            .trust_store()
            .lock()
            .unwrap()
            .remove(&forgotten);
        let started = std::time::Instant::now();
        let answer = caller.exec(&callee, &["echo", "never"]).await;
        let elapsed = started.elapsed();
        assert_eq!(
            answer,
            Err(lptr_ipc::ERR_PEER_REJECTED.to_string()),
            "from the loser {from_loser}: the command reads the refusal"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "from the loser {from_loser}: the refusal comes at once, not after {elapsed:?}"
        );
    }
}

/// `grant add` over a Session that the peer drains retries once.
///
/// The reverse grant stream meets the drain like a terminal open. The
/// peer refuses it with `session_draining`. The opener retries once on
/// the active Session, and the grant is written. A second refusal reads
/// as a lost Session, never as an internal error.
///
/// Falsification: in `open_grant_stream`, never retry on the drain
/// refusal. The first command then fails, and the case goes RED. Map
/// `session_draining` to the internal error in `refusal_to_ipc_error`.
/// The second command then reads `internal_error`, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_add_on_a_draining_session_retries_on_the_winner() {
    let capture = capture_across_threads();
    for second_refusal in [false, true] {
        // The second drain outlives the wait of the retry.
        let drain = OneSidedDrain::start(if second_refusal { "14" } else { "3" }).await;
        let points = Arc::clone(&drain.points);
        let winner = points.winner.id();
        // The loser gives the grant again: its record keeps the control link.
        assert!(
            points
                .loser
                .daemon
                .trust_store()
                .lock()
                .unwrap()
                .remove_grant(&winner)
                .unwrap()
        );
        let runner = Arc::clone(&points);
        let target = winner.clone();
        let command = tokio::spawn(async move { runner.loser.grant_add(&target).await });
        wait_until("the grant open meets the drain and retries", || {
            !retry_lines(&capture, drain.lost).is_empty()
        })
        .await;
        assert!(
            retries_name(&capture, drain.lost, "session_draining"),
            "the retry line names the drain refusal"
        );
        if !second_refusal {
            drop(drain.inbound);
        }
        let answer = tokio::time::timeout(Duration::from_secs(60), command)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry_lines(&capture, drain.lost).len(), 1, "one retry");
        let granted = points
            .loser
            .daemon
            .trust_store()
            .lock()
            .unwrap()
            .get(&winner)
            .is_some_and(|record| record.control_grant.is_some());
        if second_refusal {
            assert_eq!(
                answer,
                Err(lptr_ipc::ERR_SESSION_LOST.to_string()),
                "the second refusal reads as a lost Session"
            );
            assert!(!granted, "no grant after the second refusal");
        } else {
            assert_eq!(
                answer,
                Ok("granted".to_string()),
                "the retry writes the grant"
            );
            assert!(granted, "the grant stands");
            assert_ne!(
                points.loser.slots(&winner).0,
                Some(drain.lost),
                "the retry ran on the winner Session"
            );
        }
        let first = tokio::time::timeout(Duration::from_secs(60), drain.first)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, Ok((0, String::new())), "the first command ends well");
    }
}

/// A Session that drains on the winner end and stays active on the loser end.
struct OneSidedDrain {
    /// The two Services.
    points: Arc<ExecPoints>,
    /// The Session that the loser dialed.
    lost: SessionId,
    /// The command whose stream keeps that Session streamed.
    first: tokio::task::JoinHandle<Result<(i32, String), String>>,
    /// The hold of the inbound gate of the loser: the winner Session
    /// waits there.
    inbound: tokio::sync::OwnedRwLockWriteGuard<()>,
}

impl OneSidedDrain {
    /// Build the state of the case.
    ///
    /// The loser runs a command of `seconds`, so its Session carries a
    /// stream. The inbound gate of the loser closes. The winner then
    /// dials: its end drains the loser Session, and the loser end keeps
    /// that Session active.
    async fn start(seconds: &str) -> Self {
        let points = Arc::new(ExecPoints::start().await);
        let (winner, loser) = (points.winner.id(), points.loser.id());
        let runner = Arc::clone(&points);
        let target = winner.clone();
        let words = ["sleep".to_string(), seconds.to_string()];
        let first = tokio::spawn(async move {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            runner.loser.exec(&target, &words).await
        });
        wait_until(
            "the command of the loser holds a stream on the winner",
            || points.winner.active_streams(&loser) == 1,
        )
        .await;
        let lost = points
            .loser
            .slots(&winner)
            .0
            .expect("the loser dialed a Session");
        let inbound = Arc::clone(&points.loser.inbound).write_owned().await;
        lptr_daemon::dial_session_by_id(&points.winner.daemon, &loser)
            .await
            .expect("the winner dials");
        // Each end gives the one connection its own Session ID.
        assert!(
            points.winner.slots(&loser).1.is_some(),
            "the winner end drains the loser Session"
        );
        assert_eq!(
            points.loser.slots(&winner),
            (Some(lost), None),
            "the loser end keeps the loser Session active"
        );
        Self {
            points,
            lost,
            first,
            inbound,
        }
    }
}

/// A stream open on a draining Session is refused and retried.
///
/// The loser end still holds its own Session active, and the winner
/// end drains it. A command of the loser opens on that Session. The
/// winner answers `session_draining`, and nothing starts for it. The
/// opener retries once on the active Session: the winner Session, which
/// the loser end admits after the refusal. The command sees no error.
///
/// Falsification: in `open_gated_stream`, report the refusal
/// `session_draining` at once. The command then fails, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_on_a_draining_session_retries_on_the_winner() {
    let capture = capture_across_threads();
    let drain = OneSidedDrain::start("3").await;
    let points = Arc::clone(&drain.points);
    let winner = points.winner.id();
    assert_eq!(
        points.winner.admitted_streams(),
        1,
        "the first command runs"
    );
    let runner = Arc::clone(&points);
    let target = winner.clone();
    let second =
        tokio::spawn(async move { runner.loser.exec(&target, &["echo", "retried"]).await });
    // The refusal of the winner starts the retry on the loser end.
    wait_until("the open meets the drain and retries", || {
        !retry_lines(&capture, drain.lost).is_empty()
    })
    .await;
    assert_eq!(
        points.winner.admitted_streams(),
        1,
        "nothing starts for the refused open"
    );
    drop(drain.inbound);
    let second = tokio::time::timeout(Duration::from_secs(60), second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        second,
        Ok((0, "retried\n".to_string())),
        "the command sees no error"
    );
    assert_eq!(retry_lines(&capture, drain.lost).len(), 1, "one retry");
    assert!(
        retries_name(&capture, drain.lost, "session_draining"),
        "the retry line names the drain refusal: {:?}",
        retry_lines(&capture, drain.lost)
    );
    let active = points.loser.slots(&winner).0;
    assert_ne!(
        active,
        Some(drain.lost),
        "the retry ran on the winner Session"
    );
    assert_eq!(
        points.winner.admitted_streams(),
        2,
        "the retried stream starts its command"
    );
    let first = drain.first.await.unwrap();
    assert_eq!(first, Ok((0, String::new())), "the first command ends well");
}

/// A Session that lost before its `stream_ack` retries on the winner.
///
/// The loser dials and opens a stream. The winner end holds that
/// Session at its inbound gate and dials its own. The tie-break then
/// closes the loser Session on the winner end before any answer.
///
/// 1. The loser end admitted the winner first: the loser Session
///    drained there, and the winner is active at the failure.
/// 2. The loser end admits the winner after the close: the opener waits
///    for the winner Session, which wins the tie-break.
///
/// In both orders the opener retries once on the winner Session, and
/// the command sees no error.
///
/// 3. A second refusal reports a normal stream failure. The loser end
///    keeps a Session active that the winner end drains, past the wait
///    of the retry. The retry meets the drain again, and the command
///    fails with a lost Session.
///
/// Falsification: in `lost_to_the_other_dialer`, read the active
/// Session once and never wait for the winner. The second order then
/// fails, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loser_before_the_ack_retries_on_the_winner() {
    let capture = capture_across_threads();
    for winner_first in [true, false] {
        let points = Arc::new(ExecPoints::start().await);
        let (winner, loser) = (points.winner.id(), points.loser.id());
        let winner_gate = Arc::clone(&points.winner.inbound).write_owned().await;
        let runner = Arc::clone(&points);
        let target = winner.clone();
        let command =
            tokio::spawn(async move { runner.loser.exec(&target, &["echo", "after"]).await });
        wait_until("the loser opens a stream on its own Session", || {
            points.loser.active_streams(&winner) == 1
        })
        .await;
        let lost = points
            .loser
            .slots(&winner)
            .0
            .expect("the loser dialed a Session");
        let loser_gate = if winner_first {
            None
        } else {
            Some(Arc::clone(&points.loser.inbound).write_owned().await)
        };
        lptr_daemon::dial_session_by_id(&points.winner.daemon, &loser)
            .await
            .expect("the winner dials");
        if winner_first {
            wait_until("the loser end drains its Session", || {
                points.loser.slots(&winner).1 == Some(lost)
            })
            .await;
        }
        // The winner end closes the losing candidate before its answer.
        drop(winner_gate);
        if let Some(gate) = loser_gate {
            wait_until("the loser Session ends on the loser end", || {
                points.loser.slots(&winner).0.is_none()
            })
            .await;
            assert!(
                retry_lines(&capture, lost).is_empty(),
                "the opener waits for the winner before its retry"
            );
            drop(gate);
        }
        let command = tokio::time::timeout(Duration::from_secs(60), command)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            command,
            Ok((0, "after\n".to_string())),
            "winner first {winner_first}: the command sees no error"
        );
        assert_eq!(
            retry_lines(&capture, lost).len(),
            1,
            "winner first {winner_first}: one retry"
        );
        assert!(
            retries_name(&capture, lost, "tie_break_lost"),
            "winner first {winner_first}: the retry line names the lost tie-break: {:?}",
            retry_lines(&capture, lost)
        );
        assert_eq!(
            points.winner.admitted_streams(),
            1,
            "winner first {winner_first}: one command started"
        );
    }

    // A second refusal reports a normal stream failure. The first
    // command outlives the wait of the retry, so the drain stands.
    let drain = OneSidedDrain::start("14").await;
    let points = Arc::clone(&drain.points);
    let winner = points.winner.id();
    let failed = points.loser.exec(&winner, &["echo", "never"]).await;
    assert_eq!(
        failed,
        Err(lptr_ipc::ERR_SESSION_LOST.to_string()),
        "the second refusal reads as a lost Session"
    );
    assert_eq!(retry_lines(&capture, drain.lost).len(), 1, "one retry only");
    assert_eq!(points.winner.admitted_streams(), 1, "nothing starts for it");
    drop(drain.inbound);
    let first = drain.first.await.unwrap();
    assert_eq!(first, Ok((0, String::new())));
}

/// A local open of the smaller-ID end on a loser retries on the winner.
///
/// The larger-ID end dials the loser and holds its own admission of it.
/// The smaller-ID end admits the loser and runs a command on it, through
/// the production open path. The open waits for an answer. The
/// smaller-ID end then dials the winner, so the loser drains there.
/// The larger-ID end admits the winner, and then the held loser. The
/// loser loses the tie-break as a candidate and closes before any
/// answer. The opener retries once on the winner, and the command sees
/// no error.
///
/// Falsification: in `lost_to_the_other_dialer`, accept only a loser
/// that this end dialed. The smaller-ID opener then gets no retry, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_smaller_id_open_on_a_loser_retries_on_the_winner() {
    let capture = capture_across_threads();
    let points = Arc::new(ExecPoints::start().await);
    let (winner, loser) = (points.winner.id(), points.loser.id());
    // The larger-ID end dials the loser and keeps it out of admission.
    let port = points
        .loser
        .daemon
        .discovery_cache()
        .lock()
        .unwrap()
        .get(&winner)
        .expect("the larger-ID end knows the address of the peer")
        .port;
    let tcp = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let config = lptr_secure::client_config(
        points.loser.daemon.identity().signer(),
        lptr_secure::ClientPolicy::Target(winner.clone()),
    )
    .unwrap();
    let (held_stream, held_outcome) =
        lptr_secure::connect(tcp, config, lptr_secure::DialKind::Linked)
            .await
            .expect("the larger-ID end dials");
    wait_until("the smaller-ID end admits the loser", || {
        points.winner.slots(&loser).0.is_some()
    })
    .await;
    let lost = points
        .winner
        .slots(&loser)
        .0
        .expect("the loser is active on the smaller-ID end");

    let runner = Arc::clone(&points);
    let target = loser.clone();
    let command =
        tokio::spawn(async move { runner.winner.exec(&target, &["echo", "smaller"]).await });
    wait_until("the smaller-ID end opens a stream on the loser", || {
        points.winner.active_streams(&loser) == 1
    })
    .await;
    assert_eq!(
        points.winner.slots(&loser).0,
        Some(lost),
        "the open runs on the loser"
    );

    // The smaller-ID end dials the winner. Its open stream keeps the
    // loser there as a draining Session.
    let won = lptr_daemon::dial_session_by_id(&points.winner.daemon, &loser)
        .await
        .expect("the smaller-ID end dials the winner")
        .id();
    wait_until("the smaller-ID end drains the loser", || {
        points.winner.slots(&loser) == (Some(won), Some(lost))
    })
    .await;
    wait_until("the larger-ID end admits the winner", || {
        points.loser.slots(&winner).0.is_some()
    })
    .await;
    assert!(
        retry_lines(&capture, lost).is_empty(),
        "no retry before the loser closes"
    );

    // The held loser now meets the winner on the larger-ID end. It loses
    // the tie-break and closes before it reads the open.
    let kept_on_larger = points.loser.slots(&winner).0;
    let kept = points
        .loser
        .daemon
        .admit_session(
            held_stream,
            held_outcome,
            Session::new(winner.clone(), SessionMode::Linked, true),
        )
        .await
        .expect("the admission answers with the kept Session");
    assert_eq!(
        Some(kept.id()),
        kept_on_larger,
        "the larger-ID end keeps the winner and drops the losing candidate"
    );

    let command = tokio::time::timeout(Duration::from_secs(60), command)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        command,
        Ok((0, "smaller\n".to_string())),
        "the command sees no error"
    );
    assert_eq!(retry_lines(&capture, lost).len(), 1, "one retry");
    assert!(
        retries_name(&capture, lost, "tie_break_lost"),
        "the retry line names the lost tie-break: {:?}",
        retry_lines(&capture, lost)
    );
    assert_eq!(
        points.winner.slots(&loser).0,
        Some(won),
        "the winner stays active on the smaller-ID end"
    );
    assert_eq!(
        points.loser.admitted_streams(),
        1,
        "only the retried stream starts its command"
    );
}

/// A third Session during a drain.
///
/// 1. The loser drains with a stream. The winner end dials a third
///    Session. The newer candidate closes, and the older loser keeps
///    draining on both ends with its stream.
/// 2. A new race: the loser drains with no stream. The task of such a
///    Session closes it at its next turn. The case empties the stream
///    table of the loser on both ends first. The third Session thus comes
///    before that turn. The loser closes at once, and the newer
///    candidate is admitted and becomes active.
/// 3. The loser of the first race ends its last stream and closes. A
///    third Session then finds no draining Session: it is admitted.
///
/// Falsification: in `admit_tracked`, skip the early close of a third
/// candidate. The winner end then replaces its active Session, and the
/// slot assertion goes RED. Skip the close of a loser with no stream
/// (`empty_loser` false). The candidate of part 2 then closes, and the
/// case goes RED.
#[tokio::test]
async fn a_third_session_during_a_drain() {
    let mut race = DrainRace::run(1, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    let (dial, listen) =
        DrainServices::handshake(&race.services.winner, &race.services.loser).await;
    let third_dialer = dial.session.id();
    let (dialed, listened) = tokio::join!(
        race.services
            .winner
            .admit_session(dial.stream, dial.outcome, dial.session),
        race.services
            .loser
            .admit_session(listen.stream, listen.outcome, listen.session),
    );
    assert_eq!(
        dialed.expect("the winner end answers").id(),
        race.won.dialer_id,
        "the newer candidate closes and the winner stays"
    );
    assert_eq!(
        listened.expect("the loser end answers").id(),
        race.won.listener_id
    );
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "the older loser keeps draining on the winner end"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), Some(race.lost.dialer_id)),
        "the older loser keeps draining on the loser end"
    );
    assert!(echo_round(&mut race.loser_streams[0], 0).await);
    assert!(echo_round(race.winner_stream.as_mut().unwrap(), 0).await);

    // A loser with no stream closes at once at a third Session.
    let empty = DrainRace::run(1, true).await;
    let (dial, listen) =
        DrainServices::handshake(&empty.services.winner, &empty.services.loser).await;
    let (newer_dialer, newer_listener) = (dial.session.id(), listen.session.id());
    // No step below waits before the admission reads the table. The
    // task of the loser therefore runs no turn in between.
    empty_the_draining_session(&empty.services.winner, &empty.loser_id());
    empty_the_draining_session(&empty.services.loser, &empty.winner_id());
    let (dialed, listened) = tokio::join!(
        empty
            .services
            .winner
            .admit_session(dial.stream, dial.outcome, dial.session),
        empty
            .services
            .loser
            .admit_session(listen.stream, listen.outcome, listen.session),
    );
    assert_eq!(
        dialed.expect("the winner end admits").id(),
        newer_dialer,
        "the newer candidate is admitted on the winner end"
    );
    assert_eq!(
        listened.expect("the loser end admits").id(),
        newer_listener,
        "the newer candidate is admitted on the loser end"
    );
    assert_eq!(
        slots(&empty.services.winner, &empty.loser_id()),
        (Some(newer_dialer), None),
        "the empty loser closed at once on the winner end"
    );
    assert_eq!(
        slots(&empty.services.loser, &empty.winner_id()),
        (Some(newer_listener), None),
        "the empty loser closed at once on the loser end"
    );
    wait_task(&empty.lost.listener).await;
    wait_task(&empty.lost.dialer).await;
    drop(empty);

    // The loser ends its last stream and closes.
    race.loser_streams.pop().unwrap().close().await;
    let bound = Duration::from_secs(15);
    assert!(drain_ends_within(&race.services.winner, &loser, bound).await);
    assert!(drain_ends_within(&race.services.loser, &winner, bound).await);
    let fresh = DrainServices::link(&race.services.winner, &race.services.loser).await;
    assert_ne!(fresh.dialer_id, third_dialer);
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(fresh.dialer_id), None),
        "the newer candidate is admitted"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(fresh.listener_id), None)
    );
}

/// The active Session ends during a drain.
///
/// Two Services run over loopback. A command of the loser holds a
/// stream on the Session that the loser dialed. The winner then dials,
/// and the loser Session drains on both ends. The active Session ends
/// on both ends, as on a path loss. The loser keeps draining and never
/// becomes active. The next `terminal exec` of the winner dials a new
/// Session through the IPC socket. That Session is active next to the
/// drain, and the command passes.
///
/// Falsification: in the session table, move the draining Session to
/// the active slot when the active one goes. The slot assertion then
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_draining_session_never_becomes_active() {
    let points = Arc::new(ExecPoints::start().await);
    let (winner, loser) = (points.winner.id(), points.loser.id());
    // The command of the loser keeps its Session streamed.
    let runner = Arc::clone(&points);
    let target = winner.clone();
    let first = tokio::spawn(async move { runner.loser.exec(&target, &["sleep", "8"]).await });
    wait_until(
        "the command of the loser holds a stream on the winner",
        || points.winner.active_streams(&loser) == 1,
    )
    .await;
    let lost = points
        .loser
        .slots(&winner)
        .0
        .expect("the loser dialed a Session");
    lptr_daemon::dial_session_by_id(&points.winner.daemon, &loser)
        .await
        .expect("the winner dials");
    wait_until("the loser end drains its Session", || {
        let (active, draining) = points.loser.slots(&winner);
        active.is_some() && draining == Some(lost)
    })
    .await;
    let (won, lost_here) = points.winner.slots(&loser);
    let (won, lost_here) = (
        won.expect("the winner Session is active"),
        lost_here.expect("the winner end drains the loser Session"),
    );

    // The active Session ends: the winner end drops it, and the loser
    // end reads the end of the connection.
    let removed = points
        .winner
        .daemon
        .sessions()
        .lock()
        .unwrap()
        .remove(&loser)
        .map(|session| session.id());
    assert_eq!(removed, Some(won));
    wait_until("the active Session ends on the loser end", || {
        points.loser.slots(&winner).0.is_none()
    })
    .await;
    assert_eq!(points.winner.slots(&loser), (None, Some(lost_here)));
    assert_eq!(
        points.loser.slots(&winner),
        (None, Some(lost)),
        "the loser stays draining"
    );
    assert!(
        points
            .loser
            .daemon
            .session_request(&winner)
            .unwrap()
            .is_none(),
        "no stream goes to the draining Session"
    );

    // The next command dials a new Session. It is active.
    let answer = points.winner.exec(&loser, &["echo", "fresh"]).await;
    assert_eq!(answer, Ok((0, "fresh\n".to_string())), "the command passes");
    let (active, draining) = points.winner.slots(&loser);
    assert!(
        active.is_some_and(|id| id != won && id != lost_here),
        "the command dialed a new Session: {active:?}"
    );
    assert_eq!(
        draining,
        Some(lost_here),
        "the drain stays on the winner end"
    );
    let request = points
        .winner
        .daemon
        .session_request(&loser)
        .unwrap()
        .expect("the new Session takes new streams");
    assert_eq!(Some(request.id()), active);
    assert!(request.dialed_here(), "the command dialed the new Session");
    let (active_there, draining_there) = points.loser.slots(&winner);
    assert!(
        active_there.is_some_and(|id| id != lost),
        "the new Session is active on the loser end: {active_there:?}"
    );
    assert_eq!(
        draining_there,
        Some(lost),
        "the drain stays on the loser end"
    );
    let first = tokio::time::timeout(Duration::from_secs(60), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        Ok((0, String::new())),
        "the drained command ends well"
    );
}

/// Open one clipboard stream through a request and send `clip_watch`.
async fn open_watch(request: &SessionRequest) -> lptr_daemon::StreamHandle {
    let (reply, answer) = tokio::sync::oneshot::channel();
    request
        .try_send(SessionCmd::OpenStream {
            purpose: "clipboard".to_string(),
            reply,
        })
        .expect("the Session must take the open");
    let mut handle = tokio::time::timeout(DRAIN_STEP, answer)
        .await
        .expect("the open must answer in time")
        .expect("the Session must answer")
        .expect("the stream must open");
    read_admission(&mut handle).await;
    let request =
        lptr_cap_clipboard::clip_msg::encode(&lptr_cap_clipboard::clip_msg::ClipMsg::ClipWatch {
            include_concealed: false,
        })
        .unwrap();
    handle.send(request).await.unwrap();
    handle
}

/// The clipboard messages of a stream until it closes or `bound`
/// passes, with the credit of each body given back.
///
/// An `error` message ends the watch: the stream then closes from this
/// end, as the Controller does. The answer holds the messages and
/// whether the stream closed.
async fn watch_messages(
    handle: &mut lptr_daemon::StreamHandle,
    bound: Duration,
) -> (Vec<lptr_cap_clipboard::clip_msg::ClipMsg>, bool) {
    let deadline = tokio::time::Instant::now() + bound;
    let mut seen = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, handle.recv()).await {
            Ok(Some(lptr_daemon::StreamEvent::Data(body))) => {
                let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
                let _ = handle.grant_credit(len).await;
                let msg = lptr_cap_clipboard::clip_msg::decode(&body).expect("a clipboard message");
                let end = matches!(msg, lptr_cap_clipboard::clip_msg::ClipMsg::Error { .. });
                seen.push(msg);
                if end {
                    handle.close().await;
                    return (seen, true);
                }
            }
            Ok(Some(lptr_daemon::StreamEvent::Credit(_))) => {}
            Ok(Some(lptr_daemon::StreamEvent::Closed)) | Ok(None) => return (seen, true),
            Err(_) => return (seen, false),
        }
    }
}

/// Read one whole text item of a watch and give its text.
async fn watch_item(handle: &mut lptr_daemon::StreamHandle) -> Vec<u8> {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    let mut text = Vec::new();
    loop {
        let event = tokio::time::timeout(DRAIN_STEP, handle.recv())
            .await
            .expect("a message in time");
        let Some(lptr_daemon::StreamEvent::Data(body)) = event else {
            continue;
        };
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let _ = handle.grant_credit(len).await;
        match lptr_cap_clipboard::clip_msg::decode(&body).expect("a clipboard message") {
            ClipMsg::Chunk { data } => text.extend_from_slice(&data),
            ClipMsg::ClipEnd { .. } => return text,
            _ => {}
        }
    }
}

/// The end of a watch at a revoke: the end code, then the close.
fn ends_with_the_revoke(seen: &[lptr_cap_clipboard::clip_msg::ClipMsg]) -> bool {
    matches!(
        seen.last(),
        Some(lptr_cap_clipboard::clip_msg::ClipMsg::Error { code })
            if code == lptr_cap_clipboard::clip_msg::END_GRANT_REVOKED
    )
}

/// Return true when a message carries the bytes of a marker.
fn carries(seen: &[lptr_cap_clipboard::clip_msg::ClipMsg], marker: &[u8]) -> bool {
    seen.iter().any(|msg| match msg {
        lptr_cap_clipboard::clip_msg::ClipMsg::Chunk { data } => {
            data.windows(marker.len()).any(|window| window == marker)
        }
        _ => false,
    })
}

/// A revoke during a drain ends the clipboard watches of the revoked
/// peer on both Sessions with the end code. The watch on the active
/// Session holds its credit inside an item; it reads again 300 ms into
/// the revoke. The revoke ends within 1.5 s. The held item stops, and no
/// copy made after the revoke start reaches the peer. The streams of the other direction
/// keep echoing, and both Sessions stay.
///
/// Falsification: drop the end arm of `send_part`
/// (`lptr-cap-clipboard/src/lib.rs`). The held watch then sends the
/// rest of its item, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_during_a_drain_ends_the_watches() {
    use lptr_cap_clipboard::platform::Snapshot;
    use lptr_cap_clipboard::platform::fake::MemoryPlatform;
    const AFTER: &[u8] = b"copied-after-the-revoke";
    let services = DrainServices::start();
    let fake = Arc::new(MemoryPlatform::new());
    services
        .winner
        .clipboard()
        .use_platform_for_test(Box::new(Arc::clone(&fake)))
        .unwrap();
    let text = |text: &[u8]| Snapshot {
        text: Some(text.to_vec()),
        ..Snapshot::default()
    };
    fake.put(text(b"kept"));
    let lost = DrainServices::link(&services.loser, &services.winner).await;
    let mut on_drain = open_watch(&lost.dialer).await;
    let mut race = DrainRace::run_on(services, lost, 0, true, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    let mut on_active = open_watch(&race.won.listener).await;
    assert_eq!(watch_item(&mut on_drain).await, b"kept");
    assert_eq!(watch_item(&mut on_active).await, b"kept");
    // The item fills the credit of the active watch, which reads no more.
    fake.put(text(&vec![b'a'; 3 << 20]));
    assert_eq!(watch_item(&mut on_drain).await.len(), 3 << 20);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut winner_on_lost = race.winner_on_lost.take().unwrap();
    assert!(echo_round(&mut winner_on_lost, 0).await);
    assert!(echo_round(race.winner_stream.as_mut().unwrap(), 0).await);

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: loser.full(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&race.services.winner);
    let started = std::time::Instant::now();
    let revoke = tokio::spawn(async move {
        let reply = lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await;
        (reply, started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    fake.put(text(AFTER));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (held, held_closed) = watch_messages(&mut on_active, Duration::from_secs(3)).await;
    let (drained, drained_closed) = watch_messages(&mut on_drain, Duration::from_secs(3)).await;
    let (reply, took) = revoke.await.unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(
        took <= Duration::from_millis(1500),
        "the revoke took {took:?}"
    );
    assert!(
        held_closed && ends_with_the_revoke(&held),
        "{:?}",
        held.last()
    );
    assert!(
        drained_closed && ends_with_the_revoke(&drained),
        "{drained:?}"
    );
    assert!(!carries(&held, AFTER), "the held watch gets no later copy");
    assert!(
        !held
            .iter()
            .any(|msg| matches!(msg, lptr_cap_clipboard::clip_msg::ClipMsg::ClipEnd { .. })),
        "the held item stops at the revoke"
    );
    assert!(
        !carries(&drained, AFTER),
        "the draining watch gets no later copy"
    );
    for round in 1..=3 {
        assert!(
            echo_round(&mut winner_on_lost, round).await,
            "round {round}"
        );
        assert!(
            echo_round(race.winner_stream.as_mut().unwrap(), round).await,
            "round {round}"
        );
    }
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "both Sessions stay on the winner end"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), Some(race.lost.dialer_id)),
        "both Sessions stay on the loser end"
    );
}

/// The gate admits a clipboard watch before a revoke. The watch
/// registers after the revoke removed the grant. It then ends at its
/// registration with the end code, and it sends no item.
///
/// A hold stops the watch between its admission and its registration.
/// A second hold stops the revoke after the removal of the grant, so the
/// Session still carries the stream.
///
/// Falsification: drop the grant check after the registration in
/// `serve_watch` (`lptr-cap-clipboard/src/lib.rs`). The watch then
/// sends the current item, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_admitted_before_a_revoke_ends_at_its_registration() {
    use lptr_cap_clipboard::platform::Snapshot;
    use lptr_cap_clipboard::platform::fake::MemoryPlatform;
    let services = DrainServices::start();
    let fake = Arc::new(MemoryPlatform::new());
    services
        .winner
        .clipboard()
        .use_platform_for_test(Box::new(Arc::clone(&fake)))
        .unwrap();
    fake.put(Snapshot {
        text: Some(b"kept".to_vec()),
        ..Snapshot::default()
    });
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let registration = services
        .winner
        .clipboard()
        .hold_next_registration_for_test();
    let removal = services.winner.hold_next_removal_for_test().unwrap();
    let mut stream = open_watch(&link.dialer).await;
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while !registration.is_reached() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(registration.is_reached(), "the watch reaches its hold");
    let reads = fake.read_calls();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: services.loser.identity().device_id().full(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&services.winner);
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });
    // The held removal blocks a worker thread, so the wait sleeps on the
    // test thread.
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while !removal.is_reached() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(removal.is_reached(), "the revoke removed the grant");
    registration.release();
    let (seen, closed) = watch_messages(&mut stream, Duration::from_secs(3)).await;
    removal.release();
    let reply = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(closed, "the watch closes its stream: {seen:?}");
    assert_eq!(
        seen,
        [lptr_cap_clipboard::clip_msg::ClipMsg::Error {
            code: lptr_cap_clipboard::clip_msg::END_GRANT_REVOKED.to_string()
        }],
        "the end code alone"
    );
    assert_eq!(fake.read_calls(), reads, "the watch reads nothing");
}

/// Put a fake clipboard behind the clipboard capability of a Target.
fn fake_clipboard_of(
    target: &Arc<Daemon>,
) -> Arc<lptr_cap_clipboard::platform::fake::MemoryPlatform> {
    let fake = Arc::new(lptr_cap_clipboard::platform::fake::MemoryPlatform::new());
    target
        .clipboard()
        .use_platform_for_test(Box::new(Arc::clone(&fake)))
        .unwrap();
    fake
}

/// A clipboard item of one text.
fn text_snapshot(text: &[u8]) -> lptr_cap_clipboard::platform::Snapshot {
    lptr_cap_clipboard::platform::Snapshot {
        text: Some(text.to_vec()),
        ..lptr_cap_clipboard::platform::Snapshot::default()
    }
}

/// Open one clipboard stream and read its admission. The stream sends
/// no request yet.
async fn open_clipboard(request: &SessionRequest) -> lptr_daemon::StreamHandle {
    let (reply, answer) = tokio::sync::oneshot::channel();
    request
        .try_send(SessionCmd::OpenStream {
            purpose: "clipboard".to_string(),
            reply,
        })
        .expect("the Session must take the open");
    let mut handle = tokio::time::timeout(DRAIN_STEP, answer)
        .await
        .expect("the open must answer in time")
        .expect("the Session must answer")
        .expect("the stream must open");
    read_admission(&mut handle).await;
    handle
}

/// Send one clipboard message on a stream.
async fn send_clip(
    handle: &lptr_daemon::StreamHandle,
    msg: &lptr_cap_clipboard::clip_msg::ClipMsg,
) {
    let body = lptr_cap_clipboard::clip_msg::encode(msg).unwrap();
    handle.send(body).await.unwrap();
}

/// The `clip_get` of any type.
fn get_request() -> lptr_cap_clipboard::clip_msg::ClipMsg {
    lptr_cap_clipboard::clip_msg::ClipMsg::ClipGet {
        want: lptr_cap_clipboard::clip_msg::Want::Any,
    }
}

/// The messages of a `clip_set` of one text, with its hash.
fn set_upload(data: &[u8]) -> Vec<lptr_cap_clipboard::clip_msg::ClipMsg> {
    use lptr_cap_clipboard::clip_msg::{ClipMsg, ItemType};
    use sha2::Digest;
    vec![
        ClipMsg::ClipSet {
            kind: ItemType::Text,
            size: data.len() as u64,
        },
        ClipMsg::Chunk {
            data: data.to_vec(),
        },
        ClipMsg::ClipEnd {
            kind: None,
            size: None,
            sha256: sha2::Sha256::digest(data).to_vec(),
        },
    ]
}

/// Start the revoke of the grant of a peer on a Target.
///
/// The revoke runs on a blocking thread. A held removal then blocks no
/// worker thread. A stream task that the revoke wakes thus never waits
/// behind the hold on the worker of the revoke.
fn start_revoke(
    target: &Arc<Daemon>,
    peer: &DeviceId,
) -> tokio::task::JoinHandle<(lptr_ipc::ServerMsg, Duration)> {
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(target);
    let runtime = tokio::runtime::Handle::current();
    let started = std::time::Instant::now();
    tokio::task::spawn_blocking(move || {
        let reply = runtime.block_on(lptr_daemon::router::route(
            &daemon,
            lptr_ipc::CMD_GRANT_REVOKE,
            &params,
        ));
        (reply, started.elapsed())
    })
}

/// Wait on the test thread until a step hold is reached.
///
/// A held removal blocks a worker thread, so the wait sleeps on the
/// test thread.
fn wait_reached(reached: impl Fn() -> bool, what: &str) {
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while !reached() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(reached(), "{what}");
}

/// Return true when the peer still holds its grant on the Target.
fn holds_grant(target: &Arc<Daemon>, peer: &DeviceId) -> bool {
    target
        .trust_store()
        .lock()
        .unwrap()
        .grant_for(peer)
        .is_some()
}

/// Return true when the trust file of the winner on disk still holds
/// the grant of a peer.
///
/// The read takes no lock of the Service, so it works while a revoke
/// holds the trust store.
fn grant_on_disk(services: &DrainServices, peer: &DeviceId) -> bool {
    lptr_trust::store::TrustStore::load(services.winner_dir.clone())
        .expect("the trust file loads")
        .grant_for(peer)
        .is_some()
}

/// The removal of a grant waits for a hand-over that holds the lock of
/// its end state. A hold stops a get under that lock, at the hand-over
/// of its item header. The revoke then waits, with no lock of the trust
/// store or the link manager. The grant stays during the hold. After the
/// release the header reaches the Controller as a message of before the
/// removal. The rest of the item stops, and the end code follows.
///
/// Falsification: in `revoke_grant_by_prefix`, remove the grant before
/// `end_streams_with_removal` takes the locks of the end states. The
/// grant then leaves during the hold, and the case goes RED. Take the
/// link manager and the trust store before that call, as the earlier
/// order did. The revoke then holds them during the hold, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_removal_waits_for_a_hand_over_under_its_lock() {
    use lptr_cap_clipboard::HandOverStop;
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(&vec![b'h'; 3 << 20]));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let loser = services.loser.identity().device_id().clone();
    let mut stream = open_clipboard(&link.dialer).await;
    let hand_over = services
        .winner
        .clipboard()
        .hold_hand_over_for_test(0, HandOverStop::UnderTheLock);
    let removal = services.winner.hold_next_removal_for_test().unwrap();
    send_clip(&stream, &get_request()).await;
    wait_reached(
        || hand_over.is_reached(),
        "the get holds its header under the lock",
    );
    let revoke = start_revoke(&services.winner, &loser);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!revoke.is_finished(), "the revoke waits");
    assert!(!removal.is_reached(), "the revoke stays in its lock scope");
    assert!(
        services.winner.trust_store().try_lock().is_ok(),
        "the revoke waits with no lock of the trust store"
    );
    assert!(
        services.winner.link_manager().try_lock().is_ok(),
        "the revoke waits with no lock of the link manager"
    );
    assert!(
        holds_grant(&services.winner, &loser) && grant_on_disk(&services, &loser),
        "the removal waits for the hand-over"
    );
    hand_over.release();
    wait_reached(|| removal.is_reached(), "the revoke removed the grant");
    assert!(!grant_on_disk(&services, &loser), "the grant is gone");
    let (seen, closed) = watch_messages(&mut stream, Duration::from_secs(3)).await;
    removal.release();
    let (reply, _) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(
        matches!(seen.first(), Some(ClipMsg::ClipItem { .. })),
        "the held header counts as sent before the removal: {:?}",
        seen.first()
    );
    assert!(
        closed && ends_with_the_revoke(&seen),
        "the end code follows: {:?}",
        seen.last()
    );
    assert!(
        !seen
            .iter()
            .any(|msg| matches!(msg, ClipMsg::ClipEnd { .. })),
        "the item stops at the removal"
    );
}

/// A revoke that meets a running platform write waits for it. The wait
/// holds no lock of the trust store or the link manager. The write of a set takes
/// two seconds. The revoke runs on a worker thread, as the IPC server
/// runs it. During its wait a trust read and a lock of the link manager
/// end at once, under 100 ms. The grant stays. The write lands before the removal.
/// The set then ends, and the grant goes.
///
/// Falsification: in `revoke_grant_by_prefix`, take the link manager and
/// the trust store before `end_streams_with_removal`, as the earlier
/// order did. The trust read then waits for the write, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_waits_for_a_slow_write_with_no_trust_lock() {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    const PLANTED: &[u8] = b"planted-before-the-removal";
    const WRITE_DELAY: Duration = Duration::from_secs(2);
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let loser = services.loser.identity().device_id().clone();
    let mut set = open_clipboard(&link.dialer).await;
    fake.delay_writes(WRITE_DELAY);
    let writes = fake.write_calls();
    for msg in &set_upload(PLANTED) {
        send_clip(&set, msg).await;
    }
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while fake.write_calls() == writes && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fake.write_calls(), writes + 1, "the slow write runs");
    let write_started = std::time::Instant::now();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: loser.full(),
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&services.winner);
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        write_started.elapsed() < WRITE_DELAY,
        "the write still runs"
    );
    assert!(!revoke.is_finished(), "the revoke waits for the write");
    let read_started = std::time::Instant::now();
    let granted = holds_grant(&services.winner, &loser);
    let read_took = read_started.elapsed();
    assert!(
        read_took < Duration::from_millis(100),
        "a trust read ends during the wait: {read_took:?}"
    );
    assert!(granted, "the grant stays during the wait");
    assert!(
        services.winner.link_manager().try_lock().is_ok(),
        "the revoke waits with no lock of the link manager"
    );
    let (answer, closed) = watch_messages(&mut set, Duration::from_secs(5)).await;
    let reply = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(!holds_grant(&services.winner, &loser), "the grant is gone");
    assert_eq!(fake.writes(), 1, "the write landed before the removal");
    assert_eq!(fake.item().text.as_deref(), Some(PLANTED));
    assert!(
        closed
            && (ends_with_the_revoke(&answer)
                || matches!(answer.first(), Some(ClipMsg::ClipDone { .. }))),
        "the set ends: {answer:?}"
    );
}

/// A revoke acts only when its prefix still names the same peer after
/// the wait for the clipboard streams. The prefix names the one granted
/// peer when the revoke resolves it. A hold stops a get of that peer
/// under the lock of its end state, so the revoke waits there. A second
/// grant whose Device ID shares the prefix then comes. After the release
/// the prefix names two grants. The revoke answers `no_grant`, both
/// grants stay, and the get ends its item.
///
/// Falsification: in `revoke_grant_by_prefix`, drop the second resolve
/// of the prefix under the trust store. The revoke then removes the
/// grant of the first peer, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_acts_only_on_the_peer_that_its_prefix_still_names() {
    use lptr_cap_clipboard::HandOverStop;
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let loser = services.loser.identity().device_id().clone();
    let full = loser.full();
    let prefix = full[..20].to_string();
    let other_char = if full.as_bytes()[20] == b'a' {
        "b"
    } else {
        "a"
    };
    let other = DeviceId::parse(&format!("{}{other_char}{}", &full[..20], &full[21..]))
        .expect("a Device ID that shares the prefix");
    let key = services
        .winner
        .trust_store()
        .lock()
        .unwrap()
        .get(&loser)
        .expect("the record of the peer")
        .public_key_spki
        .clone();
    let mut stream = open_clipboard(&link.dialer).await;
    let hand_over = services
        .winner
        .clipboard()
        .hold_hand_over_for_test(0, HandOverStop::UnderTheLock);
    send_clip(&stream, &get_request()).await;
    wait_reached(
        || hand_over.is_reached(),
        "the get holds its header under the lock",
    );
    let resolved = services
        .winner
        .hold_next_resolved_revoke_for_test()
        .unwrap();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: prefix,
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&services.winner);
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });
    wait_reached(|| resolved.is_reached(), "the revoke resolved the peer");
    services
        .winner
        .trust_store()
        .lock()
        .unwrap()
        .add_grant(&other, &key, "other", 0)
        .expect("the second grant");
    resolved.release();
    std::thread::sleep(Duration::from_millis(200));
    assert!(!revoke.is_finished(), "the revoke waits for the hand-over");
    hand_over.release();
    let reply = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            &reply,
            lptr_ipc::ServerMsg::Final { ok: false, error: Some(error), .. }
                if error.code == "no_grant"
        ),
        "the prefix names two grants now: {reply:?}"
    );
    assert!(
        holds_grant(&services.winner, &loser),
        "the first grant stays"
    );
    assert!(
        holds_grant(&services.winner, &other),
        "the second grant stays"
    );
    let (seen, _) = watch_messages(&mut stream, Duration::from_secs(1)).await;
    assert!(
        matches!(seen.last(), Some(ClipMsg::ClipEnd { .. })),
        "the get ends its item: {seen:?}"
    );
}

/// How the store changes while a revoke waits after its resolve step.
#[derive(Debug, Clone, Copy)]
enum PrefixChange {
    /// A second grant whose Device ID shares the prefix comes.
    SecondGrant,
    /// The grant of the peer goes, and a grant of another peer with the
    /// same prefix comes.
    OtherPeer,
}

/// A busy write of a set during a revoke that removes nothing. Each try
/// takes one second, and the platform answers busy twice. The revoke
/// resolves its 20-character prefix during the first try. A hold stops
/// it there, and the store changes by `change`. After the release the
/// revoke marks the set and waits for the running try. The second
/// resolve then finds no single grant of the peer, so the revoke answers
/// `no_grant`. The write still makes its second and third try, and the
/// third lands. The set reads `clip_done`, and every grant of the store
/// stays as `change` left it.
async fn a_busy_write_outlives_a_revoke_that_removes_nothing(change: PrefixChange) {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    const PLANTED: &[u8] = b"planted-after-a-revoke-that-removed-nothing";
    const TRY: Duration = Duration::from_secs(1);
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let loser = services.loser.identity().device_id().clone();
    let full = loser.full();
    let prefix = full[..20].to_string();
    let other_char = if full.as_bytes()[20] == b'a' {
        "b"
    } else {
        "a"
    };
    let other = DeviceId::parse(&format!("{}{other_char}{}", &full[..20], &full[21..]))
        .expect("a Device ID that shares the prefix");
    let key = services
        .winner
        .trust_store()
        .lock()
        .unwrap()
        .get(&loser)
        .expect("the record of the peer")
        .public_key_spki
        .clone();
    let mut set = open_clipboard(&link.dialer).await;
    fake.delay_writes(TRY);
    fake.busy_times(2);
    let writes = fake.write_calls();
    for msg in &set_upload(PLANTED) {
        send_clip(&set, msg).await;
    }
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while fake.write_calls() == writes && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fake.write_calls(), writes + 1, "the first try runs");
    let resolved = services
        .winner
        .hold_next_resolved_revoke_for_test()
        .unwrap();
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: prefix,
        network: None,
    })
    .unwrap();
    let daemon = Arc::clone(&services.winner);
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });
    wait_reached(|| resolved.is_reached(), "the revoke resolved the peer");
    {
        let mut trust = services.winner.trust_store().lock().unwrap();
        if matches!(change, PrefixChange::OtherPeer) {
            assert!(
                trust.remove_grant(&loser).expect("the removal"),
                "the grant of the peer goes"
            );
        }
        trust
            .add_grant(&other, &key, "other", 0)
            .expect("the second grant");
    }
    resolved.release();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        fake.write_calls(),
        writes + 1,
        "the revoke comes during the first try"
    );
    assert!(!revoke.is_finished(), "the revoke waits for the first try");
    let (answer, _) = watch_messages(&mut set, Duration::from_secs(10)).await;
    let reply = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            &reply,
            lptr_ipc::ServerMsg::Final { ok: false, error: Some(error), .. }
                if error.code == "no_grant"
        ),
        "the revoke removes nothing: {reply:?}"
    );
    assert!(
        matches!(answer.first(), Some(ClipMsg::ClipDone { .. })),
        "the set ends with `clip_done`: {answer:?}"
    );
    assert_eq!(fake.write_calls(), writes + 3, "three tries");
    assert_eq!(fake.writes(), 1, "the third try lands");
    assert_eq!(fake.item().text.as_deref(), Some(PLANTED));
    assert!(
        holds_grant(&services.winner, &other),
        "the other grant stays"
    );
    assert_eq!(
        holds_grant(&services.winner, &loser),
        matches!(change, PrefixChange::SecondGrant),
        "the grant of the peer stays as the change left it"
    );
}

/// A busy write outlives a revoke whose prefix names two grants after
/// its wait.
///
/// Falsification: in `run_actor` (`lptr-cap-clipboard/src/lib.rs`), run
/// all tries of the write in one hand-over. Stop them at the mark of a
/// revoke, as the earlier code did. The set then reads `clipboard_busy`
/// after one try, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_write_outlives_a_revoke_whose_prefix_turns_ambiguous() {
    a_busy_write_outlives_a_revoke_that_removes_nothing(PrefixChange::SecondGrant).await;
}

/// A busy write outlives a revoke whose prefix names another peer after
/// its wait.
///
/// Falsification: as for the case of the ambiguous prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_write_outlives_a_revoke_whose_prefix_names_another_peer() {
    a_busy_write_outlives_a_revoke_that_removes_nothing(PrefixChange::OtherPeer).await;
}

/// A set whose write waits in the queue of the actor behind a slow read
/// never writes after a revoke. The Controller reads the end code at
/// once, and no `clip_done`. The clipboard of the Target stays after the
/// read ends.
///
/// Falsification: let the actor write without the hand-over of the end
/// state in `run_actor` (`lptr-cap-clipboard/src/lib.rs`). The write
/// then lands after the revoke. Drop the end arm of the wait for the
/// write in `write_unless_ended`. The set then reads no end code before
/// its Session closes. Each goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_queued_behind_a_slow_read_never_lands_after_a_revoke() {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    const PLANTED: &[u8] = b"planted-by-the-revoked-controller";
    const READ_DELAY: Duration = Duration::from_millis(2000);
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let get = open_clipboard(&link.dialer).await;
    let mut set = open_clipboard(&link.dialer).await;
    let upload = set_upload(PLANTED);
    send_clip(&set, &upload[0]).await;
    send_clip(&set, &upload[1]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The actor reads slowly now. The set queues its write behind that
    // read.
    fake.delay_reads(READ_DELAY);
    let reads = fake.read_calls();
    send_clip(&get, &get_request()).await;
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while fake.read_calls() == reads && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let read_started = std::time::Instant::now();
    assert_eq!(fake.read_calls(), reads + 1, "the slow read started");
    let writes = fake.write_calls();
    send_clip(&set, &upload[2]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        fake.write_calls(),
        writes,
        "the write waits behind the read"
    );
    let loser = services.loser.identity().device_id().clone();
    let revoke = start_revoke(&services.winner, &loser);
    let (answer, set_closed) = watch_messages(&mut set, Duration::from_secs(3)).await;
    let (reply, _) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(
        set_closed && ends_with_the_revoke(&answer),
        "the set reads the end code: {answer:?}"
    );
    assert!(
        !answer
            .iter()
            .any(|msg| matches!(msg, ClipMsg::ClipDone { .. })),
        "the set is not done"
    );
    // The slow read ends now. The queued write then meets its end state.
    let after_the_read =
        (READ_DELAY + Duration::from_millis(500)).saturating_sub(read_started.elapsed());
    tokio::time::sleep(after_the_read).await;
    assert_eq!(fake.write_calls(), writes, "the queued write never runs");
    assert_eq!(
        fake.item().text.as_deref(),
        Some(&b"kept"[..]),
        "the clipboard stays"
    );
}

/// A watch that sends an item while the revoke removes the grant stops
/// that item. The Controller holds its credit inside a 3 MiB item. A
/// hold stops the revoke after the removal, before its wait and before
/// the Session closes the streams. The Controller then reads each
/// message of the Target during the hold. It gets the end code, and no
/// end of the held item. A copy made during the hold never reaches it.
///
/// Falsification: in `revoke_grant_by_prefix`
/// (`lptr-daemon/src/session_lifecycle.rs`), remove the grant with no
/// call of `end_streams_with_removal`. The watch then sends the rest of
/// its item during the hold, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_active_watch_stops_its_item_at_the_removal() {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    const AFTER: &[u8] = b"copied-after-the-removal";
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let mut stream = open_watch(&link.dialer).await;
    assert_eq!(watch_item(&mut stream).await, b"kept");
    // The item fills the credit of the watch, which reads no more.
    fake.put(text_snapshot(&vec![b'a'; 3 << 20]));
    tokio::time::sleep(Duration::from_millis(400)).await;
    let loser = services.loser.identity().device_id().clone();
    let removal = services.winner.hold_next_removal_for_test().unwrap();
    let revoke = start_revoke(&services.winner, &loser);
    wait_reached(|| removal.is_reached(), "the revoke removed the grant");
    assert!(!holds_grant(&services.winner, &loser), "the grant is gone");
    fake.put(text_snapshot(AFTER));
    let (seen, closed) = watch_messages(&mut stream, Duration::from_secs(3)).await;
    removal.release();
    let (reply, _) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(
        closed && ends_with_the_revoke(&seen),
        "the end code comes during the hold: {:?}",
        seen.last()
    );
    assert!(
        !seen
            .iter()
            .any(|msg| matches!(msg, ClipMsg::ClipEnd { .. })),
        "the held item stops at the removal"
    );
    assert!(!carries(&seen, AFTER), "no copy after the removal");
}

/// A get request on a stream that the gate admitted before the revoke
/// comes after the removal of the grant. The get ends with the end code
/// alone. It reads nothing. A hold stops the revoke after the removal,
/// so the Session still carries the stream.
///
/// Falsification: drop the grant check in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`). The get then sends the whole item,
/// and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_after_the_removal_reads_nothing() {
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(&vec![b'g'; 600 * 1024]));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let mut stream = open_clipboard(&link.dialer).await;
    let loser = services.loser.identity().device_id().clone();
    let removal = services.winner.hold_next_removal_for_test().unwrap();
    let revoke = start_revoke(&services.winner, &loser);
    wait_reached(|| removal.is_reached(), "the revoke removed the grant");
    let reads = fake.read_calls();
    send_clip(&stream, &get_request()).await;
    let (seen, closed) = watch_messages(&mut stream, Duration::from_secs(3)).await;
    removal.release();
    let (reply, _) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(closed, "the get ends: {seen:?}");
    assert_eq!(
        seen,
        [lptr_cap_clipboard::clip_msg::ClipMsg::Error {
            code: lptr_cap_clipboard::clip_msg::END_GRANT_REVOKED.to_string()
        }],
        "the end code alone"
    );
    assert_eq!(fake.read_calls(), reads, "the get reads nothing");
}

/// The gate admits a get before a revoke, and the get request comes
/// before the revoke too. A hold stops the get before its registration.
/// A second hold stops the revoke after the removal. The get then
/// registers, ends with the end code alone, and reads nothing.
///
/// Falsification: drop the grant check in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`). The get then sends the item, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_admitted_before_a_revoke_ends_at_its_registration() {
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let registration = services
        .winner
        .clipboard()
        .hold_next_registration_for_test();
    let mut stream = open_clipboard(&link.dialer).await;
    send_clip(&stream, &get_request()).await;
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while !registration.is_reached() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(registration.is_reached(), "the get reaches its hold");
    let reads = fake.read_calls();
    let loser = services.loser.identity().device_id().clone();
    let removal = services.winner.hold_next_removal_for_test().unwrap();
    let revoke = start_revoke(&services.winner, &loser);
    wait_reached(|| removal.is_reached(), "the revoke removed the grant");
    registration.release();
    let (seen, closed) = watch_messages(&mut stream, Duration::from_secs(3)).await;
    removal.release();
    let (reply, _) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(closed, "the get ends: {seen:?}");
    assert_eq!(
        seen,
        [lptr_cap_clipboard::clip_msg::ClipMsg::Error {
            code: lptr_cap_clipboard::clip_msg::END_GRANT_REVOKED.to_string()
        }],
        "the end code alone"
    );
    assert_eq!(fake.read_calls(), reads, "the get reads nothing");
}

/// A revoked Controller holds its credit on a watch, so the revoke waits
/// for the end of that watch. In that wait the Controller uses two
/// streams that it opened before the revoke: a get and a set. The get
/// gets the end code and no copy made after the removal. The set gets
/// the end code and no `clip_done`, and the Target clipboard stays as it
/// was.
///
/// Falsification: drop the grant check in `serve_get` or in `serve_set`
/// (`lptr-cap-clipboard/src/lib.rs`). The get then reads the copy, or
/// the set writes the clipboard, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_and_a_set_in_the_revoke_wait_reach_nothing() {
    use lptr_cap_clipboard::clip_msg::ClipMsg;
    const AFTER: &[u8] = b"copied-after-the-removal";
    const PLANTED: &[u8] = b"planted-by-the-revoked-controller";
    let services = DrainServices::start();
    let fake = fake_clipboard_of(&services.winner);
    fake.put(text_snapshot(b"kept"));
    let link = DrainServices::link(&services.loser, &services.winner).await;
    let mut held = open_watch(&link.dialer).await;
    assert_eq!(watch_item(&mut held).await, b"kept");
    // The item fills the credit of the held watch, which reads no more.
    fake.put(text_snapshot(&vec![b'a'; 3 << 20]));
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut get = open_clipboard(&link.dialer).await;
    let mut set = open_clipboard(&link.dialer).await;
    let loser = services.loser.identity().device_id().clone();
    let revoke = start_revoke(&services.winner, &loser);
    let deadline = std::time::Instant::now() + DRAIN_STEP;
    while holds_grant(&services.winner, &loser) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(!holds_grant(&services.winner, &loser), "the grant is gone");
    fake.put(text_snapshot(AFTER));
    let writes = fake.write_calls();
    send_clip(&get, &get_request()).await;
    let (got, get_closed) = watch_messages(&mut get, Duration::from_millis(600)).await;
    for msg in set_upload(PLANTED) {
        send_clip(&set, &msg).await;
    }
    let (answer, set_closed) = watch_messages(&mut set, Duration::from_millis(600)).await;
    assert!(
        !revoke.is_finished(),
        "the revoke still waits for the held watch"
    );
    let (reply, took) = tokio::time::timeout(DRAIN_STEP, revoke)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke passes: {reply:?}"
    );
    assert!(
        took <= Duration::from_millis(1500),
        "the revoke took {took:?}"
    );
    assert!(get_closed && ends_with_the_revoke(&got), "{got:?}");
    assert!(
        !carries(&got, AFTER),
        "the get reads no copy after the removal"
    );
    assert!(set_closed && ends_with_the_revoke(&answer), "{answer:?}");
    assert!(
        !answer
            .iter()
            .any(|msg| matches!(msg, ClipMsg::ClipDone { .. })),
        "the set is not done"
    );
    assert_eq!(fake.write_calls(), writes, "the set writes nothing");
    assert_eq!(
        fake.item().text.as_deref(),
        Some(AFTER),
        "the clipboard stays"
    );
}

/// A revoke during a drain closes one direction on both Sessions.
///
/// Each Session carries a stream of each direction. The winner revokes
/// the grant of the loser while the loser drains. The streams that the
/// loser opened close on both Sessions. The streams that the winner
/// opened keep echoing, so both Sessions stay. The draining Session
/// closes on both ends after the last stream of the winner on it. The
/// active Session stays. A new stream of the loser meets the refusal of
/// the gate. The record stays, because the control link remains.
///
/// Falsification: in `revoke_grant_by_prefix`, cancel every connection
/// of the peer, as the removal does. The streams of the winner then
/// end, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_closes_one_direction_on_both_sessions() {
    let mut race = DrainRace::run_with(1, true, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    // The loser opens a stream on the active Session too.
    let mut active = open_echo(&race.won.listener).await;
    assert!(echo_round(&mut active, 0).await);
    let mut winner_on_lost = race.winner_on_lost.take().unwrap();
    assert!(echo_round(&mut winner_on_lost, 0).await);
    assert!(echo_round(race.winner_stream.as_mut().unwrap(), 0).await);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: loser.full(),
        network: None,
    })
    .unwrap();
    let reply =
        lptr_daemon::router::route(&race.services.winner, lptr_ipc::CMD_GRANT_REVOKE, &params)
            .await;
    let revoked = match reply {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => lptr_ipc::decode_body::<lptr_ipc::GrantRevokeResult>(&body).unwrap(),
        other => panic!("the revoke passes: {other:?}"),
    };
    assert_eq!(
        revoked.sessions_closed, 0,
        "no Session closes at the revoke"
    );
    // The streams that the loser opened close on both Sessions.
    assert!(
        !echo_round(&mut race.loser_streams[0], 1).await,
        "the stream of the loser on the draining Session closes"
    );
    assert!(
        !echo_round(&mut active, 1).await,
        "the stream of the loser on the active Session closes"
    );
    // The streams that the winner opened keep echoing.
    for round in 1..=3 {
        assert!(
            echo_round(&mut winner_on_lost, round).await,
            "round {round}: the stream of the winner on the draining Session echoes"
        );
        assert!(
            echo_round(race.winner_stream.as_mut().unwrap(), round).await,
            "round {round}: the stream of the winner on the active Session echoes"
        );
    }
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "both Sessions stay on the winner end"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), Some(race.lost.dialer_id)),
        "both Sessions stay on the loser end"
    );
    // The loser closes when the last stream of the winner on it ends.
    winner_on_lost.close().await;
    let bound = Duration::from_secs(15);
    assert!(drain_ends_within(&race.services.winner, &loser, bound).await);
    assert!(drain_ends_within(&race.services.loser, &winner, bound).await);
    wait_task(&race.lost.listener).await;
    wait_task(&race.lost.dialer).await;
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), None),
        "the active Session stays"
    );
    assert!(echo_round(race.winner_stream.as_mut().unwrap(), 4).await);
    // A new stream of the loser meets the refusal of the gate.
    let (reply, answer) = tokio::sync::oneshot::channel();
    race.won
        .listener
        .try_send(SessionCmd::OpenStream {
            purpose: "terminal".to_string(),
            reply,
        })
        .expect("the Session must take the open");
    let mut refused = tokio::time::timeout(DRAIN_STEP, answer)
        .await
        .unwrap()
        .unwrap()
        .expect("the open goes out");
    match tokio::time::timeout(DRAIN_STEP, refused.recv()).await {
        Ok(Some(lptr_daemon::StreamEvent::Data(body))) => assert_eq!(
            lptr_daemon::decode_stream_msg(&body).unwrap(),
            lptr_daemon::StreamMsg::refuse(lptr_ipc::ERR_NO_GRANT),
            "the revoked direction takes no new stream"
        ),
        other => panic!("the gate must answer the open: {other:?}"),
    }
    assert!(
        race.services
            .winner
            .trust_store()
            .lock()
            .unwrap()
            .get(&loser)
            .is_some(),
        "the record stays with its control link"
    );
}

/// `point remove` during a drain closes both Sessions.
///
/// Each end holds a stream on the active and on the draining Session.
/// The winner end removes the loser. On that end both Sessions close
/// with their streams. The loser end sees both closes: both of its
/// Session tasks end, and its streams on both Sessions close too.
///
/// Falsification: in the removal, skip the cancel of the captured
/// connections. Only the active Session then closes, the draining
/// Session stays open, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_point_remove_closes_both_sessions() {
    let mut race = DrainRace::run_with(1, true, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    // The loser end also holds a stream on the active Session.
    let mut loser_on_active = open_echo(&race.won.listener).await;
    let mut winner_on_lost = race.winner_on_lost.take().unwrap();
    let mut winner_on_active = race.winner_stream.take().unwrap();
    for stream in [
        &mut winner_on_active,
        &mut winner_on_lost,
        &mut loser_on_active,
        &mut race.loser_streams[0],
    ] {
        assert!(echo_round(stream, 0).await, "each stream echoes first");
    }
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "the winner end drains the loser before the removal"
    );

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: loser.full(),
        network: None,
    })
    .unwrap();
    let reply =
        lptr_daemon::router::route(&race.services.winner, lptr_ipc::CMD_POINT_REMOVE, &params)
            .await;
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the removal passes: {reply:?}"
    );
    // This end: the active and the draining Session close with their
    // streams.
    wait_task(&race.won.dialer).await;
    wait_task(&race.lost.listener).await;
    assert!(
        stream_closes(&mut winner_on_active).await,
        "the stream of this end on the active Session closes"
    );
    assert!(
        stream_closes(&mut winner_on_lost).await,
        "the stream of this end on the draining Session closes"
    );
    assert_eq!(
        slots(&race.services.winner, &loser),
        (None, None),
        "the table of this end holds no Session of the peer"
    );
    // The peer sees both ends.
    wait_task(&race.won.listener).await;
    wait_task(&race.lost.dialer).await;
    assert!(
        stream_closes(&mut loser_on_active).await,
        "the stream of the peer on the active Session closes"
    );
    assert!(
        stream_closes(&mut race.loser_streams[0]).await,
        "the stream of the peer on the draining Session closes"
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (None, None),
        "the table of the peer holds no Session of this end"
    );
}

/// Return whether a stream closes within one drain step.
///
/// A credit event can come first. A data event or the bound reads as a
/// stream that stays open.
async fn stream_closes(handle: &mut lptr_daemon::StreamHandle) -> bool {
    loop {
        match tokio::time::timeout(DRAIN_STEP, handle.recv()).await {
            Ok(None) => return true,
            Ok(Some(lptr_daemon::StreamEvent::Credit(_))) => continue,
            _ => return false,
        }
    }
}

/// Liveness and key updates run on a draining Session.
///
/// Time is paused. It passes many liveness intervals and the time
/// trigger of the key update (one hour). Each Session measured a probe.
/// Each of the two Sessions on each of the two ends wrote a key update.
/// The log holds four more update lines. One Session updates once at
/// most in that time, so four lines name all four. The draining Session is still
/// open with its stream, and the stream still echoes after the key
/// update. No time bound closes the drain.
///
/// Falsification: in the mux, drop the PING of a draining Session. The
/// liveness bound then closes the drain, and the case goes RED. Give a
/// draining Session a key-update policy that never fires. The update
/// count then stays under four, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn liveness_and_key_updates_run_on_a_draining_session() {
    let capture = capture_across_threads();
    let mut race = DrainRace::run(1, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    let before = count_lines(&capture, UPDATE_LINE);
    let past_the_key_update = lptr_secure::TIME_TRIGGER + Duration::from_secs(120);
    tokio::time::sleep(past_the_key_update).await;
    let after = count_lines(&capture, UPDATE_LINE);
    assert!(
        after - before >= 4,
        "each Session of each end updates its keys: before {before}, after {after}"
    );
    for (daemon, peer, id) in [
        (&race.services.winner, &loser, race.lost.listener_id),
        (&race.services.loser, &winner, race.lost.dialer_id),
    ] {
        let table = daemon.sessions().lock().unwrap();
        let draining = table.draining(peer).expect("the loser still drains");
        assert_eq!(draining.id(), id);
        assert!(
            draining.mux().last_latency().is_some(),
            "the draining Session measured a probe"
        );
        assert!(
            table.get(peer).unwrap().mux().last_latency().is_some(),
            "the active Session measured a probe"
        );
    }
    assert!(
        !race.lost.dialer.is_closed(),
        "no time bound closes the drain"
    );
    assert!(echo_round(&mut race.loser_streams[0], 1).await);
    assert!(echo_round(race.winner_stream.as_mut().unwrap(), 1).await);
}

/// A draining Session ends on a liveness failure and on a Service stop.
///
/// Time is paused. Each run starts a race in which the loser drains
/// with a stream.
///
/// 1. The draining Session runs over a relay. After one echo, the relay
///    drops every byte of the loser end to the winner end on it. The
///    winner end thus reads no probe answer and no other frame of the
///    draining Session. That Session closes there with the reason
///    `peer_silent`, within three idle times of 15 seconds. It stays
///    open for two idle times, while the probe sends its two PINGs.
///    The loser end reads that close. The active Session and its stream
///    stay.
/// 2. A second run stops the Service of the winner end. The stop calls
///    `Daemon::shutdown`, the stop of `service run`. Its first step ends
///    every Session. The draining Session ends with the active Session
///    on both ends, and their streams close.
#[tokio::test(start_paused = true)]
async fn a_draining_session_ends_on_liveness_failure_and_service_stop() {
    let capture = capture_across_threads();
    let services = DrainServices::start();
    let (lost, mute) = DrainServices::link_with_mute(&services.loser, &services.winner).await;
    let mut race = DrainRace::run_on(services, lost, 1, false, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "the loser drains on the winner end"
    );
    // The last frame of the loser end on the drain comes with this echo.
    assert!(echo_round(&mut race.loser_streams[0], 0).await);
    mute.store(true, Ordering::SeqCst);
    let muted_at = tokio::time::Instant::now();

    // Two idle times: the probe sends PINGs, and the drain stays.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        slots(&race.services.winner, &loser).1,
        Some(race.lost.listener_id),
        "the drain stays open while the probe sends its PINGs"
    );
    // The third idle time ends the drain on the liveness failure.
    assert!(
        drain_ends_within(&race.services.winner, &loser, Duration::from_secs(16)).await,
        "the drain ends within three idle times of the last frame"
    );
    let ended_after = muted_at.elapsed();
    assert!(
        ended_after <= Duration::from_secs(46),
        "the liveness bound ends the drain: {ended_after:?}"
    );
    wait_task(&race.lost.listener).await;
    let closed = capture
        .lock()
        .unwrap()
        .iter()
        .filter(|line| {
            line.contains("linked session closed")
                && has_session_field(line, "session_id", race.lost.listener_id)
        })
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        closed
            .iter()
            .any(|line| line.contains("reason=\"peer_silent\"")),
        "the drain closes on the liveness failure: {closed:?}"
    );
    // The loser end reads the close. The active Session stays.
    wait_task(&race.lost.dialer).await;
    assert!(
        stream_closes(&mut race.loser_streams[0]).await,
        "the stream of the drain closes on the loser end"
    );
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), None)
    );
    assert_eq!(
        slots(&race.services.loser, &winner),
        (Some(race.won.listener_id), None)
    );
    assert!(
        echo_round(race.winner_stream.as_mut().unwrap(), 1).await,
        "the stream of the active Session still echoes"
    );

    // The second run: a Service stop ends the drain with the active
    // Session.
    let mut race = DrainRace::run(1, true).await;
    let (winner, loser) = (race.winner_id(), race.loser_id());
    assert_eq!(
        slots(&race.services.winner, &loser),
        (Some(race.won.dialer_id), Some(race.lost.listener_id)),
        "the loser drains before the stop"
    );
    let stopped = &race.services.winner;
    stopped.shutdown(None).await;
    for task in [
        &race.won.dialer,
        &race.lost.listener,
        &race.won.listener,
        &race.lost.dialer,
    ] {
        wait_task(task).await;
    }
    assert!(
        stream_closes(race.winner_stream.as_mut().unwrap()).await,
        "the stream of the active Session closes"
    );
    assert!(
        stream_closes(&mut race.loser_streams[0]).await,
        "the stream of the draining Session closes"
    );
    assert_eq!(slots(&race.services.loser, &winner), (None, None));
}
