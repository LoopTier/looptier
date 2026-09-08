//! Simulation tests for the paired session task, the ping round trip, the
//! simultaneous-connect tie-break, and the peer-rejected error mapping.
//!
//! These tests run over tokio duplex streams. No real network traffic.

mod common;

use common::{Party, accept_as, accept_as_refusing_late, dial_as, seed_trust, set_reset_on_close};
use lptr_daemon::{SessionCmd, run_session, run_session_with_policy};
use lptr_identity::DeviceId;
use lptr_secure::SessionMode;
use lptr_secure::session::{Session, SessionTable, write_frame};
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

/// The two ends of one paired handshake over a duplex stream.
struct PairedLink {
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

/// Run one paired handshake and build a session record on each end.
async fn paired_link() -> PairedLink {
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

    assert_eq!(dial_outcome.mode(), SessionMode::Paired);
    assert_eq!(listen_outcome.peer_device_id(), &id_a);

    PairedLink {
        dial_stream,
        listen_stream,
        dial_session: Session::new(id_b.clone(), SessionMode::Paired, true),
        listen_session: Session::new(id_a.clone(), SessionMode::Paired, false),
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
    let link = paired_link().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    // Set up the initiator side (simulates the dialer).
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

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
            established_init,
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
            established_resp,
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
    let session_ab = Session::new(id_b.clone(), SessionMode::Paired, true);
    let session_ba_on_a = Session::new(id_b.clone(), SessionMode::Paired, false);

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
    let session_ba_on_b = Session::new(id_a.clone(), SessionMode::Paired, true);
    let session_ab_on_b = Session::new(id_a.clone(), SessionMode::Paired, false);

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

    // The peer is paired on our side. Its listener speaks the retired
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
        preamble[4], 2,
        "the dialer must send the version 2 preamble first"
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
/// The listener knows no key and keeps its pairing gate closed. Its trust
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

    // The peer is paired on our side, but it knows no key of ours.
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

/// A removed peer refuses the paired dial and admits a new pairing.
///
/// The peer ran `point remove`, so its trust store holds no record of this
/// device. Its pairing gate is open, because the user waits for a new
/// pairing. The paired dial of the ping must still fail. The dialer asked
/// for a paired session, and the peer holds no record. The user then reads
/// the refusal with the recovery hint. The new pairing dial passes the open
/// gate. That dial is the recovery of the pairing feature.
///
/// Falsification: admit an `Unknown` key on the paired arm of
/// `verify_client_cert` (lptr-secure). The listener then admits the ping
/// dial as a pairing-only session, the ping reports lost probes, and
/// `assert_peer_rejected` goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_peer_refuses_the_ping_and_pairs_again() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(lptr_daemon::Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Our store still holds the peer. The peer removed us.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = tokio::spawn(async move {
        // First connection: the paired dial of the ping.
        let (paired_io, _) = listener.accept().await.unwrap();
        let refused = accept_as(paired_io, &peer, Vec::new(), true).await;
        assert!(
            refused.is_err(),
            "an open gate must not admit the paired dial of a removed peer"
        );
        // Second connection: the pairing dial of the recovery.
        let (pairing_io, _) = listener.accept().await.unwrap();
        let (_held, outcome) = accept_as(pairing_io, &peer, Vec::new(), true)
            .await
            .expect("the open gate must admit the new pairing dial");
        assert_eq!(outcome.mode(), SessionMode::PairingOnly);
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
    })
    .expect("the command params must encode");
    let reply = lptr_daemon::router::route(&daemon, lptr_ipc::CMD_PING, &params).await;
    assert_peer_rejected(reply);

    // The recovery: the same peer admits a new pairing dial.
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("the recovery dial must connect");
    let config =
        lptr_secure::client_config(daemon.identity().signer(), lptr_secure::ClientPolicy::Learn)
            .expect("the dialer configuration must build");
    let (_stream, outcome) = lptr_secure::connect(tcp, config, lptr_secure::DialKind::Pairing)
        .await
        .expect("the pairing dial must complete");
    assert_eq!(outcome.mode(), SessionMode::PairingOnly);
    assert!(
        outcome.sas_material().is_some(),
        "a pairing dial must carry the pairing material"
    );

    serve.await.expect("the listener task must finish");
}

/// A listener refusal maps to `error-peer-rejected`.
///
/// The listener knows no key and keeps the pairing gate closed. The dialer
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
    assert!(
        daemon.sessions().lock().unwrap().is_empty(),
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

    // The peer is paired on our side. This end dialed the session, so a
    // refusal of the listener can still arrive on it.
    let peer = Party::new();
    let peer_id = peer.device_id();
    seed_trust(daemon.trust_store(), peer.record("peer-b"));

    let (peer_io, our_io) = duplex(DUPLEX_SIZE);
    let session = Session::new(peer_id.clone(), SessionMode::Paired, true);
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
            established,
            Arc::clone(task_daemon.sessions()),
            Arc::clone(task_daemon.session_channels()),
            cmd_rx,
        )
        .await;
    });

    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer_id.full(),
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
    assert!(
        daemon.sessions().lock().unwrap().is_empty(),
        "a refused dial must leave no session in the table"
    );
}

/// An admitted dial returns with no fixed wait.
///
/// The retired refusal probe added 200 ms to every paired dial. The dial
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
    let link = paired_link().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    // Set up the initiator side only. The responder stream is dropped,
    // which causes the initiator's reads to fail after the send.
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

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
            established_init,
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
    let s_ab = Session::new(id_b.clone(), SessionMode::Paired, true); // A initiated
    let s_ba_on_a = Session::new(id_b.clone(), SessionMode::Paired, false); // B initiated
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
    let s_ba_on_b = Session::new(id_a.clone(), SessionMode::Paired, true);
    let s_ab_on_b = Session::new(id_a.clone(), SessionMode::Paired, false);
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

/// Shared setup for the ping-teardown tests. Creates a Daemon, pairs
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
    let gate: Arc<dyn lptr_secure::PairingGate> = Arc::new(common::TestGate(false));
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

    let session = Session::new(id_b.clone(), SessionMode::Paired, false);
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
            established,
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
    })
    .unwrap();
    let d_route = Arc::clone(&h.daemon);
    let route_handle =
        tokio::spawn(async move { lptr_daemon::router::route(&d_route, "ping", &params).await });

    // Wait 2 s, then insert a replacement session and channel.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let (peer2, our2) = link_daemon_with_peer(&h.daemon, &h.peer).await;

    let new_session = Session::new(h.id_b.clone(), SessionMode::Paired, false);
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

/// A paired peer that sends a frame with the reserved type byte 0x06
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
async fn paired_session_violation_tears_down_session_and_connection() {
    use tokio::io::AsyncReadExt;

    let link = paired_link().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());
    let mut peer_stream = link.listen_stream;

    // Set up the initiator side as the VICTIM: insert session, wire
    // the channel, and spawn the session loop.
    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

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
            established,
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
    let link = paired_link().await;
    let (id_a, id_b) = (link.id_a.clone(), link.id_b.clone());

    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a)));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));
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
            established,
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
    let session = Session::new(id_b.clone(), SessionMode::Paired, true);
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
            established,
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
    let session = Session::new(peer.clone(), SessionMode::Paired, is_initiator);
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
                    established,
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
                    established,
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

    // The peer is paired on both sides, so every dial passes the trust.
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

/// The captured lines of one case.
type Lines = Arc<Mutex<Vec<String>>>;

/// A subscriber that keeps the text of every event.
///
/// The case reads the debug line of the key update. The line comes from
/// the session task, which runs on the thread of the case.
struct CaptureSubscriber {
    /// One line per event: the level and the fields.
    lines: Lines,
}

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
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
        let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut visitor);
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Count the captured lines that hold the given text.
fn count_lines(lines: &Lines, needle: &str) -> usize {
    lines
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
/// Falsification: remove the timer arm from the select of `run_session`
/// (lib.rs). No update follows the trigger and the case goes RED. A
/// second mutation: drop the `record_sent` call after the write of the
/// probe. The trigger then stays unarmed and the case goes RED again.
#[tokio::test(start_paused = true)]
async fn the_session_task_updates_the_keys_on_the_timer() {
    let store: Lines = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&store),
    });

    let mut link = split_read_link().await;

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
    tokio::time::advance(lptr_secure::TIME_TRIGGER + Duration::from_secs(1)).await;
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
fn capture() -> (Lines, tracing::subscriber::DefaultGuard) {
    let store: Lines = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&store),
    });
    (store, guard)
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

    let mut reference = Session::new(test_id(1), SessionMode::Paired, true);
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

    let reference = Session::new(test_id(1), SessionMode::Paired, false);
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
