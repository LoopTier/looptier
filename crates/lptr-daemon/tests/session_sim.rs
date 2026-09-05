//! Simulation tests for the outbound IK session dial, ping round trip,
//! simultaneous-connect tie-break, and the peer-rejected-IK error mapping.
//!
//! These tests run over tokio duplex streams. No real network traffic.

use lptr_daemon::{SessionCmd, run_ik_session};
use lptr_identity::DeviceId;
use lptr_secure::KnownKeys;
use lptr_secure::handshake::{ik_initiate, ik_respond, read_preamble};
use lptr_secure::session::{Session, SessionTable};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::duplex;
use x25519_dalek::{PublicKey, StaticSecret};

/// Generate a key pair and return (secret_bytes, public_bytes, DeviceId).
fn gen_keypair(seed: u8) -> ([u8; 32], [u8; 32], DeviceId) {
    let mut secret = [0u8; 32];
    secret[1] = seed;
    let static_secret = StaticSecret::from(secret);
    let public = PublicKey::from(&static_secret);
    let pub_bytes = public.to_bytes();
    let id = DeviceId::from_public_key(&pub_bytes);
    (secret, pub_bytes, id)
}

struct TestKnownKeys {
    keys: Vec<[u8; 32]>,
}
impl KnownKeys for TestKnownKeys {
    fn is_known(&self, static_key: &[u8; 32]) -> bool {
        self.keys.contains(static_key)
    }
}

/// Build a paired IK session pair over duplex. Returns (initiator_stream,
/// responder_stream, initiator_session, responder_session).
async fn paired_ik_sessions(
    seed_a: u8,
    seed_b: u8,
) -> (
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    Session,
    Session,
    DeviceId,
    DeviceId,
) {
    let (secret_a, pub_a, id_a) = gen_keypair(seed_a);
    let (secret_b, pub_b, id_b) = gen_keypair(seed_b);

    let known_b = TestKnownKeys { keys: vec![pub_a] };

    let (mut client, mut server) = duplex(65536);

    let init_target = id_b.clone();
    let init = tokio::spawn(async move {
        let transport = ik_initiate(&mut client, &secret_a, &pub_b, &init_target)
            .await
            .expect("initiator handshake");
        let session = Session::new(init_target.clone(), transport, true);
        (client, session, init_target)
    });

    let resp = tokio::spawn(async move {
        let (_, preamble) = read_preamble(&mut server).await.expect("read preamble");
        let transport = ik_respond(&mut server, &secret_b, &preamble, &known_b)
            .await
            .expect("responder handshake");
        let rs = transport.get_remote_static().expect("remote static");
        let rs_arr: [u8; 32] = rs.try_into().expect("32 bytes");
        let peer_id = DeviceId::from_public_key(&rs_arr);
        let session = Session::new(peer_id.clone(), transport, false);
        (server, session, peer_id)
    });

    let (client_stream, init_session, _) = init.await.expect("init join");
    let (server_stream, resp_session, _) = resp.await.expect("resp join");

    (
        client_stream,
        server_stream,
        init_session,
        resp_session,
        id_a,
        id_b,
    )
}

/// Outbound dial + ping round trip: 4 PING probes measure RTTs and the
/// summary math is correct.
///
/// Falsification: drop the PONG reply (comment out the responder read
/// loop) -> the probes time out -> RED (received == 0).
#[tokio::test]
async fn outbound_ping_measures_four_rtts() {
    let (client_stream, server_stream, init_session, resp_session, id_a, id_b) =
        paired_ik_sessions(100, 101).await;

    // Set up the initiator side (simulates the dialer).
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let established_init = init_session.established_at();
    init_sessions.lock().unwrap().insert(init_session);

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
        run_ik_session(
            client_stream,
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

    let established_resp = resp_session.established_at();
    resp_sessions.lock().unwrap().insert(resp_session);

    let (resp_cmd_tx, resp_cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    resp_channels
        .lock()
        .unwrap()
        .insert(id_a.clone(), resp_cmd_tx);

    let resp_task_sessions = Arc::clone(&resp_sessions);
    let resp_task_channels = Arc::clone(&resp_channels);
    let resp_task_peer = id_a.clone();
    tokio::spawn(async move {
        run_ik_session(
            server_stream,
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
    for seq in 1..=4u64 {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        cmd_tx
            .send(SessionCmd::PingProbe {
                token: seq,
                reply: reply_tx,
            })
            .await
            .expect("send ping probe");

        let rtt = tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .expect("ping must not time out")
            .expect("reply channel must not be dropped");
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
    let (secret_a, pub_a, id_a) = gen_keypair(110);
    let (secret_b, pub_b, id_b) = gen_keypair(111);

    // Determine which initiator has the smaller Device ID.
    let a_is_smaller = id_a.as_bytes() < id_b.as_bytes();

    // Run two IK handshakes in opposite directions concurrently.
    let known_b_for_a = TestKnownKeys { keys: vec![pub_a] };
    let known_a_for_b = TestKnownKeys { keys: vec![pub_b] };

    // A -> B
    let (mut ab_client, mut ab_server) = duplex(65536);
    let ab_init = tokio::spawn({
        let id_b = id_b.clone();
        async move {
            ik_initiate(&mut ab_client, &secret_a, &pub_b, &id_b)
                .await
                .expect("A->B initiator")
        }
    });
    let ab_resp = tokio::spawn({
        async move {
            let (_, preamble) = read_preamble(&mut ab_server).await.expect("preamble");
            ik_respond(&mut ab_server, &secret_b, &preamble, &known_b_for_a)
                .await
                .expect("A->B responder")
        }
    });

    // B -> A
    let (mut ba_client, mut ba_server) = duplex(65536);
    let ba_init = tokio::spawn({
        let id_a = id_a.clone();
        async move {
            ik_initiate(&mut ba_client, &secret_b, &pub_a, &id_a)
                .await
                .expect("B->A initiator")
        }
    });
    let ba_resp = tokio::spawn({
        async move {
            let (_, preamble) = read_preamble(&mut ba_server).await.expect("preamble");
            ik_respond(&mut ba_server, &secret_a, &preamble, &known_a_for_b)
                .await
                .expect("B->A responder")
        }
    });

    let ab_init_t = ab_init.await.unwrap();
    let _ab_resp_t = ab_resp.await.unwrap();
    let ba_init_t = ba_init.await.unwrap();
    let _ba_resp_t = ba_resp.await.unwrap();

    // A's view: A initiated to B (session_ab), B initiated to A (session_ba).
    let session_ab = Session::new(id_b.clone(), ab_init_t, true);
    let session_ba_on_a = Session::new(id_b.clone(), ba_init_t, false);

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
    let (secret_a2, _, _) = gen_keypair(110);
    let (secret_b2, _, _) = gen_keypair(111);
    let known_b2 = TestKnownKeys { keys: vec![pub_a] };
    let known_a2 = TestKnownKeys { keys: vec![pub_b] };

    let (mut ab2_client, mut ab2_server) = duplex(65536);
    let (mut ba2_client, mut ba2_server) = duplex(65536);

    let ab2_init = tokio::spawn({
        let id_b = id_b.clone();
        let pub_b_c = PublicKey::from(&StaticSecret::from(secret_b2)).to_bytes();
        async move {
            ik_initiate(&mut ab2_client, &secret_a2, &pub_b_c, &id_b)
                .await
                .unwrap()
        }
    });
    let ab2_resp = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ab2_server).await.unwrap();
        ik_respond(&mut ab2_server, &secret_b2, &pre, &known_b2)
            .await
            .unwrap()
    });
    let ba2_init = tokio::spawn({
        let id_a = id_a.clone();
        let pub_a_c = PublicKey::from(&StaticSecret::from(secret_a2)).to_bytes();
        async move {
            ik_initiate(&mut ba2_client, &secret_b2, &pub_a_c, &id_a)
                .await
                .unwrap()
        }
    });
    let ba2_resp = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ba2_server).await.unwrap();
        ik_respond(&mut ba2_server, &secret_a2, &pre, &known_a2)
            .await
            .unwrap()
    });

    // Both directions must produce transports.
    let _ = ab2_init.await.unwrap();
    let _ = ab2_resp.await.unwrap();
    let ab2_resp_t = ba2_init.await.unwrap();
    let ab2_init_t = ba2_resp.await.unwrap();

    // B's table: B->A session has B as initiator, A->B has A as initiator.
    let session_ba_on_b = Session::new(id_a.clone(), ab2_resp_t, true);
    let session_ab_on_b = Session::new(id_a.clone(), ab2_init_t, false);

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

/// Peer-rejected IK maps to `error-peer-rejected-ik`.
///
/// When the responder does not know the initiator's key, `ik_initiate`
/// receives an I/O error (the responder closes the connection after
/// `UnknownKey`). The daemon maps this to `DialError::PeerRejectedIk`
/// which the router converts to the `error-peer-rejected-ik` catalog
/// key.
///
/// Falsification: map the error to the generic error instead ->
/// the assertion on the IPC error code goes RED.
#[tokio::test]
async fn peer_rejected_ik_maps_to_catalog_key() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(120);
    let (secret_b, pub_b, id_b) = gen_keypair(121);

    // The responder does NOT know A's key.
    let known_empty = TestKnownKeys { keys: vec![] };

    let (mut client, mut server) = duplex(65536);

    let init =
        tokio::spawn(async move { ik_initiate(&mut client, &secret_a, &pub_b, &id_b).await });

    let resp = tokio::spawn(async move {
        let (_, preamble) = read_preamble(&mut server).await.unwrap();
        ik_respond(&mut server, &secret_b, &preamble, &known_empty).await
    });

    let resp_result = resp.await.unwrap();
    assert!(
        matches!(resp_result, Err(lptr_secure::SecureError::UnknownKey)),
        "responder must reject with UnknownKey: {resp_result:?}"
    );

    let init_result = init.await.unwrap();
    assert!(
        init_result.is_err(),
        "initiator must fail when responder rejects"
    );

    // Verify the daemon maps this correctly.
    // The initiator gets an I/O error (stream closed), but when the
    // daemon detects the responder's UnknownKey it maps to PeerRejectedIk.
    // Test the dial_error_to_msg mapping directly.
    let ipc_msg = lptr_daemon::router::dial_error_to_msg(lptr_daemon::DialError::PeerRejectedIk);
    match ipc_msg {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => {
            assert_eq!(
                e.code,
                lptr_ipc::ERR_PEER_REJECTED_IK,
                "error code must be peer_rejected_ik, got: {}",
                e.code
            );
            assert_eq!(
                e.key, "error-peer-rejected-ik",
                "catalog key must be error-peer-rejected-ik, got: {}",
                e.key
            );
        }
        other => panic!("expected error final, got: {other:?}"),
    }
}

/// When the responder has no session task (no auto-PONG), all probes
/// time out or the channel closes. Verifies that the ping measurement
/// requires active PONGs.
#[tokio::test]
async fn ping_without_pong_times_out() {
    let (client_stream, _server_stream, init_session, _resp_session, id_a, id_b) =
        paired_ik_sessions(102, 103).await;

    // Set up the initiator side only. The responder stream is dropped,
    // which causes the initiator's reads to fail after the send.
    let init_sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let init_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let established_init = init_session.established_at();
    init_sessions.lock().unwrap().insert(init_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    init_channels
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx.clone());

    let task_sessions = Arc::clone(&init_sessions);
    let task_channels = Arc::clone(&init_channels);
    let task_peer = id_b.clone();
    tokio::spawn(async move {
        run_ik_session(
            client_stream,
            task_peer,
            established_init,
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // Drop the responder stream so the initiator gets EOF.
    drop(_server_stream);
    // Give the session task a moment to detect the closed stream.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Send one ping probe. The session task should have exited due to
    // the dropped stream, so the send or reply must fail.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let send_result = cmd_tx
        .send(SessionCmd::PingProbe {
            token: 1,
            reply: reply_tx,
        })
        .await;

    // Either the send fails (channel closed) or the reply never arrives.
    if send_result.is_ok() {
        let result = tokio::time::timeout(Duration::from_millis(500), reply_rx).await;
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "probe must time out or fail when no PONG is possible"
        );
    }
    // If send_result is Err, the session task already exited. Either way,
    // the probe did not succeed — RED condition confirmed.
}

/// When one side uses the wrong comparison direction for the
/// simultaneous-connect tie-break, the two ends disagree on which
/// session to keep. This test inverts the local_id on one side to
/// simulate the wrong comparison.
#[tokio::test]
async fn tiebreak_disagrees_when_one_side_inverts() {
    let (secret_a, pub_a, id_a) = gen_keypair(130);
    let (secret_b, pub_b, id_b) = gen_keypair(131);

    let a_is_smaller = id_a.as_bytes() < id_b.as_bytes();

    // Build two IK transports: A->B and B->A.
    let known_ab = TestKnownKeys { keys: vec![pub_a] };
    let known_ba = TestKnownKeys { keys: vec![pub_b] };

    let (mut ab_c, mut ab_s) = duplex(65536);
    let (mut ba_c, mut ba_s) = duplex(65536);

    let id_b2 = id_b.clone();
    let ab_i = tokio::spawn(async move {
        ik_initiate(&mut ab_c, &secret_a, &pub_b, &id_b2)
            .await
            .unwrap()
    });
    let ab_r = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ab_s).await.unwrap();
        ik_respond(&mut ab_s, &secret_b, &pre, &known_ab)
            .await
            .unwrap()
    });
    let id_a2 = id_a.clone();
    let ba_i = tokio::spawn(async move {
        ik_initiate(&mut ba_c, &secret_b, &pub_a, &id_a2)
            .await
            .unwrap()
    });
    let ba_r = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ba_s).await.unwrap();
        ik_respond(&mut ba_s, &secret_a, &pre, &known_ba)
            .await
            .unwrap()
    });

    let ab_it = ab_i.await.unwrap();
    let _ab_rt = ab_r.await.unwrap();
    let ba_it = ba_i.await.unwrap();
    let _ba_rt = ba_r.await.unwrap();

    // A's table: correct tie-break.
    let s_ab = Session::new(id_b.clone(), ab_it, true); // A initiated
    let s_ba_on_a = Session::new(id_b.clone(), ba_it, false); // B initiated
    let mut table_a = SessionTable::new(id_a.clone());
    table_a.insert(s_ab);
    let _ = table_a.insert(s_ba_on_a);
    let surviving_a_is_initiator = table_a.get(&id_b).unwrap().is_initiator();

    // B's table: INVERTED tie-break. We swap the local_id to the wrong
    // peer to invert the comparison direction.
    // With the correct id_b as local_id, tiebreak_keep_initiator(id_b, id_a)
    // returns id_b < id_a. By using id_a instead, we get id_a < id_a = false,
    // which is the opposite outcome when a_is_smaller.
    //
    // The simplest way to invert: give B a table with A's ID as local_id.
    // This makes the tie-break compute as if A were both local and remote,
    // which inverts the keep decision.
    let inverted_local = id_a.clone(); // WRONG: should be id_b
    let mut table_b_inverted = SessionTable::new(inverted_local);

    // Rebuild transports for B's view (need fresh sessions).
    let known_ab2 = TestKnownKeys { keys: vec![pub_a] };
    let known_ba2 = TestKnownKeys { keys: vec![pub_b] };
    let (mut ab2_c, mut ab2_s) = duplex(65536);
    let (mut ba2_c, mut ba2_s) = duplex(65536);
    let id_b3 = id_b.clone();
    let id_a3 = id_a.clone();
    let ab2_i = tokio::spawn(async move {
        ik_initiate(
            &mut ab2_c,
            &secret_a,
            &PublicKey::from(&StaticSecret::from(secret_b)).to_bytes(),
            &id_b3,
        )
        .await
        .unwrap()
    });
    let ab2_r = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ab2_s).await.unwrap();
        ik_respond(&mut ab2_s, &secret_b, &pre, &known_ab2)
            .await
            .unwrap()
    });
    let ba2_i = tokio::spawn(async move {
        ik_initiate(
            &mut ba2_c,
            &secret_b,
            &PublicKey::from(&StaticSecret::from(secret_a)).to_bytes(),
            &id_a3,
        )
        .await
        .unwrap()
    });
    let ba2_r = tokio::spawn(async move {
        let (_, pre) = read_preamble(&mut ba2_s).await.unwrap();
        ik_respond(&mut ba2_s, &secret_a, &pre, &known_ba2)
            .await
            .unwrap()
    });

    let _ = ab2_i.await.unwrap();
    let ab2_resp_t = ab2_r.await.unwrap();
    let ba2_init_t = ba2_i.await.unwrap();
    let _ = ba2_r.await.unwrap();

    // B sees: B initiated to A (ba2_init_t, is_initiator=true),
    //         A initiated to B (ab2_resp_t, is_initiator=false).
    let s_ba_on_b = Session::new(id_a.clone(), ba2_init_t, true);
    let s_ab_on_b = Session::new(id_a.clone(), ab2_resp_t, false);
    table_b_inverted.insert(s_ba_on_b);
    let _ = table_b_inverted.insert(s_ab_on_b);
    let surviving_b_is_initiator = table_b_inverted.get(&id_a).unwrap().is_initiator();

    // With the correct tie-break, both ends keep the session whose
    // initiator has the smaller ID. With the inverted comparison, the
    // two ends DISAGREE: one keeps the initiator session, the other
    // keeps the responder session.
    //
    // When a_is_smaller: correct A keeps initiator=true (A initiated),
    // correct B keeps initiator=false (A initiated, B is responder).
    // Inverted B keeps the opposite. So they disagree.
    let agree = if a_is_smaller {
        // A kept its initiator session. B should keep the session where
        // A initiated (B is responder = false). If B kept initiator=true
        // instead, they disagree.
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
/// it with a peer, establishes an IK session where the peer never
/// answers PONGs, and returns the handles needed by both test cases.
struct PingTeardownHarness {
    daemon: std::sync::Arc<lptr_daemon::Daemon>,
    id_b: DeviceId,
    secret_b: [u8; 32],
    pub_b: [u8; 32],
    established: std::time::Instant,
    _keep: tokio::io::DuplexStream, // peer stream kept alive
    _tmp: tempfile::TempDir,
}

async fn setup_ping_teardown_harness() -> PingTeardownHarness {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = std::sync::Arc::new(
        lptr_daemon::Daemon::start(tmp.path().to_path_buf()).expect("daemon start"),
    );

    let (secret_b, pub_b, id_b) = gen_keypair(150);
    {
        let mut ts = daemon.trust_store().lock().unwrap();
        let record = lptr_trust::store::PeerRecord {
            device_id: id_b.clone(),
            public_key: pub_b,
            display_name: "Peer B".to_string(),
            paired_at: 1000,
            last_seen: 1000,
            control_grant: None,
        };
        ts.insert(record).expect("insert peer record");
    }

    let own_pub =
        PublicKey::from(&StaticSecret::from(*daemon.identity().secret_key_bytes())).to_bytes();
    let own_id = daemon.identity().device_id().clone();
    let local_secret = *daemon.identity().secret_key_bytes();

    let (mut client_stream, mut server_stream) = duplex(65536);
    let known = TestKnownKeys { keys: vec![pub_b] };
    let peer_task = tokio::spawn(async move {
        ik_initiate(&mut client_stream, &secret_b, &own_pub, &own_id)
            .await
            .unwrap();
        client_stream
    });
    let (_, pre) = read_preamble(&mut server_stream).await.unwrap();
    let our_transport = ik_respond(&mut server_stream, &local_secret, &pre, &known)
        .await
        .unwrap();
    let peer_stream = peer_task.await.unwrap();

    let session = lptr_secure::session::Session::new(id_b.clone(), our_transport, false);
    let established = session.established_at();
    daemon.sessions().lock().unwrap().insert(session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    daemon
        .session_channels()
        .lock()
        .unwrap()
        .insert(id_b.clone(), cmd_tx);

    let d2 = std::sync::Arc::clone(&daemon);
    let id_b2 = id_b.clone();
    tokio::spawn(async move {
        run_ik_session(
            server_stream,
            id_b2,
            established,
            std::sync::Arc::clone(d2.sessions()),
            std::sync::Arc::clone(d2.session_channels()),
            cmd_rx,
        )
        .await;
    });

    PingTeardownHarness {
        daemon,
        id_b,
        secret_b,
        pub_b,
        established,
        _keep: peer_stream,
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
    let d_route = std::sync::Arc::clone(&h.daemon);
    let route_handle =
        tokio::spawn(async move { lptr_daemon::router::route(&d_route, "ping", &params).await });

    // Wait 2 s, then insert a replacement session and channel.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let (mut c2, mut s2) = duplex(65536);
    let known2 = TestKnownKeys {
        keys: vec![h.pub_b],
    };
    let own_pub2 =
        PublicKey::from(&StaticSecret::from(*h.daemon.identity().secret_key_bytes())).to_bytes();
    let own_id2 = h.daemon.identity().device_id().clone();
    let local_secret2 = *h.daemon.identity().secret_key_bytes();
    let secret_b = h.secret_b;
    let peer_task2 = tokio::spawn(async move {
        ik_initiate(&mut c2, &secret_b, &own_pub2, &own_id2)
            .await
            .unwrap();
        c2
    });
    let (_, pre2) = read_preamble(&mut s2).await.unwrap();
    let transport2 = ik_respond(&mut s2, &local_secret2, &pre2, &known2)
        .await
        .unwrap();
    let peer2 = peer_task2.await.unwrap();

    let new_session = lptr_secure::session::Session::new(h.id_b.clone(), transport2, false);
    let new_established = new_session.established_at();
    assert_ne!(h.established, new_established);
    h.daemon.sessions().lock().unwrap().insert(new_session);

    let (new_tx, new_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    h.daemon
        .session_channels()
        .lock()
        .unwrap()
        .insert(h.id_b.clone(), new_tx);
    let _keep2 = (peer2, s2, new_rx);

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

/// A paired peer that sends a frame with the reserved type byte 0x06
/// causes the session loop to break. The session loop drops the
/// stream (the peer reads EOF) and then removes the session table
/// entry and the channel entry.
///
/// Violation type: the reserved byte 0x06 on the control stream. The
/// type registry has no such type, so the mux refuses the frame. The
/// plaintext is a hand-built inner header, because
/// `encode_inner_header` takes a known type only.
///
/// Falsification: change `Err(_) => break` to `Err(_) => continue`
/// in the process_frame match in run_ik_session (lib.rs). The loop
/// keeps the connection alive, so the EOF read times out (Elapsed)
/// and "peer must read EOF after the violation" goes RED.
#[tokio::test]
async fn paired_session_violation_tears_down_session_and_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client_stream, mut server_stream, init_session, mut resp_session, id_a, id_b) =
        paired_ik_sessions(170, 171).await;

    // Set up the initiator side as the VICTIM: insert session, wire
    // the channel, and spawn the session loop.
    let sessions = Arc::new(Mutex::new(SessionTable::new(id_a.clone())));
    let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let established = init_session.established_at();
    sessions.lock().unwrap().insert(init_session);

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels.lock().unwrap().insert(id_b.clone(), cmd_tx);

    let task_sessions = Arc::clone(&sessions);
    let task_channels = Arc::clone(&channels);
    let task_peer = id_b.clone();
    tokio::spawn(async move {
        run_ik_session(
            client_stream,
            task_peer,
            established,
            task_sessions,
            task_channels,
            cmd_rx,
        )
        .await;
    });

    // From the PEER side, build and send the violation frame. The
    // plaintext is a 5-byte inner header with no payload. It holds
    // the reserved type byte 0x06 on the control stream.
    let mut violation_plaintext = [0u8; lptr_proto::INNER_HEADER_LEN];
    violation_plaintext[0] = 0x06;
    violation_plaintext[1..5].copy_from_slice(&lptr_proto::CONTROL_STREAM.to_be_bytes());
    let ciphertext = resp_session
        .encrypt(&violation_plaintext)
        .expect("encrypt must succeed");
    let len = (ciphertext.len() as u16).to_be_bytes();
    server_stream
        .write_all(&len)
        .await
        .expect("write len must succeed");
    server_stream
        .write_all(&ciphertext)
        .await
        .expect("write ct must succeed");
    server_stream.flush().await.expect("flush must succeed");

    // Connection teardown: the peer's next read must return EOF.
    // This is the race-free barrier: run_ik_session's cleanup
    // (Mutex locks, no .await) runs strictly before the owned
    // stream is dropped, so observing EOF proves cleanup already
    // completed. No sleep needed.
    let mut eof_buf = [0u8; 1];
    let read_result =
        tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut eof_buf)).await;
    match read_result {
        Ok(Ok(0)) => {}  // EOF: the connection closed
        Ok(Err(_)) => {} // I/O error: also acceptable (broken pipe)
        other => panic!("peer must read EOF after the violation, got: {other:?}"),
    }

    // Session teardown: the table and channel map must not hold
    // the peer. These assertions are race-free because EOF above
    // proves the session task already completed its cleanup.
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
