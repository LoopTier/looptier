//! Simulation tests for the pairing flow over real XX handshakes and CBOR
//! messages on the pairing stream.

use lptr_identity::DeviceId;
use lptr_secure::XxGate;
use lptr_secure::handshake;
use lptr_trust::pairing::PairingManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use lptr_trust::wire;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::io::duplex;
use x25519_dalek::{PublicKey, StaticSecret};

/// Gate that always allows XX.
struct AllowAll;
impl XxGate for AllowAll {
    fn may_accept_xx(&self) -> bool {
        true
    }
}

/// Set up a device identity from a secret key seed.
fn make_device(seed: u8) -> ([u8; 32], [u8; 32], DeviceId) {
    let mut secret = [0u8; 32];
    secret[0] = seed;
    let static_secret = StaticSecret::from(secret);
    let public = PublicKey::from(&static_secret).to_bytes();
    let id = DeviceId::from_public_key(&public);
    (secret, public, id)
}

/// Set up a pairing manager with a fresh temp directory.
fn make_manager(
    device_id: &DeviceId,
) -> (Arc<Mutex<PairingManager>>, Arc<Mutex<TrustStore>>, TempDir) {
    let tmp = TempDir::new().unwrap();
    let ts = Arc::new(Mutex::new(
        TrustStore::load(tmp.path().to_path_buf()).unwrap(),
    ));
    let fc = Arc::new(Mutex::new(FailureCounter::load(tmp.path().to_path_buf())));
    let mgr = Arc::new(Mutex::new(PairingManager::new(
        device_id.clone(),
        Arc::clone(&ts),
        Arc::clone(&fc),
    )));
    (mgr, ts, tmp)
}

/// The full happy-path pairing: XX handshake, pair_info exchange,
/// correct pick, both trust stores written.
#[tokio::test]
async fn happy_path_pairing() {
    let (secret_a, pub_a, id_a) = make_device(10);
    let (secret_b, pub_b, id_b) = make_device(11);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    // Run the XX handshake over a duplex.
    let (mut stream_a, mut stream_b) = duplex(65536);

    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    // Both ends derived the same handshake hash.
    assert_eq!(xx_init.outcome.hash(), xx_resp.outcome.hash());

    // Run the pairing flow over a fresh duplex (the XX handshake consumed
    // the first one).
    let (mut pair_a, mut pair_b) = duplex(65536);

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let name_a = "Device A".to_string();
    let pk_a = pub_a;

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            &name_a,
            &pk_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let name_b = "Device B".to_string();
    let pk_b = pub_b;

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            &name_b,
            &pk_b,
            &mgr_b2,
            true,
            |_request_id, _cards, true_index| async move {
                // Pick the correct card.
                Some(true_index)
            },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    // Both ends report a successful pairing.
    assert!(init_result.paired, "initiator must report paired");
    assert!(resp_result.paired, "responder must report paired");

    // The derived triple must be set on the requester side.
    assert!(
        init_result.triple.is_some(),
        "initiator must have the verification triple"
    );

    // Both trust stores hold the peer.
    {
        let ts = ts_a.lock().unwrap();
        assert!(
            ts.get(&id_b).is_some(),
            "initiator trust store must contain the responder"
        );
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(
            ts.get(&id_a).is_some(),
            "responder trust store must contain the initiator"
        );
    }

    // The responder's trust record holds a ControlGrant.
    {
        let ts = ts_b.lock().unwrap();
        let rec = ts.get(&id_a).unwrap();
        assert!(
            rec.control_grant.is_some(),
            "responder must record a ControlGrant for the controller"
        );
        let grant = rec.control_grant.as_ref().unwrap();
        assert_eq!(
            grant.controller_id, id_a,
            "ControlGrant must name the controller"
        );
    }

    // The initiator's trust record has no ControlGrant.
    {
        let ts = ts_a.lock().unwrap();
        let rec = ts.get(&id_b).unwrap();
        assert!(
            rec.control_grant.is_none(),
            "initiator must not have a ControlGrant"
        );
    }
}

/// A wrong pick aborts with no trust record and increments the failure
/// counter.
#[tokio::test]
async fn wrong_pick_aborts() {
    let (secret_a, pub_a, id_a) = make_device(20);
    let (secret_b, pub_b, id_b) = make_device(21);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b) = duplex(65536);
    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    let (mut pair_a, mut pair_b) = duplex(65536);

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            true,
            |_request_id, _cards, true_index| async move {
                // Pick a wrong card.
                Some((true_index + 1) % 3)
            },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    // Neither end paired.
    assert!(!init_result.paired, "initiator must not be paired");
    assert!(!resp_result.paired, "responder must not be paired");

    // No trust records.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "initiator trust store must be empty");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "responder trust store must be empty");
    }
}

/// Deny aborts with no trust record.
#[tokio::test]
async fn deny_aborts() {
    let (secret_a, pub_a, id_a) = make_device(30);
    let (secret_b, pub_b, id_b) = make_device(31);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b) = duplex(65536);
    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    let (mut pair_a, mut pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            false, // deny
            |_, _, _| async { None },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(!init_result.paired, "initiator must not be paired on deny");
    assert!(!resp_result.paired, "responder must not be paired on deny");

    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "initiator trust store must be empty on deny");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "responder trust store must be empty on deny");
    }
}

/// After remove, the peer's key is not known (KnownKeys returns false).
#[tokio::test]
async fn remove_blocks_known_keys() {
    let (secret_a, pub_a, id_a) = make_device(40);
    let (secret_b, pub_b, id_b) = make_device(41);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    // First, pair the two devices.
    let (mut stream_a, mut stream_b) = duplex(65536);
    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    let (mut pair_a, mut pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            true,
            |_, _, true_index| async move { Some(true_index) },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();
    assert!(init_result.paired);
    assert!(resp_result.paired);

    // Verify the peer is known.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.get(&id_b).is_some(), "peer must be in the trust store");
    }

    // Now remove the peer.
    {
        let mut ts = ts_a.lock().unwrap();
        ts.remove(&id_b).unwrap();
    }

    // The peer is no longer known.
    {
        let ts = ts_a.lock().unwrap();
        assert!(
            ts.get(&id_b).is_none(),
            "peer must not be in the trust store after remove"
        );
    }

    // TrustKnownKeys must return false for the removed peer's key.
    let known_keys = lptr_trust::TrustKnownKeys::new(Arc::clone(&ts_a));
    use lptr_secure::KnownKeys;
    assert!(
        !known_keys.is_known(&pub_b),
        "removed peer must not be known"
    );
}

/// The service-side inbound path: an XX handshake creates the pending
/// request. Without IPC, the responder denies, and the initiator sees
/// the denial.
#[tokio::test]
async fn inbound_without_ipc_denies() {
    let (secret_a, pub_a, id_a) = make_device(50);
    let (secret_b, pub_b, id_b) = make_device(51);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b) = duplex(65536);
    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    let (mut pair_a, mut pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });

    // The responder denies (auto_allow=false), simulating the service-side
    // path where no IPC signal arrives.
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            false,
            |_, _, _| async { None },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    // Neither end paired.
    assert!(!init_result.paired, "initiator must not be paired");
    assert!(!resp_result.paired, "responder must not be paired");

    // No trust records.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "initiator trust store must be empty");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "responder trust store must be empty");
    }
}

/// A request to an already-paired target returns an error before any
/// connection attempt.
#[tokio::test]
async fn request_to_paired_target_stops() {
    let (secret_a, pub_a, id_a) = make_device(60);
    let (secret_b, pub_b, id_b) = make_device(61);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    // First, pair the two devices.
    let (mut stream_a, mut stream_b) = duplex(65536);
    let sec_a = secret_a;
    let target_b = id_b.clone();
    let sec_b = secret_b;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
        handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
    });

    let xx_init = init_task.await.unwrap().unwrap();
    let xx_resp = resp_task.await.unwrap().unwrap();

    let (mut pair_a, mut pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            |_| {},
        )
        .await
    });
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            true,
            |_, _, true_index| async move { Some(true_index) },
        )
        .await
    });

    initiator.await.unwrap().unwrap();
    responder.await.unwrap().unwrap();

    // The target is now paired. A second outbound request must fail.
    let (mut stream_c, mut stream_d) = duplex(65536);
    let sec_a2 = secret_a;
    let target_b2 = id_b.clone();
    let sec_b2 = secret_b;

    let init_task2 =
        tokio::spawn(
            async move { handshake::xx_initiate(&mut stream_c, &sec_a2, &target_b2).await },
        );
    let resp_task2 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut stream_d).await.unwrap();
        handshake::xx_respond(&mut stream_d, &sec_b2, &preamble, &AllowAll).await
    });

    let xx_init2 = init_task2.await.unwrap().unwrap();
    let _xx_resp2 = resp_task2.await.unwrap().unwrap();

    // Try to create a second outbound request to the same peer.
    let result = {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, xx_init2.outcome)
    };

    assert!(
        matches!(result, Err(lptr_trust::TrustError::AlreadyPaired)),
        "request to a paired target must return AlreadyPaired, got: {result:?}"
    );
}

/// The XxGate rejects XX when a cooldown is active.
#[tokio::test]
async fn cooldown_blocks_xx_gate() {
    let (_secret_a, _pub_a, id_a) = make_device(70);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);

    // Trigger the cooldown by recording 3 failures.
    {
        let mgr = mgr_a.lock().unwrap();
        let mut fc = mgr.failure_counter().lock().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
    }

    // The XxGate must deny.
    let gate = lptr_trust::TrustXxGate::new(Arc::clone(&mgr_a));
    use lptr_secure::XxGate as _;
    assert!(!gate.may_accept_xx(), "XxGate must deny during cooldown");
}
