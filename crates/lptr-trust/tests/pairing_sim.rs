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
            |_, _| {},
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
            |_, _| {},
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

    // The responder's persisted failure counter must read exactly 1.
    {
        let mgr = mgr_b.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 1,
            "responder failure counter must be 1 after a wrong pick"
        );
    }

    // Reload the failure counter from disk to confirm persistence.
    let reloaded = FailureCounter::load(_tmp_b.path().to_path_buf());
    assert_eq!(
        reloaded.consecutive, 1,
        "persisted failure counter must be 1"
    );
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
            |_, _| {},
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
            |_, _| {},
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
            |_, _| {},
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
            |_, _| {},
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

/// A verification timeout aborts both ends with no trust record. Uses
/// a zero-second verification window so the deadline expires before
/// validate_pick runs.
#[tokio::test]
async fn verify_timeout_aborts() {
    let (secret_a, pub_a, id_a) = make_device(75);
    let (secret_b, pub_b, id_b) = make_device(76);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    // Set a zero-second verification window on the responder.
    {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.set_verification_window(std::time::Duration::from_secs(0));
    }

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
            |_, _| {},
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
            |_request_id, _cards, true_index| async move { Some(true_index) },
        )
        .await
    });

    // Both ends must abort with an error.
    let resp_result = responder.await.unwrap();
    assert!(resp_result.is_err(), "responder must abort on timeout");
    let init_result = initiator.await.unwrap();
    assert!(init_result.is_err(), "initiator must abort on timeout");

    // The archived request on the target must read state Expired.
    {
        let mgr = mgr_b.lock().unwrap();
        let recent = mgr
            .current_or_recent()
            .expect("target must have an archived request");
        assert_eq!(
            recent.state,
            lptr_trust::pairing::RequestState::Expired,
            "archived request must be Expired, not Failed"
        );
    }

    // The persisted failure counter must read zero (a timeout does
    // not count as a verification failure).
    {
        let mgr = mgr_b.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 0,
            "timeout must not increment the failure counter"
        );
        assert!(!fc.is_in_cooldown(), "timeout must not trigger a cooldown");
    }

    // No trust records on either end.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "initiator trust store must be empty");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "responder trust store must be empty");
    }
}

/// When a cooldown is active, inbound requests from any peer are
/// rejected with the same reason.
#[tokio::test]
async fn cooldown_rejects_globally() {
    let (secret_a, _pub_a, id_a) = make_device(80);
    let (secret_b, _pub_b, id_b) = make_device(81);
    let (secret_c, _pub_c, id_c) = make_device(82);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);

    // Put the target (device A) into cooldown.
    {
        let mgr = mgr_a.lock().unwrap();
        let mut fc = mgr.failure_counter().lock().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
        assert!(fc.is_in_cooldown());
    }

    // XX handshake B -> A.
    let (mut sa1, mut sb1) = duplex(65536);
    let tb1 = id_a.clone();
    let s1 = secret_b;
    let init1 = tokio::spawn(async move { handshake::xx_initiate(&mut sa1, &s1, &tb1).await });
    let r1 = secret_a;
    let resp1 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb1).await.unwrap();
        handshake::xx_respond(&mut sb1, &r1, &preamble, &AllowAll).await
    });
    let xx_b = init1.await.unwrap().unwrap();
    let _xx_b_resp = resp1.await.unwrap().unwrap();

    // XX handshake C -> A.
    let (mut sa2, mut sb2) = duplex(65536);
    let tb2 = id_a.clone();
    let s2 = secret_c;
    let init2 = tokio::spawn(async move { handshake::xx_initiate(&mut sa2, &s2, &tb2).await });
    let r2 = secret_a;
    let resp2 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb2).await.unwrap();
        handshake::xx_respond(&mut sb2, &r2, &preamble, &AllowAll).await
    });
    let xx_c = init2.await.unwrap().unwrap();
    let _xx_c_resp = resp2.await.unwrap().unwrap();

    // Both inbound requests from B and C must be rejected.
    {
        let mut mgr = mgr_a.lock().unwrap();
        let err_b = mgr.create_inbound(&id_b, xx_b.outcome, "B").unwrap_err();
        assert!(
            matches!(err_b, lptr_trust::TrustError::CooldownActive { .. }),
            "request from B must be rejected: {err_b:?}"
        );

        let err_c = mgr.create_inbound(&id_c, xx_c.outcome, "C").unwrap_err();
        assert!(
            matches!(err_c, lptr_trust::TrustError::CooldownActive { .. }),
            "request from C must be rejected: {err_c:?}"
        );
    }

    // The target can read its remaining cooldown.
    {
        let mgr = mgr_a.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert!(fc.is_in_cooldown());
        assert!(fc.remaining_cooldown().is_some());
    }
}

/// With one inbound pending, a second inbound from another peer is
/// rejected.
#[tokio::test]
async fn one_pending_per_direction() {
    let (secret_a, _pub_a, id_a) = make_device(83);
    let (secret_b, _pub_b, id_b) = make_device(84);
    let (secret_c, _pub_c, id_c) = make_device(85);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);

    // XX handshake B -> A.
    let (mut sa1, mut sb1) = duplex(65536);
    let tb1 = id_a.clone();
    let s1 = secret_b;
    let init1 = tokio::spawn(async move { handshake::xx_initiate(&mut sa1, &s1, &tb1).await });
    let r1 = secret_a;
    let resp1 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb1).await.unwrap();
        handshake::xx_respond(&mut sb1, &r1, &preamble, &AllowAll).await
    });
    let xx_b = init1.await.unwrap().unwrap();
    let _xx_b_resp = resp1.await.unwrap().unwrap();

    // XX handshake C -> A.
    let (mut sa2, mut sb2) = duplex(65536);
    let tb2 = id_a.clone();
    let s2 = secret_c;
    let init2 = tokio::spawn(async move { handshake::xx_initiate(&mut sa2, &s2, &tb2).await });
    let r2 = secret_a;
    let resp2 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb2).await.unwrap();
        handshake::xx_respond(&mut sb2, &r2, &preamble, &AllowAll).await
    });
    let xx_c = init2.await.unwrap().unwrap();
    let _xx_c_resp = resp2.await.unwrap().unwrap();

    // Create the first inbound from B. It must succeed.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_inbound(&id_b, xx_b.outcome, "B").unwrap();
    }

    // A second inbound from C must be rejected.
    {
        let mut mgr = mgr_a.lock().unwrap();
        let err = mgr.create_inbound(&id_c, xx_c.outcome, "C").unwrap_err();
        assert!(
            matches!(err, lptr_trust::TrustError::AlreadyPending),
            "second inbound must be rejected: {err:?}"
        );
    }
}

/// Run the tie-break logic for two devices with the given seeds.
/// The device with the smaller ID must keep its outbound and reject
/// the inbound. The surviving flow must complete to Paired.
async fn run_tiebreak_case(seed_a: u8, seed_b: u8) {
    let (secret_a, _pub_a, id_a) = make_device(seed_a);
    let (secret_b, _pub_b, id_b) = make_device(seed_b);
    assert_ne!(id_a, id_b, "devices must have distinct identities");

    let a_smaller = id_a.as_bytes() < id_b.as_bytes();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    // XX handshake A -> B (A is initiator).
    let (mut sa1, mut sb1) = duplex(65536);
    let init1 = {
        let s = secret_a;
        let t = id_b.clone();
        tokio::spawn(async move { handshake::xx_initiate(&mut sa1, &s, &t).await })
    };
    let resp1 = {
        let s = secret_b;
        tokio::spawn(async move {
            let (_, p) = handshake::read_preamble(&mut sb1).await.unwrap();
            handshake::xx_respond(&mut sb1, &s, &p, &AllowAll).await
        })
    };
    let xx_ab_init = init1.await.unwrap().unwrap();
    let xx_ab_resp = resp1.await.unwrap().unwrap();

    // XX handshake B -> A (B is initiator).
    let (mut sa2, mut sb2) = duplex(65536);
    let init2 = {
        let s = secret_b;
        let t = id_a.clone();
        tokio::spawn(async move { handshake::xx_initiate(&mut sa2, &s, &t).await })
    };
    let resp2 = {
        let s = secret_a;
        tokio::spawn(async move {
            let (_, p) = handshake::read_preamble(&mut sb2).await.unwrap();
            handshake::xx_respond(&mut sb2, &s, &p, &AllowAll).await
        })
    };
    let xx_ba_init = init2.await.unwrap().unwrap();
    let xx_ba_resp = resp2.await.unwrap().unwrap();

    // Create outbound on both sides first.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, xx_ab_init.outcome.clone())
            .unwrap();
    }
    {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.create_outbound(&id_a, xx_ba_init.outcome.clone())
            .unwrap();
    }

    // Create inbound on both sides. The tie-break fires here.
    let a_inbound = {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_inbound(&id_b, xx_ba_resp.outcome.clone(), "B")
    };
    let b_inbound = {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.create_inbound(&id_a, xx_ab_resp.outcome.clone(), "A")
    };

    if a_smaller {
        assert!(
            matches!(a_inbound, Err(lptr_trust::TrustError::AlreadyPending)),
            "smaller-ID end must reject the inbound: {a_inbound:?}"
        );
        assert!(
            b_inbound.is_ok(),
            "larger-ID end must accept the inbound: {b_inbound:?}"
        );
    } else {
        assert!(
            matches!(b_inbound, Err(lptr_trust::TrustError::AlreadyPending)),
            "smaller-ID end must reject the inbound: {b_inbound:?}"
        );
        assert!(
            a_inbound.is_ok(),
            "larger-ID end must accept the inbound: {a_inbound:?}"
        );
    }

    // Complete the surviving flow on the responder side (larger-ID end).
    let (resp_mgr, resp_id_hex) = if a_smaller {
        (Arc::clone(&mgr_b), b_inbound.unwrap())
    } else {
        (Arc::clone(&mgr_a), a_inbound.unwrap())
    };
    {
        let mut mgr = resp_mgr.lock().unwrap();
        let (_triple, _cards, true_index) = mgr.allow(&resp_id_hex).unwrap();
        let correct = mgr.validate_pick(&resp_id_hex, true_index).unwrap();
        assert!(correct);
        let pk = [0u8; 32];
        mgr.complete_pairing(
            &resp_id_hex,
            lptr_trust::pairing::Direction::Inbound,
            &pk,
            "resp",
        )
        .unwrap();
    }

    // Complete on the initiator side (smaller-ID end).
    let init_mgr = if a_smaller {
        Arc::clone(&mgr_a)
    } else {
        Arc::clone(&mgr_b)
    };
    let init_id_hex = {
        let mgr = init_mgr.lock().unwrap();
        mgr.current_or_recent().unwrap().id_hex()
    };
    {
        let mut mgr = init_mgr.lock().unwrap();
        let _triple = mgr.start_verification(&init_id_hex).unwrap();
        let pk = [0u8; 32];
        mgr.complete_pairing(
            &init_id_hex,
            lptr_trust::pairing::Direction::Outbound,
            &pk,
            "init",
        )
        .unwrap();
    }

    // Both trust stores hold each other.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.get(&id_b).is_some(), "A must trust B");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.get(&id_a).is_some(), "B must trust A");
    }
}

/// Both ends request each other. The tie-break keeps the flow whose
/// requester has the smaller Device ID. Runs both symmetric branches
/// with different seed pairs.
#[tokio::test]
async fn mutual_requests_tiebreak() {
    // Pass 1: seeds where A has the smaller Device ID.
    run_tiebreak_case(120, 130).await;
    // Pass 2: swap the seeds so B has the smaller Device ID.
    run_tiebreak_case(130, 120).await;
}

/// An attacker answers the XX for a target it does not own. The
/// requester's binding check aborts the flow and leaves no lingering
/// state.
#[tokio::test]
async fn spoofed_target_id_aborts() {
    let (secret_a, _pub_a, id_a) = make_device(90);
    let (secret_b, _pub_b, id_b) = make_device(100);
    // The attacker uses a key far from the target to avoid any
    // clamping coincidence.
    let (secret_c, _pub_c, id_c) = make_device(200);

    // Verify that the attacker's identity differs from the target.
    assert_ne!(id_b, id_c, "attacker must have a different identity");

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);

    // A wants to connect to B, but attacker C answers.
    let (mut sa, mut sb) = duplex(65536);
    let target = id_b.clone();
    let sec_a = secret_a;
    let sec_c = secret_c;

    let init_task =
        tokio::spawn(async move { handshake::xx_initiate(&mut sa, &sec_a, &target).await });
    let resp_task = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb).await.unwrap();
        handshake::xx_respond(&mut sb, &sec_c, &preamble, &AllowAll).await
    });

    // The initiator must detect the binding mismatch.
    let init_result = init_task.await.unwrap();
    assert!(
        init_result.is_err(),
        "initiator must fail on binding mismatch"
    );
    let _ = resp_task.await;

    // The manager must have no lingering outbound state.
    {
        let mgr = mgr_a.lock().unwrap();
        assert!(
            mgr.current_or_recent().is_none(),
            "no request must linger after a binding mismatch"
        );
    }

    // A fresh request to the real target B must succeed.
    let (mut sa2, mut sb2) = duplex(65536);
    let target2 = id_b.clone();
    let sec_a2 = secret_a;
    let sec_b2 = secret_b;

    let init2 =
        tokio::spawn(async move { handshake::xx_initiate(&mut sa2, &sec_a2, &target2).await });
    let resp2 = tokio::spawn(async move {
        let (_, preamble) = handshake::read_preamble(&mut sb2).await.unwrap();
        handshake::xx_respond(&mut sb2, &sec_b2, &preamble, &AllowAll).await
    });

    let xx_real = init2.await.unwrap().unwrap();
    let _xx_real_resp = resp2.await.unwrap().unwrap();

    // The outbound request to the real target must succeed.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, xx_real.outcome).unwrap();
    }

    // Clean: no trust record was written.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "no trust record after spoofed attempt");
    }
}

/// A happy-path pairing with a malicious display name stores a
/// sanitized name within the allowed length.
#[tokio::test]
async fn malicious_name_sanitized_in_store() {
    let (secret_a, pub_a, id_a) = make_device(95);
    let (secret_b, pub_b, id_b) = make_device(96);

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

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

    // Build a malicious name: ANSI escapes, control characters, and
    // 500 code points.
    let malicious: String = format!("\x1B[31m{}\x00\x07\x08", "A".repeat(500));

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let name_a = malicious;

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            &name_a,
            &pub_a,
            &mgr_a2,
            |_, _| {},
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
            |_, _, true_index| async move { Some(true_index) },
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();
    assert!(init_result.paired);
    assert!(resp_result.paired);

    // Check the name stored in the initiator's trust record for peer B.
    // Peer B sent a clean name, so it must pass.
    {
        let ts = ts_a.lock().unwrap();
        let rec = ts.get(&id_b).unwrap();
        assert_eq!(rec.display_name, "Device B");
    }

    // Check the name stored in the responder's trust record for peer A.
    // Peer A sent the malicious name. The stored name must be
    // sanitized and within 64 code points.
    {
        let ts = _ts_b.lock().unwrap();
        let rec = ts.get(&id_a).unwrap();
        assert!(
            !rec.display_name.contains('\x1B'),
            "ANSI escape must be stripped"
        );
        assert!(
            !rec.display_name.contains('\x00'),
            "null byte must be stripped"
        );
        assert!(
            rec.display_name.chars().count() <= 64,
            "name must be at most 64 code points, got {}",
            rec.display_name.chars().count()
        );
    }
}
