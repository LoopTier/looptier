//! Simulation tests for the pairing flow over real XX handshakes and CBOR
//! messages on the pairing stream.

use lptr_identity::DeviceId;
use lptr_secure::XxGate;
use lptr_secure::handshake;
use lptr_trust::pairing::PairingManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use lptr_trust::wire;
use lptr_trust::wire::ResponderDecision;
use std::os::unix::fs::PermissionsExt;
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_request_id, _cards, true_index| async move {
                // Pick the correct card.
                Some(true_index)
            },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_request_id, _cards, true_index| async move {
                // Pick a wrong card.
                Some((true_index + 1) % 3)
            },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Deny }, // deny
            |_, _, _| async { None },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Deny },
            |_, _, _| async { None },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_request_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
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

// ---------------------------------------------------------------------------
// External-decision simulation tests
// ---------------------------------------------------------------------------

/// An external decision (Allow) that arrives after a short delay proceeds
/// to verification and completes the pairing.
///
/// Falsification: make the decision future resolve to Deny immediately
/// instead of Allow after the delay -> the allow-path assertion
/// (`resp_result.paired`) goes RED.
#[tokio::test]
async fn external_decision_allow_after_delay() {
    let (secret_a, pub_a, id_a) = make_device(110);
    let (secret_b, pub_b, id_b) = make_device(111);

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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);

    let responder = tokio::spawn(async move {
        // The decision arrives after 100 ms, simulating a human delay.
        let delayed_allow = async {
            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
            ResponderDecision::Allow
        };
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            delayed_allow,
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        init_result.paired,
        "initiator must be paired after delayed allow"
    );
    assert!(
        resp_result.paired,
        "responder must be paired after delayed allow"
    );

    {
        let ts = ts_a.lock().unwrap();
        assert!(
            ts.get(&id_b).is_some(),
            "initiator trust store must hold responder"
        );
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(
            ts.get(&id_a).is_some(),
            "responder trust store must hold initiator"
        );
    }
}

/// An external Deny decision sends PairDeny and leaves no trust record.
///
/// Falsification: change the decision future to Allow -> the not-paired
/// assertion goes RED (the pick callback returns the correct card).
#[tokio::test]
async fn external_decision_deny() {
    let (secret_a, pub_a, id_a) = make_device(112);
    let (secret_b, pub_b, id_b) = make_device(113);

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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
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
            async { ResponderDecision::Deny },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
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

/// A decision that never arrives causes a pending-window timeout.
/// The responder sends PairDeny and no trust record appears.
///
/// Falsification: make the decision resolve immediately with Allow
/// instead of hanging -> the not-paired assertion goes RED (the
/// pick callback returns the correct card).
#[tokio::test(start_paused = true)]
async fn external_decision_timeout() {
    let (secret_a, pub_a, id_a) = make_device(114);
    let (secret_b, pub_b, id_b) = make_device(115);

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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);

    // The decision future never resolves. Time is paused, so the
    // pending-window timeout inside run_responder does not fire
    // until we advance time below. The initiator also waits with
    // the full pending window as its read timeout, so both sides
    // advance together.
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    // Let the spawned tasks reach their await points.
    tokio::task::yield_now().await;

    // Advance past the pending window. The responder fires first
    // (its remaining window <= PENDING_WINDOW_SECS), sends PairDeny,
    // and the initiator receives it within its own read timeout.
    tokio::time::advance(std::time::Duration::from_secs(
        lptr_trust::pairing::PENDING_WINDOW_SECS + 1,
    ))
    .await;

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        !init_result.paired,
        "initiator must not be paired on timeout"
    );
    assert!(
        !resp_result.paired,
        "responder must not be paired on timeout"
    );

    {
        let ts = ts_a.lock().unwrap();
        assert!(
            ts.is_empty(),
            "initiator trust store must be empty on timeout"
        );
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(
            ts.is_empty(),
            "responder trust store must be empty on timeout"
        );
    }
}

/// The responder detects the requester's stream drop during the
/// pending window and aborts within a bounded time.
///
/// Falsification: remove the peer-read arm from the responder's
/// decision select -> the test times out (RED).
#[tokio::test(start_paused = true)]
async fn responder_detects_requester_abort() {
    let (secret_a, _pub_a, id_a) = make_device(120);
    let (secret_b, pub_b, id_b) = make_device(121);

    let (_mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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

    // The initiator sends pair_info and then drops the stream (abort).
    let initiator = tokio::spawn(async move {
        let peer_id = xx_init.outcome.remote_device_id();
        let mut session =
            lptr_secure::session::Session::new_pairing(peer_id.clone(), xx_init.transport, true);
        let pairing_stream_id = session.mux_mut().open_stream().unwrap();
        let open_frame = session
            .mux()
            .build_open_stream(pairing_stream_id, "pairing")
            .unwrap();
        // Send the open frame.
        use tokio::io::AsyncWriteExt;
        let ct = session.encrypt(&open_frame).unwrap();
        let len = (ct.len() as u32).to_be_bytes();
        pair_a.write_all(&len).await.unwrap();
        pair_a.write_all(&ct).await.unwrap();
        pair_a.flush().await.unwrap();

        // Send pair_info.
        let msg = wire::encode_msg(&lptr_trust::wire::PairingMsg::PairInfo {
            display_name: "Device A".to_string(),
        })
        .unwrap();
        let data_frame = session
            .mux()
            .build_data_frame(pairing_stream_id, &msg)
            .unwrap();
        let ct = session.encrypt(&data_frame).unwrap();
        let len = (ct.len() as u32).to_be_bytes();
        pair_a.write_all(&len).await.unwrap();
        pair_a.write_all(&ct).await.unwrap();
        pair_a.flush().await.unwrap();

        // Wait a moment then drop the stream (simulating abort).
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        drop(pair_a);
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            // The decision future never resolves. The peer-read arm
            // detects the stream drop and aborts the request.
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    // Let tasks run. The initiator drops after 500 ms.
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(1)).await;

    initiator.await.unwrap();

    // The responder must complete within a bounded time (not the full
    // pending window). Give it 5 seconds of simulated time.
    tokio::time::advance(std::time::Duration::from_secs(5)).await;

    let resp_result = tokio::time::timeout(std::time::Duration::from_secs(5), responder)
        .await
        .expect("responder must not hang for the full pending window")
        .unwrap();

    match resp_result {
        Ok(r) => assert!(!r.paired, "responder must not be paired after abort"),
        Err(_) => { /* An error is also acceptable: the stream broke. */ }
    }
}

/// A silent responder that never sends verify_start must not hold the
/// initiator's slot open beyond the pending window. The outer overall
/// timeout caps the total wait.
///
/// Falsification: remove the outer tokio::time::timeout around the
/// recv_pairing_msg_timed call -> the test times out (RED).
#[tokio::test(start_paused = true)]
async fn initiator_silent_peer_overall_bound() {
    let (secret_a, pub_a, id_a) = make_device(130);
    let (secret_b, pub_b, id_b) = make_device(131);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator runs the normal flow.
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    // The responder sends pair_info, creates the inbound request,
    // then sits in a loop that NEVER sends verify_start. The
    // decision future never resolves.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    tokio::task::yield_now().await;

    // Advance past the pending window.
    tokio::time::advance(std::time::Duration::from_secs(
        lptr_trust::pairing::PENDING_WINDOW_SECS + 5,
    ))
    .await;

    let init_result = initiator.await.unwrap();
    // The responder also fires (its decision timeout, which triggers
    // PairDeny and the initiator reads it or times out).
    let _ = responder.await;

    // The initiator must have exited with an error or with paired=false.
    match init_result {
        Ok(r) => assert!(!r.paired, "initiator must not be paired on timeout"),
        Err(_) => { /* timeout error is acceptable */ }
    }
}

/// The initiator receives verify_start (and can show the triple)
/// BEFORE the responder's decide callback runs. The decide callback
/// blocks on a channel until the initiator's on_verify fires, which
/// proves the ordering: verify_start is sent (and received) before
/// the pick.
///
/// Falsification: revert the verify_start ordering (send after pick
/// instead of before) -> the decide callback blocks forever waiting
/// for on_verify, which never fires because verify_start was never
/// sent -> the test times out (RED).
#[tokio::test]
async fn verify_start_before_decide_callback() {
    let (secret_a, pub_a, id_a) = make_device(140);
    let (secret_b, pub_b, id_b) = make_device(141);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator's on_verify sends a signal on this channel.
    // The responder's decide callback waits for it before returning
    // the pick. If verify_start is sent after the decide callback,
    // the decide callback blocks forever and the test times out.
    let (verify_seen_tx, verify_seen_rx) = tokio::sync::oneshot::channel::<()>();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            move |_request_id, _triple| {
                let _ = verify_seen_tx.send(());
            },
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();

    // Allow immediately.
    let _ = decision_tx.send(ResponderDecision::Allow);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            move |_id, _cards, true_index| {
                async move {
                    // Block until the initiator's on_verify fires.
                    // This proves verify_start reached the initiator
                    // before the decide callback returns the pick.
                    let _ = verify_seen_rx.await;
                    Some(true_index)
                }
            },
            |_| {},
        )
        .await
    });

    // The test must complete within 10 seconds. If the ordering is
    // wrong, the decide callback blocks forever.
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let init_result = initiator.await.unwrap().unwrap();
        let resp_result = responder.await.unwrap().unwrap();
        (init_result, resp_result)
    })
    .await;

    let (init_result, resp_result) = result.expect(
        "the flow must complete within 10 s; if it times out, \
         verify_start was sent after the decide callback",
    );

    assert!(init_result.paired, "initiator must be paired");
    assert!(resp_result.paired, "responder must be paired");
    assert!(
        init_result.triple.is_some(),
        "initiator must have the triple"
    );
}

/// When the initiator's pending window times out with a silent
/// responder, the outbound slot must reach a terminal state.
///
/// Falsification: drop the cleanup in the timeout path -> the
/// outbound slot stays Pending forever -> RED.
#[tokio::test(start_paused = true)]
async fn initiator_timeout_cleans_outbound_slot() {
    let (secret_a, pub_a, id_a) = make_device(150);
    let (secret_b, pub_b, id_b) = make_device(151);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Track the request ID from the initiator.
    let req_id_holder: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let holder = Arc::clone(&req_id_holder);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            move |request_id: &str| {
                if let Ok(mut h) = holder.lock() {
                    *h = Some(request_id.to_string());
                }
            },
            |_, _| {},
        )
        .await
    });

    // The responder exchanges pair_info then never sends verify_start.
    // It also never sends decision. The initiator waits for the
    // pending window and then times out.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    tokio::task::yield_now().await;

    // Advance past the pending window.
    tokio::time::advance(std::time::Duration::from_secs(
        lptr_trust::pairing::PENDING_WINDOW_SECS + 5,
    ))
    .await;

    let init_result = initiator.await.unwrap();
    let _ = responder.await;

    // The initiator must have errored or returned not-paired.
    match init_result {
        Ok(r) => assert!(!r.paired, "must not be paired on timeout"),
        Err(_) => { /* timeout error is acceptable */ }
    }

    // The outbound slot must be in a terminal state (not Pending).
    let req_id = req_id_holder.lock().unwrap().clone();
    if let Some(id) = req_id {
        let mgr = mgr_a.lock().unwrap();
        // find returns None for a slot that was archived (terminal).
        // A Pending slot would still be found.
        let found = mgr.find(&id);
        // The slot was either archived (None) or in a non-Pending
        // terminal state.
        if let Some(req) = found {
            assert_ne!(
                req.state.to_string(),
                "pending",
                "outbound slot must not stay pending after timeout"
            );
        }
        // else: slot was archived, which is the desired terminal state.
    }
}

/// Deny on a Verifying request returns WrongState, not success.
///
/// Falsification: remove the state guard from deny() -> the deny
/// succeeds on a Verifying request -> RED.
#[test]
fn deny_verifying_request_returns_wrong_state() {
    let (_, pub_b, _id_b) = make_device(160);
    let (_tmp, mgr, _ts) = {
        let (_, _, id_a) = make_device(161);
        let (mgr, ts, tmp) = make_manager(&id_a);
        (tmp, mgr, ts)
    };

    let peer_id = DeviceId::from_public_key(&pub_b);
    let outcome = lptr_secure::HandshakeOutcome::from_parts([0u8; 32], pub_b, [0u8; 32]);

    // Create an inbound pending request.
    let request_id = {
        let mut m = mgr.lock().unwrap();
        m.create_inbound(&peer_id, outcome, "peer-b").unwrap()
    };

    // Move the request to Verifying by calling allow().
    {
        let mut m = mgr.lock().unwrap();
        let _ = m.allow(&request_id).unwrap();
    }

    // Verify the request is now Verifying.
    {
        let m = mgr.lock().unwrap();
        let req = m.find(&request_id).expect("request must exist");
        assert_eq!(req.state.to_string(), "verifying");
    }

    // Deny must fail with WrongState.
    {
        let mut m = mgr.lock().unwrap();
        let result = m.deny(&request_id);
        assert!(result.is_err(), "deny on a Verifying request must fail");
        match result.unwrap_err() {
            lptr_trust::TrustError::WrongState {
                state, expected, ..
            } => {
                assert_eq!(state, "verifying");
                assert_eq!(expected, "pending");
            }
            other => panic!("expected WrongState, got: {other:?}"),
        }
    }

    // A Pending request must still be deniable.
    let outcome2 = lptr_secure::HandshakeOutcome::from_parts([1u8; 32], pub_b, [1u8; 32]);
    // Cancel the old request first.
    {
        let mut m = mgr.lock().unwrap();
        let _ = m.cancel(&request_id);
    }
    let id2 = {
        let mut m = mgr.lock().unwrap();
        m.create_inbound(&peer_id, outcome2, "peer-b").unwrap()
    };
    {
        let mut m = mgr.lock().unwrap();
        let result = m.deny(&id2);
        assert!(result.is_ok(), "deny on a Pending request must succeed");
    }
}

/// The initiator's user cancel during the pending window sends PairCancel
/// on the wire. The responder receives it and ends the request as
/// cancelled, not as a protocol error.
///
/// Falsification: drop the PairCancel handling in the responder's
/// peer-read arm -> the responder treats the DATA frame as a protocol
/// error -> RED.
#[tokio::test]
async fn initiator_cancel_during_pending_reaches_responder() {
    let (secret_a, pub_a, id_a) = make_device(170);
    let (secret_b, pub_b, id_b) = make_device(171);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Create a cancel channel. The test fires it after a short delay.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            cancel_rx,
            |_| {},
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
            // The decision future never resolves. The cancel must
            // arrive before the decision timeout fires.
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    // Let the pair_info exchange complete, then cancel.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let _ = cancel_tx.send(());

    // Both tasks must complete within a bounded time.
    let timeout = std::time::Duration::from_secs(5);

    let init_result = tokio::time::timeout(timeout, initiator)
        .await
        .expect("initiator must not hang after cancel")
        .unwrap()
        .expect("initiator must not error on cancel");

    let resp_result = tokio::time::timeout(timeout, responder)
        .await
        .expect("responder must not hang after cancel")
        .unwrap();

    assert!(
        !init_result.paired,
        "initiator must not be paired after cancel"
    );

    // The responder must complete without a protocol error. It may
    // return Ok(not paired) or an IO error (stream closed), but NOT
    // a protocol-error TrustError.
    match resp_result {
        Ok(r) => assert!(!r.paired, "responder must not be paired after cancel"),
        Err(e) => {
            let msg = e.to_string();
            assert!(
                !msg.contains("protocol error"),
                "responder must not report a protocol error on PairCancel; got: {msg}"
            );
        }
    }
}

/// Cancel during the verification window (after verify_start) must
/// send PairCancel, abort the responder's decide callback, and leave
/// no trust record on either side.
///
/// Falsification: drop the verification-wait cancel arm -> the cancel
/// signal is ignored and the test times out (RED).
#[tokio::test]
async fn cancel_during_verification_no_trust() {
    let (secret_a, pub_a, id_a) = make_device(180);
    let (secret_b, pub_b, id_b) = make_device(181);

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

    // Create a cancel channel. The test fires it after on_verify,
    // which means verify_start has arrived and we are in the
    // verification window.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_verify = Arc::clone(&cancel_tx);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            cancel_rx,
            |_| {},
            move |_request_id, _triple| {
                // Fire the cancel the moment on_verify runs. This puts
                // us firmly inside the verification window.
                if let Ok(mut guard) = cancel_for_verify.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(());
                }
            },
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    let _ = decision_tx.send(ResponderDecision::Allow);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            |_id, _cards, true_index| async move {
                // Simulate a slow human: wait 2 seconds before picking.
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                Some(true_index)
            },
            |_| {},
        )
        .await
    });

    let timeout = std::time::Duration::from_secs(10);

    let init_result = tokio::time::timeout(timeout, initiator)
        .await
        .expect("initiator must not hang")
        .unwrap()
        .expect("initiator must not error");

    let resp_result = tokio::time::timeout(timeout, responder)
        .await
        .expect("responder must not hang")
        .unwrap();

    // The initiator must be cancelled, not paired.
    assert!(!init_result.paired, "initiator must not be paired");
    assert!(init_result.cancelled, "initiator must report cancelled");

    // The responder must not be paired either.
    match resp_result {
        Ok(r) => assert!(!r.paired, "responder must not be paired"),
        Err(_) => { /* IO error from stream close is acceptable */ }
    }

    // Neither trust store must hold the peer.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "initiator trust store must be empty");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "responder trust store must be empty");
    }
}

// ---------------------------------------------------------------------------
// Chunked stream adapter (test-only)
// ---------------------------------------------------------------------------

/// A test-only wrapper that delivers at most `chunk_size` bytes per
/// `poll_read` and inserts one `Pending` wake between chunks. This
/// forces partial reads on the underlying stream so the cancel-safe
/// `FrameReader` path is exercised deterministically.
///
/// Without this adapter, `tokio::io::duplex` delivers a frame in one
/// read, so `read_exact` inside a `select!` arm never gets cancelled
/// mid-frame. The chunking makes every multi-byte read span multiple
/// polls, which triggers the cancel path when another select arm wins.
struct ChunkedStream<S> {
    inner: S,
    chunk_size: usize,
    /// When true, the next poll_read returns Pending once (then toggles
    /// to false). This simulates an I/O delay between chunks.
    yield_next: bool,
    waker_stored: bool,
}

impl<S> ChunkedStream<S> {
    fn new(inner: S, chunk_size: usize) -> Self {
        Self {
            inner,
            chunk_size,
            yield_next: false,
            waker_stored: false,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ChunkedStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();

        // Insert one Pending between chunks so the select can race.
        if me.yield_next && !me.waker_stored {
            me.waker_stored = true;
            me.yield_next = false;
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        me.waker_stored = false;

        // Limit the read to chunk_size bytes.
        let max = buf.remaining().min(me.chunk_size);
        let mut limited = buf.take(max);
        let result = std::pin::Pin::new(&mut me.inner).poll_read(cx, &mut limited);
        let filled = limited.filled().len();
        if filled > 0 {
            // Advance the outer buffer by the bytes the inner read
            // filled.
            unsafe { buf.assume_init(filled) };
            buf.advance(filled);
            me.yield_next = true;
        }
        result
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ChunkedStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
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

/// 50-iteration cancel-vs-pick race with a chunking adapter. The
/// responder's stream delivers at most N bytes per `poll_read`
/// (N = 1..3, varied per iteration) and inserts `Pending` between
/// chunks. This forces partial reads so the cancel-safe `FrameReader`
/// is exercised deterministically.
///
/// The two-phase completion protocol guarantees: the target writes
/// trust ONLY after receiving PairAck. When the cancel wins the race,
/// the initiator sends PairCancel instead of PairAck, so the target
/// never writes trust. If exactly one side has a record, it must be
/// the REQUESTER (the safe direction), never the TARGET.
///
/// Falsification: move `complete_pairing` on the responder back
/// before the PairAck wait. The target writes trust before the ack
/// and a cancel that arrives between verify_result and pair_ack
/// leaves the target paired and the requester empty. The assertion
/// fails:
/// "iteration N: target has trust without requester (a_empty=true,
/// b_empty=false)".
#[tokio::test]
async fn cancel_race_50_iterations_never_asymmetric() {
    for iteration in 0..50u64 {
        // Use wrapping arithmetic for the seed to stay in u8 range.
        let seed_a = ((iteration * 2) % 256) as u8;
        let seed_b = ((iteration * 2 + 1) % 256) as u8;
        let (secret_a, pub_a, id_a) = make_device(seed_a);
        let (secret_b, pub_b, id_b) = make_device(seed_b);

        let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
        let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

        let (mut stream_a, mut stream_b) = duplex(65536);
        let sec_a = secret_a;
        let target_b = id_b.clone();
        let sec_b = secret_b;

        let init_task =
            tokio::spawn(
                async move { handshake::xx_initiate(&mut stream_a, &sec_a, &target_b).await },
            );
        let resp_task = tokio::spawn(async move {
            let (_, preamble) = handshake::read_preamble(&mut stream_b).await.unwrap();
            handshake::xx_respond(&mut stream_b, &sec_b, &preamble, &AllowAll).await
        });

        let xx_init = init_task.await.unwrap().unwrap();
        let xx_resp = resp_task.await.unwrap().unwrap();

        let (mut pair_a, pair_b) = duplex(65536);
        let mgr_a2 = Arc::clone(&mgr_a);
        let id_b2 = id_b.clone();

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
        let cancel_for_verify = Arc::clone(&cancel_tx);

        // Randomised cancel delay around the crossing point.
        let delay_ms = (iteration % 7) * 5 + (iteration % 3);

        let initiator = tokio::spawn(async move {
            wire::run_initiator(
                &mut pair_a,
                xx_init,
                &id_b2,
                "Device A",
                &pub_a,
                &mgr_a2,
                cancel_rx,
                |_| {},
                move |_request_id, _triple| {
                    let delay = delay_ms;
                    let tx = cancel_for_verify.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        if let Ok(mut guard) = tx.lock()
                            && let Some(sender) = guard.take()
                        {
                            let _ = sender.send(());
                        }
                    });
                },
            )
            .await
        });

        let mgr_b2 = Arc::clone(&mgr_b);
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        let _ = decision_tx.send(ResponderDecision::Allow);

        let pick_delay_ms = 30 + (iteration % 5) * 8;
        let chunk_size = (iteration % 3) as usize + 1;
        let mut chunked_b = ChunkedStream::new(pair_b, chunk_size);

        let responder = tokio::spawn(async move {
            wire::run_responder(
                &mut chunked_b,
                xx_resp,
                "Device B",
                &pub_b,
                &mgr_b2,
                async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
                move |_id, _cards, true_index| async move {
                    tokio::time::sleep(std::time::Duration::from_millis(pick_delay_ms)).await;
                    Some(true_index)
                },
                |_| {},
            )
            .await
        });

        let timeout = std::time::Duration::from_secs(10);

        let init_result = tokio::time::timeout(timeout, initiator)
            .await
            .unwrap_or_else(|_| panic!("iteration {iteration}: initiator hung"))
            .unwrap();

        let _resp_result = tokio::time::timeout(timeout, responder)
            .await
            .unwrap_or_else(|_| panic!("iteration {iteration}: responder hung"))
            .unwrap();

        let a_empty = ts_a.lock().unwrap().is_empty();
        let b_empty = ts_b.lock().unwrap().is_empty();

        // Directional invariant: the target must NEVER have trust
        // without the requester. A one-sided requester record (the
        // ack was lost on the wire) is the safe direction.
        assert!(
            !a_empty || b_empty,
            "iteration {iteration}: target has trust without requester \
             (a_empty={a_empty}, b_empty={b_empty})"
        );

        if a_empty && b_empty {
            match init_result {
                Ok(r) => assert!(!r.paired, "iteration {iteration}: must not be paired"),
                Err(_) => { /* error is acceptable */ }
            }
        }
    }
}

/// When the initiator's PairAck is lost on the wire (the
/// DropWritesAfter wrapper silently discards it), the requester is
/// paired and the target is not. This is the safe direction: the
/// target never wrote a ControlGrant.
///
/// Falsification: let the responder call `complete_pairing` before
/// waiting for PairAck. The target writes trust even without an ack.
/// The assertion "target must not be paired (no ack received)" fails.
#[tokio::test]
async fn ack_lost_leaves_requester_paired_target_empty() {
    let (secret_a, pub_a, id_a) = make_device(160);
    let (secret_b, pub_b, id_b) = make_device(161);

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

    let (pair_a, mut pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Wrap the initiator's stream in DropWritesAfter. The initiator
    // sends: open_stream frame, pair_info frame, and PairAck frame.
    // Each encrypted frame is a 4-byte length + ciphertext (plaintext
    // + 16 bytes AEAD tag). The open_stream and pair_info frames use
    // around 120 bytes total. Set the limit just above that so the
    // PairAck frame is silently discarded.
    let mut drop_stream = DropWritesAfter::new(pair_a, 108);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut drop_stream,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    let _ = decision_tx.send(ResponderDecision::Allow);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let timeout = std::time::Duration::from_secs(10);
    let init_result = tokio::time::timeout(timeout, initiator)
        .await
        .expect("initiator must not hang")
        .unwrap();
    let resp_result = tokio::time::timeout(timeout, responder)
        .await
        .expect("responder must not hang")
        .unwrap();

    // The initiator wrote trust (complete_pairing runs before
    // the PairAck send, which was silently dropped).
    let a_has_trust = !ts_a.lock().unwrap().is_empty();
    assert!(a_has_trust, "requester must have trust");

    // The target must NOT have trust: the ack was dropped.
    let b_has_trust = !ts_b.lock().unwrap().is_empty();
    assert!(!b_has_trust, "target must not be paired (no ack received)");

    // The initiator reports paired (complete_pairing succeeded and
    // the PairAck write appeared to succeed from its perspective).
    match init_result {
        Ok(r) => assert!(r.paired, "initiator must be paired"),
        Err(_) => { /* stream error after trust write is acceptable */ }
    }

    // The responder must report not paired.
    match resp_result {
        Ok(r) => assert!(!r.paired, "responder must not be paired"),
        Err(_) => { /* EOF/timeout is acceptable */ }
    }
}

/// A cancel that arrives between verify_result (ok=true) and the
/// initiator's PairAck must prevent both sides from writing trust.
/// The initiator checks cancel_rx before calling complete_pairing
/// and sends PairCancel instead of PairAck.
///
/// Falsification: remove the cancel_rx.try_recv() check before
/// complete_pairing in the initiator. The initiator writes trust
/// and sends PairAck despite the cancel. The assertion "requester
/// trust store must be empty" fails.
#[tokio::test]
async fn cancel_between_verify_result_and_ack_both_empty() {
    let (secret_a, pub_a, id_a) = make_device(170);
    let (secret_b, pub_b, id_b) = make_device(171);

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

    // Fire the cancel immediately in on_verify. The cancel_rx
    // resolves before the verification select starts polling.
    // The select sees cancel_rx ready (verify_result has not
    // arrived yet) and takes the UserCancel path, which sends
    // PairCancel instead of PairAck. The try_recv check is
    // defense-in-depth for the rare case where both arms resolve
    // in the same poll and the select picks read_fut first.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_verify = Arc::clone(&cancel_tx);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            cancel_rx,
            |_| {},
            move |_request_id, _triple| {
                if let Ok(mut g) = cancel_for_verify.lock()
                    && let Some(tx) = g.take()
                {
                    let _ = tx.send(());
                }
            },
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    let _ = decision_tx.send(ResponderDecision::Allow);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let timeout = std::time::Duration::from_secs(10);
    let init_result = tokio::time::timeout(timeout, initiator)
        .await
        .expect("initiator must not hang")
        .unwrap();
    let _resp_result = tokio::time::timeout(timeout, responder)
        .await
        .expect("responder must not hang");

    // Both trust stores must be empty: the cancel arrived before
    // the initiator's complete_pairing, so no PairAck was sent.
    let a_empty = ts_a.lock().unwrap().is_empty();
    let b_empty = ts_b.lock().unwrap().is_empty();
    assert!(a_empty, "requester trust store must be empty");
    assert!(b_empty, "target trust store must be empty");

    // The initiator must report cancelled.
    match init_result {
        Ok(r) => {
            assert!(!r.paired, "initiator must not be paired");
            assert!(r.cancelled, "initiator must report cancelled");
        }
        Err(_) => { /* error is acceptable */ }
    }
}

/// The pre-complete_pairing drain must catch a PairCancel frame that
/// arrived while the decide callback was running but lost the select
/// race. When the decide callback returns the correct pick, the drain
/// fires BEFORE `complete_pairing` and aborts the flow.
///
/// Setup: the initiator sends PairCancel immediately after receiving
/// verify_start (0 ms delay). The responder's decide callback sleeps
/// long enough (100 ms) for the cancel frame to arrive. The cancel
/// may be caught by the verification select loop OR by the drain.
/// Either way, no trust record is written and the responder reports
/// `cancelled_by_requester`.
///
/// Falsification: delete BOTH the read arm in the verification select
/// (the MuxEvent::Data/PairCancel match) AND the drain block (the
/// `timeout(0)` check after the state guard). The responder writes
/// trust, the trust store is non-empty, and the assertion "responder
/// trust store must be empty (cancel arrived before complete)" goes
/// RED.
#[tokio::test]
async fn drain_catches_buffered_cancel_before_trust() {
    let (secret_a, pub_a, id_a) = make_device(250);
    let (secret_b, pub_b, id_b) = make_device(251);

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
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

    let (mut pair_a, pair_b) = duplex(65536);
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator fires the cancel with NO delay after on_verify.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_verify = Arc::clone(&cancel_tx);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut pair_a,
            xx_init,
            &id_b2,
            "Device A",
            &pub_a,
            &mgr_a2,
            cancel_rx,
            |_| {},
            move |_request_id, _triple| {
                // Fire the cancel immediately: the PairCancel frame
                // arrives while the responder's decide callback sleeps.
                let tx = cancel_for_verify.clone();
                if let Ok(mut guard) = tx.lock()
                    && let Some(sender) = guard.take()
                {
                    let _ = sender.send(());
                }
            },
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    let _ = decision_tx.send(ResponderDecision::Allow);

    // Wrap the responder's stream in a chunked adapter so partial
    // reads exercise the FrameReader.
    let mut chunked_b = ChunkedStream::new(pair_b, 2);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut chunked_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            move |_id, _cards, true_index| async move {
                // Sleep long enough for the cancel frame to arrive
                // and buffer in the FrameReader.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Some(true_index)
            },
            |_| {},
        )
        .await
    });

    let timeout = std::time::Duration::from_secs(10);

    let _init_result = tokio::time::timeout(timeout, initiator)
        .await
        .unwrap_or_else(|_| panic!("initiator hung"));

    let resp_result = tokio::time::timeout(timeout, responder)
        .await
        .unwrap_or_else(|_| panic!("responder hung"))
        .unwrap();

    // The responder must not have written trust.
    let b_empty = ts_b.lock().unwrap().is_empty();
    assert!(
        b_empty,
        "responder trust store must be empty (cancel arrived before complete)"
    );

    // The responder must report cancelled_by_requester.
    match resp_result {
        Ok(r) => {
            assert!(!r.paired, "responder must not be paired");
            assert!(
                r.cancelled_by_requester,
                "responder must report cancelled_by_requester"
            );
        }
        Err(_) => {
            // An I/O error is also acceptable: the initiator dropped
            // the stream after sending PairCancel.
        }
    }
}

/// A test-only stream wrapper that counts bytes written and starts
/// silently dropping writes after a threshold. Reads pass through.
/// This simulates a network partition where outbound data is lost.
struct DropWritesAfter<S> {
    inner: S,
    written: usize,
    limit: usize,
}

impl<S> DropWritesAfter<S> {
    fn new(inner: S, limit: usize) -> Self {
        Self {
            inner,
            written: 0,
            limit,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DropWritesAfter<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for DropWritesAfter<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        if me.written >= me.limit {
            // Silently accept but discard the data.
            return std::task::Poll::Ready(Ok(buf.len()));
        }
        let result = std::pin::Pin::new(&mut me.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            me.written += n;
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

/// When the requester's trust store write fails (read-only directory),
/// complete_pairing returns an error. The initiator must NOT send
/// PairAck, so the target never writes trust. Both ends are unpaired.
///
/// This test defends the write-before-ack order: the initiator calls
/// complete_pairing first and sends PairAck only on success. A failed
/// write prevents the ack.
///
/// Falsification: swap the order (send PairAck before complete_pairing).
/// The ack reaches the target, which writes trust. The requester then
/// fails its own write and reports an error, but the target already
/// paired. The assertion "target must not have trust when the requester
/// failed to write" goes RED.
#[tokio::test]
async fn requester_write_failure_prevents_ack() {
    let (secret_a, pub_a, id_a) = make_device(180);
    let (secret_b, pub_b, id_b) = make_device(181);

    // The requester gets a read-only trust store directory.
    let tmp_a = TempDir::new().unwrap();
    let ts_a = Arc::new(Mutex::new(
        TrustStore::load(tmp_a.path().to_path_buf()).unwrap(),
    ));
    let fc_a = Arc::new(Mutex::new(FailureCounter::load(tmp_a.path().to_path_buf())));
    // Make the directory read-only so complete_pairing fails.
    std::fs::set_permissions(tmp_a.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let mgr_a = Arc::new(Mutex::new(PairingManager::new(
        id_a.clone(),
        Arc::clone(&ts_a),
        Arc::clone(&fc_a),
    )));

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
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    let _ = decision_tx.send(ResponderDecision::Allow);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut pair_b,
            xx_resp,
            "Device B",
            &pub_b,
            &mgr_b2,
            async move { decision_rx.await.unwrap_or(ResponderDecision::Deny) },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let timeout = std::time::Duration::from_secs(10);
    let init_result = tokio::time::timeout(timeout, initiator)
        .await
        .expect("initiator must not hang")
        .unwrap();
    let _resp_result = tokio::time::timeout(timeout, responder)
        .await
        .expect("responder must not hang")
        .unwrap();

    // Restore permissions for cleanup.
    let _ = std::fs::set_permissions(tmp_a.path(), std::fs::Permissions::from_mode(0o755));

    // The initiator must report an error (trust write failed).
    assert!(
        init_result.is_err(),
        "initiator must return an error from the failed trust write"
    );

    // The target must NOT have trust: no PairAck was sent.
    let b_has_trust = !ts_b.lock().unwrap().is_empty();
    assert!(
        !b_has_trust,
        "target must not have trust when the requester failed to write"
    );

    // The requester's trust store must also be empty (the write failed).
    let a_has_trust = !ts_a.lock().unwrap().is_empty();
    assert!(!a_has_trust, "requester trust store must be empty");
}
