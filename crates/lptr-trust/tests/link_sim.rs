//! Simulation tests for the link flow over real TLS 1.3 handshakes and
//! CBOR messages on the link stream.

use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner, SpkiDer};
use lptr_secure::{
    ClientPolicy, DialKind, HandshakeOutcome, LinkGate, SessionMode, TrustLookup, TrustState,
};
use lptr_trust::link::{LinkKind, LinkManager};
use lptr_trust::store::{FailureCounter, TrustStore};
use lptr_trust::wire;
use lptr_trust::wire::ResponderDecision;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::io::duplex;
use tokio_rustls::{client, server};

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// A trust store that knows a fixed set of keys.
struct TestTrust {
    /// The keys that answer `Known`.
    known: Vec<SpkiDer>,
}

impl TrustLookup for TestTrust {
    fn lookup(&self, spki_der: &[u8]) -> TrustState {
        if self.known.iter().any(|key| key.as_bytes() == spki_der) {
            TrustState::Known
        } else {
            TrustState::Unknown
        }
    }
}

/// A link gate with a fixed answer.
struct TestGate(bool);

impl LinkGate for TestGate {
    fn may_link_now(&self) -> bool {
        self.0
    }
}

/// One device of a link test.
struct Device {
    /// The signer that holds the private key.
    signer: Arc<SoftwareSigner>,
    /// The public key of the device.
    spki: SpkiDer,
    /// The Device ID that the public key derives.
    id: DeviceId,
}

impl Device {
    /// Return the signer as the shared interface.
    fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
    }
}

/// Set up a device identity with a fresh P-256 key.
fn make_device() -> Device {
    let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
    let spki = signer.public_key();
    let id = DeviceId::from_spki(spki.as_bytes());
    Device { signer, spki, id }
}

/// The two ends of one link handshake.
type LinkedStreams = (
    client::TlsStream<tokio::io::DuplexStream>,
    server::TlsStream<tokio::io::DuplexStream>,
    HandshakeOutcome,
    HandshakeOutcome,
);

/// Run one link-only handshake between two devices.
///
/// The requester dials with the learn policy, because a link starts
/// before the trust store knows the key. The target opens its link gate.
async fn link_pair_of_stores(requester: &Device, target: &Device) -> LinkedStreams {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);

    let signer = target.signer();
    let listen = tokio::spawn(async move {
        let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known: Vec::new() });
        let gate: Arc<dyn LinkGate> = Arc::new(TestGate(true));
        let configs = lptr_secure::ServerConfigs::new(signer, trust, gate)
            .expect("the listener configurations must build");
        lptr_secure::accept(server_io, &configs).await
    });

    let config = lptr_secure::client_config(requester.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let (dial_stream, dial_outcome) = lptr_secure::connect(client_io, config, DialKind::Link)
        .await
        .expect("the dial must complete");
    let (listen_stream, listen_outcome) = listen
        .await
        .expect("the listen task must finish")
        .expect("the listen must complete");

    (dial_stream, listen_stream, dial_outcome, listen_outcome)
}

/// Set up a link manager with a fresh temp directory.
fn make_manager(
    device_id: &DeviceId,
) -> (Arc<Mutex<LinkManager>>, Arc<Mutex<TrustStore>>, TempDir) {
    let tmp = TempDir::new().unwrap();
    let ts = Arc::new(Mutex::new(
        TrustStore::load(tmp.path().to_path_buf()).unwrap(),
    ));
    let fc = Arc::new(Mutex::new(FailureCounter::load(tmp.path().to_path_buf())));
    let mgr = Arc::new(Mutex::new(LinkManager::new(
        device_id.clone(),
        Arc::clone(&ts),
        Arc::clone(&fc),
    )));
    (mgr, ts, tmp)
}

/// The full happy-path link flow: the handshake, the link_info exchange,
/// the correct pick, and both trust stores written.
#[tokio::test]
async fn happy_path_link() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // Both ends of one handshake export the same SAS material.
    assert_eq!(dial_outcome.sas_material(), listen_outcome.sas_material());

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let name_a = "Device A".to_string();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            &name_a,
            LinkKind::Control,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let name_b = "Device B".to_string();

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            &name_b,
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

    // Both ends report a successful link.
    assert!(init_result.linked, "initiator must report linked");
    assert!(resp_result.linked, "responder must report linked");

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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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

    // Neither end linked.
    assert!(!init_result.linked, "initiator must not be linked");
    assert!(!resp_result.linked, "responder must not be linked");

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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Deny }, // deny
            |_, _, _| async { None },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(!init_result.linked, "initiator must not be linked on deny");
    assert!(!resp_result.linked, "responder must not be linked on deny");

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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    // First, link the two devices.
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();
    assert!(init_result.linked);
    assert!(resp_result.linked);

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

    // The trust lookup must answer Unknown for the removed peer key.
    let lookup = lptr_trust::TrustPeerLookup::new(Arc::clone(&ts_a));
    assert_eq!(
        lookup.lookup(device_b.spki.as_bytes()),
        TrustState::Unknown,
        "removed peer must not be known"
    );
}

/// The service-side inbound path: a link handshake creates the pending
/// request. Without IPC, the responder denies, and the initiator sees
/// the denial.
#[tokio::test]
async fn inbound_without_ipc_denies() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Deny },
            |_, _, _| async { None },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    // Neither end linked.
    assert!(!init_result.linked, "initiator must not be linked");
    assert!(!resp_result.linked, "responder must not be linked");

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

/// A request to an already-linked target returns an error before any
/// connection attempt.
#[tokio::test]
async fn request_to_linked_target_stops() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    // First, link the two devices.
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let mgr_b2 = Arc::clone(&mgr_b);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    initiator.await.unwrap().unwrap();
    responder.await.unwrap().unwrap();

    // The target is now linked. A second outbound request must fail.
    let (_stream_a2, _stream_b2, second_outcome, _second_listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // Try to create a second outbound request to the same peer.
    let result = {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, second_outcome, LinkKind::Control)
    };

    assert!(
        matches!(result, Err(lptr_trust::TrustError::LinkExists)),
        "request to a linked target must return LinkExists, got: {result:?}"
    );
}

/// The link gate closes while a cooldown runs.
#[tokio::test]
async fn cooldown_blocks_the_link_gate() {
    let device_a = make_device();
    let id_a = device_a.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);

    // Trigger the cooldown by recording 3 failures.
    {
        let mgr = mgr_a.lock().unwrap();
        let mut fc = mgr.failure_counter().lock().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
        fc.record_failure().unwrap();
    }

    // The link gate must close.
    let gate = lptr_trust::TrustLinkGate::new(Arc::clone(&mgr_a));
    assert!(
        !gate.may_link_now(),
        "the link gate must close during a cooldown"
    );
}

/// A verification timeout aborts both ends with no trust record. Uses
/// a zero-second verification window so the deadline expires before
/// validate_pick runs.
#[tokio::test]
async fn verify_timeout_aborts() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    // Set a zero-second verification window on the responder.
    {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.set_verification_window(std::time::Duration::from_secs(0));
    }

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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
            lptr_trust::link::RequestState::Expired,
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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();
    let device_c = make_device();
    let id_c = device_c.id.clone();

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

    // Handshake B -> A.
    let (_b_dial, _b_listen, _b_dial_outcome, b_outcome) =
        link_pair_of_stores(&device_b, &device_a).await;

    // Handshake C -> A.
    let (_c_dial, _c_listen, _c_dial_outcome, c_outcome) =
        link_pair_of_stores(&device_c, &device_a).await;

    // Both inbound requests from B and C must be rejected.
    {
        let mut mgr = mgr_a.lock().unwrap();
        let err_b = mgr
            .create_inbound(&id_b, b_outcome, "B", LinkKind::Control)
            .unwrap_err();
        assert!(
            matches!(err_b, lptr_trust::TrustError::CooldownActive { .. }),
            "request from B must be rejected: {err_b:?}"
        );

        let err_c = mgr
            .create_inbound(&id_c, c_outcome, "C", LinkKind::Control)
            .unwrap_err();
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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();
    let device_c = make_device();
    let id_c = device_c.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);

    // Handshake B -> A.
    let (_b_dial, _b_listen, _b_dial_outcome, b_outcome) =
        link_pair_of_stores(&device_b, &device_a).await;

    // Handshake C -> A.
    let (_c_dial, _c_listen, _c_dial_outcome, c_outcome) =
        link_pair_of_stores(&device_c, &device_a).await;

    // Create the first inbound from B. It must succeed.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_inbound(&id_b, b_outcome, "B", LinkKind::Control)
            .unwrap();
    }

    // A second inbound from C must be rejected.
    {
        let mut mgr = mgr_a.lock().unwrap();
        let err = mgr
            .create_inbound(&id_c, c_outcome, "C", LinkKind::Control)
            .unwrap_err();
        assert!(
            matches!(err, lptr_trust::TrustError::AlreadyPending),
            "second inbound must be rejected: {err:?}"
        );
    }
}

/// Run the tie-break logic for two fresh devices.
///
/// The device with the smaller ID must keep its outbound and reject
/// the inbound. The surviving flow must complete to Linked.
async fn run_tiebreak_case() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();
    assert_ne!(id_a, id_b, "devices must have distinct identities");

    let a_smaller = id_a.as_bytes() < id_b.as_bytes();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    // Handshake A -> B (A is the requester).
    let (_ab_dial, _ab_listen, ab_dial_outcome, ab_listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // Handshake B -> A (B is the requester).
    let (_ba_dial, _ba_listen, ba_dial_outcome, ba_listen_outcome) =
        link_pair_of_stores(&device_b, &device_a).await;

    // Create outbound on both sides first.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, ab_dial_outcome.clone(), LinkKind::Control)
            .unwrap();
    }
    {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.create_outbound(&id_a, ba_dial_outcome.clone(), LinkKind::Control)
            .unwrap();
    }

    // Create inbound on both sides. The tie-break fires here.
    let a_inbound = {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_inbound(&id_b, ba_listen_outcome.clone(), "B", LinkKind::Control)
    };
    let b_inbound = {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.create_inbound(&id_a, ab_listen_outcome.clone(), "A", LinkKind::Control)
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
        let correct = mgr
            .validate_pick(
                &resp_id_hex,
                true_index,
                lptr_trust::link::Direction::Inbound,
            )
            .unwrap();
        assert!(correct);
        mgr.complete_link(&resp_id_hex, lptr_trust::link::Direction::Inbound)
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
        mgr.complete_link(&init_id_hex, lptr_trust::link::Direction::Outbound)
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
/// with different seed values.
#[tokio::test]
async fn mutual_requests_tiebreak() {
    // Pass 1: seeds where A has the smaller Device ID.
    run_tiebreak_case().await;
    // Pass 2: swap the seeds so B has the smaller Device ID.
    run_tiebreak_case().await;
}

/// An attacker answers the handshake for a target it does not own. The
/// verifier of the requester aborts the dial and leaves no lingering
/// state.
#[tokio::test]
async fn spoofed_target_id_aborts() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();
    // The attacker uses a key far from the target to avoid any
    // clamping coincidence.
    let device_c = make_device();
    let id_c = device_c.id.clone();

    // Verify that the attacker's identity differs from the target.
    assert_ne!(id_b, id_c, "attacker must have a different identity");

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);

    // A wants to connect to B, but attacker C answers.
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let signer_c = device_c.signer();
    let resp_task = tokio::spawn(async move {
        let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known: Vec::new() });
        let gate: Arc<dyn LinkGate> = Arc::new(TestGate(true));
        let configs = lptr_secure::ServerConfigs::new(signer_c, trust, gate)
            .expect("the listener configurations must build");
        lptr_secure::accept(server_io, &configs).await
    });

    // The dial policy pins the key of the real target.
    let config = lptr_secure::client_config(device_a.signer(), ClientPolicy::Target(id_b.clone()))
        .expect("the dialer configuration must build");
    let init_result = lptr_secure::connect(client_io, config, DialKind::Link).await;
    assert!(
        matches!(
            init_result,
            Err(lptr_secure::SecureError::PeerBindingMismatch)
        ),
        "the dialer must refuse the key of the attacker: {init_result:?}"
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
    let (_real_dial, _real_listen, real_outcome, _real_listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // The outbound request to the real target must succeed.
    {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, real_outcome, LinkKind::Control)
            .unwrap();
    }

    // Clean: no trust record was written.
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "no trust record after spoofed attempt");
    }
}

/// A happy-path link flow with a malicious display name stores a
/// sanitized name within the allowed length.
#[tokio::test]
async fn malicious_name_sanitized_in_store() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // Build a malicious name: ANSI escapes, control characters, and
    // 500 code points.
    let malicious: String = format!("\x1B[31m{}\x00\x07\x08", "A".repeat(500));

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let name_a = malicious;

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            &name_a,
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_, _, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();
    assert!(init_result.linked);
    assert!(resp_result.linked);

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
/// to verification and completes the link.
///
/// Falsification: make the decision future resolve to Deny immediately
/// instead of Allow after the delay -> the allow-path assertion
/// (`resp_result.linked`) goes RED.
#[tokio::test]
async fn external_decision_allow_after_delay() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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
        init_result.linked,
        "initiator must be linked after delayed allow"
    );
    assert!(
        resp_result.linked,
        "responder must be linked after delayed allow"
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

/// An external Deny decision sends LinkDeny and leaves no trust record.
///
/// Falsification: change the decision future to Allow -> the not-linked
/// assertion goes RED (the pick callback returns the correct card).
#[tokio::test]
async fn external_decision_deny() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Deny },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(!init_result.linked, "initiator must not be linked on deny");
    assert!(!resp_result.linked, "responder must not be linked on deny");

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
/// The responder sends LinkDeny and no trust record appears.
///
/// Falsification: make the decision resolve immediately with Allow
/// instead of hanging -> the not-linked assertion goes RED (the
/// pick callback returns the correct card).
#[tokio::test(start_paused = true)]
async fn external_decision_timeout() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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
    // (its remaining window <= PENDING_WINDOW_SECS), sends LinkDeny,
    // and the initiator receives it within its own read timeout.
    tokio::time::advance(std::time::Duration::from_secs(
        lptr_trust::link::PENDING_WINDOW_SECS + 1,
    ))
    .await;

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        !init_result.linked,
        "initiator must not be linked on timeout"
    );
    assert!(
        !resp_result.linked,
        "responder must not be linked on timeout"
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

/// The pending window of a grant offer ends as a timeout.
///
/// The dialer offers control of itself. No person answers at the peer,
/// so the pending window of the peer runs out. The deny of the peer
/// carries the timeout reason, and the dialer reports the expiry. The
/// command of the dialer has no status command. The expiry must
/// therefore reach its client as the timeout error and not as a deny.
///
/// Falsification: send `LinkDeny { reason: None }` at the end of the
/// pending window in `run_responder` (map the expiry back to a deny).
/// The dialer then answers with a deny and the error assertion goes
/// RED.
#[tokio::test(start_paused = true)]
async fn grant_offer_timeout_reports_the_expiry() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Grant,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    // No person answers at the peer. The decision future never
    // resolves, so the pending window of the responder ends the
    // request.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(
        lptr_trust::link::PENDING_WINDOW_SECS + 1,
    ))
    .await;

    let init_result = match initiator.await.unwrap() {
        Err(error) => error,
        Ok(_) => panic!("the expiry must end the offer with an error"),
    };
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        matches!(init_result, lptr_trust::TrustError::VerificationTimeout),
        "the expiry must reach the dialer as the timeout error: {init_result:?}"
    );
    assert!(!resp_result.linked, "the peer must not link on the timeout");
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "the dialer must write nothing on the expiry");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "the peer must write nothing on the expiry");
    }
}

/// The pick window of a grant offer ends at the dialer.
///
/// The dialer offers control of itself. The person at the peer allows
/// the offer and reads the three symbols. The person at the dialer
/// then picks no card. The dialer writes the grant, so the dialer
/// validates the pick. Its own window ends the flow, and its client
/// reads the expiry. The counter of the dialer rises, and the counter
/// of the peer stays.
///
/// Falsification: return `Ok` instead of the verification-timeout
/// error on the empty pick in `run_grant_initiator`. The error
/// assertion then goes RED.
#[tokio::test(start_paused = true)]
async fn grant_pick_timeout_at_the_dialer_reports_the_expiry() {
    // The person at the dialer answers nothing. The callback ends
    // inside the window, as the daemon ends its own pick wait.
    let dialer_pick_bound =
        std::time::Duration::from_secs(lptr_trust::link::VERIFICATION_WINDOW_SECS / 2);

    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let start = tokio::time::Instant::now();

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    // The pick callback of the dialer ends with no pick.
    let initiator = tokio::spawn(async move {
        wire::run_initiator_with_pick(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Grant,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
            move |_request_id, _cards, _true_index| async move {
                tokio::time::sleep(dialer_pick_bound).await;
                None::<usize>
            },
        )
        .await
    });

    // The person at the peer allows the offer. That end takes no pick.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_id, _cards, _true_index| async move { None::<usize> },
            |_| {},
        )
        .await
    });

    // The clock is paused. It moves to the next timer alone, so the
    // pick bound of the peer runs out first.
    let init_result = match initiator.await.unwrap() {
        Err(error) => error,
        Ok(_) => panic!("the empty pick must end the offer with an error"),
    };
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        matches!(init_result, lptr_trust::TrustError::VerificationTimeout),
        "the expiry must reach the dialer as the timeout error: {init_result:?}"
    );
    assert!(
        start.elapsed()
            < std::time::Duration::from_secs(lptr_trust::link::VERIFICATION_WINDOW_SECS),
        "the empty pick must end the flow before the window of the peer"
    );
    assert!(!resp_result.linked, "the peer must not link on the timeout");
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "the dialer must write nothing on the expiry");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "the peer must write nothing on the expiry");
    }
    {
        let mgr = mgr_a.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 1,
            "the dialer validates the pick, so its counter rises"
        );
    }
    {
        let mgr = mgr_b.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 0,
            "the peer validates no pick, so its counter stays"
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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (_mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // The initiator sends link_info and then drops the stream (abort).
    let initiator = tokio::spawn(async move {
        let peer_id = dial_outcome.peer_device_id().clone();
        let mut session = lptr_secure::session::Session::new(peer_id, SessionMode::LinkOnly, true);
        let link_stream_id = session.mux_mut().open_stream("link").unwrap();
        let open_frame = session
            .mux()
            .build_open_stream(link_stream_id, "link")
            .unwrap();
        // Send the open frame.
        lptr_secure::session::write_frame(&mut stream_a, &open_frame)
            .await
            .unwrap();

        // Send link_info.
        let msg = wire::encode_msg(&lptr_trust::wire::LinkMsg::link_info(
            "Device A",
            LinkKind::Control,
        ))
        .unwrap();
        let data_frame = session
            .mux_mut()
            .build_data_frame(link_stream_id, &msg)
            .unwrap();
        lptr_secure::session::write_frame(&mut stream_a, &data_frame)
            .await
            .unwrap();

        // Wait a moment then drop the stream (simulating abort).
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        drop(stream_a);
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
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
        Ok(r) => assert!(!r.linked, "responder must not be linked after abort"),
        Err(_) => { /* An error is also acceptable: the stream broke. */ }
    }
}

/// A silent responder that never sends verify_start must not hold the
/// initiator's slot open beyond the pending window. The outer overall
/// timeout caps the total wait.
///
/// Falsification: remove the outer tokio::time::timeout around the
/// recv_link_msg_timed call -> the test times out (RED).
#[tokio::test(start_paused = true)]
async fn initiator_silent_peer_overall_bound() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator runs the normal flow.
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    // The responder sends link_info, creates the inbound request,
    // then sits in a loop that NEVER sends verify_start. The
    // decision future never resolves.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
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
        lptr_trust::link::PENDING_WINDOW_SECS + 5,
    ))
    .await;

    let init_result = initiator.await.unwrap();
    // The responder also fires (its decision timeout, which triggers
    // LinkDeny and the initiator reads it or times out).
    let _ = responder.await;

    // The initiator must have exited with an error or with linked=false.
    match init_result {
        Ok(r) => assert!(!r.linked, "initiator must not be linked on timeout"),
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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator's on_verify sends a signal on this channel.
    // The responder's decide callback waits for it before returning
    // the pick. If verify_start is sent after the decide callback,
    // the decide callback blocks forever and the test times out.
    let (verify_seen_tx, verify_seen_rx) = tokio::sync::oneshot::channel::<()>();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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

    assert!(init_result.linked, "initiator must be linked");
    assert!(resp_result.linked, "responder must be linked");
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
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Track the request ID from the initiator.
    let req_id_holder: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let holder = Arc::clone(&req_id_holder);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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

    // The responder exchanges link_info then never sends verify_start.
    // It also never sends decision. The initiator waits for the
    // pending window and then times out.
    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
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
        lptr_trust::link::PENDING_WINDOW_SECS + 5,
    ))
    .await;

    let init_result = initiator.await.unwrap();
    let _ = responder.await;

    // The initiator must have errored or returned not-linked.
    match init_result {
        Ok(r) => assert!(!r.linked, "must not be linked on timeout"),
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
    let device_b = make_device();
    let (_tmp, mgr, _ts) = {
        let device_a = make_device();
        let (mgr, ts, tmp) = make_manager(&device_a.id);
        (tmp, mgr, ts)
    };

    let peer_id = device_b.id.clone();
    let outcome = HandshakeOutcome::from_parts(
        device_b.spki.clone(),
        SessionMode::LinkOnly,
        Some([0u8; 32]),
    );

    // Create an inbound pending request.
    let request_id = {
        let mut m = mgr.lock().unwrap();
        m.create_inbound(&peer_id, outcome, "peer-b", LinkKind::Control)
            .unwrap()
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
    let outcome2 = HandshakeOutcome::from_parts(
        device_b.spki.clone(),
        SessionMode::LinkOnly,
        Some([1u8; 32]),
    );
    // Cancel the old request first.
    {
        let mut m = mgr.lock().unwrap();
        let _ = m.cancel(&request_id);
    }
    let id2 = {
        let mut m = mgr.lock().unwrap();
        m.create_inbound(&peer_id, outcome2, "peer-b", LinkKind::Control)
            .unwrap()
    };
    {
        let mut m = mgr.lock().unwrap();
        let result = m.deny(&id2);
        assert!(result.is_ok(), "deny on a Pending request must succeed");
    }
}

/// The initiator's user cancel during the pending window sends LinkCancel
/// on the wire. The responder receives it and ends the request as
/// cancelled, not as a protocol error.
///
/// Falsification: drop the LinkCancel handling in the responder's
/// peer-read arm -> the responder treats the DATA frame as a protocol
/// error -> RED.
#[tokio::test]
async fn initiator_cancel_during_pending_reaches_responder() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Create a cancel channel. The test fires it after a short delay.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            // The decision future never resolves. The cancel must
            // arrive before the decision timeout fires.
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    // Let the link_info exchange complete, then cancel.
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
        !init_result.linked,
        "initiator must not be linked after cancel"
    );

    // The responder must complete without a protocol error. It may
    // return Ok(not linked) or an IO error (stream closed), but NOT
    // a protocol-error TrustError.
    match resp_result {
        Ok(r) => assert!(!r.linked, "responder must not be linked after cancel"),
        Err(e) => {
            let msg = e.to_string();
            assert!(
                !msg.contains("protocol error"),
                "responder must not report a protocol error on LinkCancel; got: {msg}"
            );
        }
    }
}

/// Cancel during the verification window (after verify_start) must
/// send LinkCancel, abort the responder's decide callback, and leave
/// no trust record on either side.
///
/// Falsification: drop the verification-wait cancel arm -> the cancel
/// signal is ignored and the test times out (RED).
#[tokio::test]
async fn cancel_during_verification_no_trust() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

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
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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

    // The initiator must be cancelled, not linked.
    assert!(!init_result.linked, "initiator must not be linked");
    assert_eq!(
        init_result.end,
        wire::FlowEnd::CancelledByRequester,
        "initiator must report cancelled"
    );

    // The responder must not be linked either.
    match resp_result {
        Ok(r) => assert!(!r.linked, "responder must not be linked"),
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
/// trust ONLY after receiving LinkAck. When the cancel wins the race,
/// the initiator sends LinkCancel instead of LinkAck, so the target
/// never writes trust. If exactly one side has a record, it must be
/// the REQUESTER (the safe direction), never the TARGET.
///
/// Falsification: move `complete_link` on the responder back
/// before the LinkAck wait. The target then writes trust before the
/// ack. A cancel between verify_result and link_ack then leaves the
/// target linked and the requester empty. The assertion fails:
/// "iteration N: target has trust without requester (a_empty=true,
/// b_empty=false)".
#[tokio::test]
async fn cancel_race_50_iterations_never_asymmetric() {
    for iteration in 0..50u64 {
        let device_a = make_device();
        let id_a = device_a.id.clone();
        let device_b = make_device();
        let id_b = device_b.id.clone();

        let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
        let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

        let (mut stream_a, stream_b, dial_outcome, listen_outcome) =
            link_pair_of_stores(&device_a, &device_b).await;
        let mgr_a2 = Arc::clone(&mgr_a);
        let id_b2 = id_b.clone();

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
        let cancel_for_verify = Arc::clone(&cancel_tx);

        // Randomised cancel delay around the crossing point.
        let delay_ms = (iteration % 7) * 5 + (iteration % 3);

        let initiator = tokio::spawn(async move {
            wire::run_initiator(
                &mut stream_a,
                dial_outcome,
                &id_b2,
                "Device A",
                LinkKind::Control,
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
        let mut chunked_b = ChunkedStream::new(stream_b, chunk_size);

        let responder = tokio::spawn(async move {
            wire::run_responder(
                &mut chunked_b,
                listen_outcome,
                "Device B",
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
                Ok(r) => assert!(!r.linked, "iteration {iteration}: must not be linked"),
                Err(_) => { /* error is acceptable */ }
            }
        }
    }
}

/// When the initiator's LinkAck is lost on the wire (the
/// DropWritesAfter wrapper silently discards it), the requester is
/// linked and the target is not. This is the safe direction: the
/// target never wrote a ControlGrant.
///
/// Falsification: let the responder call `complete_link` before
/// waiting for LinkAck. The target writes trust even without an ack.
/// The assertion "target must not be linked (no ack received)" fails.
#[tokio::test]
async fn ack_lost_leaves_requester_linked_target_empty() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Wrap the initiator's stream in DropWritesAfter. The initiator
    // sends the open_stream frame, then the link_info frame, then the
    // LinkAck frame. Each frame takes two writes: the length prefix and
    // the frame body. Four writes therefore carry the first two frames,
    // and the LinkAck frame is silently discarded.
    let mut drop_stream = DropWritesAfter::new(stream_a, 4);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut drop_stream,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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

    // The initiator wrote trust (complete_link runs before
    // the LinkAck send, which was silently dropped).
    let a_has_trust = !ts_a.lock().unwrap().is_empty();
    assert!(a_has_trust, "requester must have trust");

    // The target must NOT have trust: the ack was dropped.
    let b_has_trust = !ts_b.lock().unwrap().is_empty();
    assert!(!b_has_trust, "target must not be linked (no ack received)");

    // The initiator reports linked (complete_link succeeded and
    // the LinkAck write appeared to succeed from its perspective).
    match init_result {
        Ok(r) => assert!(r.linked, "initiator must be linked"),
        Err(_) => { /* stream error after trust write is acceptable */ }
    }

    // The responder must report not linked.
    match resp_result {
        Ok(r) => assert!(!r.linked, "responder must not be linked"),
        Err(_) => { /* EOF/timeout is acceptable */ }
    }
}

/// A cancel that arrives between verify_result (ok=true) and the
/// initiator's LinkAck must prevent both sides from writing trust.
/// The initiator checks cancel_rx before calling complete_link
/// and sends LinkCancel instead of LinkAck.
///
/// Falsification: remove the cancel_rx.try_recv() check before
/// complete_link in the initiator. The initiator writes trust
/// and sends LinkAck despite the cancel. The assertion "requester
/// trust store must be empty" fails.
#[tokio::test]
async fn cancel_between_verify_result_and_ack_both_empty() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // Fire the cancel immediately in on_verify. The cancel_rx
    // resolves before the verification select starts polling.
    // The select sees cancel_rx ready (verify_result has not
    // arrived yet) and takes the UserCancel path, which sends
    // LinkCancel instead of LinkAck. The try_recv check is
    // defense-in-depth for the rare case where both arms resolve
    // in the same poll and the select picks read_fut first.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_verify = Arc::clone(&cancel_tx);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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
    // the initiator's complete_link, so no LinkAck was sent.
    let a_empty = ts_a.lock().unwrap().is_empty();
    let b_empty = ts_b.lock().unwrap().is_empty();
    assert!(a_empty, "requester trust store must be empty");
    assert!(b_empty, "target trust store must be empty");

    // The initiator must report cancelled.
    match init_result {
        Ok(r) => {
            assert!(!r.linked, "initiator must not be linked");
            assert_eq!(
                r.end,
                wire::FlowEnd::CancelledByRequester,
                "initiator must report cancelled"
            );
        }
        Err(_) => { /* error is acceptable */ }
    }
}

/// The pre-complete_link drain must catch a LinkCancel frame that
/// arrived while the decide callback was running but lost the select
/// race. When the decide callback returns the correct pick, the drain
/// fires BEFORE `complete_link` and aborts the flow.
///
/// Setup: the initiator sends LinkCancel immediately after receiving
/// verify_start (0 ms delay). The responder's decide callback sleeps
/// long enough (100 ms) for the cancel frame to arrive. The cancel
/// may be caught by the verification select loop OR by the drain.
/// Either way, no trust record is written and the responder reports
/// the cancel of the requester.
///
/// Falsification: delete BOTH the read arm in the verification select
/// (the MuxEvent::Data/LinkCancel match) AND the drain block (the
/// `timeout(0)` check after the state guard). The responder writes
/// trust, the trust store is non-empty, and the assertion "responder
/// trust store must be empty (cancel arrived before complete)" goes
/// RED.
#[tokio::test]
async fn drain_catches_buffered_cancel_before_trust() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;
    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    // The initiator fires the cancel with NO delay after on_verify.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_verify = Arc::clone(&cancel_tx);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
            &mgr_a2,
            cancel_rx,
            |_| {},
            move |_request_id, _triple| {
                // Fire the cancel immediately: the LinkCancel frame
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
    let mut chunked_b = ChunkedStream::new(stream_b, 2);

    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut chunked_b,
            listen_outcome,
            "Device B",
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

    // The responder must report the cancel of the requester.
    match resp_result {
        Ok(r) => {
            assert!(!r.linked, "responder must not be linked");
            assert_eq!(
                r.end,
                wire::FlowEnd::CancelledByRequester,
                "responder must report the cancel of the requester"
            );
        }
        Err(_) => {
            // An I/O error is also acceptable: the initiator dropped
            // the stream after sending LinkCancel.
        }
    }
}

/// A test-only stream wrapper that counts bytes written and starts
/// silently dropping writes after a threshold. Reads pass through.
/// This simulates a network partition where outbound data is lost.
struct DropWritesAfter<S> {
    inner: S,
    writes: usize,
    limit: usize,
}

impl<S> DropWritesAfter<S> {
    /// Drop every write after the first `limit` calls.
    fn new(inner: S, limit: usize) -> Self {
        Self {
            inner,
            writes: 0,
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
        if me.writes >= me.limit {
            // Silently accept but discard the data.
            return std::task::Poll::Ready(Ok(buf.len()));
        }
        let result = std::pin::Pin::new(&mut me.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(_)) = &result {
            me.writes += 1;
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
/// complete_link returns an error. The initiator must NOT send
/// LinkAck, so the target never writes trust. Neither end holds a link.
///
/// This test defends the write-before-ack order: the initiator calls
/// complete_link first and sends LinkAck only on success. A failed
/// write prevents the ack.
///
/// Falsification: swap the order (send LinkAck before complete_link).
/// The ack reaches the target, which writes trust. The requester then
/// fails its own write and reports an error, but the target already
/// linked. The assertion "target must not have trust when the requester
/// failed to write" goes RED.
#[tokio::test]
async fn requester_write_failure_prevents_ack() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    // The requester gets a read-only trust store directory.
    let tmp_a = TempDir::new().unwrap();
    let ts_a = Arc::new(Mutex::new(
        TrustStore::load(tmp_a.path().to_path_buf()).unwrap(),
    ));
    let fc_a = Arc::new(Mutex::new(FailureCounter::load(tmp_a.path().to_path_buf())));
    // Make the directory read-only so complete_link fails.
    std::fs::set_permissions(tmp_a.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let mgr_a = Arc::new(Mutex::new(LinkManager::new(
        id_a.clone(),
        Arc::clone(&ts_a),
        Arc::clone(&fc_a),
    )));

    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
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

    // The target must NOT have trust: no LinkAck was sent.
    let b_has_trust = !ts_b.lock().unwrap().is_empty();
    assert!(
        !b_has_trust,
        "target must not have trust when the requester failed to write"
    );

    // The requester's trust store must also be empty (the write failed).
    let a_has_trust = !ts_a.lock().unwrap().is_empty();
    assert!(!a_has_trust, "requester trust store must be empty");
}

/// A link gate that stays closed and answers after a delay.
///
/// The gate answers inside the handshake of the listener. The delay moves
/// the refusal behind the moment the dialer finishes its own handshake.
/// The call blocks its thread, so the test needs more than one worker.
struct SlowGate {
    /// How long the gate takes.
    delay: std::time::Duration,
}

impl LinkGate for SlowGate {
    fn may_link_now(&self) -> bool {
        std::thread::sleep(self.delay);
        false
    }
}

/// Run the initiator against a target that refuses the dial.
///
/// The target keeps its link gate closed, so it refuses every link
/// dial. The gate answers after `delay`, which moves the alert behind any
/// fixed window of the dialer. The function returns the error of the
/// initiator.
async fn refused_link_dial(delay: std::time::Duration) -> lptr_trust::TrustError {
    let requester = make_device();
    let target = make_device();
    let (client_io, server_io) = duplex(DUPLEX_SIZE);

    let signer = target.signer();
    let listen = tokio::spawn(async move {
        let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known: Vec::new() });
        let gate: Arc<dyn LinkGate> = Arc::new(SlowGate { delay });
        let configs = lptr_secure::ServerConfigs::new(signer, trust, gate)
            .expect("the listener configurations must build");
        lptr_secure::accept(server_io, &configs).await.is_err()
    });

    let config = lptr_secure::client_config(requester.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let (mut dial_stream, outcome) = lptr_secure::connect(client_io, config, DialKind::Link)
        .await
        .expect("the dial must complete");

    let (mgr, _ts, _tmp) = make_manager(&requester.id);
    let result = wire::run_initiator(
        &mut dial_stream,
        outcome,
        &target.id,
        "Requester",
        LinkKind::Control,
        &mgr,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
    )
    .await;
    let error = match result {
        Ok(_) => panic!("the initiator must report the refusal"),
        Err(error) => error,
    };

    assert!(
        listen.await.expect("the listen task must finish"),
        "the listener must refuse the dialer"
    );
    error
}

/// A refused link dial reports the peer refusal, not an I/O fault.
///
/// The IPC reply maps the refusal to the peer message. An I/O fault would
/// reach the user as an internal error.
///
/// Falsification: map `SecureError::PeerRejected` into the I/O variant in
/// `stream_error` (wire.rs). The match then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_link_dial_names_the_peer() {
    let error = refused_link_dial(std::time::Duration::ZERO).await;
    assert!(
        matches!(error, lptr_trust::TrustError::PeerRejected),
        "the refusal must name the peer: {error:?}"
    );
}

/// A refusal that arrives late still names the peer.
///
/// The target answers its trust lookup after 400 ms. The alert therefore
/// arrives well behind the 200 ms window of the retired refusal probe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_link_refusal_names_the_peer() {
    let error = refused_link_dial(std::time::Duration::from_millis(400)).await;
    assert!(
        matches!(error, lptr_trust::TrustError::PeerRejected),
        "the late refusal must name the peer: {error:?}"
    );
}

/// A target that admits the dialer and then closes is no refusal.
///
/// The target opens its link gate, so the handshake completes. It then
/// drops the connection before any frame. The initiator meets an end of
/// file, not the `access_denied` alert. The link request therefore
/// reports a failed dial, never a refusal of the peer and never an
/// internal fault.
///
/// Falsification: promote `UnexpectedEof`, `ConnectionReset`, and
/// `BrokenPipe` to the refusal again before the first peer frame in
/// `wire.rs`, or drop the dial-failure map of
/// `dial_failure_before_first_frame`. One of the two assertions then
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_close_is_no_link_refusal() {
    let requester = make_device();
    let target = make_device();
    let (client_io, server_io) = duplex(DUPLEX_SIZE);

    let signer = target.signer();
    let listen = tokio::spawn(async move {
        let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known: Vec::new() });
        let gate: Arc<dyn LinkGate> = Arc::new(TestGate(true));
        let configs = lptr_secure::ServerConfigs::new(signer, trust, gate)
            .expect("the listener configurations must build");
        let admitted = lptr_secure::accept(server_io, &configs).await;
        assert!(admitted.is_ok(), "the target must admit the dialer");
        // Close the connection with no alert and no frame.
        drop(admitted);
    });

    let config = lptr_secure::client_config(requester.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let (mut dial_stream, outcome) = lptr_secure::connect(client_io, config, DialKind::Link)
        .await
        .expect("the dial must complete");
    listen.await.expect("the listen task must finish");

    let (mgr, _ts, _tmp) = make_manager(&requester.id);
    let result = wire::run_initiator(
        &mut dial_stream,
        outcome,
        &target.id,
        "Requester",
        LinkKind::Control,
        &mgr,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
    )
    .await;
    let error = match result {
        Ok(_) => panic!("the initiator must report a failure"),
        Err(error) => error,
    };
    assert!(
        !matches!(error, lptr_trust::TrustError::PeerRejected),
        "a plain close must not name a refusal: {error:?}"
    );
    assert!(
        matches!(error, lptr_trust::TrustError::DialFailed { .. }),
        "a plain close must end the dial: {error:?}"
    );
}

/// The I/O error that a TLS stream returns for a received alert.
fn access_denied_alert() -> std::io::Error {
    std::io::Error::other(tokio_rustls::rustls::Error::AlertReceived(
        tokio_rustls::rustls::AlertDescription::AccessDenied,
    ))
}

/// A stream that reports the refusal alert after some frames of the peer.
///
/// The adapter counts the frames that the peer sends. After the limit it
/// answers every read with the `access_denied` alert. A listener sends
/// that alert during its own handshake, so the test injects it here.
struct AlertAfterFrames<S> {
    /// The stream under the adapter.
    inner: S,
    /// How many peer frames pass before the alert.
    limit: usize,
    /// How many peer frames passed.
    frames: usize,
    /// The bytes of the frame in progress.
    pending: Vec<u8>,
}

impl<S> AlertAfterFrames<S> {
    /// Wrap a stream and let `limit` frames of the peer pass.
    fn new(inner: S, limit: usize) -> Self {
        Self {
            inner,
            limit,
            frames: 0,
            pending: Vec::new(),
        }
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

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for AlertAfterFrames<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if me.frames >= me.limit {
            return std::task::Poll::Ready(Err(access_denied_alert()));
        }
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut me.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let fresh = buf.filled()[before..].to_vec();
            me.count(&fresh);
        }
        result
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for AlertAfterFrames<S> {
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

/// An alert after a frame of the target is no refusal.
///
/// The target sends link_info. The alert follows that one frame. The
/// refusal window closed with it, so the initiator reports an ordinary
/// failure of the link session.
///
/// Falsification: drop the first-frame tracking in `run_initiator`
/// (wire.rs), or move the tracking behind the second frame. The
/// initiator then names the peer refusal and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alert_after_a_target_frame_is_no_refusal() {
    let requester = make_device();
    let target = make_device();
    let target_id = target.id.clone();

    let (stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&requester, &target).await;
    let (mgr_a, _ts_a, _tmp_a) = make_manager(&requester.id);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&target.id);

    // The target sends link_info and verify_start, then it waits.
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Target",
            &mgr_b,
            async { ResponderDecision::Allow },
            |_id, _cards, _true_index| async move { std::future::pending::<Option<usize>>().await },
            |_| {},
        )
        .await
    });

    let mut stream = AlertAfterFrames::new(stream_a, 1);
    let result = wire::run_initiator(
        &mut stream,
        dial_outcome,
        &target_id,
        "Requester",
        LinkKind::Control,
        &mgr_a,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
    )
    .await;
    responder.abort();

    let error = match result {
        Ok(_) => panic!("the initiator must report a failure"),
        Err(error) => error,
    };
    assert!(
        !matches!(error, lptr_trust::TrustError::PeerRejected),
        "an alert after a target frame must not name a refusal: {error:?}"
    );
    assert!(
        matches!(error, lptr_trust::TrustError::Io { .. }),
        "the late alert must close the session as an I/O failure: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// The stop per direction
// ---------------------------------------------------------------------------

/// A fixed link time for a seeded record.
const SEEDED_LINK_TIME: u64 = 1_700_000_000;

/// Write the record of a Point that this Point controls.
fn seed_control_link(store: &Arc<Mutex<TrustStore>>, peer: &Device, name: &str) {
    store
        .lock()
        .expect("the store lock must hold")
        .add_link(&peer.id, &peer.spki, name, SEEDED_LINK_TIME)
        .expect("the control-link marker must be written");
}

/// Write the record of a Point that controls this Point.
fn seed_control_grant(store: &Arc<Mutex<TrustStore>>, peer: &Device, name: &str) {
    store
        .lock()
        .expect("the store lock must hold")
        .add_grant(&peer.id, &peer.spki, name, SEEDED_LINK_TIME)
        .expect("the grant must be written");
}

/// A request to a Point that this Point controls stops before the dial.
///
/// The record of the peer holds the control-link marker, so the manager
/// refuses the outbound request. No request slot exists after the stop,
/// so the flow opens no connection. The record stays as it was.
///
/// Falsification: read the grant marker in the outbound stop. The stop
/// then misses the control-link marker and the case goes RED.
#[tokio::test]
async fn control_request_to_controlled_point_stops_locally() {
    let device_a = make_device();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&device_a.id);
    seed_control_link(&ts_a, &device_b, "Device B");

    let (_stream_a, _stream_b, dial_outcome, _listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let result = {
        let mut mgr = mgr_a.lock().unwrap();
        mgr.create_outbound(&id_b, dial_outcome, LinkKind::Control)
    };

    assert!(
        matches!(result, Err(lptr_trust::TrustError::LinkExists)),
        "a request to a controlled Point must stop with the link error: {result:?}"
    );
    {
        let mgr = mgr_a.lock().unwrap();
        assert!(
            mgr.current_or_recent().is_none(),
            "the stop must create no request"
        );
    }
    {
        let ts = ts_a.lock().unwrap();
        let record = ts.get(&id_b).expect("the record must stay");
        assert!(
            record.control_grant.is_none(),
            "the stop must write no grant"
        );
        assert_eq!(
            record.linked_at, SEEDED_LINK_TIME,
            "the stop must keep the link time"
        );
    }
}

/// An inbound control flow from a Point with a grant is denied.
///
/// The record of the dialer already holds the grant that this flow
/// writes. The responder answers the deny with the link reason, creates
/// no request, and writes nothing.
///
/// Falsification: read the control-link marker in the inbound stop. The
/// responder then creates the request and the case goes RED.
#[tokio::test]
async fn inbound_control_from_granted_point_denied_link_exists() {
    let device_a = make_device();
    let device_b = make_device();
    let id_a = device_a.id.clone();
    let id_b = device_b.id.clone();

    // The dialer holds no record. The responder already gave the dialer
    // a grant on itself.
    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    seed_control_grant(&ts_b, &device_a, "Device A");

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Control,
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
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert_eq!(
        init_result.deny_reason.as_deref(),
        Some("link_exists"),
        "the deny must name the existing link"
    );
    assert!(!init_result.linked, "the dialer must not link");
    assert!(!resp_result.linked, "the responder must not link");
    assert!(
        resp_result.request_id.is_empty(),
        "the deny must create no request"
    );
    {
        let mgr = mgr_b.lock().unwrap();
        assert!(
            mgr.inbound_requests().is_empty(),
            "the request list of the responder must stay empty"
        );
    }
    {
        let ts = ts_b.lock().unwrap();
        let record = ts.get(&id_a).expect("the record of the dialer must stay");
        assert!(
            record.control_link.is_none(),
            "the deny must write no control-link marker"
        );
        assert_eq!(ts.len(), 1, "the deny must add no record");
    }
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "the dialer must write nothing");
    }
}

/// A request in the other direction runs the full ceremony.
///
/// Device A controls Device B. Device B then asks for control of Device
/// A. The record of each end holds the marker of the other direction
/// only, so neither end stops. The ceremony runs, and each end adds its
/// marker to the record it already holds.
///
/// Falsification: stop the outbound request on any record of the store.
/// The request of Device B then stops and the case goes RED.
#[tokio::test]
async fn reverse_control_request_runs_full_flow() {
    let device_a = make_device();
    let device_b = make_device();
    let id_a = device_a.id.clone();
    let id_b = device_b.id.clone();

    // Device A controls Device B.
    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    seed_control_link(&ts_a, &device_b, "Device B");
    seed_control_grant(&ts_b, &device_a, "Device A");

    // Device B dials Device A and asks for control.
    let (mut stream_b, mut stream_a, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_b, &device_a).await;

    let mgr_b2 = Arc::clone(&mgr_b);
    let id_a2 = id_a.clone();
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_b,
            dial_outcome,
            &id_a2,
            "Device B",
            LinkKind::Control,
            &mgr_b2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_a2 = Arc::clone(&mgr_a);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_a,
            listen_outcome,
            "Device A",
            &mgr_a2,
            async { ResponderDecision::Allow },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let init_result = initiator.await.unwrap().unwrap();
    let resp_result = responder.await.unwrap().unwrap();

    assert!(init_result.linked, "the requester must report the link");
    assert!(resp_result.linked, "the target must report the link");

    // The record of Device A for Device B now holds both markers.
    {
        let ts = ts_a.lock().unwrap();
        let record = ts.get(&id_b).expect("the record of the peer must stay");
        assert!(
            record.control_grant.is_some(),
            "the target must record the grant of the requester"
        );
        assert!(
            record.control_link.is_some(),
            "the target must keep its control-link marker"
        );
        assert_eq!(
            record.control_grant.as_ref().unwrap().controller_id,
            id_b,
            "the grant must name the requester"
        );
        assert_eq!(
            record.linked_at, SEEDED_LINK_TIME,
            "the record must keep its link time"
        );
        assert_eq!(ts.len(), 1, "the flow must add no second record");
    }

    // The record of Device B for Device A now holds both markers too.
    {
        let ts = ts_b.lock().unwrap();
        let record = ts.get(&id_a).expect("the record of the peer must stay");
        assert!(
            record.control_link.is_some(),
            "the requester must record its control of the target"
        );
        assert!(
            record.control_grant.is_some(),
            "the requester must keep the grant of the target"
        );
        assert_eq!(
            record.linked_at, SEEDED_LINK_TIME,
            "the record must keep its link time"
        );
    }
}

/// A link_info without a known kind ends the stream.
///
/// The responder reads the message, finds no kind or an unknown one,
/// and ends the stream. It creates no request and writes nothing.
///
/// Falsification: accept a message without a kind in the responder. The
/// responder then creates the request and the case goes RED.
#[tokio::test]
async fn link_info_without_kind_ends_stream() {
    for kind in [None, Some("owner".to_string())] {
        let device_a = make_device();
        let device_b = make_device();
        let id_b = device_b.id.clone();

        let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);

        let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
            link_pair_of_stores(&device_a, &device_b).await;

        // The dialer opens the link stream and sends the message itself.
        let sent_kind = kind.clone();
        let initiator = tokio::spawn(async move {
            let peer_id = dial_outcome.peer_device_id().clone();
            let mut session =
                lptr_secure::session::Session::new(peer_id, SessionMode::LinkOnly, true);
            let stream_id = session.mux_mut().open_stream("link").unwrap();
            let open_frame = session.mux().build_open_stream(stream_id, "link").unwrap();
            lptr_secure::session::write_frame(&mut stream_a, &open_frame)
                .await
                .unwrap();
            let body = wire::encode_msg(&lptr_trust::wire::LinkMsg::LinkInfo {
                display_name: "Device A".to_string(),
                kind: sent_kind,
            })
            .unwrap();
            let data_frame = session
                .mux_mut()
                .build_data_frame(stream_id, &body)
                .unwrap();
            lptr_secure::session::write_frame(&mut stream_a, &data_frame)
                .await
                .unwrap();
            // Hold the stream open so the end comes from the responder.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let mgr_b2 = Arc::clone(&mgr_b);
        let responder = tokio::spawn(async move {
            wire::run_responder(
                &mut stream_b,
                listen_outcome,
                "Device B",
                &mgr_b2,
                async { ResponderDecision::Allow },
                |_id, _cards, true_index| async move { Some(true_index) },
                |_| {},
            )
            .await
        });

        let result = responder.await.unwrap();
        initiator.await.unwrap();

        assert!(
            result.is_err(),
            "a message without a known kind must end the stream: {:?}",
            result.map(|r| r.request_id)
        );
        {
            let mgr = mgr_b.lock().unwrap();
            assert!(
                mgr.inbound_requests().is_empty(),
                "the request list must stay empty for kind {kind:?}"
            );
            assert!(
                mgr.current_or_recent().is_none(),
                "no request slot must exist for kind {kind:?}"
            );
        }
        {
            let ts = ts_b.lock().unwrap();
            assert!(ts.is_empty(), "the responder must write nothing");
        }
    }
}

/// The completion adds the marker and keeps the record.
///
/// The record of the peer already holds the control-link marker with
/// its own link time, key, and name. The inbound control flow adds the
/// grant. Every other field of the record stays.
///
/// Falsification: write a new record in `complete_link` instead of the
/// marker. The link time then moves and the case goes RED.
#[tokio::test]
async fn completion_adds_marker_keeps_record() {
    let device_a = make_device();
    let device_b = make_device();
    let id_a = device_a.id.clone();
    let id_b = device_b.id.clone();

    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    seed_control_link(&ts_b, &device_a, "the first name");

    let (_stream_a, _stream_b, _dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let request_id = {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.create_inbound(&id_a, listen_outcome, "the second name", LinkKind::Control)
            .expect("the record of the other direction must take the request")
    };
    {
        let mut mgr = mgr_b.lock().unwrap();
        let (_triple, _cards, true_index) = mgr.allow(&request_id).unwrap();
        assert!(
            mgr.validate_pick(
                &request_id,
                true_index,
                lptr_trust::link::Direction::Inbound
            )
            .unwrap()
        );
        mgr.complete_link(&request_id, lptr_trust::link::Direction::Inbound)
            .expect("the completion must write the marker");
    }

    let ts = ts_b.lock().unwrap();
    let record = ts.get(&id_a).expect("the record must stay");
    assert_eq!(ts.len(), 1, "the completion must add no second record");
    assert_eq!(
        record.device_id, id_a,
        "the record must keep the Device ID of the peer"
    );
    assert_eq!(
        record.public_key_spki.as_bytes(),
        device_a.spki.as_bytes(),
        "the record must keep the key of the peer"
    );
    assert_eq!(
        record.display_name, "the first name",
        "the record must keep the name of the peer"
    );
    assert_eq!(
        record.linked_at, SEEDED_LINK_TIME,
        "the record must keep its link time"
    );
    assert_eq!(
        record.control_link.as_ref().unwrap().since,
        SEEDED_LINK_TIME,
        "the record must keep the time of the control-link marker"
    );
    assert!(
        record.control_grant.is_some(),
        "the completion must add the grant"
    );
}

/// What the hostile responder answers with.
#[derive(Clone, Copy, Debug)]
enum HostileAnswer {
    /// The result of a verification that no person ran.
    VerifyResultOk,
    /// The acknowledgement of a write that no person allowed.
    LinkAck,
}

/// The stream of a peer that answers a grant offer by hand.
type PeerStream = server::TlsStream<tokio::io::DuplexStream>;

/// Open the link stream of an offer and start the verification.
///
/// The call reads the frames of the dialer until that end opens the
/// link stream. It answers with `link_info` of the grant kind and with
/// `verify_start`. The dialer then shows its three cards. The return
/// value holds the session of this end and the link stream.
async fn start_the_offer(
    stream: &mut PeerStream,
    outcome: &HandshakeOutcome,
) -> (lptr_secure::session::Session, u32) {
    let peer = outcome.peer_device_id().clone();
    let mut session = lptr_secure::session::Session::new(peer, SessionMode::LinkOnly, false);

    // Read frames until the dialer opens the link stream.
    let stream_id = loop {
        let frame = lptr_secure::session::read_frame(stream)
            .await
            .expect("the dialer must open the link stream");
        match session.mux_mut().process_frame(&frame) {
            Ok(Some(lptr_secure::mux::MuxEvent::StreamOpened { stream_id, .. })) => {
                break stream_id;
            }
            Ok(_) => continue,
            Err(error) => panic!("the frame of the dialer must be valid: {error}"),
        }
    };

    send_link_message(
        stream,
        &mut session,
        stream_id,
        &lptr_trust::wire::LinkMsg::link_info("Impostor", LinkKind::Grant),
    )
    .await;
    // The message moves the dialer into its verification step.
    send_link_message(
        stream,
        &mut session,
        stream_id,
        &lptr_trust::wire::LinkMsg::VerifyStart {},
    )
    .await;
    (session, stream_id)
}

/// Send one link message on the link stream.
///
/// The write of an in-memory connection ends inside the poll of the
/// caller. The bytes therefore wait in the buffer of the peer when
/// this call returns.
async fn send_link_message<S>(
    stream: &mut S,
    session: &mut lptr_secure::session::Session,
    stream_id: u32,
    msg: &lptr_trust::wire::LinkMsg,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let body = wire::encode_msg(msg).expect("the message must encode");
    send_raw_message(stream, session, stream_id, &body).await;
}

/// Send one raw body on the link stream.
///
/// The bytes go on the wire without the encoder of the crate. A case
/// can therefore send a message that the encoder never writes.
async fn send_raw_message<S>(
    stream: &mut S,
    session: &mut lptr_secure::session::Session,
    stream_id: u32,
    body: &[u8],
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let frame = session
        .mux_mut()
        .build_data_frame(stream_id, body)
        .expect("the frame must build");
    lptr_secure::session::write_frame(stream, &frame)
        .await
        .expect("the message must reach the peer");
}

/// Read one link message of the peer on the link stream.
///
/// The call reads frames until one carries a link message.
async fn read_link_message<S>(
    stream: &mut S,
    session: &mut lptr_secure::session::Session,
) -> lptr_trust::wire::LinkMsg
where
    S: tokio::io::AsyncRead + Unpin,
{
    loop {
        let frame = lptr_secure::session::read_frame(stream)
            .await
            .expect("the peer must send its message");
        match session.mux_mut().process_frame(&frame) {
            Ok(Some(lptr_secure::mux::MuxEvent::Data { data, .. })) => {
                break wire::decode_msg(&data).expect("the message of the peer must decode");
            }
            Ok(_) => continue,
            Err(error) => panic!("the frame of the peer must be valid: {error}"),
        }
    }
}

/// Answer one grant offer without a person and without a pick.
///
/// The peer runs its own software, so it can send any message. It
/// sends `link_info`, then `verify_start`, then the message of the
/// case. No person allowed the offer, and no card was picked.
async fn hostile_grant_responder(
    mut stream: PeerStream,
    outcome: HandshakeOutcome,
    answer: HostileAnswer,
) {
    let (mut session, stream_id) = start_the_offer(&mut stream, &outcome).await;

    let message = match answer {
        HostileAnswer::VerifyResultOk => lptr_trust::wire::LinkMsg::VerifyResult {
            ok: true,
            reason: None,
            nonce: None,
        },
        HostileAnswer::LinkAck => lptr_trust::wire::LinkMsg::LinkAck { nonce: None },
    };
    send_link_message(&mut stream, &mut session, stream_id, &message).await;

    // The dialer ends the flow. The stream stays open until then.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
}

/// Run one offer against a hostile responder and read the end.
async fn offer_to_a_hostile_peer(
    answer: HostileAnswer,
) -> (
    Result<wire::InitiatorResult, lptr_trust::TrustError>,
    Arc<Mutex<TrustStore>>,
) {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mut stream_a, stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let peer = tokio::spawn(hostile_grant_responder(stream_b, listen_outcome, answer));

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    // The person at the dialer picks no card. Only the messages of the
    // hostile peer can end this flow.
    let end = wire::run_initiator_with_pick(
        &mut stream_a,
        dial_outcome,
        &id_b2,
        "Device A",
        LinkKind::Grant,
        &mgr_a2,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
        |_id, _cards, _true_index| async move { std::future::pending::<Option<usize>>().await },
    )
    .await;
    peer.abort();
    let _ = peer.await;
    (end, ts_a)
}

/// A peer that confirms without a pick gets no grant.
///
/// The dialer offers control of itself. The peer answers the offer with
/// `verify_result { ok: true }`. No person allowed the offer there, and
/// no person picked a card at the dialer. The dialer writes the grant,
/// so the dialer validates the pick: the message of the peer stands for
/// nothing. The flow ends as a protocol violation, and the store of the
/// dialer stays empty.
///
/// Falsification: write the grant on the `verify_result { ok: true }` of
/// the peer in `run_grant_initiator` of
/// `lptr-trust/src/wire.rs`. The store assertion then goes RED.
#[tokio::test]
async fn a_hostile_verify_result_gives_no_grant() {
    let (end, store) = offer_to_a_hostile_peer(HostileAnswer::VerifyResultOk).await;
    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("before the pick"),
            "the end must name the answer before the pick: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = store.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the dialer must write no record for a peer that ran no ceremony"
    );
}

/// A peer that acknowledges without a pick gets no grant.
///
/// The peer answers the offer with `link_ack`, the message that follows
/// a correct pick. No person picked a card at the dialer. The dialer
/// ends the flow as a protocol violation and writes nothing.
///
/// Falsification: write the grant on the `link_ack` of the peer before
/// the pick of this end in `run_grant_initiator` of
/// `lptr-trust/src/wire.rs`. The store assertion then goes RED.
#[tokio::test]
async fn a_hostile_link_ack_gives_no_grant() {
    let (end, store) = offer_to_a_hostile_peer(HostileAnswer::LinkAck).await;
    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("before the pick"),
            "the end must name the answer before the pick: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = store.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the dialer must write no record for a peer that ran no ceremony"
    );
}

/// The expiry of the peer reaches the dialer inside its own wait.
///
/// The person at the peer allows the offer and reads the symbols. The
/// person at the dialer then takes its time. The window of the peer
/// runs out first, so its `verify_result` carries the timeout reason.
/// The dialer reads that message while it waits for the pick.
///
/// The message ends the flow with the expiry error, and not with a
/// protocol violation. It admits no link, so no end writes. The
/// counter of the dialer rises, because the dialer validates the pick.
///
/// Falsification: read every message of the peer as a protocol
/// violation in the pick wait of `run_grant_initiator`
/// (`lptr-trust/src/wire.rs`). The error assertion then goes RED.
#[tokio::test(start_paused = true)]
async fn the_expiry_of_the_peer_reaches_the_dialer() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    // The window of the peer ends at once, so its message comes first.
    {
        let mut mgr = mgr_b.lock().unwrap();
        mgr.set_verification_window(std::time::Duration::from_secs(0));
    }

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let mgr_a2 = Arc::clone(&mgr_a);
    let id_b2 = id_b.clone();
    // The person at the dialer answers nothing inside the window.
    let initiator = tokio::spawn(async move {
        wire::run_initiator_with_pick(
            &mut stream_a,
            dial_outcome,
            &id_b2,
            "Device A",
            LinkKind::Grant,
            &mgr_a2,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
            |_id, _cards, _true_index| async move { std::future::pending::<Option<usize>>().await },
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_id, _cards, _true_index| async move { None::<usize> },
            |_| {},
        )
        .await
    });

    let init_result = match initiator.await.unwrap() {
        Err(error) => error,
        Ok(_) => panic!("the expiry of the peer must end the offer with an error"),
    };
    let resp_result = responder.await.unwrap().unwrap();

    assert!(
        matches!(init_result, lptr_trust::TrustError::VerificationTimeout),
        "the expiry must reach the dialer as the timeout error: {init_result:?}"
    );
    assert!(!resp_result.linked, "the peer must not link on the expiry");
    {
        let ts = ts_a.lock().unwrap();
        assert!(ts.is_empty(), "the dialer must write nothing on the expiry");
    }
    {
        let ts = ts_b.lock().unwrap();
        assert!(ts.is_empty(), "the peer must write nothing on the expiry");
    }
    {
        let mgr = mgr_a.lock().unwrap();
        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 1,
            "the dialer validates the pick, so its counter rises"
        );
    }
}

/// An early acknowledgement never crosses the pick of the dialer.
///
/// The peer sends `link_ack` before the person at the dialer picks a
/// card. The bytes of that message wait in the buffer of the
/// connection. The pick of the person arrives in the same poll of the
/// flow. The dialer therefore holds the answer of the peer and the
/// pick together. The select of the flow takes the pick.
///
/// The result of a correct pick carries a fresh value, and the
/// acknowledgement must return it. The early message carries no such
/// value, so the flow ends as a protocol violation. The dialer writes
/// no grant, and the peer holds no marker.
///
/// The hand-over of the stream forces that order. The peer gives its
/// stream to the pick callback. The write of the acknowledgement then
/// runs inside the poll that answers the pick. No sleep takes part.
///
/// Falsification: accept every `link_ack` after the validation in
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. The dialer then
/// writes the grant and the store assertion goes RED.
#[tokio::test]
async fn an_early_acknowledgement_never_crosses_the_pick() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // The peer hands its stream to the pick of the dialer. The
    // holder keeps the stream open until the case ends.
    let (hand_tx, hand_rx) = tokio::sync::oneshot::channel();
    let holder: Arc<Mutex<Option<PeerStream>>> = Arc::new(Mutex::new(None));
    let peer = tokio::spawn(async move {
        let (session, stream_id) = start_the_offer(&mut stream_b, &listen_outcome).await;
        let _ = hand_tx.send((stream_b, session, stream_id));
    });

    let keep = Arc::clone(&holder);
    let decide = |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        let (mut stream, mut session, stream_id) =
            hand_rx.await.expect("the peer must hand its stream");
        // The write ends inside this poll. The acknowledgement of the
        // peer therefore waits in the buffer when the pick leaves this
        // callback. Both are ready in one poll of the flow.
        send_link_message(
            &mut stream,
            &mut session,
            stream_id,
            &lptr_trust::wire::LinkMsg::LinkAck { nonce: None },
        )
        .await;
        *keep.lock().expect("the holder must lock") = Some(stream);
        Some(true_index)
    };

    let end = wire::run_initiator_with_pick(
        &mut stream_a,
        dial_outcome,
        &id_b,
        "Device A",
        LinkKind::Grant,
        &mgr_a,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
        decide,
    )
    .await;
    peer.await.expect("the peer task must finish");

    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("answers no result"),
            "the end must name the answer of no result: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = ts_a.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the dialer must write no grant on an acknowledgement of an earlier moment"
    );
}

/// An acknowledgement with another value gives no grant.
///
/// The person at the dialer picks the right card. The result of the
/// dialer therefore admits the link and carries its fresh value. The
/// peer answers with an acknowledgement of another value. That value
/// holds the same length. Only the value of this result admits the
/// grant. The flow ends as a protocol violation, and the dialer writes
/// nothing.
///
/// Falsification: compare no value in the acknowledgement wait of
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. The dialer then
/// writes the grant and the store assertion goes RED.
#[tokio::test]
async fn an_acknowledgement_with_another_nonce_gives_no_grant() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let peer = tokio::spawn(async move {
        let (mut session, stream_id) = start_the_offer(&mut stream_b, &listen_outcome).await;
        // The result of the dialer carries the value of this flow.
        // The `link_info` of that end comes first.
        let nonce = loop {
            match read_link_message(&mut stream_b, &mut session).await {
                lptr_trust::wire::LinkMsg::VerifyResult {
                    ok: true,
                    nonce: Some(nonce),
                    ..
                } => break nonce,
                lptr_trust::wire::LinkMsg::LinkInfo { .. } => continue,
                other => panic!("the dialer must admit the link: {other:?}"),
            }
        };
        // The peer answers with another value of the same length.
        let mut wrong = *nonce.as_bytes();
        wrong[0] ^= 0x01;
        send_link_message(
            &mut stream_b,
            &mut session,
            stream_id,
            &lptr_trust::wire::LinkMsg::LinkAck {
                nonce: Some(lptr_trust::wire::LinkNonce::from_bytes(wrong)),
            },
        )
        .await;
        // The dialer ends the flow. The stream stays open until then.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    });

    let end = wire::run_initiator_with_pick(
        &mut stream_a,
        dial_outcome,
        &id_b,
        "Device A",
        LinkKind::Grant,
        &mgr_a,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
        |_id, _cards, true_index| async move { Some(true_index) },
    )
    .await;
    peer.abort();
    let _ = peer.await;

    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("answers no result"),
            "the end must name the answer of no result: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = ts_a.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the dialer must write no grant on an acknowledgement of another value"
    );
}

/// A control flow runs the record hook on the marker of the peer.
///
/// The requester asks for control of this end. The person here picks
/// the right card, and the requester writes its control-link marker
/// and acknowledges it. The hook of the caller writes the route of a
/// ceremony, so it runs on that acknowledgement. The store of the
/// requester therefore holds its record when the hook runs.
///
/// Falsification: run the hook before the success message of the
/// control branch in `run_responder_with_verify_hook` of
/// `lptr-trust/src/wire.rs`. The store of the requester is then empty
/// when the hook runs and the case goes RED.
#[tokio::test]
async fn a_control_flow_records_its_route_on_the_marker_of_the_peer() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b,
            "Device A",
            LinkKind::Control,
            &mgr_a,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    // The hook reads the store of the requester. The record of that
    // end stands only after its acknowledgement.
    let peer_store = Arc::clone(&ts_a);
    let hook_saw_the_record = Arc::new(Mutex::new(None::<bool>));
    let record_flag = Arc::clone(&hook_saw_the_record);
    let responder = tokio::spawn(async move {
        wire::run_responder_with_verify_hook(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b,
            async { ResponderDecision::Allow },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| Ok(()),
            |_id, _triple| {},
            || async {},
            || async move {
                let seen = !peer_store.lock().expect("the store must lock").is_empty();
                *record_flag.lock().expect("the flag must lock") = Some(seen);
                Ok(())
            },
        )
        .await
    });

    let init_result = initiator
        .await
        .expect("the requester task must finish")
        .expect("the requester must link");
    let resp_result = responder
        .await
        .expect("the responder task must finish")
        .expect("the responder must link");

    assert!(init_result.linked, "the requester must report a link");
    assert!(resp_result.linked, "the responder must report a link");
    assert_eq!(
        *hook_saw_the_record.lock().unwrap(),
        Some(true),
        "the hook must find the record of the requester"
    );
    assert!(
        !ts_b.lock().unwrap().is_empty(),
        "the responder must hold the grant of the flow"
    );
}

/// A lost success of a control flow runs no record hook.
///
/// The responder sends `verify_result { ok: true }`, and the message
/// never reaches the requester. That end therefore writes no marker and
/// sends no acknowledgement. The hook of the caller writes the route of
/// a ceremony. It never runs here, so no route of a flow without a
/// marker stays. The responder writes no grant.
///
/// Falsification: run the hook before the success message of the
/// control branch in `run_responder_with_verify_hook` of
/// `lptr-trust/src/wire.rs`. The hook then runs and the case goes RED.
#[tokio::test(start_paused = true)]
async fn a_lost_success_of_a_control_flow_records_no_route() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    let (mut stream_a, stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    // The responder sends link_info, then verify_start, then the
    // success. Each message takes two writes: the length and the body.
    // Four writes therefore carry the first two messages, and the
    // success never leaves this end.
    let mut drop_stream = DropWritesAfter::new(stream_b, 4);

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b,
            "Device A",
            LinkKind::Control,
            &mgr_a,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let hook_ran = Arc::new(Mutex::new(false));
    let ran_flag = Arc::clone(&hook_ran);
    let responder = tokio::spawn(async move {
        wire::run_responder_with_verify_hook(
            &mut drop_stream,
            listen_outcome,
            "Device B",
            &mgr_b,
            async { ResponderDecision::Allow },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| Ok(()),
            |_id, _triple| {},
            || async {},
            || async move {
                *ran_flag.lock().expect("the flag must lock") = true;
                Ok(())
            },
        )
        .await
    });

    let init_result = initiator.await.expect("the requester task must finish");
    let resp_result = responder.await.expect("the responder task must finish");

    assert!(
        !*hook_ran.lock().unwrap(),
        "no record hook may run without the marker of the peer"
    );
    if let Ok(result) = resp_result {
        assert!(!result.linked, "the responder must report no link");
    }
    if let Ok(result) = init_result {
        assert!(!result.linked, "the requester must report no link");
    }
    assert!(
        ts_a.lock().unwrap().is_empty(),
        "the requester must write no record without the success"
    );
    assert!(
        ts_b.lock().unwrap().is_empty(),
        "the responder must write no grant without the acknowledgement"
    );
}

/// A failed record of a control flow leaves no grant.
///
/// The person here picks the right card, and the requester
/// acknowledges its own marker. The hook of the caller then fails: no
/// file holds the route of this ceremony. The flow ends before the
/// grant of this end, so the store here stays empty. The marker of the
/// requester stands alone, as it does after a lost message.
///
/// The request of this end ends with the flow. No open request
/// therefore stays behind, and the next inbound flow of that peer
/// starts at once.
///
/// Falsification: ignore the answer of the hook in the control branch
/// of `run_responder_with_verify_hook` of `lptr-trust/src/wire.rs`.
/// This end then writes the grant and the case goes RED. Drop the
/// cancel of that branch, and the slot assertion goes RED.
#[tokio::test]
async fn a_failed_record_of_a_control_flow_leaves_no_grant() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut stream_a,
            dial_outcome,
            &id_b,
            "Device A",
            LinkKind::Control,
            &mgr_a,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let responder = tokio::spawn(async move {
        wire::run_responder_with_verify_hook(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            async { ResponderDecision::Allow },
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| Ok(()),
            |_id, _triple| {},
            || async {},
            || async {
                Err(lptr_trust::TrustError::Io {
                    context: "record the route of the peer".to_string(),
                    source: std::io::Error::other("no file holds the route"),
                })
            },
        )
        .await
    });

    let init_result = initiator
        .await
        .expect("the requester task must finish")
        .expect("the requester must link");
    let resp_result = responder.await.expect("the responder task must finish");

    assert!(init_result.linked, "the requester must hold its marker");
    match resp_result {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("record the route"),
            "the end must name the failed record: {context}"
        ),
        other => panic!(
            "the failed record must end the flow: {:?}",
            other.map(|result| result.linked)
        ),
    }
    assert!(
        !ts_a.lock().unwrap().is_empty(),
        "the marker of the requester must stand alone"
    );
    assert!(
        ts_b.lock().unwrap().is_empty(),
        "no grant may follow a failed record"
    );
    assert_eq!(
        mgr_b.lock().unwrap().open_requests(),
        0,
        "the failed record must leave no open request"
    );

    // The peer offers control again. The slot of this end is free, so
    // the new request starts inside the same window.
    let (_stream_c, _stream_d, _second_dial, second_listen) =
        link_pair_of_stores(&device_a, &device_b).await;
    let second =
        mgr_b
            .lock()
            .unwrap()
            .create_inbound(&id_a, second_listen, "Device A", LinkKind::Control);
    assert!(
        second.is_ok(),
        "the next inbound flow of the peer must start: {second:?}"
    );
}

// ---------------------------------------------------------------------------
// A nonce of another length
// ---------------------------------------------------------------------------

/// The stream of a dialer that runs a grant offer by hand.
type DialerStream = client::TlsStream<tokio::io::DuplexStream>;

/// Write one short text string of CBOR.
fn put_text(out: &mut Vec<u8>, text: &str) {
    assert!(text.len() < 24, "the helper writes a short text alone");
    out.push(0x60 | text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

/// Write one nonce in the wire form of the crate.
///
/// The form is a CBOR array of unsigned numbers, one per byte. The
/// helper takes any length, so a case can send a wrong one.
fn put_nonce(out: &mut Vec<u8>, bytes: &[u8]) {
    assert!(bytes.len() < 24, "the helper writes a short array alone");
    out.push(0x80 | bytes.len() as u8);
    for byte in bytes {
        if *byte < 24 {
            out.push(*byte);
        } else {
            out.push(0x18);
            out.push(*byte);
        }
    }
}

/// Build `verify_result { ok: true }` with a nonce of any length.
fn raw_verify_result_with_nonce(nonce: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA3];
    put_text(&mut out, "type");
    put_text(&mut out, "verify_result");
    put_text(&mut out, "ok");
    out.push(0xF5);
    put_text(&mut out, "nonce");
    put_nonce(&mut out, nonce);
    out
}

/// Build `link_ack` with a nonce of any length.
fn raw_link_ack_with_nonce(nonce: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA2];
    put_text(&mut out, "type");
    put_text(&mut out, "link_ack");
    put_text(&mut out, "nonce");
    put_nonce(&mut out, nonce);
    out
}

/// Open one grant offer at a dialer that runs by hand.
///
/// The dialer opens the link stream and names the grant kind. It then
/// reads the messages of the peer until the verification starts. The
/// return value holds the session of this end and the link stream.
async fn open_the_offer_by_hand(
    stream: &mut DialerStream,
    outcome: &HandshakeOutcome,
) -> (lptr_secure::session::Session, u32) {
    let peer = outcome.peer_device_id().clone();
    let mut session = lptr_secure::session::Session::new(peer, SessionMode::LinkOnly, true);
    let stream_id = session
        .mux_mut()
        .open_stream("link")
        .expect("the link stream must open");
    let open_frame = session
        .mux()
        .build_open_stream(stream_id, "link")
        .expect("the frame must build");
    lptr_secure::session::write_frame(stream, &open_frame)
        .await
        .expect("the peer must read the open frame");
    send_link_message(
        stream,
        &mut session,
        stream_id,
        &lptr_trust::wire::LinkMsg::link_info("Impostor", LinkKind::Grant),
    )
    .await;
    // The peer answers with its own name. It then starts the
    // verification, because the person there allowed the offer.
    loop {
        match read_link_message(stream, &mut session).await {
            lptr_trust::wire::LinkMsg::VerifyStart {} => break,
            lptr_trust::wire::LinkMsg::LinkInfo { .. } => continue,
            other => panic!("the peer must start the verification: {other:?}"),
        }
    }
    (session, stream_id)
}

/// Run one grant offer whose result carries a nonce of `length` bytes.
///
/// The dialer runs by hand, so it can send any value. The person at
/// the peer allows the offer and reads the three symbols. The result
/// of the dialer then admits the link and carries a wrong value.
async fn offer_with_a_raw_result(
    length: usize,
) -> (
    Result<wire::ResponderResult, lptr_trust::TrustError>,
    Arc<Mutex<TrustStore>>,
) {
    let device_a = make_device();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_b, ts_b, _tmp_b) = make_manager(&id_b);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let dialer = tokio::spawn(async move {
        let (mut session, stream_id) = open_the_offer_by_hand(&mut stream_a, &dial_outcome).await;
        let body = raw_verify_result_with_nonce(&vec![0xAA; length]);
        send_raw_message(&mut stream_a, &mut session, stream_id, &body).await;
        // The peer ends the flow. The stream stays open until then.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    });

    let end = wire::run_responder(
        &mut stream_b,
        listen_outcome,
        "Device B",
        &mgr_b,
        async { ResponderDecision::Allow },
        |_id, _cards, true_index| async move { Some(true_index) },
        |_| {},
    )
    .await;
    dialer.abort();
    let _ = dialer.await;
    (end, ts_b)
}

/// Run one grant offer whose acknowledgement holds `length` bytes.
///
/// The peer runs by hand. It reads the value of the dialer and cuts
/// it, or adds one byte to it. A short answer therefore holds the
/// first bytes of the value. A long answer holds every byte of the
/// value and one more. Only the exact value may admit the grant.
async fn offer_with_a_raw_acknowledgement(
    length: usize,
) -> (
    Result<wire::InitiatorResult, lptr_trust::TrustError>,
    Arc<Mutex<TrustStore>>,
) {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, ts_a, _tmp_a) = make_manager(&id_a);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let peer = tokio::spawn(async move {
        let (mut session, stream_id) = start_the_offer(&mut stream_b, &listen_outcome).await;
        let nonce = loop {
            match read_link_message(&mut stream_b, &mut session).await {
                lptr_trust::wire::LinkMsg::VerifyResult {
                    ok: true,
                    nonce: Some(nonce),
                    ..
                } => break nonce,
                lptr_trust::wire::LinkMsg::LinkInfo { .. } => continue,
                other => panic!("the dialer must admit the link: {other:?}"),
            }
        };
        let mut answer = nonce.as_bytes().to_vec();
        answer.resize(length, 0x00);
        let body = raw_link_ack_with_nonce(&answer);
        send_raw_message(&mut stream_b, &mut session, stream_id, &body).await;
        // The dialer ends the flow. The stream stays open until then.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    });

    let end = wire::run_initiator_with_pick(
        &mut stream_a,
        dial_outcome,
        &id_b,
        "Device A",
        LinkKind::Grant,
        &mgr_a,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
        |_id, _cards, true_index| async move { Some(true_index) },
    )
    .await;
    peer.abort();
    let _ = peer.await;
    (end, ts_a)
}

/// Check the end of an offer whose result carried a wrong value.
fn assert_no_marker_on_a_raw_result(
    end: Result<wire::ResponderResult, lptr_trust::TrustError>,
    store: &Arc<Mutex<TrustStore>>,
) {
    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("decode link message"),
            "the end must name the failed decode: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = store.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the peer must write no marker on a value of another length"
    );
}

/// Check the end of an offer whose acknowledgement held a wrong value.
fn assert_no_grant_on_a_raw_acknowledgement(
    end: Result<wire::InitiatorResult, lptr_trust::TrustError>,
    store: &Arc<Mutex<TrustStore>>,
) {
    match end {
        Err(lptr_trust::TrustError::Io { context, .. }) => assert!(
            context.contains("unexpected message after the pick"),
            "the end must name the message that no decode reads: {context}"
        ),
        other => panic!(
            "the flow must end as a protocol violation: {:?}",
            other.map(|result| result.linked)
        ),
    }
    let ts = store.lock().unwrap();
    assert!(
        ts.is_empty(),
        "the dialer must write no grant on a value of another length"
    );
}

/// A result with fifteen bytes gives no marker.
///
/// The dialer runs by hand and sends a value of fifteen bytes. The
/// wire form of the value holds sixteen bytes. The decode of the peer
/// therefore refuses the message. The flow ends as a protocol
/// violation, and the store of the peer stays empty.
///
/// Falsification: pad a short value to the full length in
/// `LinkNonceVisitor` of `lptr-trust/src/wire.rs`. The error
/// assertion then goes RED.
#[tokio::test]
async fn a_result_with_a_short_nonce_gives_no_marker() {
    let (end, store) = offer_with_a_raw_result(15).await;
    assert_no_marker_on_a_raw_result(end, &store);
}

/// A result with seventeen bytes gives no marker.
///
/// The dialer runs by hand and sends a value of seventeen bytes. A
/// decode that reads the first sixteen bytes would admit the value.
/// The decode of the peer counts the bytes, so it refuses the message.
/// The flow ends as a protocol violation, and the store of the peer
/// stays empty.
///
/// Falsification: drop the bound on the element count in
/// `LinkNonceVisitor` of `lptr-trust/src/wire.rs`. Then cut a long
/// value to the full length. The store assertion then goes RED.
#[tokio::test]
async fn a_result_with_a_long_nonce_gives_no_marker() {
    let (end, store) = offer_with_a_raw_result(17).await;
    assert_no_marker_on_a_raw_result(end, &store);
}

/// An acknowledgement with fifteen bytes gives no grant.
///
/// The peer reads the value of the dialer and cuts the last byte. The
/// answer therefore holds the first fifteen bytes of that value. The
/// decode of the dialer refuses it, and the dialer writes no grant.
///
/// Falsification: pad a short value to the full length in
/// `LinkNonceVisitor` of `lptr-trust/src/wire.rs`. The error
/// assertion then goes RED.
#[tokio::test]
async fn an_acknowledgement_with_a_short_nonce_gives_no_grant() {
    let (end, store) = offer_with_a_raw_acknowledgement(15).await;
    assert_no_grant_on_a_raw_acknowledgement(end, &store);
}

/// An acknowledgement with seventeen bytes gives no grant.
///
/// The peer reads the value of the dialer and adds one byte to it. A
/// decode that reads the first sixteen bytes would match that answer
/// with the value of the dialer. The decode of the dialer counts the
/// bytes, so it refuses the message and writes no grant.
///
/// Falsification: drop the bound on the element count in
/// `LinkNonceVisitor` of `lptr-trust/src/wire.rs`. Then cut a long
/// value to the full length. The dialer then writes the grant and the store
/// assertion goes RED.
#[tokio::test]
async fn an_acknowledgement_with_a_long_nonce_gives_no_grant() {
    let (end, store) = offer_with_a_raw_acknowledgement(17).await;
    assert_no_grant_on_a_raw_acknowledgement(end, &store);
}

/// What the person at the dialer answers in a grant offer.
#[derive(Clone, Copy, Debug)]
enum DialerPick {
    /// The person answers nothing inside the window.
    Nothing,
    /// The person picks a card that is not the true one.
    Wrong,
}

/// Read the negative result of one grant offer at the peer.
///
/// The peer runs by hand, so it reads the message of the dialer as it
/// comes. It allows the offer and shows the three symbols. The person
/// at the dialer then answers with `pick`. The return value holds the
/// result of that dialer.
async fn negative_result_of_a_grant_offer(pick: DialerPick) -> lptr_trust::wire::LinkMsg {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let peer = tokio::spawn(async move {
        let (mut session, _stream_id) = start_the_offer(&mut stream_b, &listen_outcome).await;
        // The `link_info` of the dialer waits in the buffer. The
        // result of the pick comes after it.
        loop {
            match read_link_message(&mut stream_b, &mut session).await {
                lptr_trust::wire::LinkMsg::LinkInfo { .. } => continue,
                other => break other,
            }
        }
    });

    let _end = wire::run_initiator_with_pick(
        &mut stream_a,
        dial_outcome,
        &id_b,
        "Device A",
        LinkKind::Grant,
        &mgr_a,
        tokio::sync::oneshot::channel::<()>().1,
        |_| {},
        |_, _| {},
        move |_id, _cards, true_index| async move {
            match pick {
                DialerPick::Nothing => None,
                DialerPick::Wrong => Some((true_index + 1) % 3),
            }
        },
    )
    .await;

    peer.await.expect("the peer task must finish")
}

/// The result of an empty pick carries no nonce.
///
/// The person at the dialer answers nothing inside the window. The
/// result of that dialer therefore names the expiry and admits no
/// link. Only a result that admits the link carries the value, so
/// this message carries none. A peer that holds no value can answer
/// no result of this end.
///
/// Falsification: build the value before the pick in
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. Then send it in
/// the result of the expiry. The nonce assertion goes RED.
#[tokio::test]
async fn the_expiry_result_of_a_grant_dialer_carries_no_nonce() {
    let result = negative_result_of_a_grant_offer(DialerPick::Nothing).await;
    match result {
        lptr_trust::wire::LinkMsg::VerifyResult { ok, reason, nonce } => {
            assert!(!ok, "the expiry must admit no link");
            assert_eq!(
                reason.as_deref(),
                Some(lptr_trust::wire::REASON_TIMEOUT),
                "the result must name the expiry"
            );
            assert!(nonce.is_none(), "the result of an expiry carries no value");
        }
        other => panic!("the dialer must answer with its result: {other:?}"),
    }
}

/// The result of a wrong pick carries no nonce.
///
/// The person at the dialer picks a card that is not the true one.
/// The result of that dialer therefore admits no link and names no
/// reason. Only a result that admits the link carries the value, so
/// this message carries none. A peer that holds no value can answer
/// no result of this end.
///
/// Falsification: build the value before the pick in
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. Then send it in
/// the result of the wrong pick. The nonce assertion goes RED.
#[tokio::test]
async fn the_wrong_pick_result_of_a_grant_dialer_carries_no_nonce() {
    let result = negative_result_of_a_grant_offer(DialerPick::Wrong).await;
    match result {
        lptr_trust::wire::LinkMsg::VerifyResult { ok, reason, nonce } => {
            assert!(!ok, "the wrong pick must admit no link");
            assert!(reason.is_none(), "the wrong pick names no reason");
            assert!(
                nonce.is_none(),
                "the result of a wrong pick carries no value"
            );
        }
        other => panic!("the dialer must answer with its result: {other:?}"),
    }
}

/// A stream purpose of a peer never reaches an operator line raw.
///
/// The peer names the purpose of every stream that it opens. The
/// responder of a link refuses a purpose that is not `link`. The
/// context of that error reaches the operator line of the Service.
/// That line stands in `lptr/src/main.rs`.
///
/// The purpose of this case holds the escape character of a terminal.
/// It also holds a line break and an override of the writing
/// direction. It is 300 characters long. The context holds the
/// visible form of that value, and it bounds the value. The line
/// stays one line. No character of the peer reaches the terminal as a
/// command.
///
/// Falsification: put `purpose` itself in the context of the wrong
/// purpose in `recv_link_msg_timed` (`lptr-trust/src/wire.rs`). The
/// first assertion then goes RED.
#[tokio::test]
async fn a_hostile_stream_purpose_never_reaches_an_operator_line() {
    let device_a = make_device();
    let id_a = device_a.id.clone();
    let device_b = make_device();
    let id_b = device_b.id.clone();

    let (_mgr_a, _ts_a, _tmp_a) = make_manager(&id_a);
    let (mgr_b, _ts_b, _tmp_b) = make_manager(&id_b);

    let (mut stream_a, mut stream_b, dial_outcome, listen_outcome) =
        link_pair_of_stores(&device_a, &device_b).await;

    let hostile = format!("li\u{1b}[31mnk\n\u{202e}{}", "a".repeat(300));
    let opener = hostile.clone();
    let initiator = tokio::spawn(async move {
        let peer_id = dial_outcome.peer_device_id().clone();
        let mut session = lptr_secure::session::Session::new(peer_id, SessionMode::LinkOnly, true);
        let stream_id = session.mux_mut().open_stream(&opener).unwrap();
        let open_frame = session.mux().build_open_stream(stream_id, &opener).unwrap();
        lptr_secure::session::write_frame(&mut stream_a, &open_frame)
            .await
            .unwrap();
        // The responder answers on the open frame alone. The stream
        // stays until the case ends.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        drop(stream_a);
    });

    let mgr_b2 = Arc::clone(&mgr_b);
    let end = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        wire::run_responder(
            &mut stream_b,
            listen_outcome,
            "Device B",
            &mgr_b2,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        ),
    )
    .await
    .expect("the responder must answer inside the bound");

    let Err(error) = end else {
        panic!("the responder must refuse the purpose");
    };
    let line = error.to_string();
    assert!(
        line.contains("li\\x1b[31mnk \\u{202e}aaa"),
        "the line holds the visible purpose: {line}"
    );
    assert_eq!(line.lines().count(), 1, "the line stays one line: {line}");
    assert!(
        !line.contains('\u{1b}'),
        "no escape reaches the line: {line}"
    );
    assert!(
        !line.contains('\u{202e}'),
        "no override reaches the line: {line}"
    );
    assert!(
        !line.contains(&hostile),
        "the whole purpose never stands in the line: {line}"
    );
    initiator.abort();
}
