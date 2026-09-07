//! The service runs on a signer that another crate owns.
//!
//! The signer of these cases lives in `support/external_signer.rs`. It
//! stands for the App of a platform: it holds the private key in its own
//! store, and the core sees the three operations of the interface only.
//!
//! The cases drive two real services. One starts through the signer
//! constructor, the other through the default constructor. They pair over
//! a real TLS 1.3 handshake and then ping each other.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use lptr_daemon::{Daemon, SessionCmd, run_session};
use lptr_identity::{DeviceId, DeviceSigner, KeyResidency, SignError, SpkiDer};
use lptr_secure::session::{Session, SessionTable};
use lptr_secure::{ClientPolicy, DialKind, ServerConfigs, SessionMode};
use lptr_trust::wire;
use lptr_trust::wire::ResponderDecision;
use support::external_signer::{EXTERNAL_SIGNER_TYPE, ExternalSigner};
use tempfile::TempDir;
use tokio::io::duplex;

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// The display name of the service that the external signer drives.
const EXTERNAL_NAME: &str = "External App";

/// How long a case waits for one step of the pairing or the ping.
const STEP_BOUND: Duration = Duration::from_secs(10);

/// One service under test: the daemon and the directories that hold it.
struct Service {
    /// The daemon itself.
    daemon: Arc<Daemon>,
    /// The data directory of the service.
    #[allow(dead_code)]
    data_dir: TempDir,
    /// The key store of the external signer, when it has one.
    #[allow(dead_code)]
    key_dir: Option<TempDir>,
}

impl Service {
    /// Return the Device ID of this service.
    fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// Return the display name of this service.
    fn display_name(&self) -> String {
        self.daemon.identity().display_name().to_string()
    }

    /// Build the listener configurations of this service.
    ///
    /// The policy is the policy of the running service. The trust store
    /// answers for a paired peer. The pairing manager holds the gate.
    fn server_configs(&self) -> Arc<ServerConfigs> {
        let gate: Arc<dyn lptr_secure::PairingGate> = Arc::new(lptr_daemon::TrustPairingGate::new(
            Arc::clone(self.daemon.pairing_manager()),
        ));
        let trust: Arc<dyn lptr_secure::TrustLookup> = Arc::new(lptr_daemon::TrustPeerLookup::new(
            Arc::clone(self.daemon.trust_store()),
        ));
        Arc::new(
            ServerConfigs::new(self.daemon.identity().signer(), trust, gate)
                .expect("the listener configurations must build"),
        )
    }

    /// Build the dial configuration of this service for one target.
    fn client_config(&self, target: DeviceId) -> Arc<rustls::ClientConfig> {
        lptr_secure::client_config(
            self.daemon.identity().signer(),
            ClientPolicy::Target(target),
        )
        .expect("the dialer configuration must build")
    }
}

/// Start a service that runs on the external signer.
fn external_service() -> Service {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let data_dir = TempDir::new().expect("the data directory must open");
    let signer: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));
    let daemon = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        signer,
        EXTERNAL_NAME,
    )
    .expect("the service must start on the external signer");
    Service {
        daemon: Arc::new(daemon),
        data_dir,
        key_dir: Some(key_dir),
    }
}

/// Start a service that runs on the software signer of the core.
fn software_service() -> Service {
    let data_dir = TempDir::new().expect("the data directory must open");
    let daemon =
        Daemon::start(data_dir.path().to_path_buf()).expect("the software service must start");
    Service {
        daemon: Arc::new(daemon),
        data_dir,
        key_dir: None,
    }
}

/// Read the identity file of a service.
fn identity_text(service: &Service) -> String {
    let path = service
        .data_dir
        .path()
        .join("identity")
        .join("identity.toml");
    std::fs::read_to_string(path).expect("the identity file must exist")
}

/// Report whether a byte sequence holds another one.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Run one full pairing between the two services.
///
/// The external service is the requester. The software service opens its
/// pairing gate, and its picker takes the true card.
async fn pair_the_two(external: &Service, software: &Service) {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = software.server_configs();
    let listen = tokio::spawn(async move { lptr_secure::accept(server_io, &configs).await });

    let target = software.device_id();
    let config = external.client_config(target.clone());
    let (mut dial_stream, dial_outcome) =
        lptr_secure::connect(client_io, config, DialKind::Pairing)
            .await
            .expect("the pairing dial must complete");
    let (mut listen_stream, listen_outcome) = listen
        .await
        .expect("the listen task must finish")
        .expect("the listen must complete");

    // Both ends of one handshake export the same pairing material.
    assert_eq!(
        dial_outcome.sas_material(),
        listen_outcome.sas_material(),
        "both ends must export the same pairing material"
    );

    let requester_manager = Arc::clone(external.daemon.pairing_manager());
    let requester_name = external.display_name();
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut dial_stream,
            dial_outcome,
            &target,
            &requester_name,
            &requester_manager,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let target_manager = Arc::clone(software.daemon.pairing_manager());
    let target_name = software.display_name();
    let responder = tokio::spawn(async move {
        wire::run_responder(
            &mut listen_stream,
            listen_outcome,
            &target_name,
            &target_manager,
            async { ResponderDecision::Allow },
            |_request_id, _cards, true_index| async move { Some(true_index) },
            |_| {},
        )
        .await
    });

    let requester = tokio::time::timeout(STEP_BOUND, initiator)
        .await
        .expect("the requester must finish")
        .expect("the requester task must finish")
        .expect("the requester must pair");
    let responder = tokio::time::timeout(STEP_BOUND, responder)
        .await
        .expect("the target must finish")
        .expect("the target task must finish")
        .expect("the target must pair");

    assert!(requester.paired, "the requester must report a pairing");
    assert!(responder.paired, "the target must report a pairing");
}

/// Run one paired session between the two services and ping once.
///
/// The function returns the round trip time that the probe measured.
async fn ping_the_target(external: &Service, software: &Service) -> Duration {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = software.server_configs();
    let listen = tokio::spawn(async move { lptr_secure::accept(server_io, &configs).await });

    let target = software.device_id();
    let config = external.client_config(target.clone());
    let (dial_stream, dial_outcome) = lptr_secure::connect(client_io, config, DialKind::Paired)
        .await
        .expect("the paired dial must complete");
    let (listen_stream, listen_outcome) = listen
        .await
        .expect("the listen task must finish")
        .expect("the listen must complete");

    assert_eq!(dial_outcome.mode(), SessionMode::Paired);
    assert_eq!(
        listen_outcome.peer_device_id(),
        &external.device_id(),
        "the target must read the Device ID of the external signer"
    );

    let requester = external.device_id();
    let cmd_tx = spawn_session(&external.daemon, dial_stream, target, true);
    let _target_tx = spawn_session(&software.daemon, listen_stream, requester, false);

    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    cmd_tx
        .send(SessionCmd::PingProbe { reply: reply_tx })
        .await
        .expect("the command must reach the session");
    tokio::time::timeout(STEP_BOUND, reply_rx)
        .await
        .expect("the probe must answer")
        .expect("the answer channel must stay open")
        .expect("the probe must measure a round trip")
}

/// Start one session task of a daemon and return its command channel.
fn spawn_session<S>(
    daemon: &Arc<Daemon>,
    stream: S,
    peer: DeviceId,
    is_initiator: bool,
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
    let sessions: Arc<Mutex<SessionTable>> = Arc::clone(daemon.sessions());
    sessions
        .lock()
        .expect("the session table lock must hold")
        .insert(session);

    let channels = Arc::clone(daemon.session_channels());
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    channels
        .lock()
        .expect("the channel map lock must hold")
        .insert(peer.clone(), cmd_tx.clone());

    tokio::spawn(async move {
        run_session(stream, peer, established, sessions, channels, cmd_rx).await;
    });
    cmd_tx
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

/// A service on an external signer pairs and pings a software service.
///
/// The signer of the requester lives outside the identity crate. It signs
/// every handshake of the requester. The two services must derive their
/// Device IDs the same way. They must pair over the exporter symbols, and
/// then carry a ping on a paired session.
///
/// Falsification: let `EcdsaP256Signer::sign` return a fixed byte string
/// in `lptr-secure/src/signer_key.rs`, in place of the call to the device
/// signer. The listener then cannot verify the key of the requester, the
/// pairing dial fails, and the case goes RED.
#[tokio::test]
async fn pairing_through_start_with_signer() {
    let external = external_service();
    let software = software_service();

    // The identity file of the external service names its signer.
    let text = identity_text(&external);
    assert!(
        text.contains(&format!("signer = \"{EXTERNAL_SIGNER_TYPE}\"")),
        "the file must name the external signer: {text}"
    );
    assert!(
        !text.contains("private_key_pkcs8"),
        "the file must hold no private key: {text}"
    );

    // Both services derive the Device ID from the public key.
    assert_eq!(
        external.device_id(),
        DeviceId::from_spki(external.daemon.identity().public_key().as_bytes()),
        "the external Device ID must come from its public key"
    );
    assert_eq!(
        software.device_id(),
        DeviceId::from_spki(software.daemon.identity().public_key().as_bytes()),
        "the software Device ID must come from its public key"
    );
    assert_ne!(
        external.device_id(),
        software.device_id(),
        "the two services must hold two identities"
    );

    pair_the_two(&external, &software).await;

    // Both trust stores hold the peer, with the pinned key.
    let stored = software
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&external.device_id())
        .cloned()
        .expect("the target must store the requester");
    assert_eq!(
        stored.public_key_spki,
        external.daemon.identity().public_key().clone(),
        "the target must pin the key of the external signer"
    );
    assert_eq!(stored.display_name, EXTERNAL_NAME);
    assert!(
        external
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .get(&software.device_id())
            .is_some(),
        "the requester must store the target"
    );

    // The paired session carries a ping.
    let rtt = ping_the_target(&external, &software).await;
    assert!(
        rtt < STEP_BOUND,
        "the probe must measure a round trip: {rtt:?}"
    );
}

/// The identity file of an injected signer holds no private key.
///
/// The case restarts the service three times. It uses the same signer,
/// then a signer with another key, then the default constructor. The
/// second start must load the same identity. The other key and the
/// default constructor must both be refused.
///
/// Falsification: drop the public key comparison from
/// `FileKeyStore::read_with_signer` (`lptr-identity/src/keystore.rs`). The
/// signer with another key then takes over the file and the case goes RED.
#[tokio::test]
async fn file_without_private_key() {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let data_dir = TempDir::new().expect("the data directory must open");
    let signer: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));

    let first = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        Arc::clone(&signer),
        EXTERNAL_NAME,
    )
    .expect("the first start must write the file");
    let first_id = first.identity().device_id().clone();
    drop(first);

    // The same signer loads the same identity.
    let again = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        Arc::clone(&signer),
        "another name",
    )
    .expect("the second start must read the file");
    assert_eq!(
        again.identity().device_id(),
        &first_id,
        "the same signer must load the same identity"
    );
    assert_eq!(
        again.identity().display_name(),
        EXTERNAL_NAME,
        "the stored name must win over the argument"
    );
    drop(again);

    // A signer with another key cannot take the identity.
    let other_dir = TempDir::new().expect("the second key store must open");
    let other: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(other_dir.path()).expect("the second key must open"));
    let Err(error) = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        other,
        EXTERNAL_NAME,
    ) else {
        panic!("another key must be refused");
    };
    assert!(
        error.to_string().contains("does not belong to the signer"),
        "the refusal must name the signer: {error}"
    );

    // The default constructor names the signer type of the file.
    let Err(refusal) = Daemon::start(data_dir.path().to_path_buf()) else {
        panic!("the default constructor must refuse the file");
    };
    assert!(
        refusal.to_string().contains(EXTERNAL_SIGNER_TYPE),
        "the refusal must name the signer type: {refusal}"
    );
    assert!(
        refusal
            .to_string()
            .contains("needs the program that created it"),
        "the refusal must send the user to the App: {refusal}"
    );
}

/// The signer interface offers three operations and no key accessor.
///
/// The type below implements the whole trait with three methods. A fourth
/// required method would break this file at compile time. A method that
/// returns private key bytes would therefore show here first.
///
/// The three return types carry public data only. The public key is the
/// SubjectPublicKeyInfo DER. The signature is a DER value over the
/// message, and the residency is one word.
///
/// Falsification: add a fourth required method to `DeviceSigner` in
/// `lptr-identity/src/signer.rs`. This file then fails to compile and the
/// case goes RED.
#[test]
fn the_signer_trait_offers_three_operations() {
    /// A signer with the three operations and nothing else.
    struct MinimalSigner;

    impl DeviceSigner for MinimalSigner {
        fn public_key(&self) -> SpkiDer {
            SpkiDer::from(vec![0x30, 0x59])
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Ok(vec![0x30, 0x44])
        }

        fn residency(&self) -> KeyResidency {
            KeyResidency::Software
        }
    }

    let signer: Arc<dyn DeviceSigner> = Arc::new(MinimalSigner);
    assert_eq!(signer.public_key().as_bytes(), &[0x30, 0x59]);
    assert_eq!(signer.sign(b"message"), Ok(vec![0x30, 0x44]));
    assert_eq!(signer.residency(), KeyResidency::Software);

    // The external signer of these cases keeps the same shape.
    let key_dir = TempDir::new().expect("the key store directory must open");
    let real: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));
    let public = real.public_key();
    assert!(
        public.as_bytes().len() > 32,
        "the public key must be a SubjectPublicKeyInfo document"
    );
    let signature = real.sign(b"message").expect("the signer must sign");
    assert!(!signature.is_empty(), "the signature must hold bytes");
    let stored = std::fs::read(ExternalSigner::key_path(key_dir.path()))
        .expect("the key file of the signer must exist");
    assert!(
        !holds_bytes(public.as_bytes(), &stored) && !holds_bytes(&signature, &stored),
        "no answer of the interface may carry the stored key"
    );
    assert_eq!(real.residency(), KeyResidency::Software);
}
