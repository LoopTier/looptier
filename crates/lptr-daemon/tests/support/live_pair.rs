//! Two real services, one pairing, and one ping.
//!
//! The helpers here build a service around any device signer. They then
//! run the real handshake drivers, the real pairing runners, and the real
//! session task between two such services. No stub takes part.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use lptr_daemon::{Daemon, SessionCmd, run_session};
use lptr_identity::{DeviceId, DeviceSigner};
use lptr_secure::session::{Session, SessionTable};
use lptr_secure::{ClientPolicy, DialKind, HandshakeOutcome, ServerConfigs, SessionMode};
use lptr_trust::wire;
use lptr_trust::wire::ResponderDecision;
use tempfile::TempDir;
use tokio::io::duplex;

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// How long a helper waits for one step of the pairing or the ping.
pub const STEP_BOUND: Duration = Duration::from_secs(10);

/// One service under test: the daemon and its data directory.
pub struct Service {
    /// The daemon itself.
    pub daemon: Arc<Daemon>,
    /// The data directory of the service. The drop removes it.
    pub data_dir: TempDir,
}

impl Service {
    /// Start a service on the given signer.
    pub fn with_signer(signer_type: &str, signer: Arc<dyn DeviceSigner>, name: &str) -> Self {
        let data_dir = TempDir::new().expect("the data directory must open");
        let daemon =
            Daemon::start_with_signer(data_dir.path().to_path_buf(), signer_type, signer, name)
                .expect("the service must start on the given signer");
        Self {
            daemon: Arc::new(daemon),
            data_dir,
        }
    }

    /// Start a service on the software signer of the core.
    pub fn software() -> Self {
        let data_dir = TempDir::new().expect("the data directory must open");
        let daemon =
            Daemon::start(data_dir.path().to_path_buf()).expect("the software service must start");
        Self {
            daemon: Arc::new(daemon),
            data_dir,
        }
    }

    /// Return the Device ID of this service.
    pub fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// Return the display name of this service.
    pub fn display_name(&self) -> String {
        self.daemon.identity().display_name().to_string()
    }

    /// Read the identity file of this service.
    pub fn identity_text(&self) -> String {
        let path = self.data_dir.path().join("identity").join("identity.toml");
        std::fs::read_to_string(path).expect("the identity file must exist")
    }

    /// Build the listener configurations of this service.
    ///
    /// The policy is the policy of the running service. The trust store
    /// answers for a paired peer. The pairing manager holds the gate.
    pub fn server_configs(&self) -> Arc<ServerConfigs> {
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
    pub fn client_config(&self, target: DeviceId) -> Arc<rustls::ClientConfig> {
        lptr_secure::client_config(
            self.daemon.identity().signer(),
            ClientPolicy::Target(target),
        )
        .expect("the dialer configuration must build")
    }
}

/// The exporter material that one pairing handshake produced.
pub struct PairingMaterials {
    /// The material of the requester.
    pub requester: Vec<u8>,
    /// The material of the target.
    pub target: Vec<u8>,
}

/// Run one full pairing between two services.
///
/// The first service is the requester. The second opens its pairing gate,
/// and its picker takes the true card. The call returns the exporter
/// material of both ends.
pub async fn pair_the_two(requester: &Service, target: &Service) -> PairingMaterials {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = target.server_configs();
    let listen = tokio::spawn(async move { lptr_secure::accept(server_io, &configs).await });

    let target_id = target.device_id();
    let config = requester.client_config(target_id.clone());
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
    let materials = PairingMaterials {
        requester: dial_outcome
            .sas_material()
            .expect("a pairing dial must export the material")
            .to_vec(),
        target: listen_outcome
            .sas_material()
            .expect("a pairing listen must export the material")
            .to_vec(),
    };

    let requester_manager = Arc::clone(requester.daemon.pairing_manager());
    let requester_name = requester.display_name();
    let initiator = tokio::spawn(async move {
        wire::run_initiator(
            &mut dial_stream,
            dial_outcome,
            &target_id,
            &requester_name,
            &requester_manager,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
        )
        .await
    });

    let target_manager = Arc::clone(target.daemon.pairing_manager());
    let target_name = target.display_name();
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

    let requester_result = tokio::time::timeout(STEP_BOUND, initiator)
        .await
        .expect("the requester must finish")
        .expect("the requester task must finish")
        .expect("the requester must pair");
    let target_result = tokio::time::timeout(STEP_BOUND, responder)
        .await
        .expect("the target must finish")
        .expect("the target task must finish")
        .expect("the target must pair");

    assert!(
        requester_result.paired,
        "the requester must report a pairing"
    );
    assert!(target_result.paired, "the target must report a pairing");
    materials
}

/// Run one pairing handshake between two services and return the outcomes.
///
/// The call runs the real handshake in pairing mode over an in-memory
/// connection. It returns the outcome of the dialer and the outcome of
/// the listener. No pairing runner takes part, so neither trust store
/// changes. The caller registers one outcome in a pairing manager.
pub async fn pairing_outcomes(
    dialer: &Service,
    listener: &Service,
) -> (HandshakeOutcome, HandshakeOutcome) {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = listener.server_configs();
    let listen = tokio::spawn(async move { lptr_secure::accept(server_io, &configs).await });

    let config = dialer.client_config(listener.device_id());
    let (_dial_stream, dial_outcome) = lptr_secure::connect(client_io, config, DialKind::Pairing)
        .await
        .expect("the pairing dial must complete");
    let (_listen_stream, listen_outcome) = listen
        .await
        .expect("the listen task must finish")
        .expect("the listen must complete");
    (dial_outcome, listen_outcome)
}

/// Run one paired session between two services and ping once.
///
/// The call returns the round trip time that the probe measured.
pub async fn ping_the_target(requester: &Service, target: &Service) -> Duration {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = target.server_configs();
    let listen = tokio::spawn(async move { lptr_secure::accept(server_io, &configs).await });

    let target_id = target.device_id();
    let config = requester.client_config(target_id.clone());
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
        &requester.device_id(),
        "the target must read the Device ID of the requester"
    );

    let requester_id = requester.device_id();
    let cmd_tx = spawn_session(&requester.daemon, dial_stream, target_id, true);
    let _target_tx = spawn_session(&target.daemon, listen_stream, requester_id, false);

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
pub fn spawn_session<S>(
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

/// Report whether a byte sequence holds another one.
///
/// An empty needle answers false. `windows` panics on a length of zero,
/// so the guard keeps a failed assertion out of a panic.
pub fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}
