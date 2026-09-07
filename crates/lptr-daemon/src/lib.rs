//! LoopTier service daemon.
//!
//! The daemon loads or creates the device identity at startup, starts the
//! local TCP listener, registers the DNS-SD advertisement, and handles IPC
//! requests over a Unix domain socket.

pub mod ipc_server;
pub mod network;
pub mod router;

use lptr_identity::DeviceId;
use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_ipc::{
    IpcError, SelfInfo, ServiceInfoResult, StatusDiscovery, StatusPeers, StatusPoint, StatusResult,
    StatusService, TransportErrorInfo, TransportErrorKind,
};
use lptr_transport::TransportError;
use lptr_trust::pairing::PairingManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use lptr_trust::wire::ResponderDecision;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Re-export KeyStoreError so the CLI can match on error variants.
pub use lptr_identity::keystore::KeyStoreError as IdentityError;

// Re-export TransportError so the CLI can render transport errors.
pub use lptr_transport::TransportError as TransportErr;

// Re-export the trust policy types so the CLI wires them.
pub use lptr_trust::{TrustPairingGate, TrustPeerLookup};

/// The time bound for one embedded stack join.
///
/// Both vendored stacks block the calling thread during a join. The
/// Tailscale up call retries an unreachable control server and offers
/// no cancel point of its own. The daemon runs every join on a blocking
/// thread and stops waiting after this time. The value stays below the
/// client command timeout, so the user sees the daemon reason.
///
/// A Tailscale join that runs into this bound does not stay alive. Both
/// paths, the join of `network add` and the rejoin at service start,
/// close the node through the node log record. The close cancels the up
/// call, so the blocking thread and the log reader of the node end. The
/// close runs under [`NETWORK_ABANDON_DEADLINE`].
pub const NETWORK_JOIN_DEADLINE: Duration = Duration::from_secs(25);

/// The time bound for the close of a join that ran into its deadline.
///
/// The close cancels the join call, stops the node, and closes the log
/// route. The node shutdown carries its own five-second bound, so this
/// value stays above it. The user already has the join answer, so the
/// close runs after the answer text is ready.
pub const NETWORK_ABANDON_DEADLINE: Duration = Duration::from_secs(10);

/// The time bound for the close of one embedded stack at shutdown.
///
/// The service closes every stack at the same time. It waits for each
/// close under this bound. A stack that runs past the bound gets a
/// warning, and the shutdown goes on without it.
///
/// The derivation of the value: the tsnet close makes one context
/// with a five-second bound (`tsnet.go:441`). Two goroutines of that
/// close share the context. One flushes the log, and one stops the
/// local API server. The close waits for both (`tsnet.go:489`).
/// Every other step of the close carries no bound of its own. This
/// value gives the shared context its full five seconds. It adds
/// three seconds for the steps without a bound.
pub const NETWORK_CLOSE_DEADLINE: Duration = Duration::from_secs(8);

/// The time bound for one overlay accept task at shutdown.
///
/// The task holds the accept call of one stack. The close of that
/// stack ends the call, and the task then stops by itself. A task that
/// stays past this bound gets an abort. The tasks wait at the same
/// time, so the bound covers all of them.
const OVERLAY_TASK_DEADLINE: Duration = Duration::from_secs(2);

/// The time bound for one outbound dial candidate walk.
///
/// The walk tries three Local candidates at three seconds each, then
/// one EasyTier candidate at the 30 seconds that the vendored FFI
/// applies. The budget covers that sequence. The handshake that follows
/// the walk keeps its own bound. A dial that needs more time than the
/// budget is a failed experience: the user waits with no output. The
/// budget plus the handshake bound stays below the client reply
/// deadline, so the user sees the daemon reason and not a client
/// timeout.
pub const DIAL_WALK_DEADLINE: Duration = Duration::from_secs(45);

/// Close the node of a Tailscale join that the service gave up.
///
/// The join call of the embedded node blocks its thread and offers no
/// cancel point of its own. The service therefore closes the node
/// through the shared log record. The close talks to the Go runtime
/// and waits for the shutdown, so it runs on a blocking thread under
/// [`NETWORK_ABANDON_DEADLINE`].
///
/// A close that finds no node names the profile in a warning. The join
/// call publishes its node handle inside the call, so a deadline
/// before that point finds nothing. The record then keeps the abandon
/// mark, and the join call closes the node itself.
#[cfg(feature = "net-tailscale")]
async fn abandon_tailscale_join(log: Arc<lptr_transport::tailscale::NodeLog>, profile_id: &str) {
    let closer = tokio::task::spawn_blocking(move || log.abandon_join());
    match tokio::time::timeout(NETWORK_ABANDON_DEADLINE, closer).await {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => tracing::warn!(
            "the abandoned join of profile {profile_id} found no node to close; \
             the join call closes it"
        ),
        Ok(Err(e)) => {
            tracing::warn!("the close of the abandoned join of profile {profile_id} stopped: {e}");
        }
        Err(_) => tracing::warn!(
            "the abandoned join of profile {profile_id} did not close within the deadline"
        ),
    }
}

/// Errors from the daemon startup path.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// A key store error.
    #[error("{0}")]
    KeyStore(#[from] KeyStoreError),

    /// A transport error.
    #[error("{0}")]
    Transport(#[from] TransportError),

    /// A trust store error.
    #[error("{0}")]
    Trust(#[from] lptr_trust::TrustError),

    /// The service lock is held by another instance.
    #[error("another service instance is running in this data directory")]
    LockHeld,

    /// An I/O error during startup.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },
}

// ---------------------------------------------------------------------------
// Inbound decision registry
// ---------------------------------------------------------------------------

/// Errors from the inbound decision registry.
#[derive(Debug)]
pub enum RegistryError {
    /// The request ID does not exist in the registry.
    NotFound {
        /// The request ID that was looked up.
        id: String,
    },
    /// The decision channel was already consumed (a second `access allow`).
    AlreadyInProgress {
        /// The request ID.
        id: String,
    },
    /// The send failed (the wire task exited).
    WireExited {
        /// The request ID.
        id: String,
    },
    /// The mutex was poisoned.
    Poisoned,
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound { id } => write!(f, "no rendezvous entry for request {id}"),
            Self::AlreadyInProgress { id } => {
                write!(f, "decision already consumed for request {id}")
            }
            Self::WireExited { id } => write!(f, "wire responder exited for request {id}"),
            Self::Poisoned => write!(f, "lock decision registry: poisoned"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// The cards that the wire responder sends to the IPC handler after
/// the human allows a request. The true-card index is NOT included
/// The IPC layer must not learn which card is correct.
#[derive(Debug)]
pub struct CardsPayload {
    /// The request ID (8 lowercase hex characters).
    pub request_id: String,
    /// The three verification cards in display order (each is 3 bytes).
    pub cards: Vec<Vec<u8>>,
    /// Seconds left in the verification window.
    pub remaining_secs: u64,
}

/// The outcome of the wire responder task, sent through the result
/// channel to the IPC allow flow.
#[derive(Debug, Clone, Copy)]
pub struct ResponderOutcome {
    /// Whether the pairing succeeded.
    pub paired: bool,
    /// Whether the requester cancelled the flow.
    pub cancelled_by_requester: bool,
}

/// The channel handles that the IPC `access allow` handler uses after
/// it sends `Allow` on the decision channel.
pub struct AllowHandles {
    /// Receive the cards from the wire responder.
    pub cards_rx: tokio::sync::oneshot::Receiver<CardsPayload>,
    /// Send the human's card pick to the wire responder.
    pub pick_tx: tokio::sync::oneshot::Sender<usize>,
    /// Receive the final result from the wire task.
    pub result_rx: tokio::sync::oneshot::Receiver<ResponderOutcome>,
}

/// One rendezvous entry for a pending inbound pairing request.
///
/// Each field is wrapped in `Option` so it can be consumed exactly once.
/// A second `access allow` for the same ID finds the fields taken and
/// gets a clear error.
struct RendezvousEntry {
    /// Sender for the allow/deny decision. Consumed by `resolve_allow`
    /// or `resolve_deny`.
    decision_tx: Option<tokio::sync::oneshot::Sender<ResponderDecision>>,
    /// Receiver for the cards. Consumed by `resolve_allow`.
    cards_rx: Option<tokio::sync::oneshot::Receiver<CardsPayload>>,
    /// Sender for the pick. Consumed by `resolve_allow`.
    pick_tx: Option<tokio::sync::oneshot::Sender<usize>>,
    /// Receiver for the final result. Consumed by `resolve_allow`.
    result_rx: Option<tokio::sync::oneshot::Receiver<ResponderOutcome>>,
}

/// Per-request decision registry that bridges the wire responder task
/// and the IPC `access allow` / `access deny` handlers.
///
/// The registry holds at most one entry per request ID. The entry is
/// registered by the wire task (via `on_request_created`) and consumed
/// by the IPC handler. Every terminal path removes the entry.
pub struct InboundDecisionRegistry {
    entries: Mutex<HashMap<String, RendezvousEntry>>,
}

impl Default for InboundDecisionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl InboundDecisionRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Register a new rendezvous entry for the given request ID.
    ///
    /// The wire task calls this from the `on_request_created` callback
    /// right after `create_inbound` in the pairing manager.
    pub fn register(
        &self,
        request_id: &str,
        decision_tx: tokio::sync::oneshot::Sender<ResponderDecision>,
        cards_rx: tokio::sync::oneshot::Receiver<CardsPayload>,
        pick_tx: tokio::sync::oneshot::Sender<usize>,
        result_rx: tokio::sync::oneshot::Receiver<ResponderOutcome>,
    ) {
        if let Ok(mut map) = self.entries.lock() {
            map.insert(
                request_id.to_string(),
                RendezvousEntry {
                    decision_tx: Some(decision_tx),
                    cards_rx: Some(cards_rx),
                    pick_tx: Some(pick_tx),
                    result_rx: Some(result_rx),
                },
            );
        }
    }

    /// Send `Allow` to the wire responder and return the card/pick/result
    /// channel handles.
    ///
    /// Returns an error when the entry does not exist, when the decision
    /// channel was already consumed (a second `access allow`), or when
    /// the send fails (the wire task exited).
    pub fn resolve_allow(&self, request_id: &str) -> Result<AllowHandles, RegistryError> {
        let mut map = self.entries.lock().map_err(|_| RegistryError::Poisoned)?;
        let entry = map
            .get_mut(request_id)
            .ok_or_else(|| RegistryError::NotFound {
                id: request_id.to_string(),
            })?;
        let tx = entry
            .decision_tx
            .take()
            .ok_or_else(|| RegistryError::AlreadyInProgress {
                id: request_id.to_string(),
            })?;
        let cards_rx = entry
            .cards_rx
            .take()
            .ok_or_else(|| RegistryError::AlreadyInProgress {
                id: request_id.to_string(),
            })?;
        let pick_tx = entry
            .pick_tx
            .take()
            .ok_or_else(|| RegistryError::AlreadyInProgress {
                id: request_id.to_string(),
            })?;
        let result_rx = entry
            .result_rx
            .take()
            .ok_or_else(|| RegistryError::AlreadyInProgress {
                id: request_id.to_string(),
            })?;
        tx.send(ResponderDecision::Allow)
            .map_err(|_| RegistryError::WireExited {
                id: request_id.to_string(),
            })?;
        Ok(AllowHandles {
            cards_rx,
            pick_tx,
            result_rx,
        })
    }

    /// Send `Deny` to the wire responder.
    ///
    /// Silently succeeds when the entry does not exist (the wire task
    /// may have already exited).
    pub fn resolve_deny(&self, request_id: &str) {
        if let Ok(mut map) = self.entries.lock()
            && let Some(entry) = map.get_mut(request_id)
            && let Some(tx) = entry.decision_tx.take()
        {
            let _ = tx.send(ResponderDecision::Deny);
        }
    }

    /// Remove the rendezvous entry for the given request ID.
    ///
    /// Dropping the entry closes all remaining channels. The other ends
    /// see a `RecvError` or `SendError`.
    pub fn remove(&self, request_id: &str) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(request_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound cancel registry
// ---------------------------------------------------------------------------

/// Per-request cancel registry for outbound pairing flows.
///
/// The `pair_cancel` handler sends on the channel to tell the running
/// `handle_pair_request_flow` to send `PairCancel` on the wire and abort.
pub struct OutboundCancelRegistry {
    senders: Mutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
}

impl Default for OutboundCancelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundCancelRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            senders: Mutex::new(HashMap::new()),
        }
    }

    /// Register a cancel sender for the given request ID.
    pub fn register(&self, request_id: &str, tx: tokio::sync::oneshot::Sender<()>) {
        if let Ok(mut map) = self.senders.lock() {
            map.insert(request_id.to_string(), tx);
        }
    }

    /// Signal cancellation for the given request ID.
    ///
    /// Silently succeeds when the entry does not exist.
    pub fn cancel(&self, request_id: &str) {
        if let Ok(mut map) = self.senders.lock()
            && let Some(tx) = map.remove(request_id)
        {
            let _ = tx.send(());
        }
    }

    /// Remove the entry without signalling.
    pub fn remove(&self, request_id: &str) {
        if let Ok(mut map) = self.senders.lock() {
            map.remove(request_id);
        }
    }
}

/// The running daemon state.
///
/// Combined state for overlay stacks, accept tasks, and the shutdown
/// flag. All four operations -- check the flag, spawn the accept task,
/// insert the stack, and push the task handle -- run under one lock
/// acquisition so that shutdown cannot race. The spawned task body
/// never locks `overlay_state`, so holding the guard across
/// `tokio::spawn` cannot deadlock. Shutdown sets the flag and
/// snapshots stacks and tasks under the same lock.
pub struct OverlayState {
    /// The cooperative shutdown flag.
    pub(crate) shutting_down: bool,
    /// Running embedded network stacks, keyed by profile ID.
    pub(crate) stacks: HashMap<String, Arc<dyn lptr_transport::stack::NetworkStack>>,
    /// Accept task handles for graceful shutdown.
    pub(crate) tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// The daemon holds the identity, the trust store, the pairing manager,
/// the session table, and the service-level state needed by IPC handlers.
pub struct Daemon {
    identity: DeviceIdentity,
    /// The shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// The shared pairing manager.
    pairing_manager: Arc<Mutex<PairingManager>>,
    /// The shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
    /// The session table for live secure-channel sessions.
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    /// The inbound decision registry for pairing rendezvous.
    decision_registry: Arc<InboundDecisionRegistry>,
    /// The outbound cancel registry for outbound pairing flows.
    outbound_cancel_registry: Arc<OutboundCancelRegistry>,
    /// The discovery cache: peers currently visible on the network.
    discovery_cache: Arc<Mutex<lptr_transport::dnssd::DiscoveryCache>>,
    /// Command-channel senders for live session tasks, keyed by peer.
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    /// The network registry.
    network_registry: Arc<Mutex<network::registry::Registry>>,
    /// Running embedded network stack instances and accept task handles.
    /// The shutdown flag, stacks, and tasks share one mutex so that
    /// rejoin and shutdown cannot race.
    overlay_state: Arc<Mutex<OverlayState>>,
    /// Pre-handshake connection cap shared with the Local listener.
    overlay_semaphore: Arc<tokio::sync::Semaphore>,
    /// The listen port for inbound connections.
    listen_port: Arc<Mutex<u16>>,
    /// The TLS configurations of the listener, one for each dial intent
    /// (set after service start).
    server_configs: Arc<Mutex<Option<Arc<lptr_secure::ServerConfigs>>>>,
    /// The time the service started.
    started_at: Instant,
    /// Whether discovery advertising is active.
    advertising: Arc<Mutex<bool>>,
    /// The dial candidate walk budget in milliseconds.
    ///
    /// Production keeps [`DIAL_WALK_DEADLINE`]. A simulation test
    /// shortens the budget through `set_dial_walk_deadline`.
    dial_walk_deadline_ms: std::sync::atomic::AtomicU64,
}

// ---------------------------------------------------------------------------
// Session command channel
// ---------------------------------------------------------------------------

/// A command sent to a live session task.
///
/// The command carries no wire token. The session task owns the token
/// space of its session, so two requests that probe at the same time
/// never share a token.
#[derive(Debug)]
pub enum SessionCmd {
    /// Send a PING probe and return the round-trip time.
    PingProbe {
        /// The reply channel for the measured RTT, or the failure.
        reply: tokio::sync::oneshot::Sender<Result<Duration, ProbeFailure>>,
    },
}

/// Why a ping probe carries no round-trip time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    /// The listener refused this device after the handshake.
    ///
    /// The listener checks the dialer key after the dialer finished its own
    /// handshake. The refusal reaches the dialer on the first read or write
    /// of the session. The session task reports it to the waiting request,
    /// which then names the refusal instead of a lost connection.
    PeerRejected,

    /// The connection ended before the first frame of the peer.
    ///
    /// The peer admitted the dialer and then closed or reset the
    /// connection. No frame of the peer arrived, so the dial failed. The
    /// session task reports it to the waiting request, which then names a
    /// failed dial instead of a lost probe.
    DialFailed {
        /// What the stream reported.
        detail: String,
    },
}

/// Classify a stream failure before the first frame of the peer.
///
/// Only the `access_denied` alert is a refusal. A plain close, a reset,
/// and a peer crash end the dial as a failed connection.
fn probe_failure_before_first_frame(error: lptr_secure::SecureError) -> ProbeFailure {
    match error {
        lptr_secure::SecureError::PeerRejected => ProbeFailure::PeerRejected,
        other => ProbeFailure::DialFailed {
            detail: other.to_string(),
        },
    }
}

impl Daemon {
    /// Start the daemon with the given data directory.
    ///
    /// This runs integrity checks, then loads or creates the device identity.
    pub fn start(data_dir: PathBuf) -> Result<Self, DaemonError> {
        Self::start_with_hostname(data_dir, &SystemHostname)
    }

    /// Start the daemon with an injected hostname provider (for tests).
    pub fn start_with_hostname(
        data_dir: PathBuf,
        hostname: &dyn HostnameProvider,
    ) -> Result<Self, DaemonError> {
        // Install the LoopTier crypto provider before anything else.
        // The workspace unifies the rustls features `ring` and `aws_lc_rs`,
        // because EasyTier brings `ring`. With both features on,
        // `ClientConfig::builder()` panics when the process holds no default
        // provider. EasyTier installs `ring` in its websocket tunnel and drops
        // the error, so the LoopTier default survives. One EasyTier site has no
        // install of its own: the manual discovery over `https`. This early
        // call covers that site.
        lptr_secure::install_default_provider();

        let store = FileKeyStore::new(data_dir.clone());

        // Check integrity before loading.
        store.check_integrity()?;

        let identity = store.load_or_create(hostname)?;

        let trust_store = Arc::new(Mutex::new(TrustStore::load(data_dir.clone())?));
        let failure_counter = Arc::new(Mutex::new(FailureCounter::load(data_dir.clone())));
        let pairing_manager = Arc::new(Mutex::new(PairingManager::new(
            identity.device_id().clone(),
            Arc::clone(&trust_store),
            Arc::clone(&failure_counter),
        )));

        let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
            identity.device_id().clone(),
        )));

        let network_registry = Arc::new(Mutex::new(network::registry::Registry::new(data_dir)));

        Ok(Self {
            identity,
            trust_store,
            pairing_manager,
            failure_counter,
            sessions,
            decision_registry: Arc::new(InboundDecisionRegistry::new()),
            outbound_cancel_registry: Arc::new(OutboundCancelRegistry::new()),
            discovery_cache: Arc::new(Mutex::new(lptr_transport::dnssd::DiscoveryCache::new())),
            session_channels: Arc::new(Mutex::new(HashMap::new())),
            network_registry,
            overlay_state: Arc::new(Mutex::new(OverlayState {
                shutting_down: false,
                stacks: HashMap::new(),
                tasks: Vec::new(),
            })),
            overlay_semaphore: Arc::new(tokio::sync::Semaphore::new(
                lptr_transport::PRE_HANDSHAKE_CAP,
            )),
            listen_port: Arc::new(Mutex::new(0)),
            server_configs: Arc::new(Mutex::new(None)),
            started_at: Instant::now(),
            advertising: Arc::new(Mutex::new(false)),
            dial_walk_deadline_ms: std::sync::atomic::AtomicU64::new(
                DIAL_WALK_DEADLINE.as_millis() as u64,
            ),
        })
    }

    /// Load an existing identity without creating one.
    ///
    /// Returns `Ok(None)` when no identity exists. Use this for read-only
    /// commands such as `point self`.
    pub fn load(data_dir: PathBuf) -> Result<Option<Self>, DaemonError> {
        // Every constructor installs the provider first. See `start_with_hostname`.
        lptr_secure::install_default_provider();

        let store = FileKeyStore::new(data_dir.clone());
        store.check_integrity()?;
        match store.load()? {
            Some(identity) => {
                let trust_store = Arc::new(Mutex::new(TrustStore::load(data_dir.clone())?));
                let failure_counter = Arc::new(Mutex::new(FailureCounter::load(data_dir.clone())));
                let pairing_manager = Arc::new(Mutex::new(PairingManager::new(
                    identity.device_id().clone(),
                    Arc::clone(&trust_store),
                    Arc::clone(&failure_counter),
                )));
                let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
                    identity.device_id().clone(),
                )));
                let network_registry =
                    Arc::new(Mutex::new(network::registry::Registry::new(data_dir)));
                Ok(Some(Self {
                    identity,
                    trust_store,
                    pairing_manager,
                    failure_counter,
                    sessions,
                    decision_registry: Arc::new(InboundDecisionRegistry::new()),
                    outbound_cancel_registry: Arc::new(OutboundCancelRegistry::new()),
                    discovery_cache: Arc::new(Mutex::new(
                        lptr_transport::dnssd::DiscoveryCache::new(),
                    )),
                    session_channels: Arc::new(Mutex::new(HashMap::new())),
                    network_registry,
                    overlay_state: Arc::new(Mutex::new(OverlayState {
                        shutting_down: false,
                        stacks: HashMap::new(),
                        tasks: Vec::new(),
                    })),
                    overlay_semaphore: Arc::new(tokio::sync::Semaphore::new(
                        lptr_transport::PRE_HANDSHAKE_CAP,
                    )),
                    listen_port: Arc::new(Mutex::new(0)),
                    server_configs: Arc::new(Mutex::new(None)),
                    started_at: Instant::now(),
                    advertising: Arc::new(Mutex::new(false)),
                    dial_walk_deadline_ms: std::sync::atomic::AtomicU64::new(
                        DIAL_WALK_DEADLINE.as_millis() as u64,
                    ),
                }))
            }
            None => Ok(None),
        }
    }

    /// Return a reference to the device identity.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Return the shared pairing manager.
    pub fn pairing_manager(&self) -> &Arc<Mutex<PairingManager>> {
        &self.pairing_manager
    }

    /// Return the shared trust store.
    pub fn trust_store(&self) -> &Arc<Mutex<TrustStore>> {
        &self.trust_store
    }

    /// Return the shared failure counter.
    pub fn failure_counter(&self) -> &Arc<Mutex<FailureCounter>> {
        &self.failure_counter
    }

    /// Return the shared session table.
    pub fn sessions(&self) -> &Arc<Mutex<lptr_secure::session::SessionTable>> {
        &self.sessions
    }

    /// Return the shared discovery cache.
    pub fn discovery_cache(&self) -> &Arc<Mutex<lptr_transport::dnssd::DiscoveryCache>> {
        &self.discovery_cache
    }

    /// Return the session command channels.
    pub fn session_channels(
        &self,
    ) -> &Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> {
        &self.session_channels
    }

    /// Return the inbound decision registry.
    pub fn decision_registry(&self) -> &Arc<InboundDecisionRegistry> {
        &self.decision_registry
    }

    /// Return the outbound cancel registry.
    pub fn outbound_cancel_registry(&self) -> &Arc<OutboundCancelRegistry> {
        &self.outbound_cancel_registry
    }

    /// Return the time the service started.
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    /// Return the network registry.
    pub fn network_registry(&self) -> &Arc<Mutex<network::registry::Registry>> {
        &self.network_registry
    }

    /// Return the overlay state (stacks, tasks, shutdown flag).
    pub(crate) fn overlay_state(&self) -> &Arc<Mutex<OverlayState>> {
        &self.overlay_state
    }

    /// Return the advertising state handle.
    pub fn advertising(&self) -> &Arc<Mutex<bool>> {
        &self.advertising
    }

    /// Return the overlay pre-handshake semaphore.
    pub fn overlay_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.overlay_semaphore
    }

    /// Set the handshake materials for the accept loops.
    ///
    /// Call once from `cmd_service_run` after the two listener
    /// configurations are ready. The overlay accept loops use the same
    /// materials as the Local listener.
    pub fn set_handshake_materials(&self, port: u16, configs: Arc<lptr_secure::ServerConfigs>) {
        if let Ok(mut p) = self.listen_port.lock() {
            *p = port;
        }
        if let Ok(mut c) = self.server_configs.lock() {
            *c = Some(configs);
        }
    }

    /// Build the TLS configuration of a dial to one peer.
    ///
    /// `policy` pins the target key. A paired dial names the Device ID. An
    /// overlay pairing without an ID learns the key of the listener.
    fn dial_config(
        &self,
        policy: lptr_secure::ClientPolicy,
    ) -> Result<Arc<rustls::ClientConfig>, lptr_secure::SecureError> {
        lptr_secure::client_config(self.identity.signer(), policy)
    }

    /// Spawn an overlay accept loop for one stack and return the task
    /// handle. The caller must call this function, insert the stack
    /// into `overlay_state.stacks`, and push the returned handle into
    /// `overlay_state.tasks` all inside one `overlay_state` lock
    /// acquisition. The spawned task body never locks `overlay_state`,
    /// so holding the guard across the spawn cannot deadlock. The task
    /// listens on the service port through the overlay stack and feeds
    /// each accepted connection into the inbound handshake flow. It
    /// exits when the stack closes or the service shuts down.
    pub fn spawn_overlay_accept(
        self: &Arc<Self>,
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
        profile_id: String,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let daemon = Arc::clone(self);
        // The overlay port is always DEFAULT_PORT. Each overlay node has
        // its own virtual IP, so the port does not conflict with the LAN
        // listener even when both run on the same machine.
        let port = lptr_transport::DEFAULT_PORT;
        let configs = self.server_configs.lock().ok().and_then(|c| c.clone())?;
        let display_name = self.identity.display_name().to_string();

        let sem = Arc::clone(&self.overlay_semaphore);
        let overlay_profile_id = profile_id;
        let handle = tokio::spawn(async move {
            loop {
                let conn = match stack.listen(port).await {
                    Ok(c) => c,
                    Err(e) => {
                        // A failed listen ends the loop. The close of
                        // the stack takes its listener, and every
                        // later listen of that stack then fails. The
                        // loop therefore ends at the close of the
                        // node, and it leaves no listener behind.
                        tracing::warn!("overlay accept error: {e}");
                        break;
                    }
                };
                // Acquire an owned pre-handshake permit that moves into
                // the spawned task and is held until the handshake resolves.
                let permit = match Arc::clone(&sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => continue, // Cap reached; drop connection.
                };
                // Feed the connection into the inbound handler.
                let configs = Arc::clone(&configs);
                let sessions = Arc::clone(daemon.sessions());
                let session_channels = Arc::clone(daemon.session_channels());
                let trust_store = Arc::clone(daemon.trust_store());
                let registry = Arc::clone(daemon.decision_registry());
                let mgr = Arc::clone(daemon.pairing_manager());
                let svc_name = display_name.clone();
                let inbound_profile = overlay_profile_id.clone();

                tokio::spawn(async move {
                    // The preamble of the dialer selects the policy.
                    let result = lptr_secure::accept(conn, configs.as_ref()).await;

                    // Release the pre-handshake permit now that the
                    // handshake resolved. The established session must
                    // not hold it, or 64 long sessions block new
                    // handshakes.
                    drop(permit);

                    let (mut stream, outcome) = match result {
                        Ok(pair) => pair,
                        Err(e) => {
                            log_handshake_refusal(&e);
                            return;
                        }
                    };
                    let peer_id = outcome.peer_device_id().clone();

                    match outcome.mode() {
                        lptr_secure::SessionMode::Paired => {
                            let mut session = lptr_secure::session::Session::new(
                                peer_id.clone(),
                                lptr_secure::SessionMode::Paired,
                                false,
                            );
                            // Record the overlay profile so point paths
                            // marks the active row for inbound sessions.
                            session.set_connected_via(inbound_profile.clone(), String::new(), port);
                            let established = session.established_at();
                            if let Ok(mut ts) = trust_store.lock() {
                                ts.touch(&peer_id);
                            }
                            if let Ok(mut st) = sessions.lock() {
                                st.insert(session);
                            }
                            let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
                            if let Ok(mut ch) = session_channels.lock() {
                                ch.insert(peer_id.clone(), cmd_tx);
                            }
                            run_session(
                                stream,
                                peer_id,
                                established,
                                sessions,
                                session_channels,
                                cmd_rx,
                            )
                            .await;
                        }
                        lptr_secure::SessionMode::PairingOnly => {
                            let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
                            let (cards_tx, cards_rx) = tokio::sync::oneshot::channel();
                            let (pick_tx, pick_rx) = tokio::sync::oneshot::channel();
                            let (result_tx, result_rx) = tokio::sync::oneshot::channel();

                            let req_id_holder: Arc<std::sync::Mutex<Option<String>>> =
                                Arc::new(std::sync::Mutex::new(None));
                            let holder_for_cb = Arc::clone(&req_id_holder);
                            let reg_for_cb = Arc::clone(&registry);

                            let on_created = move |request_id: &str| {
                                if let Ok(mut h) = holder_for_cb.lock() {
                                    *h = Some(request_id.to_string());
                                }
                                reg_for_cb.register(
                                    request_id,
                                    decision_tx,
                                    cards_rx,
                                    pick_tx,
                                    result_rx,
                                );
                            };

                            let decision_fut = async move {
                                decision_rx
                                    .await
                                    .unwrap_or(lptr_trust::wire::ResponderDecision::Deny)
                            };

                            let decide_fn =
                                move |id: String, cards: [[u8; 3]; 3], _true_idx: usize| async move {
                                    let payload = CardsPayload {
                                        request_id: id,
                                        cards: cards.iter().map(|c| c.to_vec()).collect(),
                                        remaining_secs:
                                            lptr_trust::pairing::VERIFICATION_WINDOW_SECS,
                                    };
                                    if cards_tx.send(payload).is_err() {
                                        return None;
                                    }
                                    pick_rx.await.ok()
                                };

                            let safety_dur = tokio::time::Duration::from_secs(
                                lptr_trust::pairing::PENDING_WINDOW_SECS
                                    + lptr_trust::pairing::VERIFICATION_WINDOW_SECS
                                    + 30,
                            );

                            let resp = tokio::time::timeout(
                                safety_dur,
                                lptr_trust::wire::run_responder(
                                    &mut stream,
                                    outcome,
                                    &svc_name,
                                    &mgr,
                                    decision_fut,
                                    decide_fn,
                                    on_created,
                                ),
                            )
                            .await;

                            if let Ok(Err(ref e)) = resp {
                                log_pairing_refusal(e);
                            }

                            let registered_id = req_id_holder.lock().ok().and_then(|h| h.clone());
                            if let Some(ref id) = registered_id {
                                let outcome = match &resp {
                                    Ok(Ok(r)) => ResponderOutcome {
                                        paired: r.paired,
                                        cancelled_by_requester: r.cancelled_by_requester,
                                    },
                                    _ => ResponderOutcome {
                                        paired: false,
                                        cancelled_by_requester: false,
                                    },
                                };
                                let _ = result_tx.send(outcome);
                                registry.remove(id);
                            }
                        }
                    }
                });
            }
        });
        Some(handle)
    }

    /// Rejoin saved profiles at service start.
    ///
    /// For each registered profile, loads its config and secret, starts
    /// the embedded stack, and spawns an overlay accept loop. A profile
    /// that fails does not stop the service; its error state is recorded.
    ///
    /// Each join runs on its own blocking thread under
    /// [`NETWORK_JOIN_DEADLINE`]. A profile that never answers records
    /// the error state, and the next profile starts. A Tailscale rejoin
    /// that runs into the deadline names its cause from the node log,
    /// and the daemon then closes the node of that rejoin.
    ///
    /// A shutdown signal ends the loop before the next profile starts.
    pub async fn rejoin_saved_profiles(self: &Arc<Self>) {
        let profiles = match self.network_registry().lock() {
            Ok(r) => r
                .profiles()
                .into_iter()
                .filter(|p| p.origin == network::ProfileOrigin::Configured)
                .collect::<Vec<_>>(),
            Err(_) => return,
        };
        let data_dir = match self.network_registry().lock() {
            Ok(r) => r.data_dir().to_path_buf(),
            Err(_) => return,
        };

        for profile in profiles {
            // A shutdown ends the loop before the next join starts. A
            // queue of failing profiles must not hold the shutdown for
            // one join deadline each. The guard drops before the first
            // await below. A poisoned lock also ends the loop.
            if self
                .overlay_state
                .lock()
                .map(|os| os.shutting_down)
                .unwrap_or(true)
            {
                break;
            }

            // When the profile type is not compiled in, record an error
            // state and move on. The profile data stays in the registry
            // so it survives until a build with the feature is used.
            let type_enabled = match &profile.network_type {
                network::NetworkType::Tailscale => cfg!(feature = "net-tailscale"),
                network::NetworkType::Easytier => cfg!(feature = "net-easytier"),
                network::NetworkType::Local => true,
                // Unknown types get Unsupported from the registry;
                // skip them here without overriding to Error.
                network::NetworkType::Unknown(_) => {
                    continue;
                }
            };
            if !type_enabled {
                if let Ok(mut reg) = self.network_registry().lock() {
                    reg.set_state(&profile.id, network::NetworkState::Error, None);
                }
                eprintln!(
                    "profile {} skipped: {} support is not compiled in",
                    profile.display_name, profile.network_type
                );
                continue;
            }

            // The join attempt only compiles when at least one overlay
            // feature is enabled. The type_enabled guard above already
            // recorded Error for compiled-out types.
            #[cfg(not(any(feature = "net-tailscale", feature = "net-easytier")))]
            {
                let _ = &data_dir;
                continue;
            }
            #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
            let result: Result<Arc<dyn lptr_transport::stack::NetworkStack>, String> = {
                let state_dir = data_dir.join("net").join(&profile.id);
                let fp = match self.network_registry().lock() {
                    Ok(r) => r.file_profile(&profile.id).cloned(),
                    Err(_) => continue,
                };
                let fp = match fp {
                    Some(fp) => fp,
                    None => continue,
                };
                let params = fp.params.clone().unwrap_or_default();
                // Read the EasyTier secret before the blocking task
                // starts. A read failure ends this profile.
                #[cfg(feature = "net-easytier")]
                let secret = if profile.network_type == network::NetworkType::Easytier {
                    let secret_path = data_dir.join("net").join(&profile.id).join("secret");
                    match std::fs::read_to_string(&secret_path) {
                        Ok(s) => s,
                        Err(e) => {
                            if let Ok(mut reg) = self.network_registry().lock() {
                                reg.set_state(&profile.id, network::NetworkState::Error, None);
                            }
                            eprintln!("profile {} secret read failed: {e}", profile.display_name);
                            continue;
                        }
                    }
                } else {
                    String::new()
                };
                let network_type = profile.network_type.clone();
                let profile_id = profile.id.clone();
                // Give the Tailscale rejoin its own node log record.
                // The blocking rejoin thread offers no cancel point of
                // its own, so this handle, not the thread result,
                // carries the cause after the deadline. The deadline
                // arm also closes the node through this handle. The
                // rejoin needs no secret, so the record holds the
                // control URL only.
                #[cfg(feature = "net-tailscale")]
                let node_log =
                    (profile.network_type == network::NetworkType::Tailscale).then(|| {
                        let url = params
                            .get("control_server")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        Arc::new(lptr_transport::tailscale::NodeLog::new(url))
                    });
                #[cfg(feature = "net-tailscale")]
                let join_log = node_log.clone();
                // Both join calls block the calling thread. Give each
                // profile its own blocking thread and its own deadline,
                // so one dead profile cannot hold back the next one.
                let handle = tokio::task::spawn_blocking(
                    move || -> Result<Arc<dyn lptr_transport::stack::NetworkStack>, String> {
                        match network_type {
                            #[cfg(feature = "net-tailscale")]
                            network::NetworkType::Tailscale => {
                                let url = params
                                    .get("control_server")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let host = params
                                    .get("hostname")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("looptier");
                                let log = join_log.unwrap_or_else(|| {
                                    Arc::new(lptr_transport::tailscale::NodeLog::new(url))
                                });
                                lptr_transport::tailscale::TailscaleNode::rejoin_with_log(
                                    state_dir, url, host, log,
                                )
                                .map(|n| {
                                    Arc::new(n) as Arc<dyn lptr_transport::stack::NetworkStack>
                                })
                                .map_err(|e| e.to_string())
                            }
                            #[cfg(feature = "net-easytier")]
                            network::NetworkType::Easytier => {
                                let net_id = params
                                    .get("network_id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let peer = params.get("peer").and_then(|v| {
                                    v.as_str().or_else(|| {
                                        v.as_array()
                                            .and_then(|a| a.first())
                                            .and_then(|v| v.as_str())
                                    })
                                });
                                let addr = params.get("address").and_then(|v| v.as_str());
                                lptr_transport::easytier::EasytierNode::join(
                                    &profile_id,
                                    net_id,
                                    &secret,
                                    peer,
                                    addr,
                                )
                                .map(|n| {
                                    Arc::new(n) as Arc<dyn lptr_transport::stack::NetworkStack>
                                })
                                .map_err(|e| e.to_string())
                            }
                            // The type_enabled guard above already
                            // rejected these. The discard keeps the
                            // captures live in a build that enables one
                            // overlay feature only.
                            other => {
                                let _ = (&state_dir, &profile_id);
                                Err(format!("{other} has no embedded stack"))
                            }
                        }
                    },
                );
                // The vendored Tailscale up call offers no cancel
                // point of its own, so the deadline arm closes the node
                // of the abandoned rejoin.
                match tokio::time::timeout(NETWORK_JOIN_DEADLINE, handle).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        // The blocking task stopped, so nothing owns
                        // the node of the rejoin. Close it through the
                        // record.
                        #[cfg(feature = "net-tailscale")]
                        if let Some(log) = node_log.clone() {
                            abandon_tailscale_join(log, &profile.id).await;
                        }
                        Err(format!("the join task stopped: {e}"))
                    }
                    Err(_) => {
                        let detail = format!(
                            "the network did not answer within {} seconds",
                            NETWORK_JOIN_DEADLINE.as_secs()
                        );
                        // The rejoin thread still runs. Read the shared
                        // node log record for the cause instead of
                        // waiting for the thread.
                        #[cfg(feature = "net-tailscale")]
                        let detail = match node_log.as_deref() {
                            Some(log) => lptr_transport::tailscale::with_cause(&detail, log),
                            None => detail,
                        };
                        // Close the node of the abandoned rejoin. The
                        // overlay cancels the rejoin call, so the
                        // blocking thread and its log reader end.
                        #[cfg(feature = "net-tailscale")]
                        if let Some(log) = node_log {
                            abandon_tailscale_join(log, &profile.id).await;
                        }
                        Err(detail)
                    }
                }
            };
            #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
            match result {
                Ok(stack) => {
                    // Lock first, then check flag, spawn, insert, push
                    // -- all under one guard. The spawned task body
                    // never locks overlay_state, so no deadlock.
                    let inserted = if let Ok(mut os) = self.overlay_state.lock() {
                        if os.shutting_down {
                            false
                        } else {
                            let handle =
                                self.spawn_overlay_accept(Arc::clone(&stack), profile.id.clone());
                            os.stacks.insert(profile.id.clone(), stack);
                            if let Some(h) = handle {
                                os.tasks.push(h);
                            }
                            true
                        }
                    } else {
                        false
                    };
                    if !inserted {
                        break;
                    }
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(&profile.id, network::NetworkState::Joining, None);
                    }
                    eprintln!("rejoined profile: {}", profile.display_name);
                }
                Err(e) => {
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(&profile.id, network::NetworkState::Error, None);
                    }
                    eprintln!("profile {} failed to rejoin: {e}", profile.display_name);
                }
            }
        }
    }

    /// Shut down all overlay stacks and join their accept tasks.
    ///
    /// The stacks close at the same time. Each close runs under
    /// [`NETWORK_CLOSE_DEADLINE`]. A stack that runs past that bound
    /// gets a warning, and the shutdown leaves it. Its close then runs
    /// on by itself. The accept tasks join at the same time in the
    /// same way. This step therefore costs one bound, and not one
    /// bound for each stack.
    ///
    /// The bound holds for a stack whose close gives its thread back
    /// while it waits. Both stack types answer the bound. The
    /// Tailscale stack runs its blocking close on a blocking thread.
    /// The EasyTier stack does the same.
    ///
    /// This step takes the stacks out of the overlay state. The daemon
    /// then holds no stack, so the drop of the daemon runs no close.
    /// The close call of each stack marks the stack, so the drop of an
    /// abandoned stack runs no close either. The bound therefore also
    /// holds at the end of the process.
    pub async fn shutdown_overlays(&self) {
        // Set the shutdown flag and take stacks + tasks under one
        // lock, then close and join outside the lock.
        let (stacks, tasks) = {
            let mut os = match self.overlay_state.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            os.shutting_down = true;
            let s = std::mem::take(&mut os.stacks);
            let t = std::mem::take(&mut os.tasks);
            (s, t)
        };
        let mut closes = tokio::task::JoinSet::new();
        for (profile_id, stack) in stacks {
            closes.spawn(async move {
                let bounded = tokio::time::timeout(NETWORK_CLOSE_DEADLINE, stack.close()).await;
                (profile_id, bounded.is_ok())
            });
        }
        while let Some(closed) = closes.join_next().await {
            match closed {
                Ok((_, true)) => {}
                Ok((profile_id, false)) => tracing::warn!(
                    "the overlay stack of profile {profile_id} did not close within the deadline"
                ),
                Err(e) => tracing::warn!("the close of an overlay stack stopped: {e}"),
            }
        }
        let mut joins = tokio::task::JoinSet::new();
        for mut handle in tasks {
            joins.spawn(async move {
                // Try a short wait; abort survivors.
                if tokio::time::timeout(OVERLAY_TASK_DEADLINE, &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                }
            });
        }
        while joins.join_next().await.is_some() {}
    }

    /// Set the advertising state.
    pub fn set_advertising(&self, active: bool) {
        if let Ok(mut v) = self.advertising.lock() {
            *v = active;
        }
    }

    /// Return the dial candidate walk budget.
    ///
    /// Production returns [`DIAL_WALK_DEADLINE`]. A simulation test can
    /// shorten the budget with `set_dial_walk_deadline`.
    pub fn dial_walk_deadline(&self) -> Duration {
        Duration::from_millis(
            self.dial_walk_deadline_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Shorten or extend the dial candidate walk budget (test path).
    ///
    /// A simulation test uses a budget of a few hundred milliseconds so
    /// the walk stops inside the test run time. Production never calls
    /// this method.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_dial_walk_deadline(&self, deadline: Duration) {
        self.dial_walk_deadline_ms.store(
            deadline.as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Insert a test stack into the overlay state.
    ///
    /// Checks the shutdown flag under the same lock acquisition so
    /// tests respect the shutdown invariant. Returns `true` when the
    /// stack was inserted.
    #[cfg(any(test, feature = "test-util"))]
    pub fn insert_test_stack(
        &self,
        profile_id: String,
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
    ) -> bool {
        if let Ok(mut os) = self.overlay_state.lock() {
            if os.shutting_down {
                return false;
            }
            os.stacks.insert(profile_id, stack);
            true
        } else {
            false
        }
    }

    /// Push one accept task into the overlay state (test path).
    ///
    /// The shutdown joins every task of that list. A test of the join
    /// step gives the list a task that never ends by itself.
    ///
    /// Checks the shutdown flag under the same lock acquisition as
    /// [`Daemon::insert_test_stack`]. Returns `true` when the list
    /// took the task.
    #[cfg(any(test, feature = "test-util"))]
    pub fn push_test_task(&self, handle: tokio::task::JoinHandle<()>) -> bool {
        if let Ok(mut os) = self.overlay_state.lock() {
            if os.shutting_down {
                return false;
            }
            os.tasks.push(handle);
            true
        } else {
            false
        }
    }

    /// Return a clone of the overlay stack for a profile (test path).
    #[cfg(any(test, feature = "test-util"))]
    pub fn get_test_stack(
        &self,
        profile_id: &str,
    ) -> Option<Arc<dyn lptr_transport::stack::NetworkStack>> {
        self.overlay_state
            .lock()
            .ok()
            .and_then(|os| os.stacks.get(profile_id).cloned())
    }

    /// Signal the cooperative shutdown flag. After this call,
    /// `rejoin_saved_profiles` will stop inserting new stacks.
    pub fn signal_shutdown(&self) {
        if let Ok(mut os) = self.overlay_state.lock() {
            os.shutting_down = true;
        }
    }

    /// Return the set of paired Device IDs. When the set is non-empty, the
    /// discover filter hides paired Points from the unpaired list.
    pub fn paired_ids(&self) -> HashSet<String> {
        match self.trust_store.lock() {
            Ok(ts) => ts.paired_ids(),
            Err(_) => HashSet::new(),
        }
    }

    /// Build the self-info reply.
    ///
    /// The public key field carries the SubjectPublicKeyInfo DER of the
    /// device key as lowercase base32. The residency field names where the
    /// private key lives: `software` or `secure-enclave`.
    pub fn self_info(&self) -> SelfInfo {
        SelfInfo {
            device_id: self.identity.device_id().full(),
            display_name: self.identity.display_name().to_string(),
            public_key: self.identity.public_key_base32(),
            can_control: platform_can_control(),
            can_be_controlled: platform_can_be_controlled(),
            capabilities: Vec::new(),
            key_residency: self.identity.residency().as_str().to_string(),
        }
    }

    /// Build the full status result.
    pub fn status_result(&self) -> StatusResult {
        let info = self.self_info();
        let uptime = self.started_at.elapsed().as_secs();
        let (paired, online) = self.peer_counts();
        let advertising = self.advertising.lock().map(|v| *v).unwrap_or(false);

        StatusResult {
            point: StatusPoint {
                id: info.device_id.clone(),
                short_id: self.identity.device_id().short(),
                name: info.display_name.clone(),
                can_control: info.can_control,
                can_be_controlled: info.can_be_controlled,
            },
            service: StatusService {
                state: "running".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_seconds: uptime,
            },
            peers: StatusPeers { paired, online },
            discovery: StatusDiscovery { advertising },
        }
    }

    /// Build the service info result.
    pub fn service_info_result(&self) -> ServiceInfoResult {
        ServiceInfoResult {
            state: "running".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds: self.started_at.elapsed().as_secs(),
        }
    }

    /// Count paired and online peers.
    ///
    /// A paired peer is online when it has a live session in the
    /// session table OR is present in the discovery cache.
    fn peer_counts(&self) -> (usize, usize) {
        let ts = match self.trust_store.lock() {
            Ok(g) => g,
            Err(_) => return (0, 0),
        };
        let paired = ts.peers().count();
        let sessions = self.sessions.lock().ok();
        let cache = self.discovery_cache.lock().ok();
        let online = ts
            .peers()
            .filter(|r| {
                let in_session = sessions
                    .as_ref()
                    .map(|st| st.get(&r.device_id).is_some())
                    .unwrap_or(false);
                let in_cache = cache
                    .as_ref()
                    .map(|c| c.contains(&r.device_id))
                    .unwrap_or(false);
                in_session || in_cache
            })
            .count();
        (paired, online)
    }

    /// Return true when a paired peer is online (has a session or is in
    /// the discovery cache). Used by `handle_point_list` in the router.
    pub fn is_peer_online(&self, peer: &lptr_identity::DeviceId) -> bool {
        if let Ok(st) = self.sessions.lock()
            && st.get(peer).is_some()
        {
            return true;
        }
        if let Ok(c) = self.discovery_cache.lock()
            && c.contains(peer)
        {
            return true;
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Shared session task
// ---------------------------------------------------------------------------

/// Timeout for a single ping probe reply, in seconds.
///
/// The `point ping` handler applies this timeout to each of the
/// `lptr_secure::PING_PROBE_COUNT` probes. The `point paths` handler
/// applies it to the one latency probe. The client reply deadline
/// (`CLIENT_REPLY_TIMEOUT_SECS` in the `lptr` crate) covers the sum, so
/// the constant is public.
pub const PING_PROBE_TIMEOUT_SECS: u64 = 5;

/// The pending PONG waiters of one session, keyed by the wire token.
type PongWaiters = HashMap<u64, tokio::sync::oneshot::Sender<Result<Duration, ProbeFailure>>>;

/// The peak size of the waiter map of each session (test path).
///
/// The map lives inside [`run_session`], so a test cannot read it. Each
/// session task records the size of its map here.
#[cfg(any(test, feature = "test-util"))]
static PONG_WAITER_PEAKS: std::sync::LazyLock<Mutex<HashMap<DeviceId, usize>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Keep the largest size of the waiter map of one session (test path).
#[cfg(any(test, feature = "test-util"))]
fn record_pong_waiters(peer_id: &DeviceId, size: usize) {
    if let Ok(mut peaks) = PONG_WAITER_PEAKS.lock() {
        let peak = peaks.entry(peer_id.clone()).or_insert(0);
        *peak = (*peak).max(size);
    }
}

/// Record nothing. Production keeps no peak of the waiter map.
#[cfg(not(any(test, feature = "test-util")))]
fn record_pong_waiters(_peer_id: &DeviceId, _size: usize) {}

/// Return the peak size of the waiter map of one peer (test path).
///
/// The value counts the probe waiters that one session task held at the
/// same time. A test reads the value to check the bound of the map. A
/// peer without a session task returns zero.
#[cfg(any(test, feature = "test-util"))]
pub fn pong_waiter_peak(peer_id: &DeviceId) -> usize {
    PONG_WAITER_PEAKS
        .lock()
        .ok()
        .and_then(|peaks| peaks.get(peer_id).copied())
        .unwrap_or(0)
}

/// Store the waiter of one probe and drop the waiters that no caller reads.
///
/// A caller that stops waiting drops its receiver. The sender of that
/// probe then stays in the map until a PONG or the session close. A
/// silent peer holds the connection open, so repeated requests would
/// grow the map without bound. The prune before each insert holds the
/// map at the probes that are still in flight.
fn insert_pong_waiter(
    waiters: &mut PongWaiters,
    peer_id: &DeviceId,
    token: u64,
    reply: tokio::sync::oneshot::Sender<Result<Duration, ProbeFailure>>,
) {
    waiters.retain(|_, tx| !tx.is_closed());
    waiters.insert(token, reply);
    record_pong_waiters(peer_id, waiters.len());
}

/// Refresh the traffic keys of one session when a trigger fired.
///
/// The specification says each end refreshes the keys when a trigger
/// fires. A live TLS stream never refuses the refresh or the flush. A
/// failure therefore means the connection already holds a fault. The
/// rule for a TLS failure closes the session at once.
///
/// The function therefore writes one warning line and gives the failure
/// to the caller. The caller ends its session loop. The line holds no key
/// material.
async fn update_traffic_keys<S>(
    policy: &mut lptr_secure::KeyUpdatePolicy,
    stream: &mut S,
) -> Result<(), lptr_secure::SecureError>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    if let Err(error) = policy.update_if_due(stream).await {
        tracing::warn!("key update failed: {error}");
        return Err(error);
    }
    Ok(())
}

/// Log the reason the listener closed an inbound connection.
///
/// The peer sees one alert for every refusal. The reason stays local.
pub fn log_handshake_refusal(error: &lptr_secure::SecureError) {
    match error {
        lptr_secure::SecureError::PeerRefused { reason } => {
            tracing::warn!("inbound connection closed: {}", reason.as_str());
        }
        other => tracing::debug!("inbound handshake failed: {other}"),
    }
}

/// Log the refusal of an inbound pairing request.
///
/// The listener admitted the key for a pairing, and the pairing layer then
/// refused the request. A cooldown or a pending request closes the gate.
pub fn log_pairing_refusal(error: &lptr_trust::TrustError) {
    match error {
        lptr_trust::TrustError::AlreadyPending
        | lptr_trust::TrustError::AlreadyPaired
        | lptr_trust::TrustError::CooldownActive { .. } => {
            tracing::warn!(
                "inbound pairing closed: {}",
                lptr_secure::RefusalReason::GateClosed.as_str()
            );
        }
        other => tracing::debug!("inbound pairing failed: {other}"),
    }
}

/// Run the read/write loop for an established paired session.
///
/// Both inbound and outbound sessions call this function. The task:
/// - reads frames from the TLS stream and dispatches them through the mux
/// - auto-replies to inbound PINGs with PONGs
/// - accepts [`SessionCmd`] commands to send outbound PINGs
/// - deregisters the session from the table on close, error, or violation
///
/// The caller inserts the session into the table and the channel map before
/// spawning this function. On return the function removes both entries.
///
/// The task also classifies the first failure of a dialed session. The
/// listener checks the dialer key after the dialer finished its own
/// handshake. A refusal therefore arrives on the first read or write of
/// this task, before any frame of the peer. Only the `access_denied`
/// alert is a refusal; a close and a reset are dial failures. The task
/// answers the request that started the dial with
/// [`ProbeFailure::PeerRejected`] or [`ProbeFailure::DialFailed`]. After
/// the first frame of the peer, the same alert closes a live session.
///
/// The task runs the key update policy of this end. It writes every
/// application record through that policy, so the write and the count are
/// one call. It refreshes the traffic keys when a trigger fires. A failed
/// refresh ends the session, like every other failure of the stream. The
/// stream therefore carries the [`lptr_secure::TrafficKeys`] bound.
pub async fn run_session<S>(
    stream: S,
    peer_id: DeviceId,
    established: Instant,
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    run_session_with_policy_inner(
        stream,
        peer_id,
        established,
        sessions,
        session_channels,
        cmd_rx,
        lptr_secure::KeyUpdatePolicy::new(),
    )
    .await
}

/// Run the session loop with a chosen key update policy. Test use only.
///
/// The triggers of the specification are one gigabyte and one hour. A
/// test crosses neither one in a reasonable time. This entry point takes
/// a policy with lowered triggers. A case can then drive the key update
/// of the real session task.
///
/// The `test-util` feature holds this function. The default feature set
/// leaves it out, so no release build offers it.
#[cfg(any(test, feature = "test-util"))]
pub async fn run_session_with_policy<S>(
    stream: S,
    peer_id: DeviceId,
    established: Instant,
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
    key_update: lptr_secure::KeyUpdatePolicy,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    run_session_with_policy_inner(
        stream,
        peer_id,
        established,
        sessions,
        session_channels,
        cmd_rx,
        key_update,
    )
    .await
}

/// The body of the session loop. Both entry points call it.
///
/// The policy comes from the caller, and the loop writes every frame
/// through it. The write and the count are therefore one call. No arm of
/// the loop can put a frame on the stream without a count.
async fn run_session_with_policy_inner<S>(
    mut stream: S,
    peer_id: DeviceId,
    established: Instant,
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    mut cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
    mut key_update: lptr_secure::KeyUpdatePolicy,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    use lptr_secure::session::FrameReader;

    // Pending PONG waiters keyed by token.
    let mut pong_waiters: PongWaiters = HashMap::new();
    // The next wire token of this session. Each probe takes its own
    // token, so a second request never replaces the waiter of the first.
    let mut next_token: u64 = 1;

    // Only the dialer can meet a handshake refusal on this stream. The
    // listener made its decision before this task started.
    let is_dialer = sessions
        .lock()
        .ok()
        .and_then(|st| st.get(&peer_id).map(|s| s.is_initiator()))
        .unwrap_or(false);
    // Whether a frame of the peer arrived on this session.
    let mut peer_frame_seen = false;
    // The failure of the dial before the first frame of the peer.
    let mut dial_failure: Option<ProbeFailure> = None;
    // The frame reader of this stream. It holds the bytes of the frame in
    // progress, so the loop can drop the read future on any turn. Two
    // other arms of the select below win from time to time, and each one
    // drops that future.
    let mut reader = FrameReader::new();

    loop {
        // The time trigger needs a wake-up of its own. It never fires
        // without an application record since the last key install. The
        // wait then rests on the far deadline below.
        let key_update_at = key_update
            .time_deadline()
            .unwrap_or_else(|| tokio::time::Instant::now() + lptr_secure::TIME_TRIGGER);
        tokio::select! {
            read_result = reader.read_frame(&mut stream) => {
                let frame = match read_result {
                    Ok(f) => f,
                    // EOF, an I/O error, or an empty frame: the session ends.
                    Err(error) => {
                        // Only the alert is a refusal. A plain close, a
                        // reset, or a peer crash ends the dial as a
                        // failed connection. Both answers reach the
                        // request that started the dial.
                        if is_dialer && !peer_frame_seen {
                            dial_failure = Some(probe_failure_before_first_frame(error));
                        }
                        break;
                    }
                };
                peer_frame_seen = true;

                // Dispatch the frame through the mux of this session.
                let event = {
                    let mut st = match sessions.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let session = match st.get_mut(&peer_id) {
                        Some(s) if s.established_at() == established => s,
                        _ => break, // Our session was replaced or removed.
                    };
                    session.mux_mut().process_frame(&frame)
                };

                match event {
                    Ok(Some(lptr_secure::mux::MuxEvent::Ping { token })) => {
                        // Build and send a PONG reply.
                        let reply = {
                            let mut st = match sessions.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            let session = match st.get_mut(&peer_id) {
                                Some(s) if s.established_at() == established => s,
                                _ => break,
                            };
                            session.mux_mut().build_pong(token)
                        };
                        match reply {
                            Ok(frame) => {
                                // The policy writes the frame and counts
                                // the bytes of the wire in one call.
                                if key_update.write_frame(&mut stream, &frame).await.is_err() {
                                    break;
                                }
                                if update_traffic_keys(&mut key_update, &mut stream)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    Ok(Some(lptr_secure::mux::MuxEvent::Pong(ping_result))) => {
                        // Notify the waiting ping probe.
                        if let Some(tx) = pong_waiters.remove(&ping_result.token) {
                            let _ = tx.send(Ok(ping_result.rtt));
                        }
                    }
                    Ok(Some(_)) => {
                        // Other events (Data, StreamOpened, etc.) are
                        // not expected on a control-only session.
                        // Ignore them.
                    }
                    Ok(None) => {} // No event from this frame.
                    Err(_) => break, // Protocol violation: close.
                }
            }
            _ = tokio::time::sleep_until(key_update_at) => {
                if update_traffic_keys(&mut key_update, &mut stream).await.is_err() {
                    break;
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCmd::PingProbe { reply }) => {
                        // Take the next token of this session. The token
                        // keys the waiter, so every probe keeps its own
                        // answer.
                        let token = next_token;
                        next_token = next_token.wrapping_add(1);
                        // Build and send a PING frame.
                        let probe = {
                            let mut st = match sessions.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            let session = match st.get_mut(&peer_id) {
                                Some(s) if s.established_at() == established => s,
                                _ => break,
                            };
                            session.mux_mut().build_ping(token)
                        };
                        match probe {
                            Ok(frame) => {
                                // The policy writes the frame and counts
                                // the bytes of the wire in one call.
                                if let Err(error) =
                                    key_update.write_frame(&mut stream, &frame).await
                                {
                                    // The alert of the listener can wait
                                    // in the stream. One read brings it
                                    // out. Only that alert is a refusal.
                                    if is_dialer && !peer_frame_seen {
                                        let failure =
                                            lptr_secure::session::refusal_after_write_failure(
                                                &mut stream,
                                                error,
                                            )
                                            .await;
                                        dial_failure =
                                            Some(probe_failure_before_first_frame(failure));
                                    }
                                    // The aftermath answers this request
                                    // after the table cleanup.
                                    insert_pong_waiter(&mut pong_waiters, &peer_id, token, reply);
                                    break;
                                }
                                insert_pong_waiter(&mut pong_waiters, &peer_id, token, reply);
                                if update_traffic_keys(&mut key_update, &mut stream)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    None => break, // All senders dropped: shut down.
                }
            }
        }
    }

    // Cleanup: remove the session and command channel only when the table
    // entry still belongs to us (a reconnect may have replaced it).
    let removed = if let Ok(mut st) = sessions.lock() {
        st.remove_if_established_at(&peer_id, established)
    } else {
        false
    };
    // Remove the channel entry only when the session entry was ours.
    // A replacement session may have inserted a new channel; removing
    // it would orphan the replacement.
    if removed && let Ok(mut ch) = session_channels.lock() {
        ch.remove(&peer_id);
    }

    if let Some(failure) = dial_failure {
        // The connection is dead. Release it before the answers.
        drop(stream);
        // The dial failed before the first frame. Answer every request
        // that waits on this session, so the caller names the refusal or
        // the failed dial.
        for waiter in pong_waiters.into_values() {
            let _ = waiter.send(Err(failure.clone()));
        }
        // The dial handed the sender to the caller before the failure
        // arrived. Answer that request too. The loop ends when the last
        // sender drops.
        while let Some(SessionCmd::PingProbe { reply, .. }) = cmd_rx.recv().await {
            let _ = reply.send(Err(failure.clone()));
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound dial
// ---------------------------------------------------------------------------

/// Errors from the outbound dial.
#[derive(Debug)]
pub enum DialError {
    /// The peer is not in the trust store.
    NotPaired,
    /// No address is available for the peer.
    NoAddress,
    /// The connection to the peer failed.
    ///
    /// The TCP connect failed, the connection closed during the handshake,
    /// the listener selected no application protocol, or the handshake ran
    /// past its deadline. A listener of the retired protocol version closes
    /// the connection before any TLS byte, and the dialer reports it here.
    ConnectFailed(String),
    /// The listener refused this device.
    PeerRejected,
    /// The key of the listener does not match the dial target.
    PeerBindingMismatch,
    /// The handshake failed for another reason.
    HandshakeFailed(String),
    /// No candidate answered inside the walk budget. The value holds
    /// the budget in seconds.
    WalkTimeout(u64),
    /// A lock was poisoned.
    LockPoisoned,
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPaired => write!(f, "the peer is not paired"),
            Self::NoAddress => write!(f, "no address available for the peer"),
            Self::ConnectFailed(d) => write!(f, "connect failed: {d}"),
            Self::PeerRejected => write!(f, "the peer rejected the connection"),
            Self::PeerBindingMismatch => {
                write!(f, "the peer key does not match the target device")
            }
            Self::HandshakeFailed(d) => write!(f, "handshake failed: {d}"),
            Self::WalkTimeout(secs) => {
                write!(f, "no candidate answered within {secs} seconds")
            }
            Self::LockPoisoned => write!(f, "lock poisoned"),
        }
    }
}

/// Dial a specific paired peer by Device ID.
///
/// Checks that the peer is in the trust store, resolves an address from the
/// discovery cache and the hint store, opens a connection, runs the TLS
/// handshake with the target policy, inserts the session into the table, and
/// spawns the shared session task.
pub async fn dial_peer_by_id(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
) -> Result<tokio::sync::mpsc::Sender<SessionCmd>, DialError> {
    // The peer must be paired. The TLS policy pins its key.
    {
        let ts = daemon
            .trust_store()
            .lock()
            .map_err(|_| DialError::LockPoisoned)?;
        if ts.get(peer_id).is_none() {
            return Err(DialError::NotPaired);
        }
    }

    // Build an ordered candidate list (transport order: Local first,
    // then overlay paths ordered by most recent hint).

    enum Candidate {
        Local(std::net::IpAddr, u16),
        Overlay(String, String, u16), // profile_id, address, port
    }

    let mut candidates: Vec<Candidate> = Vec::new();

    // Local candidates from the discovery cache.
    if let Ok(cache) = daemon.discovery_cache().lock()
        && let Some(point) = cache.get(peer_id)
    {
        let ordered = lptr_transport::local::order_addresses(&point.addrs);
        for &addr in &ordered {
            candidates.push(Candidate::Local(addr, point.port));
        }
    }

    // Overlay candidates from the hint store.
    if let Ok(reg) = daemon.network_registry().lock() {
        let hint_store = network::hints::HintStore::load(reg.data_dir());
        for (profile_id, hint) in hint_store.hints_for_device(&peer_id.full()) {
            candidates.push(Candidate::Overlay(
                profile_id.to_string(),
                hint.address.clone(),
                hint.port,
            ));
        }
    }

    // Try each candidate in order until one connects. The whole walk
    // carries one budget: an offline peer must not hold the caller
    // past the client reply deadline. On expiry the walk future is
    // dropped. A Tailscale dial that already runs on the blocking pool
    // stays alive there and closes its socket when it returns, the same
    // way as a timed-out network join.
    let walk = async {
        let mut stream: Option<Box<dyn lptr_transport::Connection>> = None;
        let mut connected_profile: Option<String> = None;
        let mut connected_addr: Option<(String, u16)> = None;

        for candidate in &candidates {
            match candidate {
                Candidate::Local(addr, port) => {
                    use std::net::SocketAddr;
                    use tokio::net::TcpStream;
                    let sock_addr = SocketAddr::new(*addr, *port);
                    let timeout = Duration::from_secs(lptr_transport::CONNECT_TIMEOUT_SECS);
                    if let Ok(Ok(tcp)) =
                        tokio::time::timeout(timeout, TcpStream::connect(sock_addr)).await
                    {
                        let _ = tcp.set_nodelay(true);
                        stream = Some(Box::new(tcp));
                        break;
                    }
                    // Local failed; fall through to overlay candidates.
                }
                Candidate::Overlay(profile_id, addr, port) => {
                    let stack = daemon
                        .overlay_state()
                        .lock()
                        .ok()
                        .and_then(|os| os.stacks.get(profile_id.as_str()).cloned());
                    if let Some(stack) = stack
                        && let Ok(conn) = stack.dial(addr, *port).await
                    {
                        connected_profile = Some(profile_id.clone());
                        connected_addr = Some((addr.clone(), *port));
                        stream = Some(conn);
                        break;
                    }
                }
            }
        }

        (stream, connected_profile, connected_addr)
    };

    let budget = daemon.dial_walk_deadline();
    let (stream, connected_profile, connected_addr) = match tokio::time::timeout(budget, walk).await
    {
        Ok(v) => v,
        Err(_) => return Err(DialError::WalkTimeout(budget.as_secs())),
    };

    let stream = stream.ok_or(DialError::NoAddress)?;

    // Run the TLS handshake as the dialer. The policy pins the target key.
    let config = daemon
        .dial_config(lptr_secure::ClientPolicy::Target(peer_id.clone()))
        .map_err(|e| DialError::HandshakeFailed(e.to_string()))?;
    // The listener checks our key after we finished our own handshake.
    // This call therefore returns before the listener decides. The session
    // task classifies the refusal on the first read or write.
    let (stream, _outcome) = lptr_secure::connect(stream, config, lptr_secure::DialKind::Paired)
        .await
        .map_err(dial_secure_error)?;

    // Build the session (we are the initiator).
    let mut session =
        lptr_secure::session::Session::new(peer_id.clone(), lptr_secure::SessionMode::Paired, true);
    // Record which network profile and address the session connected
    // through so `point paths` can mark the active row.
    if let Some(ref profile) = connected_profile
        && let Some((ref addr, port)) = connected_addr
    {
        session.set_connected_via(profile.clone(), addr.clone(), port);
    }
    let established = session.established_at();

    // Update the trust store last-seen time.
    if let Ok(mut ts) = daemon.trust_store().lock() {
        ts.touch(peer_id);
    }

    // Record the address hint for overlay paths (M2). Clone data
    // out of the lock and run the I/O on a blocking thread.
    if let Some(ref profile) = connected_profile
        && let Some((ref addr, dial_port)) = connected_addr
    {
        let hint_data = daemon.network_registry().lock().ok().map(|reg| {
            let data_dir = reg.data_dir().to_path_buf();
            let added = reg
                .file_profile(profile)
                .map(|fp| fp.added_utc)
                .unwrap_or(0);
            (data_dir, added)
        });
        if let Some((data_dir, added)) = hint_data {
            let dev = peer_id.full();
            let pid = profile.clone();
            let a = addr.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut hints = network::hints::HintStore::load(&data_dir);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let add_t = if added == 0 { now } else { added };
                hints.put(&dev, &pid, &a, dial_port, now, add_t);
                if let Err(e) = hints.save() {
                    tracing::warn!("hint save: {e}");
                }
            })
            .await;
        }
    }

    // Insert into the session table. The tie-break rule handles
    // simultaneous connects.
    let evicted = {
        let mut st = daemon
            .sessions()
            .lock()
            .map_err(|_| DialError::LockPoisoned)?;
        st.insert(session)
    };

    // When the tie-break evicts the session we just inserted, the dial
    // lost. Check whether the table entry is ours.
    {
        let st = daemon
            .sessions()
            .lock()
            .map_err(|_| DialError::LockPoisoned)?;
        match st.get(peer_id) {
            Some(s) if s.established_at() == established => {} // We won.
            _ => {
                // The tie-break kept the inbound session. Return the
                // existing command channel, or an error when none exists.
                drop(evicted);
                drop(st);
                let ch = daemon
                    .session_channels()
                    .lock()
                    .map_err(|_| DialError::LockPoisoned)?;
                return ch.get(peer_id).cloned().ok_or(DialError::NoAddress);
            }
        }
    }

    // Create the command channel and register it.
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
    {
        let mut ch = daemon
            .session_channels()
            .lock()
            .map_err(|_| DialError::LockPoisoned)?;
        ch.insert(peer_id.clone(), cmd_tx.clone());
    }

    // Spawn the shared session task.
    let task_peer = peer_id.clone();
    let task_sessions = Arc::clone(daemon.sessions());
    let task_channels = Arc::clone(daemon.session_channels());
    tokio::spawn(async move {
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

    // Drop the evicted session (if any). Its old task will notice that
    // its entry is gone from the table and exit.
    drop(evicted);

    Ok(cmd_tx)
}

/// Map a channel error of the dial to the error that the user reads.
///
/// A refusal by the listener and a wrong key of the listener are two
/// different messages. The refusal message belongs to the listener alert
/// alone. A closed connection, an I/O failure, a missing application
/// protocol, and the deadline are dial failures. Every other failure names
/// the handshake.
///
/// The paired dial and the two pairing dials share this mapping. One
/// failure therefore gives one message on every dial path.
pub(crate) fn dial_secure_error(error: lptr_secure::SecureError) -> DialError {
    use lptr_secure::SecureError;
    match error {
        SecureError::PeerRejected => DialError::PeerRejected,
        SecureError::PeerBindingMismatch => DialError::PeerBindingMismatch,
        // A listener of the retired protocol version closes the connection
        // before any TLS byte. The dialer reads that close here.
        failure @ (SecureError::Io { .. }
        | SecureError::AlpnMismatch
        | SecureError::HandshakeTimeout { .. }) => DialError::ConnectFailed(failure.to_string()),
        other => DialError::HandshakeFailed(other.to_string()),
    }
}

/// Filter discovered peers by the paired-device set.
///
/// When the paired set is empty, all peers pass (no pairing filter active).
/// When the set is non-empty, only peers whose full Device ID is NOT in the
/// set pass. Paired Points leave the discover result.
pub fn filter_paired(device_id: &lptr_identity::DeviceId, paired: &HashSet<String>) -> bool {
    if paired.is_empty() {
        return true;
    }
    !paired.contains(&device_id.full())
}

/// Map a transport error to the serializable IPC representation.
pub fn transport_error_to_info(err: &TransportError) -> TransportErrorInfo {
    let (kind, detail) = match err {
        TransportError::DaemonUnavailable { detail } => {
            (TransportErrorKind::DaemonUnavailable, detail.clone())
        }
        TransportError::RegistrationFailed { detail } => {
            (TransportErrorKind::RegistrationFailed, detail.clone())
        }
        TransportError::BrowseFailed { detail } => {
            (TransportErrorKind::BrowseFailed, detail.clone())
        }
        TransportError::AllAddressesUnreachable => {
            (TransportErrorKind::AllAddressesUnreachable, String::new())
        }
        TransportError::BindFailed { port, source } => {
            return TransportErrorInfo {
                kind: TransportErrorKind::BindFailed,
                detail: source.to_string(),
                port: Some(*port),
            };
        }
        TransportError::Io { context, source } => {
            (TransportErrorKind::Io, format!("{context}: {source}"))
        }
        TransportError::UnknownNetwork { name } => {
            (TransportErrorKind::UnknownNetwork, name.clone())
        }
        // The caller of the join holds its own reason, and it reports
        // that reason itself. The error carries no node failure, so it
        // needs no kind of its own on the wire.
        TransportError::JoinAbandoned { .. } => (TransportErrorKind::Io, err.to_string()),
    };
    TransportErrorInfo {
        kind,
        detail,
        port: None,
    }
}

/// Map a trust error to an IPC error.
pub fn trust_error_to_ipc(err: lptr_trust::TrustError) -> IpcError {
    use lptr_trust::TrustError;
    match err {
        TrustError::AlreadyPending => {
            IpcError::simple(lptr_ipc::ERR_ALREADY_PENDING, "error-already-pending")
        }
        TrustError::AlreadyPaired => {
            IpcError::simple(lptr_ipc::ERR_ALREADY_PAIRED, "error-already-paired")
        }
        TrustError::CooldownActive { remaining_secs } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("remaining".to_string(), remaining_secs.to_string());
            IpcError::with_args(lptr_ipc::ERR_COOLDOWN_ACTIVE, "error-cooldown-active", args)
        }
        TrustError::RequestNotFound { id } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("id".to_string(), id);
            IpcError::with_args(
                lptr_ipc::ERR_REQUEST_NOT_FOUND,
                "error-request-not-found",
                args,
            )
        }
        TrustError::WrongState {
            id,
            state,
            expected,
        } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("id".to_string(), id);
            args.insert("state".to_string(), state);
            args.insert("expected".to_string(), expected);
            IpcError::with_args(lptr_ipc::ERR_WRONG_STATE, "error-wrong-state", args)
        }
        TrustError::WrongPick => IpcError::simple(lptr_ipc::ERR_WRONG_PICK, "error-wrong-pick"),
        TrustError::VerificationTimeout => IpcError::simple(
            lptr_ipc::ERR_VERIFICATION_TIMEOUT,
            "error-verification-timeout",
        ),
        TrustError::PeerBindingMismatch => IpcError::simple(
            lptr_ipc::ERR_PEER_BINDING_MISMATCH,
            "error-peer-binding-mismatch",
        ),
        // The listener refused this device on the pairing stream. The
        // reply names the peer, never an internal fault.
        TrustError::PeerRejected => {
            IpcError::simple(lptr_ipc::ERR_PEER_REJECTED, "error-peer-rejected")
        }
        // The connection ended before the target answered. The shared
        // dial mapping names the failed dial, never an internal fault.
        TrustError::DialFailed { detail } => {
            crate::router::dial_error_to_ipc(DialError::ConnectFailed(detail))
        }
        other => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("detail".to_string(), other.to_string());
            IpcError::with_args("internal_error", "error-internal", args)
        }
    }
}

/// Format a Unix timestamp as a UTC date-time string.
///
/// Uses a simple division-based format (YYYY-MM-DD HH:MM UTC) without
/// pulling in chrono. Returns "never" for a zero timestamp.
pub fn format_unix_time(unix: u64) -> String {
    if unix == 0 {
        return "never".to_string();
    }
    let total_secs = unix;
    let secs_in_day: u64 = 86400;
    let mut days = total_secs / secs_in_day;
    let day_secs = total_secs % secs_in_day;
    let hours = day_secs / 3600;
    let minutes = (day_secs % 3600) / 60;

    days += 719_468;
    let era = days / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{minutes:02} UTC")
}

/// Whether this platform can control other devices.
fn platform_can_control() -> bool {
    true
}

/// Whether this platform can be controlled by other devices.
fn platform_can_be_controlled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;

    /// Paired IDs are excluded from the discover result; unpaired IDs pass.
    #[test]
    fn filter_paired_excludes_paired_ids() {
        let pk_paired = [1u8; 32];
        let pk_unpaired = [2u8; 32];
        let id_paired = DeviceId::from_spki(&pk_paired);
        let id_unpaired = DeviceId::from_spki(&pk_unpaired);

        let mut paired = HashSet::new();
        paired.insert(id_paired.full());

        assert!(
            !filter_paired(&id_paired, &paired),
            "paired ID must be excluded"
        );
        assert!(
            filter_paired(&id_unpaired, &paired),
            "unpaired ID must pass"
        );
    }

    /// An empty paired set passes all IDs.
    #[test]
    fn filter_paired_empty_set_passes_all() {
        let pk = [3u8; 32];
        let id = DeviceId::from_spki(&pk);
        let empty: HashSet<String> = HashSet::new();

        assert!(
            filter_paired(&id, &empty),
            "empty paired set must pass all IDs"
        );
    }

    /// A refused pairing dial reaches the client as the peer refusal.
    ///
    /// The catch-all of the mapping reports an internal error. A refusal by
    /// the listener is no local fault, so it must not land there.
    ///
    /// Falsification: remove the `PeerRejected` arm from
    /// `trust_error_to_ipc`. The error code then reads `internal_error` and
    /// the assertion goes RED.
    #[test]
    fn a_pairing_refusal_maps_to_the_peer_message() {
        let error = trust_error_to_ipc(lptr_trust::TrustError::PeerRejected);
        assert_eq!(error.code, lptr_ipc::ERR_PEER_REJECTED);
        assert_eq!(error.key, "error-peer-rejected");
    }

    /// format_unix_time returns "never" for zero and a UTC date for nonzero.
    #[test]
    fn format_unix_time_values() {
        assert_eq!(format_unix_time(0), "never");
        let formatted = format_unix_time(1_704_067_200);
        assert!(
            formatted.contains("2024") && formatted.contains("UTC"),
            "must contain year and UTC: {formatted}"
        );
    }

    /// Cache-only and neither: the online computation includes the
    /// discovery cache.
    ///
    /// Falsification: remove the discovery-cache clause from
    /// `is_peer_online` -> the cache-only assertion goes RED.
    #[test]
    fn online_includes_discovery_cache() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        // Create a fake paired peer.
        let peer_pk = lptr_identity::SpkiDer::from(vec![42u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());
        {
            let mut ts = daemon.trust_store().lock().unwrap();
            let record = lptr_trust::store::PeerRecord {
                device_id: peer_id.clone(),
                public_key_spki: peer_pk,
                display_name: "test-peer".to_string(),
                paired_at: 1,
                last_seen: 1,
                control_grant: None,
            };
            ts.insert(record).unwrap();
        }

        // Neither session nor cache: offline.
        assert!(
            !daemon.is_peer_online(&peer_id),
            "peer with no session and no cache entry must be offline"
        );
        let (_, online) = daemon.peer_counts();
        assert_eq!(online, 0, "online count must be 0 with no presence");

        // Cache-only: online via discovery presence.
        {
            let mut cache = daemon.discovery_cache().lock().unwrap();
            cache.insert(lptr_transport::DiscoveredPoint {
                device_id: peer_id.clone(),
                addrs: vec!["192.168.1.1".parse().unwrap()],
                port: 47100,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });
        }
        assert!(
            daemon.is_peer_online(&peer_id),
            "peer in discovery cache must be online"
        );
        let (_, online) = daemon.peer_counts();
        assert_eq!(online, 1, "online count must be 1 with cache presence");

        // Remove from cache: offline again.
        {
            let mut cache = daemon.discovery_cache().lock().unwrap();
            cache.remove(&peer_id);
        }
        assert!(
            !daemon.is_peer_online(&peer_id),
            "peer removed from cache must be offline"
        );
        let (_, online) = daemon.peer_counts();
        assert_eq!(online, 0, "online count must be 0 after cache removal");
    }
}
