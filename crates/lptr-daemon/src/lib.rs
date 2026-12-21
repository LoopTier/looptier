//! LoopTier service daemon.
//!
//! The daemon loads or creates the device identity at startup, starts the
//! local TCP listener, registers the DNS-SD advertisement, and handles IPC
//! requests over a Unix domain socket.

pub mod agent;
pub mod agent_session;
mod clipboard;
/// The files capability: the provider and the stream adapter.
pub mod files;
pub mod ipc_server;
pub mod network;
/// The registry of the processes on this Point, and the terminal capability.
pub mod process;
pub mod router;
/// Linked session admission, completion, and terminal request results.
pub mod session_lifecycle;
pub mod watch;

#[cfg(any(test, feature = "test-util"))]
pub use ipc_server::FilesInputHold;
pub use lptr_cap_agent::AgentService;
pub use lptr_cap_files::FilesService;
pub use process::{
    HolderEntry, ProcessKind, ProcessNotFound, ProcessRegistry, ProcessRow, ProcessState,
    ProcessStopError, TerminalService,
};
pub use session_lifecycle::{
    AdmissionError, LiveSessionChoice, PathNetwork, SessionPath, SessionRequest,
};

use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_identity::{DeviceId, DeviceSigner};
use lptr_ipc::{
    IpcError, LinkDirection, ProcessEnd, ProcessInfo, SelfInfo, ServiceInfoResult, StatusDiscovery,
    StatusPoint, StatusRequests, StatusResult, StatusService, TransportErrorInfo,
    TransportErrorKind,
};
use lptr_transport::TransportError;
use lptr_trust::link::LinkManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use lptr_trust::wire::ResponderDecision;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

// Re-export KeyStoreError so the CLI can match on error variants.
pub use lptr_identity::keystore::KeyStoreError as IdentityError;

// Re-export TransportError so the CLI can render transport errors.
pub use lptr_transport::TransportError as TransportErr;

// Re-export the trust policy types so the CLI wires them.
pub use lptr_trust::{TrustLinkGate, TrustPeerLookup};

// Re-export the signal table so the CLI names a signal number.
pub use lptr_cap_terminal::spawn::signal_name;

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

/// The control server of a Tailscale profile that names none: the
/// upstream control plane (`ipn/prefs.go`, `DefaultControlURL`).
pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";

/// The default hostname of a Tailscale node: `<computer-name>-looptier`.
///
/// The computer name is the host name of the system, the source of the
/// default Display name. A host without a readable name gives
/// `looptier`.
pub fn default_tailscale_hostname() -> String {
    hostname_with_suffix(&SystemHostname)
}

/// The default hostname of a Tailscale node from one host name source.
fn hostname_with_suffix(source: &dyn HostnameProvider) -> String {
    match source.hostname().filter(|name| !name.is_empty()) {
        Some(name) => format!("{name}-looptier"),
        None => "looptier".to_string(),
    }
}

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

/// The time that a blocking call of a node may take past its own bound.
///
/// A call of a node carries its bound to the node, and the node ends
/// the call at that bound. The wait of the Service uses this margin
/// above the bound. The node thus answers first, and no blocking call
/// stays alive after the wait gave it up.
pub(crate) const CALL_MARGIN: Duration = Duration::from_secs(2);

/// The time bound for the profile locks at shutdown.
///
/// A browser login holds the lock of its profile for the join deadline
/// and the call margin at most. A key login also holds it for the end
/// of the login, so it can pass this bound. The stop waits for each
/// lock under this bound before it closes the stacks. A command past
/// the bound keeps its stack: the stop does not close it, and the
/// process exit ends it.
pub const PROFILE_LOCK_STOP_WAIT: Duration = Duration::from_secs(27);

/// The time bound for one overlay accept task at shutdown.
///
/// The task holds the accept call of one stack. The close of that
/// stack ends the call, and the task then stops by itself. A task that
/// stays past this bound gets an abort. The tasks wait at the same
/// time, so the bound covers all of them.
const OVERLAY_TASK_DEADLINE: Duration = Duration::from_secs(2);

/// The time bound for the rejoin task at shutdown.
///
/// The rejoin of the saved profiles runs on a task of its own. The stop
/// sets the shutdown flag, and the task then ends at its next check.
/// A blocking join has no cancel point, so the wait carries this bound.
pub const REJOIN_STOP_WAIT: Duration = Duration::from_secs(10);

/// The shared time bound for the end of the Session tasks and the stop
/// hook at shutdown.
///
/// The first stop step clears the Session table. Each Session task then
/// ends and drops its stream. The stop waits for those ends, so the
/// discovery teardown starts after the streams close. At the bound the
/// stop cancels each Session task that still runs. The hook of
/// [`Daemon::shutdown_then`] then gets the rest of the same bound. The
/// bound is the five seconds that a Service stop gives a process before
/// `SIGKILL`.
pub const SESSION_STOP_WAIT: Duration = Duration::from_secs(5);

/// The time bound for the drops of the cancelled Session tasks.
///
/// A cancel drops the future of a task, and with it its stream, when the
/// runtime next runs the task. The stop waits for those drops before
/// its hook. A task that blocks its thread holds the drop, so this wait
/// carries its own bound. At the bound the stop logs the number of tasks
/// that still run, and it goes on.
///
/// Tokio drives its timers on a worker thread of the runtime. This bound
/// and [`SESSION_STOP_WAIT`] thus hold only while one worker thread is
/// free. A Session task that blocks a worker thread is a defect. Such a
/// task runs its blocking step with `spawn_blocking`.
pub const SESSION_CANCEL_WAIT: Duration = Duration::from_secs(1);

/// The time bound for the stop of the clipboard actor at shutdown.
///
/// The actor waits [`lptr_cap_clipboard::ACTOR_STOP_WAIT`] for its own
/// thread. This value adds one second, so the step stays bounded when
/// the blocking task itself is late.
pub const CLIPBOARD_STOP_WAIT: Duration =
    Duration::from_secs(lptr_cap_clipboard::ACTOR_STOP_WAIT.as_secs() + 1);

/// The first wait of an overlay accept loop after a failed listen.
///
/// A failed listen of an open stack can succeed on a later call. The
/// Tailscale stack builds a new listener after the overlay retired the
/// old one. The loop therefore listens again after this wait.
pub const OVERLAY_LISTEN_RETRY_FIRST: Duration = Duration::from_secs(1);

/// The longest wait of an overlay accept loop between two listens.
///
/// Each failed listen doubles the wait up to this bound. A successful
/// listen sets the wait back to [`OVERLAY_LISTEN_RETRY_FIRST`].
pub const OVERLAY_LISTEN_RETRY_MAX: Duration = Duration::from_secs(30);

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

/// The time bound for the whole dial of a command that names a network.
///
/// Such a dial can end on the Session of another dial of the peer. That
/// Session can close, and the command then dials once more. Both dials
/// together stay inside one dial: the walk budget plus the handshake
/// bound. The client reply deadline (`CLIENT_REPLY_TIMEOUT_SECS` in the
/// `lptr` crate) covers this bound, so the constant is public.
pub const NAMED_DIAL_DEADLINE: Duration =
    Duration::from_secs(DIAL_WALK_DEADLINE.as_secs() + lptr_secure::HANDSHAKE_TIMEOUT_SECS);

/// The time bound for a terminal command to settle its Session.
///
/// A terminal command waits at the dial gate of its Point and then
/// takes or dials the Session. A wait that runs out makes it wait at
/// the gate again and dial under the new hold. A busy admission makes
/// it wait for the Session of another dial. All these steps share this
/// one bound. At its end in a wait at the gate, the command fails with
/// the gate error. At its end in a dial, it fails as a dial that ran
/// past the bound.
///
/// The client reads the first reply of a terminal command with its own
/// deadline (`TERMINAL_FIRST_READ_TIMEOUT_SECS` in the `lptr` crate).
/// That deadline covers this bound and three [`EXEC_ACK_BOUND`] waits,
/// so the constant is public.
pub const TERMINAL_SETTLE_DEADLINE: Duration = Duration::from_secs(120);

/// How long the Service waits for one answer of a terminal stream open.
///
/// A terminal command waits this long for the reply of its Session to
/// the stream open. It then waits this long again for the answer of the
/// gate of the Target. The gate answers from its own state, so the
/// answer comes at once. The bound covers a Target that stops under the
/// request. An exec then waits this long again for the first answer of
/// the Target: `exec_started`, `exec_queued`, or an error. A files
/// command waits this long for each message of the Target. The client
/// deadline of such a command covers these waits, so the constant is
/// public.
pub const EXEC_ACK_BOUND: Duration = Duration::from_secs(10);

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
        Ok(Ok(false)) => lptr_log::emit!(
            lptr_log::catalog::ABANDONED_JOIN_NO_NODE,
            profile = profile_id
        ),
        Ok(Err(e)) => {
            lptr_log::emit!(
                lptr_log::catalog::ABANDONED_JOIN_CLOSE_STOPPED,
                profile = profile_id,
                error = e
            );
        }
        Err(_) => lptr_log::emit!(
            lptr_log::catalog::ABANDONED_JOIN_PAST_DEADLINE,
            profile = profile_id
        ),
    }
}

/// The step of the state polls of a Tailscale node.
#[cfg(feature = "net-tailscale")]
const NODE_POLL_STEP: Duration = Duration::from_millis(200);

/// Wait until a Tailscale node that just started reaches a settled
/// state, and keep it.
///
/// A joined node stays. So does a node that waits for the approval of
/// an admin. So does a node that needs a login and holds a login URL.
/// The person acts next. A node that needs a login has no URL until its
/// control server answers, so it waits on. A node that reports an
/// error waits on too: its control server can come back. A node that
/// has not settled at `deadline` closes. The answer is then the cause:
/// the last error of the node, else the node log.
#[cfg(feature = "net-tailscale")]
async fn settle_tailscale_node(
    stack: Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
    log: Option<&lptr_transport::tailscale::NodeLog>,
    profile_id: &str,
) -> RejoinResult {
    use lptr_transport::stack::StackState;
    loop {
        let reader = Arc::clone(&stack);
        let (state, has_url) = tokio::task::spawn_blocking(move || {
            let has_url = reader.status_detail().is_some_and(|status| {
                status
                    .get("AuthURL")
                    .and_then(|v| v.as_str())
                    .is_some_and(|url| !url.is_empty())
            });
            (reader.state_sync(), has_url)
        })
        .await
        .unwrap_or_else(|e| {
            (
                StackState::Error(format!("the status read stopped: {e}")),
                false,
            )
        });
        let failure = match state {
            StackState::Joined | StackState::WaitingForApproval | StackState::Stopped => {
                return Ok(stack);
            }
            StackState::NeedsAuth if has_url => return Ok(stack),
            StackState::Error(cause) if tokio::time::Instant::now() >= deadline => Some(cause),
            StackState::Joining | StackState::NeedsAuth
                if tokio::time::Instant::now() >= deadline =>
            {
                let detail = format!(
                    "the network did not answer within {} seconds",
                    NETWORK_JOIN_DEADLINE.as_secs()
                );
                Some(match log {
                    Some(log) => lptr_transport::tailscale::with_cause(&detail, log),
                    None => detail,
                })
            }
            StackState::Joining | StackState::NeedsAuth | StackState::Error(_) => None,
        };
        if let Some(cause) = failure {
            if tokio::time::timeout(NETWORK_CLOSE_DEADLINE, stack.close())
                .await
                .is_err()
            {
                lptr_log::emit!(
                    lptr_log::catalog::OVERLAY_STACK_PAST_DEADLINE,
                    profile = profile_id
                );
            }
            return Err(cause);
        }
        tokio::time::sleep(NODE_POLL_STEP).await;
    }
}

/// The state file of an embedded Tailscale node in its state folder
/// (`tsnet.go`, the state store of the server).
const TAILSCALE_STATE_FILE: &str = "tailscaled.state";

/// The step of the state polls of a lifecycle command.
const LIFECYCLE_POLL_STEP: Duration = Duration::from_millis(200);

/// The bound of one prefs edit of a node.
const PREFS_EDIT_BOUND: Duration = Duration::from_secs(10);

/// Turn the node of a stack on or off through its prefs.
///
/// The edit runs on a blocking thread under [`PREFS_EDIT_BOUND`]. The
/// answer is the cause of a failure.
async fn set_want_running(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    want: bool,
) -> Result<(), String> {
    let prefs = lptr_transport::stack::NodePrefs {
        want_running: Some(want),
        ..Default::default()
    };
    edit_node_prefs(stack, prefs).await
}

/// Apply one prefs edit to the node of a stack.
///
/// The edit runs on a blocking thread under [`PREFS_EDIT_BOUND`]. The
/// answer is the cause of a failure.
pub(crate) async fn edit_node_prefs(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    prefs: lptr_transport::stack::NodePrefs,
) -> Result<(), String> {
    let editor = Arc::clone(stack);
    let call = tokio::task::spawn_blocking(move || editor.edit_prefs(&prefs, PREFS_EDIT_BOUND));
    match tokio::time::timeout(PREFS_EDIT_BOUND + Duration::from_secs(1), call).await {
        Ok(Ok(result)) => result.map_err(|e| e.to_string()),
        Ok(Err(e)) => Err(format!("the prefs edit stopped: {e}")),
        Err(_) => Err(format!(
            "the node did not take the prefs within {} seconds",
            PREFS_EDIT_BOUND.as_secs()
        )),
    }
}

/// Log the node of a stack out, until `deadline`.
///
/// The logout runs on a blocking thread, and the node ends it at
/// `deadline`. The wait runs [`CALL_MARGIN`] past that point. The
/// answer is the cause of a failure.
async fn logout_within(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    let bound = deadline.saturating_duration_since(tokio::time::Instant::now());
    let caller = Arc::clone(stack);
    let call = tokio::task::spawn_blocking(move || caller.logout(bound));
    // The node ends the call at `deadline`. The wait runs past it by the
    // margin, so the call never stays alive after the wait.
    match tokio::time::timeout_at(deadline + CALL_MARGIN, call).await {
        Ok(Ok(result)) => result.map_err(|e| e.to_string()),
        Ok(Err(e)) => Err(format!("the logout task stopped: {e}")),
        Err(_) => Err(format!(
            "the control server did not answer within {} seconds",
            NETWORK_CLOSE_DEADLINE.as_secs()
        )),
    }
}

/// The cause of a node that did not join inside its deadline.
///
/// The cause is the error text of the node, else its health texts,
/// else its control line (`control: disconnected`).
async fn join_cause(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    state: &lptr_transport::stack::StackState,
) -> String {
    let deadline = format!(
        "the node did not join within {} seconds",
        NETWORK_JOIN_DEADLINE.as_secs()
    );
    if let lptr_transport::stack::StackState::Error(cause) = state {
        return format!("{deadline}: {cause}");
    }
    let reader = Arc::clone(stack);
    let status = tokio::task::spawn_blocking(move || reader.status_detail())
        .await
        .ok()
        .flatten();
    let health: Vec<String> = status
        .as_ref()
        .and_then(|json| json.get("Health"))
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !health.is_empty() {
        return format!("{deadline}: {}", health.join("; "));
    }
    let online = status
        .as_ref()
        .and_then(|json| json.get("Self"))
        .and_then(|own| own.get("Online"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let control = if online { "connected" } else { "disconnected" };
    format!("{deadline}: control: {control}")
}

/// The registry state of one stack state.
pub(crate) fn network_state_of(state: &lptr_transport::stack::StackState) -> network::NetworkState {
    use lptr_transport::stack::StackState;
    match state {
        StackState::Joined => network::NetworkState::Joined,
        StackState::Joining => network::NetworkState::Joining,
        StackState::NeedsAuth => network::NetworkState::NeedsAuth,
        StackState::WaitingForApproval => network::NetworkState::WaitingForApproval,
        StackState::Stopped => network::NetworkState::Stopped,
        StackState::Error(_) => network::NetworkState::Error,
    }
}

/// The state word of one stack state for a profile with its enabled
/// flag.
///
/// A node that its prefs keep off reads `stopped` while the profile is
/// stopped. With the enabled flag set, the same node reads as an error:
/// nothing turned it off on purpose.
pub(crate) fn stack_state_word(state: &lptr_transport::stack::StackState, enabled: bool) -> String {
    match state {
        lptr_transport::stack::StackState::Stopped if enabled => {
            "error: the node is stopped".to_string()
        }
        other => other.to_string(),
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
    /// The decision channel was already consumed (a second `grant allow`).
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

/// The symbols of an offer of the grant kind.
///
/// The wire responder sends them to the IPC handler after the allow.
///
/// The person at this end reads the symbols. The person at the dialer
/// picks the matching card, and the dialer validates that pick.
#[derive(Debug)]
pub struct SymbolsPayload {
    /// The request ID (8 lowercase hex characters).
    pub request_id: String,
    /// The three symbols of the handshake (3 bytes).
    pub triple: Vec<u8>,
    /// Seconds left in the verification window.
    pub remaining_secs: u64,
}

/// What the person at this end sees after the allow.
///
/// The kind of the flow selects the value. The end that writes the
/// grant picks a card. The other end reads the symbols.
#[derive(Debug)]
pub enum AllowView {
    /// The three cards of a request of the control kind.
    Cards(CardsPayload),
    /// The three symbols of an offer of the grant kind.
    Symbols(SymbolsPayload),
}

/// The outcome of the wire responder task, sent through the result
/// channel to the IPC allow flow.
#[derive(Debug, Clone, Copy)]
pub struct ResponderOutcome {
    /// Whether the link succeeded.
    pub linked: bool,
    /// How the flow ended.
    pub end: lptr_trust::wire::FlowEnd,
}

impl ResponderOutcome {
    /// Report whether the requester ended the flow with `link_cancel`.
    ///
    /// Only that end reads as a cancel at the command of this end. A
    /// closed stream of the requester is a failed flow. The command then
    /// reports the failure and exits with code 1.
    pub fn cancelled_by_requester(&self) -> bool {
        self.end == lptr_trust::wire::FlowEnd::CancelledByRequester
    }
}

/// The channel handles that the IPC `grant allow` handler uses after
/// it sends `Allow` on the decision channel.
pub struct AllowHandles {
    /// Receive the view of this end from the wire responder.
    ///
    /// The channel carries one value. The wire responder holds its
    /// sender for the cards and for the symbols. One of the two runs
    /// in one flow.
    pub view_rx: tokio::sync::mpsc::Receiver<AllowView>,
    /// Send the human's card pick to the wire responder.
    ///
    /// An offer of the grant kind takes no pick at this end. The
    /// handler then drops the sender.
    pub pick_tx: tokio::sync::oneshot::Sender<usize>,
    /// Receive the final result from the wire task.
    pub result_rx: tokio::sync::oneshot::Receiver<ResponderOutcome>,
}

/// One rendezvous entry for a pending inbound link request.
///
/// Each field is wrapped in `Option` so it can be consumed exactly once.
/// A second `grant allow` for the same ID finds the fields taken and
/// gets a clear error.
struct RendezvousEntry {
    /// Sender for the allow/deny decision. Consumed by `resolve_allow`
    /// or `resolve_deny`.
    decision_tx: Option<tokio::sync::oneshot::Sender<ResponderDecision>>,
    /// Receiver for the view of this end. Consumed by `resolve_allow`.
    view_rx: Option<tokio::sync::mpsc::Receiver<AllowView>>,
    /// Sender for the pick. Consumed by `resolve_allow`.
    pick_tx: Option<tokio::sync::oneshot::Sender<usize>>,
    /// Receiver for the final result. Consumed by `resolve_allow`.
    result_rx: Option<tokio::sync::oneshot::Receiver<ResponderOutcome>>,
}

/// Per-request decision registry that bridges the wire responder task
/// and the IPC `grant allow` and `grant deny` handlers.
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
    /// The wire task calls this from the `on_request_created` callback,
    /// under the lock of the link manager that created the request. The
    /// lock of the registry therefore nests inside the lock of the link
    /// manager. No call of the registry takes the link manager.
    ///
    /// A poisoned registry gives [`RegistryError::Poisoned`]. The wire
    /// task then cancels the request, because no `grant allow` could
    /// reach it.
    pub fn register(
        &self,
        request_id: &str,
        decision_tx: tokio::sync::oneshot::Sender<ResponderDecision>,
        view_rx: tokio::sync::mpsc::Receiver<AllowView>,
        pick_tx: tokio::sync::oneshot::Sender<usize>,
        result_rx: tokio::sync::oneshot::Receiver<ResponderOutcome>,
    ) -> Result<(), RegistryError> {
        let mut map = self.entries.lock().map_err(|_| RegistryError::Poisoned)?;
        map.insert(
            request_id.to_string(),
            RendezvousEntry {
                decision_tx: Some(decision_tx),
                view_rx: Some(view_rx),
                pick_tx: Some(pick_tx),
                result_rx: Some(result_rx),
            },
        );
        Ok(())
    }

    /// Send `Allow` to the wire responder and return the card/pick/result
    /// channel handles.
    ///
    /// Returns an error when the entry does not exist, when the decision
    /// channel was already consumed (a second `grant allow`), or when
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
        let view_rx = entry
            .view_rx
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
            view_rx,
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

/// Per-request cancel registry for outbound link flows.
///
/// The `control_cancel` handler sends on the channel to tell the running
/// `handle_control_request_flow` to send `LinkCancel` on the wire and abort.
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

/// The daemon holds the identity, the trust store, the link manager,
/// the session table, and the service-level state needed by IPC handlers.
pub struct Daemon {
    identity: DeviceIdentity,
    /// The shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// The shared link manager.
    link_manager: Arc<Mutex<LinkManager>>,
    /// The shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
    /// The session table for live secure-channel sessions.
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    /// The inbound decision registry for link rendezvous.
    decision_registry: Arc<InboundDecisionRegistry>,
    /// The outbound cancel registry for outbound link flows.
    outbound_cancel_registry: Arc<OutboundCancelRegistry>,
    /// The discovery cache: peers currently visible on the network.
    discovery_cache: Arc<Mutex<lptr_transport::dnssd::DiscoveryCache>>,
    /// Command-channel senders for live session tasks, keyed by peer.
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    /// Per-peer admission and completion owners, independent of table metadata.
    session_admissions: session_lifecycle::AdmissionMap,
    /// The count of the running Session tasks. A Service stop waits for
    /// zero before its hook.
    session_tasks: session_lifecycle::SessionTasks,
    /// The admission places that the candidates of each Point hold.
    ///
    /// The Service holds one candidate of each dialer of a Point in
    /// admission. A further candidate of that Point and dialer finds no
    /// place and ends at once.
    admission_places: session_lifecycle::AdmissionPlaces,
    /// The authenticated connections of the Service, keyed by Point.
    ///
    /// A removal of the Point cancels its connections. A grant
    /// revocation asks each Session task of the Point to close the
    /// streams of the Point. It cancels the other connections and counts
    /// the Sessions that end.
    connections: session_lifecycle::ConnectionMap,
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
    /// The providers of the Service, keyed by capability.
    providers: Arc<Mutex<ProviderRegistry>>,
    /// The processes that the Service runs for its peers.
    processes: Arc<ProcessRegistry>,
    /// The terminal capability of the Service.
    ///
    /// The provider registry holds it under the terminal capability.
    /// The session task gives every admitted terminal stream to it.
    terminal: Arc<TerminalService>,
    /// The clipboard capability of the Service.
    ///
    /// The provider registry holds it under the clipboard capability.
    clipboard: Arc<lptr_cap_clipboard::ClipboardService>,
    /// The files capability of the Service.
    ///
    /// The provider registry holds it under the files capability. The
    /// session task gives every admitted files stream to it.
    files: Arc<FilesService>,
    /// The agent capability of the Service.
    ///
    /// The provider registry holds it under the agent capability. The
    /// session task gives every admitted agent stream to it, and a local
    /// `agent` command calls it directly.
    agent: Arc<AgentService>,
    /// The Agent sessions of the Service. The stream gate gives each
    /// session request of an agent stream to them.
    agent_sessions: Arc<agent_session::AgentSessions>,
    /// The most `file put` input bytes that one relay held ahead of the
    /// Target credit.
    files_put_ahead: std::sync::atomic::AtomicU64,
    /// The running `grant add` flows, keyed by the Device ID of the peer.
    in_flight_grants: InFlightGrants,
    /// The change hub of the watches.
    ///
    /// Every state source publishes its change events here. A watch
    /// reads them in sequence order.
    changes: Arc<watch::ChangeHub>,
    /// The dial gate of each peer.
    ///
    /// One command of this Point dials a peer at a time. A second
    /// command waits at the gate and then finds the Session of the
    /// first. Two dials of one peer would give two Sessions, and the
    /// second would replace the first.
    dial_gates: Mutex<HashMap<DeviceId, Arc<tokio::sync::Mutex<()>>>>,
    /// The lock of one route record.
    ///
    /// A record loads the hint file, changes one entry, and saves the
    /// file. The lock holds that transaction, so two records of one
    /// Service never drop each other.
    route_write: Arc<tokio::sync::Mutex<()>>,
    /// The reader of the host interfaces.
    ///
    /// Production reads the host with `local_status::probe_local`. A
    /// test replaces the reader, so a case sets the interface state that
    /// the Service reads.
    local_probe: Mutex<network::local_watch::ProbeFn>,
    /// Whether a test replaced the reader of the host interfaces.
    ///
    /// The follower then takes its readings from the test, not from the
    /// kernel.
    local_injected: std::sync::atomic::AtomicBool,
    /// The source gate of the host interface readings.
    ///
    /// Every reader of the host holds it from the read through the
    /// publish in the registry. The readers are the follower, the
    /// snapshot of a `network local` watch, and each one-shot command.
    /// The snapshot holds it through its mark as well. The registry
    /// therefore publishes the readings in the order of the reads.
    local_gate: tokio::sync::Mutex<()>,
    /// The count of the Session requests of the commands: each take or
    /// dial of a Session of a Point.
    dial_count: std::sync::atomic::AtomicU64,
    /// The count of the latency probes of `ping` and of the path list.
    probe_count: std::sync::atomic::AtomicU64,
    /// The follower of the host interface events, while a watch holds
    /// it.
    local_watch: Mutex<std::sync::Weak<network::local_watch::LocalWatch>>,
    /// The peers and the state that each overlay node reported last,
    /// keyed by profile ID.
    ///
    /// A node with a peer subscription fills its entry. The lock guards
    /// the entry and the publish of its change event.
    overlay_peers: Arc<Mutex<HashMap<String, watch::PeerSet>>>,
    /// The lifecycle locks of the network profiles, one per profile ID.
    ///
    /// Each lifecycle call of one profile holds its lock. These calls
    /// are the add, the stop, the start, the restart, the change, the
    /// removal, and the rejoin. The lock stands from the read of the
    /// enabled flag to the insert or the removal of the stack. Two
    /// commands on one profile therefore run one after the other. A
    /// command never crosses the rejoin of the profile.
    profile_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The closes that ran past their deadline, by profile ID.
    ///
    /// A close past [`NETWORK_CLOSE_DEADLINE`] runs on by itself. Its
    /// task stays here until it ends. The next node start of the
    /// profile waits for it, so two nodes never use one state folder.
    pending_closes: Mutex<HashMap<String, Vec<tokio::task::JoinHandle<()>>>>,
    /// The retry task of each Tailcat profile whose node did not start,
    /// by profile ID. A new retry, a stop, a removal, a manual start, and
    /// the Service stop end the task.
    tailcat_retries: Mutex<HashMap<String, tokio::task::AbortHandle>>,
    /// The order of the calls of [`Daemon::carry_session`]. Each call
    /// holds it from its read of the Sessions to its write to the node.
    /// An older read thus never wins.
    #[cfg(feature = "net-tailcat")]
    session_carry: Mutex<()>,
    /// The path exchange of the Service: the offer state, the running
    /// Tailcat node, and the peer files.
    tailcat_paths: Arc<network::tailcat::TailcatPaths>,
    /// The holds of a join, by profile ID. A unit test parks the join
    /// of a profile at the hold until it drops the sender. The add of
    /// a new profile reads its hold by the display name.
    #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
    join_holds: Mutex<HashMap<String, tokio::sync::oneshot::Receiver<()>>>,
    /// The next open of the kernel source of the host interface events
    /// fails. Test use only.
    #[cfg(all(target_os = "linux", any(test, feature = "test-util")))]
    local_open_fails: std::sync::atomic::AtomicBool,
    /// The armed step pauses of the Service. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    step_pauses: session_lifecycle::StepPauses,
    /// The next retire of a captured Session fails. Test use only.
    #[cfg(test)]
    retire_fails: std::sync::atomic::AtomicBool,
    /// The join results that a unit test hands the rejoin loop, by
    /// profile ID. The loop takes a result in place of a real join.
    /// The add of a new profile reads its result by the display name.
    #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
    rejoin_results: Mutex<HashMap<String, RejoinResult>>,
    /// The profile IDs that a unit test gives the next add of a display
    /// name. Two adds can then share one ID.
    #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
    add_ids: Mutex<HashMap<String, String>>,
    /// The key update triggers of a new Session. Test use only.
    ///
    /// A simulation lowers the volume trigger, so a short flow crosses
    /// a key update. Production keeps the triggers of the protocol.
    #[cfg(any(test, feature = "test-util"))]
    key_update_triggers: Mutex<Option<(u64, Duration)>>,
    /// Whether the gate serves a terminal stream with an echo. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    echo_streams: Arc<std::sync::atomic::AtomicBool>,
    /// The write bound of a new Session. Test use only.
    ///
    /// A simulation lowers the bound, so a case reads a peer that
    /// stops reading without a long wait. Production keeps
    /// [`SESSION_WRITE_STALL_SECS`].
    #[cfg(any(test, feature = "test-util"))]
    session_write_stall: Mutex<Option<Duration>>,
    /// The end bound of a `file put`. Test use only.
    ///
    /// A case with a silent client lowers the bound. It then reads the
    /// end of the write without a long wait.
    #[cfg(any(test, feature = "test-util"))]
    files_write_end_bound: Mutex<Option<Duration>>,
    /// The hold of a tree `file put` relay before the send of one input.
    /// Test use only.
    ///
    /// A case holds the relay at one input. The error of the Target and
    /// the close of the stream then surely come before that send.
    #[cfg(any(test, feature = "test-util"))]
    files_input_hold: Mutex<Option<Arc<FilesInputHold>>>,
    /// The hold of the dialer before each credit frame. Test use only.
    ///
    /// A case holds the credit write of the Controller end. The last
    /// frames of a drained Session then surely reach the socket of the
    /// Controller before that write.
    #[cfg(any(test, feature = "test-util"))]
    dialer_credit_hold: Mutex<Option<Duration>>,
}

// ---------------------------------------------------------------------------
// The in-flight grant add flows
// ---------------------------------------------------------------------------

/// The final answer of one `grant add` flow.
///
/// The value is the reply that the client of the flow reads. It holds
/// the result of the command, or the error of the flow.
pub type GrantAddOutcome = Result<lptr_ipc::GrantAddResult, IpcError>;

/// What one `grant add` flow works on.
///
/// A flow that knows the Device ID of the peer takes that identity. A
/// candidate of an overlay carries an address alone until the ceremony
/// names the Point behind it. Such a flow takes the profile and the
/// address instead, so two commands for one candidate still meet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum GrantAddKey {
    /// A Point that this Point knows by its Device ID.
    Point(DeviceId),
    /// An overlay candidate without a Device ID.
    Candidate {
        /// The profile that holds the candidate.
        profile_id: String,
        /// The normalized address of the candidate.
        address: String,
    },
}

impl GrantAddKey {
    /// Build the key of an overlay candidate without a Device ID.
    ///
    /// The address takes a normal form first. An address that parses
    /// as an IP takes the text of that IP. Every other value takes its
    /// trimmed lower-case text. Two spellings of one candidate then
    /// give one key.
    pub fn candidate(profile_id: &str, address: &str) -> Self {
        let trimmed = address.trim();
        let address = match trimmed.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => trimmed.to_ascii_lowercase(),
        };
        Self::Candidate {
            profile_id: profile_id.to_string(),
            address,
        }
    }

    /// Return the short form of the peer, for a log line or a report.
    fn short(&self) -> String {
        match self {
            Self::Point(peer) => peer.short(),
            Self::Candidate {
                profile_id,
                address,
            } => format!("{profile_id}/{address}"),
        }
    }
}

/// The running `grant add` flows, keyed by the work of each flow.
type InFlightGrants =
    Arc<Mutex<HashMap<GrantAddKey, tokio::sync::watch::Receiver<Option<GrantAddOutcome>>>>>;

/// The place of one `grant add` command in the flow of its peer.
pub enum GrantAddEntry {
    /// This command owns the flow. It publishes the outcome.
    Owner(GrantAddOwner),
    /// Another command owns the flow. This one waits for its outcome.
    Waiter(tokio::sync::watch::Receiver<Option<GrantAddOutcome>>),
}

/// The owner of one in-flight `grant add` flow.
///
/// The owner publishes the outcome to every command that waits for the
/// same peer. The drop takes the entry out of the map, so the next
/// command starts a flow of its own.
pub struct GrantAddOwner {
    /// What this flow works on.
    key: GrantAddKey,
    /// The channel that carries the outcome to the waiting commands.
    sender: tokio::sync::watch::Sender<Option<GrantAddOutcome>>,
    /// The map that holds the entry of this flow.
    entries: InFlightGrants,
}

impl GrantAddOwner {
    /// Publish the outcome of the flow.
    ///
    /// Every command that waits for this peer reads the same answer.
    pub fn publish(&self, outcome: GrantAddOutcome) {
        let _ = self.sender.send(Some(outcome));
    }
}

impl std::fmt::Debug for GrantAddOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantAddOwner")
            .field("peer", &self.key.short())
            .finish_non_exhaustive()
    }
}

impl Drop for GrantAddOwner {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&self.key);
        }
    }
}

/// Wait for the outcome of a flow that another command owns.
///
/// The answer is `None` when that flow ended without an outcome. The
/// waiting command then reports a failure of its own.
pub async fn wait_for_grant_add(
    mut waiter: tokio::sync::watch::Receiver<Option<GrantAddOutcome>>,
) -> Option<GrantAddOutcome> {
    loop {
        let current = waiter.borrow().clone();
        if let Some(outcome) = current {
            return Some(outcome);
        }
        if waiter.changed().await.is_err() {
            return None;
        }
    }
}

// ---------------------------------------------------------------------------
// Capabilities, providers, and authorization
// ---------------------------------------------------------------------------

/// One controllable function of a Point.
///
/// The six values are the capability set of the security model. A grant
/// covers every one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    /// The remote screen.
    Screen,
    /// The remote terminal.
    Terminal,
    /// The remote files.
    Files,
    /// The remote clipboard.
    Clipboard,
    /// The remote agent.
    Agent,
    /// The remote keyboard and pointer.
    Input,
}

impl Capability {
    /// Every capability, in the order of the security model.
    pub const ALL: [Capability; 6] = [
        Capability::Screen,
        Capability::Terminal,
        Capability::Files,
        Capability::Clipboard,
        Capability::Agent,
        Capability::Input,
    ];

    /// The wire name of the capability.
    ///
    /// The name is the stream purpose on a linked Session.
    pub fn as_wire(self) -> &'static str {
        match self {
            Capability::Screen => "screen",
            Capability::Terminal => "terminal",
            Capability::Files => "files",
            Capability::Clipboard => "clipboard",
            Capability::Agent => "agent",
            Capability::Input => "input",
        }
    }

    /// Parse a wire name into a capability.
    ///
    /// Every other name gives `None`. The stream gate then closes the
    /// stream as a protocol violation.
    pub fn from_wire(name: &str) -> Option<Self> {
        Capability::ALL
            .into_iter()
            .find(|capability| capability.as_wire() == name)
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_wire())
    }
}

/// The Service component that serves one capability.
///
/// The Service registers the terminal, files, clipboard, and agent
/// providers at its start.
pub trait Provider: Send + Sync {
    /// The capability that this provider serves.
    fn capability(&self) -> Capability;
}

/// The providers of the Service, keyed by capability.
///
/// The registry starts empty. A capability without a provider gives
/// [`AuthzError::NoProvider`].
#[derive(Default)]
pub struct ProviderRegistry {
    /// The registered providers.
    providers: HashMap<Capability, Arc<dyn Provider>>,
    /// The number of streams that the gate gave to a provider.
    admitted_streams: u64,
}

impl ProviderRegistry {
    /// Build an empty registry.
    pub fn new() -> Self {
        Self {
            providers: HashMap::new(),
            admitted_streams: 0,
        }
    }

    /// Register one provider under the capability that it serves.
    ///
    /// A second provider for one capability replaces the first.
    pub fn register(&mut self, provider: Arc<dyn Provider>) {
        self.providers.insert(provider.capability(), provider);
    }

    /// Return the provider of a capability, or nothing.
    pub fn get(&self, capability: Capability) -> Option<&Arc<dyn Provider>> {
        self.providers.get(&capability)
    }

    /// Take the provider of a capability out of the registry.
    ///
    /// The gate then refuses a stream of that capability with
    /// `no_provider`. A host that runs a Service without one capability
    /// calls this after the start.
    pub fn remove(&mut self, capability: Capability) -> Option<Arc<dyn Provider>> {
        self.providers.remove(&capability)
    }

    /// Return true when a provider serves the capability.
    pub fn has(&self, capability: Capability) -> bool {
        self.providers.contains_key(&capability)
    }

    /// Return the number of registered providers.
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    /// Count one stream that the gate gave to a provider.
    ///
    /// The gate calls this at the one point where a stream starts its
    /// work. A refused stream never reaches that point.
    pub fn record_admitted_stream(&mut self) {
        self.admitted_streams = self.admitted_streams.saturating_add(1);
    }

    /// The number of streams that the gate gave to a provider.
    ///
    /// The count is the start probe of the Service. It stays at zero
    /// while every stream meets a refusal.
    pub fn admitted_streams(&self) -> u64 {
        self.admitted_streams
    }

    /// Return true when no provider is registered.
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

impl std::fmt::Debug for ProviderRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderRegistry")
            .field("provider_count", &self.providers.len())
            .field("admitted_streams", &self.admitted_streams)
            .finish_non_exhaustive()
    }
}

/// Why the Target refuses a capability request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    /// The peer holds no grant on this Point.
    #[error("the peer holds no grant on this point")]
    NoGrant,
    /// No provider serves the asked capability.
    #[error("no provider serves {0}")]
    NoProvider(Capability),
}

impl AuthzError {
    /// The stable IPC and wire code of the refusal.
    pub fn code(self) -> &'static str {
        match self {
            AuthzError::NoGrant => lptr_ipc::ERR_NO_GRANT,
            AuthzError::NoProvider(_) => lptr_ipc::ERR_NO_PROVIDER,
        }
    }
}

// ---------------------------------------------------------------------------
// The stream gate
// ---------------------------------------------------------------------------

/// The wire name of the reverse grant stream.
///
/// The Controller opens this stream to give the peer a grant on
/// itself. The responder of the flow arrives with the grant commands.
/// Until then the gate checks the grant and refuses the stream.
pub const GRANT_STREAM_PURPOSE: &str = "grant";

/// The longest stream purpose that a log line holds.
///
/// The purpose of a refused stream is text of the peer. The log keeps
/// a bounded part of it, so one line stays one line.
const PURPOSE_LOG_LIMIT: usize = 32;

/// What one stream purpose asks for on a linked Session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatedPurpose {
    /// One of the six capability streams.
    Capability(Capability),
    /// The reverse grant stream.
    Grant,
    /// The path stream: the exchange of the path offers.
    Path,
}

impl GatedPurpose {
    /// Parse a stream purpose of a linked Session.
    ///
    /// Every other name gives `None`. The gate then closes the stream
    /// as a protocol violation. The match is exact: a purpose carries
    /// no argument and no identity.
    fn from_wire(purpose: &str) -> Option<Self> {
        if purpose == GRANT_STREAM_PURPOSE {
            return Some(GatedPurpose::Grant);
        }
        if purpose == lptr_proto::PATH_STREAM_PURPOSE && !path_purpose_removed() {
            return Some(GatedPurpose::Path);
        }
        Capability::from_wire(purpose).map(GatedPurpose::Capability)
    }
}

/// Whether the stream table of this Service leaves out the `path`
/// purpose. Only a test build of the Tailcat type can do so.
fn path_purpose_removed() -> bool {
    #[cfg(feature = "net-tailcat")]
    {
        lptr_transport::tailcat::path_purpose_removed()
    }
    #[cfg(not(feature = "net-tailcat"))]
    {
        false
    }
}

/// A stream that the gate admitted, and its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admitted {
    /// The provider of a capability serves the stream.
    Capability(Capability),
    /// The path exchange of the Service serves the stream.
    Path,
}

/// What the stream gate answers for one opened stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateAnswer {
    /// The stream passes. The provider serves it.
    Admit,
    /// The caller holds a grant, and this Point wrote its control-link
    /// marker for it. The stream carries the answer and nothing else.
    GrantWritten,
    /// The caller is a linked Point. The path exchange serves the
    /// stream, with or without a grant, and outside the credit.
    AdmitPath,
    /// The Target refuses the stream with this code.
    Refuse(&'static str),
    /// The purpose is outside the table. The Target sends no answer.
    UnknownPurpose,
    /// The session holds no gate, so no stream can pass it.
    NoGate,
    /// The trust store of this Point did not take the write. The Target
    /// sends no answer, so the caller writes nothing.
    StoreFailed,
}

/// The first frame that the Target sends on a gated stream.
///
/// The message is one CBOR body in one DATA frame. That is the framing
/// of the link messages. The body carries the answer of the gate and
/// no part of the request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type")]
pub enum StreamMsg {
    /// The answer of the stream gate.
    #[serde(rename = "stream_ack")]
    StreamAck {
        /// Whether the stream may carry its purpose.
        ok: bool,
        /// The refusal code. Absent when `ok` is true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
}

impl StreamMsg {
    /// The answer that admits a stream.
    pub fn admit() -> Self {
        StreamMsg::StreamAck {
            ok: true,
            code: None,
        }
    }

    /// The answer that refuses a stream with a code.
    pub fn refuse(code: &str) -> Self {
        StreamMsg::StreamAck {
            ok: false,
            code: Some(code.to_string()),
        }
    }
}

/// Encode a stream message as a CBOR body.
pub fn encode_stream_msg(msg: &StreamMsg) -> Result<Vec<u8>, DaemonError> {
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|e| DaemonError::Io {
        context: "encode a stream message".to_string(),
        source: std::io::Error::other(e.to_string()),
    })?;
    Ok(body)
}

/// Decode a stream message from a CBOR body.
///
/// The recursion limit bounds the work of one malformed body.
pub fn decode_stream_msg(body: &[u8]) -> Result<StreamMsg, DaemonError> {
    ciborium::de::from_reader_with_recursion_limit(body, STREAM_MSG_RECURSION_LIMIT).map_err(|e| {
        DaemonError::Io {
            context: "decode a stream message".to_string(),
            source: std::io::Error::other(e.to_string()),
        }
    })
}

/// CBOR recursion limit for a stream message.
const STREAM_MSG_RECURSION_LIMIT: usize = 4;

/// The authorization inputs of one linked Session.
///
/// The gate holds the trust store and the provider registry of the
/// Service. It decides every stream that the peer opens. The peer of
/// the Session comes from the handshake. It never comes from a
/// message, so no message field can name another Point.
#[derive(Clone)]
pub struct StreamGate {
    /// The trust store that holds the grants.
    trust_store: Arc<Mutex<TrustStore>>,
    /// The providers of the Service.
    providers: Arc<Mutex<ProviderRegistry>>,
    /// The terminal capability of the Service.
    terminal: Arc<TerminalService>,
    /// The files capability of the Service.
    files: Arc<FilesService>,
    /// Whether a terminal stream gets an echo in place of the relay.
    /// Test use only.
    #[cfg(any(test, feature = "test-util"))]
    echo: Arc<std::sync::atomic::AtomicBool>,
    /// The clipboard capability of the Service, when it serves one.
    clipboard: Option<Arc<lptr_cap_clipboard::ClipboardService>>,
    /// The agent capability of the Service, when it serves one.
    agent: Option<Arc<AgentService>>,
    /// The Agent sessions of the Service, when it serves them.
    agent_sessions: Option<Arc<agent_session::AgentSessions>>,
    /// The path exchange of the Service, when it serves it.
    paths: Option<Arc<network::tailcat::TailcatPaths>>,
}

impl StreamGate {
    /// Build a gate over the state of one Service.
    pub fn new(
        trust_store: Arc<Mutex<TrustStore>>,
        providers: Arc<Mutex<ProviderRegistry>>,
        terminal: Arc<TerminalService>,
        files: Arc<FilesService>,
    ) -> Self {
        Self {
            trust_store,
            providers,
            terminal,
            files,
            #[cfg(any(test, feature = "test-util"))]
            echo: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            clipboard: None,
            agent: None,
            agent_sessions: None,
            paths: None,
        }
    }

    /// Give the gate the path exchange of the Service.
    ///
    /// A gate without it closes every admitted path stream.
    pub fn with_paths(mut self, paths: Option<Arc<network::tailcat::TailcatPaths>>) -> Self {
        self.paths = paths;
        self
    }

    /// Give the gate the Agent sessions of the Service.
    ///
    /// A gate without them gives every agent stream to the registry part
    /// of the capability. A session request then gets `no_provider`.
    pub fn with_agent_sessions(
        mut self,
        sessions: Option<Arc<agent_session::AgentSessions>>,
    ) -> Self {
        self.agent_sessions = sessions;
        self
    }

    /// Give the gate the agent capability of the Service.
    ///
    /// A gate without it closes every admitted agent stream.
    pub fn with_agent(mut self, agent: Option<Arc<AgentService>>) -> Self {
        self.agent = agent;
        self
    }

    /// Give the gate the clipboard capability of the Service.
    ///
    /// A gate without it closes every admitted clipboard stream.
    pub fn with_clipboard(
        mut self,
        clipboard: Option<Arc<lptr_cap_clipboard::ClipboardService>>,
    ) -> Self {
        self.clipboard = clipboard;
        self
    }

    /// Give one admitted stream to the provider of its capability.
    ///
    /// The gate admits a stream only when a provider serves it. A
    /// capability without a handler here closes its stream, and the
    /// Session stays open.
    ///
    /// The terminal capability takes the stream under the trust lock. A
    /// grant revocation and a removal close the flows of the peer under
    /// the same lock. The hand-over therefore comes before that close, and
    /// the close reaches the flow. Or it comes after it, and the check here
    /// finds no grant: the stream then closes, and no flow starts.
    ///
    /// Lock order: the trust store, then the flow table of the terminal
    /// capability.
    fn serve(&self, capability: Capability, handle: StreamHandle, peer: &DeviceId) -> bool {
        match capability {
            Capability::Terminal => {
                let Ok(store) = self.trust_store.lock() else {
                    return false;
                };
                // The holder names the Controller by the record of this
                // Service. The peer itself never names it.
                let Some(record) = store
                    .get(peer)
                    .filter(|record| record.control_grant.is_some())
                else {
                    return false;
                };
                let name = record.display_name.clone();
                #[cfg(any(test, feature = "test-util"))]
                if self.echo.load(std::sync::atomic::Ordering::SeqCst) {
                    drop(store);
                    serve_echo_for_test(handle);
                    return true;
                }
                self.terminal.serve(handle, peer.clone(), name);
                drop(store);
                true
            }
            Capability::Clipboard => {
                let Some(clipboard) = &self.clipboard else {
                    return false;
                };
                if !has_grant(&self.trust_store, peer) {
                    return false;
                }
                clipboard::serve(clipboard, handle, peer);
                true
            }
            Capability::Files => {
                // The hand-over runs under the trust lock too. A revoke
                // that takes the lock first leaves no grant to find here.
                let Ok(store) = self.trust_store.lock() else {
                    return false;
                };
                // The stream names the Controller by the record of this
                // Service. The peer itself never names it.
                let Some(record) = store
                    .get(peer)
                    .filter(|record| record.control_grant.is_some())
                else {
                    return false;
                };
                let controller = process::terminal::controller_of(peer, &record.display_name);
                let controller = lptr_cap_files::files_msg::ControllerInfo {
                    id: controller.id,
                    short_id: controller.short_id,
                    name: controller.name,
                };
                self.files
                    .serve(files::FilesStreamHandle::new(handle, controller));
                drop(store);
                true
            }
            Capability::Agent => {
                let Some(agent) = &self.agent else {
                    return false;
                };
                // The hand-over runs under the trust lock, as for the
                // files capability.
                let Ok(store) = self.trust_store.lock() else {
                    return false;
                };
                let Some(record) = store
                    .get(peer)
                    .filter(|record| record.control_grant.is_some())
                else {
                    return false;
                };
                let controller = process::terminal::controller_of(peer, &record.display_name);
                match &self.agent_sessions {
                    // The flow enters the flow table under the trust lock,
                    // so a revoke closes the attach of an Agent session.
                    Some(sessions) => agent_session::serve_stream(
                        Arc::clone(sessions),
                        Arc::clone(agent),
                        handle,
                        controller,
                        self.terminal.open_flow(peer),
                    ),
                    None => {
                        let short_id = controller.short_id.clone();
                        let controller = lptr_cap_files::files_msg::ControllerInfo {
                            id: controller.id,
                            short_id: controller.short_id,
                            name: controller.name,
                        };
                        agent.serve(agent::AgentStreamHandle::new(
                            files::FilesStreamHandle::new(handle, controller),
                            short_id,
                        ));
                    }
                }
                drop(store);
                true
            }
            _ => false,
        }
    }

    /// Decide one capability request of a peer.
    ///
    /// See [`Daemon::authorize`] for the rules.
    pub fn authorize(&self, peer: &DeviceId, capability: Capability) -> Result<(), AuthzError> {
        authorize_from_state(&self.trust_store, &self.providers, peer, capability)
    }

    /// Count one stream that this gate gave to a provider.
    ///
    /// The count is the start probe of the Service. A poisoned lock
    /// keeps the count as it is.
    fn record_admitted_stream(&self) {
        if let Ok(mut registry) = self.providers.lock() {
            registry.record_admitted_stream();
        }
    }

    /// Decide one stream that a peer opened on a linked Session.
    ///
    /// The peer comes from the handshake of the Session. The purpose
    /// is the only message value that the gate reads. It selects the
    /// check, never the Point.
    fn answer(&self, peer: &DeviceId, purpose: &str) -> GateAnswer {
        let Some(gated) = GatedPurpose::from_wire(purpose) else {
            return GateAnswer::UnknownPurpose;
        };
        match gated {
            GatedPurpose::Capability(capability) => match self.authorize(peer, capability) {
                Ok(()) => GateAnswer::Admit,
                Err(error) => GateAnswer::Refuse(error.code()),
            },
            GatedPurpose::Grant => self.write_reverse_link(peer),
            GatedPurpose::Path => self.admit_path(peer),
        }
    }

    /// Answer the path stream of one caller.
    ///
    /// Each linked Point takes part in the path exchange, with or
    /// without a grant. The check reads the trust store of this Point
    /// with the Device ID of the handshake.
    fn admit_path(&self, peer: &DeviceId) -> GateAnswer {
        match self.trust_store.lock() {
            Ok(store) if store.get(peer).is_some() => GateAnswer::AdmitPath,
            Ok(_) => GateAnswer::Refuse(lptr_ipc::ERR_NO_LINK),
            Err(_) => GateAnswer::StoreFailed,
        }
    }

    /// Give one admitted path stream to the path exchange.
    ///
    /// A gate without the path exchange closes the stream. `session` is
    /// the weak command sender of the Session of the stream. With it, the
    /// save checks that the Session is still open.
    fn serve_path(
        &self,
        handle: StreamHandle,
        peer: &DeviceId,
        session: Option<tokio::sync::mpsc::WeakSender<SessionCmd>>,
    ) -> bool {
        let Some(paths) = &self.paths else {
            return false;
        };
        let session = network::tailcat::StreamSession::of_weak(session);
        tokio::spawn(Arc::clone(paths).answer_stream(handle, peer.clone(), session));
        true
    }

    /// Answer the reverse grant stream of one caller.
    ///
    /// The caller must already hold a grant on this Point. The check
    /// reads the trust store of this Point with the Device ID of the
    /// handshake. No field of any message reaches it, so no message can
    /// name another Point.
    ///
    /// The write comes before the answer. A lost answer therefore leaves
    /// the marker in place, and the next run of the caller finds it. The
    /// write is idempotent: a marker that exists keeps its time.
    ///
    /// A store that does not take the write gives no answer at all, so
    /// the caller writes nothing.
    fn write_reverse_link(&self, peer: &DeviceId) -> GateAnswer {
        let Ok(mut store) = self.trust_store.lock() else {
            return GateAnswer::StoreFailed;
        };
        // One method of the store answers every authorization question
        // of this Point. The capability streams read the same method.
        let holder = match store.get(peer) {
            Some(record) if store.grant_for(peer).is_some() => record,
            _ => return GateAnswer::Refuse(lptr_ipc::ERR_NO_GRANT),
        };
        // The record pins the key and the name of the caller. The
        // marker write keeps both.
        let key = holder.public_key_spki.clone();
        let name = holder.display_name.clone();
        match store.add_link(peer, &key, &name, lptr_trust::store::now_unix()) {
            Ok(()) => GateAnswer::GrantWritten,
            Err(error) => {
                lptr_log::emit!(
                    lptr_log::catalog::REVERSE_LINK_WRITE_FAILED,
                    error = lptr_log::RelText::new(store.data_dir(), &error),
                    peer = lptr_log::ShortId::new(peer.short())
                );
                GateAnswer::StoreFailed
            }
        }
    }
}

impl std::fmt::Debug for StreamGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamGate").finish_non_exhaustive()
    }
}

/// Send every body of one stream back to its opener. Test use only.
#[cfg(any(test, feature = "test-util"))]
fn serve_echo_for_test(handle: StreamHandle) {
    tokio::spawn(async move {
        let mut handle = handle;
        while let Some(event) = handle.recv().await {
            match event {
                StreamEvent::Data(body) => {
                    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
                    if handle.send(body).await.is_err() {
                        break;
                    }
                    let _ = handle.grant_credit(len).await;
                }
                StreamEvent::Credit(_) => {}
                StreamEvent::Closed => break,
            }
        }
    });
}

/// Return true when the peer holds a grant on this Point.
///
/// A poisoned lock answers false: the check fails closed.
fn has_grant(trust_store: &Mutex<TrustStore>, peer: &DeviceId) -> bool {
    match trust_store.lock() {
        Ok(store) => store.grant_for(peer).is_some(),
        Err(_) => false,
    }
}

/// Decide one capability request from the state of a Service.
///
/// The order is fixed: the grant first, the provider second. A peer
/// without a grant therefore learns nothing about the provider set.
fn authorize_from_state(
    trust_store: &Mutex<TrustStore>,
    providers: &Mutex<ProviderRegistry>,
    peer: &DeviceId,
    capability: Capability,
) -> Result<(), AuthzError> {
    if !has_grant(trust_store, peer) {
        return Err(AuthzError::NoGrant);
    }
    let has_provider = match providers.lock() {
        Ok(registry) => registry.has(capability),
        Err(_) => false,
    };
    if !has_provider {
        return Err(AuthzError::NoProvider(capability));
    }
    Ok(())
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
    /// Open the reverse grant stream and return the answer of the peer.
    ///
    /// The session task closes the stream after the answer. A session
    /// that ends first drops the reply channel, and the caller then
    /// writes nothing.
    OpenGrantStream {
        /// The reply channel for the answer of the gate of the peer.
        reply: tokio::sync::oneshot::Sender<GrantStreamAnswer>,
    },
    /// Open one stream of a purpose and hand its handle back.
    ///
    /// The session task owns the stream. It sends every message of the
    /// handle as a DATA frame inside the credit. It routes every
    /// inbound frame of the stream to the handle. A session that ends
    /// closes the handle.
    OpenStream {
        /// The purpose of the stream. The gate of the peer reads it.
        purpose: String,
        /// The reply channel for the handle, or the refusal.
        reply: tokio::sync::oneshot::Sender<Result<StreamHandle, StreamError>>,
    },
}

// ---------------------------------------------------------------------------
// Stream handles
// ---------------------------------------------------------------------------

/// How many message bodies one handle can hold for its session.
///
/// The session task takes one body per turn. A handle that fills the
/// channel waits, so the work of the owner stops with the credit of the
/// stream.
pub const STREAM_OUTBOUND_DEPTH: usize = 8;

/// How many control messages one handle can hold for its session.
///
/// The session task reads this channel on every turn, even while a body
/// waits for the credit of the peer. The credit report and the close
/// therefore never wait behind a body.
pub const STREAM_CONTROL_DEPTH: usize = 8;

/// How many inbound frames one handle can hold unread.
///
/// The credit bounds the bytes of the peer, and the frame charge bounds
/// the frames of one window. This depth holds a full window of the
/// smallest frames. A peer that keeps its credit never fills the
/// channel. A peer over its credit closes its own session.
pub const STREAM_INBOUND_DEPTH: usize = lptr_secure::MAX_FRAMES_IN_WINDOW;

/// What the owner of a stream sends outside the order of its bodies.
///
/// The session task reads this channel on every turn. A body that waits
/// for the credit of the peer therefore holds none of these messages.
#[derive(Debug)]
pub enum StreamControl {
    /// The owner handed this many bytes of one inbound message to its
    /// consumer.
    ///
    /// The session gives the bytes back to the peer as credit. The
    /// owner reports one message per call, so the session can apply the
    /// charge of one frame.
    Consumed(u32),
    /// The flow ends. The session sends the bodies that the credit
    /// allows and then closes the stream.
    ///
    /// The session answers on the sender after it wrote the CLOSE_STREAM
    /// frame. A session that ends first drops the sender, so a wait for
    /// the answer ends with the session too.
    Close(Option<tokio::sync::oneshot::Sender<()>>),
    /// The peer broke the protocol of the stream. The session closes
    /// the whole Session.
    Violation,
}

/// What the session task reports to the owner of a stream.
#[derive(Debug)]
pub enum StreamEvent {
    /// One message body of the peer.
    Data(Vec<u8>),
    /// The peer raised the send credit by this many bytes.
    Credit(u32),
    /// The stream is closed. No further event follows.
    Closed,
}

/// Why a stream did not open, or why a message did not reach the peer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamError {
    /// The stream is gone.
    ///
    /// The Session ended, or the stream closed before the call.
    #[error("the stream is gone")]
    SessionEnded,

    /// The listener refused this device after the handshake.
    ///
    /// The peer holds no record of this Point. It closes the Session
    /// on the first frame, so the stream never opens. The caller
    /// reports the handshake refusal and not a lost connection.
    #[error("the peer rejected the connection")]
    PeerRejected,

    /// The connection ended before the first frame of the peer.
    #[error("the dial failed: {detail}")]
    DialFailed {
        /// What the stream reported.
        detail: String,
    },

    /// The mux of the Session refused the stream.
    #[error("the session refused the stream: {detail}")]
    Refused {
        /// What the mux reported.
        detail: String,
    },
}

/// The sending half of one open stream.
///
/// The owner writes outbound messages with [`StreamSender::send`]. The
/// session task carries every byte inside the credit of the stream. A
/// send that waits therefore stops the work of the owner. The process
/// at the far end then blocks on its pipe.
///
/// The half shares no state with [`StreamReceiver`]. An owner can
/// therefore wait for a send and read the stream at the same time.
#[derive(Debug, Clone)]
pub(crate) struct StreamSender {
    /// The message bodies of this stream.
    data: tokio::sync::mpsc::Sender<Vec<u8>>,
    /// The control messages of this stream.
    control: tokio::sync::mpsc::Sender<StreamControl>,
}

impl StreamSender {
    /// Send one message body as a DATA frame.
    ///
    /// The call waits while the credit of the stream is empty. It
    /// returns an error when the Session ended. The call is cancel
    /// safe: a dropped call sends nothing.
    pub async fn send(&self, body: Vec<u8>) -> Result<(), StreamError> {
        self.data
            .send(body)
            .await
            .map_err(|_| StreamError::SessionEnded)
    }

    /// Wait until every later send of this stream fails. Test use only.
    ///
    /// The session task drops the stream at the close of the peer, or at
    /// its own end. A test holds a send until this point, so that send
    /// fails for certain.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) async fn send_closed(&self) {
        self.data.closed().await;
    }

    /// Wait for room for one message body, and keep that room.
    ///
    /// The caller then sends the body through the permit with no
    /// further wait. The call returns an error when the Session ended.
    /// The call is cancel safe: a dropped call keeps no room.
    pub(crate) async fn reserve(
        &self,
    ) -> Result<tokio::sync::mpsc::Permit<'_, Vec<u8>>, StreamError> {
        self.data
            .reserve()
            .await
            .map_err(|_| StreamError::SessionEnded)
    }

    /// Report the inbound bytes of one message that the consumer took.
    ///
    /// The session gives the bytes back to the peer as credit, so the
    /// peer can send again. The owner calls this once per message,
    /// after the bytes leave its own buffer.
    pub async fn grant_credit(&self, bytes: u32) -> Result<(), StreamError> {
        self.control
            .send(StreamControl::Consumed(bytes))
            .await
            .map_err(|_| StreamError::SessionEnded)
    }

    /// Close the stream, and wait until the close is on the wire.
    ///
    /// The session sends the bodies that the credit allows, then
    /// CLOSE_STREAM, and drops its side. The call returns after the
    /// session wrote that frame. An owner that then ends its Session
    /// thus loses no frame of the stream. A Session that already ended
    /// needs no close, and the call returns at once. A Session that ends
    /// during the wait ends the wait too. So does a Session that drops
    /// the stream.
    pub async fn close(&self) {
        let Ok(permit) = self.control.reserve().await else {
            return;
        };
        self.close_with(permit).await;
    }

    /// Close the stream as [`StreamSender::close`] does, with the test
    /// hold between the reserve and the send.
    ///
    /// The hold waits until the Session drops the slot of the stream, or
    /// until its bound passes. The close then meets a dropped slot.
    #[cfg(feature = "test-util")]
    pub(crate) async fn close_held(&self) {
        files::close_hold::note_held();
        let Ok(permit) = self.control.reserve().await else {
            // The Session dropped the slot before the reserve.
            files::close_hold::note_raced();
            files::close_hold::note_returned();
            return;
        };
        let bound = files::close_hold::HOLD_BOUND;
        if tokio::time::timeout(bound, self.control.closed())
            .await
            .is_ok()
        {
            files::close_hold::note_raced();
        }
        self.close_with(permit).await;
        files::close_hold::note_returned();
    }

    /// Send the close on a reserved place, and wait for its answer.
    ///
    /// The Session can drop the slot of the stream after the reserve.
    /// It does that when its peer closes the stream at the same moment.
    /// The send then still puts the message in the channel, but nobody
    /// reads it, and no answer comes. The wait therefore also ends when
    /// the Session dropped its end of the channel.
    async fn close_with(&self, permit: tokio::sync::mpsc::Permit<'_, StreamControl>) {
        let (written, answer) = tokio::sync::oneshot::channel();
        permit.send(StreamControl::Close(Some(written)));
        tokio::select! {
            _ = answer => {}
            () = self.control.closed() => {}
        }
    }

    /// Report that the peer broke the protocol of this stream.
    ///
    /// The session closes the whole Session. The owner then stops its
    /// own work.
    pub async fn report_violation(&self) {
        let _ = self.control.send(StreamControl::Violation).await;
    }
}

/// The receiving half of one open stream.
#[derive(Debug)]
pub(crate) struct StreamReceiver {
    /// The inbound events of this stream.
    rx: tokio::sync::mpsc::Receiver<StreamEvent>,
}

impl StreamReceiver {
    /// Take the next inbound event of this stream.
    ///
    /// The call returns nothing after the stream closed and every
    /// earlier event reached the owner.
    pub async fn recv(&mut self) -> Option<StreamEvent> {
        self.rx.recv().await
    }
}

/// One open stream of a Session.
///
/// The owner reads the inbound messages with [`StreamHandle::recv`] and
/// writes outbound messages with [`StreamHandle::send`].
///
/// One owner can wait for a send and read the stream at the same time.
/// That owner takes the two halves with [`StreamHandle::split`].
///
/// The handle closes its stream when it drops.
#[derive(Debug)]
pub struct StreamHandle {
    /// The stream ID on the Session.
    pub id: u32,
    /// The sending half of the stream.
    sender: StreamSender,
    /// The receiving half of the stream.
    receiver: StreamReceiver,
}

impl StreamHandle {
    /// Take the two halves of this stream.
    pub(crate) fn split(self) -> (StreamSender, StreamReceiver) {
        (self.sender, self.receiver)
    }

    /// Send one message body as a DATA frame.
    ///
    /// See [`StreamSender::send`].
    pub async fn send(&self, body: Vec<u8>) -> Result<(), StreamError> {
        self.sender.send(body).await
    }

    /// Wait until every later send of this stream fails. Test use only.
    ///
    /// See [`StreamSender::send_closed`].
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) async fn send_closed(&self) {
        self.sender.send_closed().await;
    }

    /// Wait for room for one message body, and keep that room.
    ///
    /// See [`StreamSender::reserve`].
    pub(crate) async fn reserve(
        &self,
    ) -> Result<tokio::sync::mpsc::Permit<'_, Vec<u8>>, StreamError> {
        self.sender.reserve().await
    }

    /// Report the inbound bytes of one message that the consumer took.
    ///
    /// See [`StreamSender::grant_credit`].
    pub async fn grant_credit(&self, bytes: u32) -> Result<(), StreamError> {
        self.sender.grant_credit(bytes).await
    }

    /// Close the stream.
    ///
    /// See [`StreamSender::close`].
    pub async fn close(&self) {
        self.sender.close().await;
    }

    /// Close the stream with the test hold between the reserve and the
    /// send.
    ///
    /// See [`StreamSender::close_held`].
    #[cfg(feature = "test-util")]
    pub(crate) async fn close_held(&self) {
        self.sender.close_held().await;
    }

    /// Report that the peer broke the protocol of this stream.
    ///
    /// See [`StreamSender::report_violation`].
    pub async fn report_violation(&self) {
        self.sender.report_violation().await;
    }

    /// Take the next inbound event of this stream.
    ///
    /// See [`StreamReceiver::recv`].
    pub async fn recv(&mut self) -> Option<StreamEvent> {
        self.receiver.recv().await
    }
}

/// What the peer answered on the reverse grant stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantStreamAnswer {
    /// The peer wrote its control-link marker and admitted the stream.
    Written,
    /// The peer refused the stream with this code.
    Refused(String),
    /// The stream carried no answer of the gate.
    ///
    /// The peer closed the stream, or it stayed silent to the bound.
    NoAnswer,
    /// The Session of this Point ended before the answer.
    ///
    /// The command reuses an open Session. That Session can close
    /// under the command, and the peer then sends nothing. The two
    /// causes carry different lines, so the person reads the real one.
    SessionEnded,
}

/// Read the answer of the gate from the first frame of the stream.
///
/// A body that does not decode, and a body that admits nothing, both
/// give [`GrantStreamAnswer::NoAnswer`]. The caller then writes nothing.
fn grant_stream_answer(body: &[u8]) -> GrantStreamAnswer {
    match decode_stream_msg(body) {
        Ok(StreamMsg::StreamAck { ok: true, .. }) => GrantStreamAnswer::Written,
        Ok(StreamMsg::StreamAck {
            ok: false,
            code: Some(code),
        }) => GrantStreamAnswer::Refused(code),
        _ => GrantStreamAnswer::NoAnswer,
    }
}

/// Why the Service opened no path stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOpenEnd {
    /// The Session ended, or it took no new stream.
    SessionEnded,
    /// The peer closed the stream with no answer of its gate, or it
    /// stayed silent to the bound. A Point of an older build does so.
    NoAnswer,
    /// The gate of the peer refused the stream.
    Refused,
}

impl PathOpenEnd {
    /// The words of the end, for a debug line.
    pub fn as_str(self) -> &'static str {
        match self {
            PathOpenEnd::SessionEnded => "the session ended",
            PathOpenEnd::NoAnswer => "the peer gave no answer",
            PathOpenEnd::Refused => "the peer refused the stream",
        }
    }
}

/// Open a `path` stream on one linked Session, and read the answer of
/// the gate of the peer.
///
/// The call dials nothing: it uses the Session of `sender`. The stream
/// carries no credit. A peer that closes the stream with no answer gives
/// [`PathOpenEnd::NoAnswer`], and the Session stays.
pub(crate) async fn open_path_stream(
    sender: &tokio::sync::mpsc::Sender<SessionCmd>,
) -> Result<StreamHandle, PathOpenEnd> {
    let bound = network::tailcat::EXCHANGE_BOUND;
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    sender
        .try_send(SessionCmd::OpenStream {
            purpose: lptr_proto::PATH_STREAM_PURPOSE.to_string(),
            reply: reply_tx,
        })
        .map_err(|_| PathOpenEnd::SessionEnded)?;
    let mut handle = match tokio::time::timeout(bound, reply_rx).await {
        Ok(Ok(Ok(handle))) => handle,
        _ => return Err(PathOpenEnd::SessionEnded),
    };
    match tokio::time::timeout(bound, handle.recv()).await {
        Ok(Some(StreamEvent::Data(body))) => match decode_stream_msg(&body) {
            Ok(StreamMsg::StreamAck { ok: true, .. }) => Ok(handle),
            Ok(StreamMsg::StreamAck { ok: false, .. }) => Err(PathOpenEnd::Refused),
            Err(_) => {
                handle.close().await;
                Err(PathOpenEnd::NoAnswer)
            }
        },
        Ok(_) => Err(PathOpenEnd::NoAnswer),
        Err(_) => {
            handle.close().await;
            Err(PathOpenEnd::NoAnswer)
        }
    }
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

/// The stream error of a Session that ended.
///
/// A Session without a recorded failure ended for another reason. The
/// caller then reports the lost stream.
fn stream_error_of(failure: Option<&ProbeFailure>) -> StreamError {
    match failure {
        Some(ProbeFailure::PeerRejected) => StreamError::PeerRejected,
        Some(ProbeFailure::DialFailed { detail }) => StreamError::DialFailed {
            detail: detail.clone(),
        },
        None => StreamError::SessionEnded,
    }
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
        Self::start_with_queue(data_dir, hostname, lptr_ipc::WATCH_QUEUE_EVENTS)
    }

    /// Start the daemon with a lower event bound of each watch. Test use
    /// only.
    ///
    /// A case then reaches the lag end of a watch with few events.
    #[cfg(any(test, feature = "test-util"))]
    pub fn start_with_watch_queue(data_dir: PathBuf, events: usize) -> Result<Self, DaemonError> {
        Self::start_with_queue(data_dir, &SystemHostname, events)
    }

    /// Start the daemon with a hostname provider and a watch bound.
    fn start_with_queue(
        data_dir: PathBuf,
        hostname: &dyn HostnameProvider,
        watch_queue: usize,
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
        Self::with_identity(data_dir, identity, watch_queue)
    }

    /// Start the daemon with a signer that another crate holds.
    ///
    /// The App of a platform owns the private key of its Device. It builds
    /// the signer and hands it to this constructor. `signer_type` names the
    /// backend, and the identity file records it. The file holds no private
    /// key, because the signer keeps it.
    ///
    /// The first start writes the file. A later start reads it and refuses
    /// a file that names another signer type or another public key. An
    /// empty display name falls back to the short Device ID.
    pub fn start_with_signer(
        data_dir: PathBuf,
        signer_type: &str,
        signer: Arc<dyn DeviceSigner>,
        display_name: &str,
    ) -> Result<Self, DaemonError> {
        // Every constructor installs the provider first. See
        // `start_with_hostname` for the reason.
        lptr_secure::install_default_provider();

        let store = FileKeyStore::new(data_dir.clone());
        store.check_integrity_with_signer(signer_type, &signer.public_key())?;
        let identity = store.load_or_create_with_signer(signer_type, signer, display_name)?;
        Self::with_identity(data_dir, identity, lptr_ipc::WATCH_QUEUE_EVENTS)
    }

    /// Build the daemon state around one identity.
    ///
    /// Every constructor ends here. The identity decides the Device ID of
    /// the link manager and of the session table. `watch_queue` is the
    /// event bound of each watch.
    fn with_identity(
        data_dir: PathBuf,
        identity: DeviceIdentity,
        watch_queue: usize,
    ) -> Result<Self, DaemonError> {
        let changes = Arc::new(watch::ChangeHub::with_queue(watch_queue));
        let trust_store = Arc::new(Mutex::new(TrustStore::load(data_dir.clone())?));
        let failure_counter = Arc::new(Mutex::new(FailureCounter::load(data_dir.clone())));
        let link_manager = Arc::new(Mutex::new(LinkManager::new(
            identity.device_id().clone(),
            Arc::clone(&trust_store),
            Arc::clone(&failure_counter),
        )));

        let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
            identity.device_id().clone(),
        )));
        let discovery_cache = Arc::new(Mutex::new(lptr_transport::dnssd::DiscoveryCache::new()));
        let network_registry = Arc::new(Mutex::new(network::registry::Registry::new(
            data_dir.clone(),
        )));
        watch::install_sinks(
            &changes,
            &trust_store,
            &link_manager,
            &discovery_cache,
            &network_registry,
        );

        // The Service serves the terminal capability from its start.
        // The registry of the providers holds it. The stream gate then
        // admits a terminal stream of a peer that holds a grant.
        let processes = Arc::new(ProcessRegistry::new());
        processes.set_changes(Arc::clone(&changes));
        // The agent capability reads its registry at each command. A
        // removal asks the process registry for the running sessions.
        let agent = Arc::new(agent::service(&data_dir, &processes));
        let terminal = Arc::new(TerminalService::new(
            Arc::clone(&processes),
            data_dir.clone(),
        ));
        // The Agent sessions keep their records in the data folder. They
        // start each session in the holder of the terminal capability.
        let agent_sessions = Arc::new(agent_session::AgentSessions::new(
            &data_dir,
            Arc::clone(&agent),
            Arc::clone(&terminal),
        ));
        // Each write of the session records gives one change to the
        // watches, under the lock of the record file.
        {
            let hub = Arc::clone(&changes);
            agent_sessions
                .records()
                .set_on_change(Box::new(move |records| {
                    hub.publish(watch::Change::AgentRecords(records.to_vec()));
                }));
        }
        // The clipboard capability starts its platform actor here. The
        // trusted Point records resolve the short ID of an origin mark.
        // Each clipboard stream reads the grant from the same store and
        // lock as the revoke.
        let clipboard =
            lptr_cap_clipboard::ClipboardService::system(clipboard::resolver(&trust_store))
                .map_err(|source| DaemonError::Io {
                    context: "start the clipboard thread".to_string(),
                    source,
                })?
                .with_grant_check(clipboard::grant_check(&trust_store));
        let clipboard = Arc::new(clipboard);
        let providers = Arc::new(Mutex::new(ProviderRegistry::new()));
        // The files capability serves from the start too.
        let files = Arc::new(FilesService::new());
        match providers.lock() {
            Ok(mut registry) => {
                registry.register(Arc::clone(&terminal) as Arc<dyn Provider>);
                registry.register(Arc::clone(&clipboard) as Arc<dyn Provider>);
                registry.register(Arc::clone(&files) as Arc<dyn Provider>);
                registry.register(Arc::clone(&agent) as Arc<dyn Provider>);
            }
            Err(_) => {
                return Err(DaemonError::Io {
                    context: "register the providers".to_string(),
                    source: std::io::Error::other("the provider registry lock is poisoned"),
                });
            }
        }

        // The peer list of the node reads the trust store. A build
        // without the Tailcat type has no node, so it keeps no store.
        #[cfg(feature = "net-tailcat")]
        let tailcat_paths = Arc::new(network::tailcat::TailcatPaths::new(
            Arc::clone(&trust_store),
            &data_dir,
        ));
        #[cfg(not(feature = "net-tailcat"))]
        let tailcat_paths = Arc::new(network::tailcat::TailcatPaths::new(&data_dir));
        Ok(Self {
            identity,
            trust_store,
            link_manager,
            failure_counter,
            sessions,
            decision_registry: Arc::new(InboundDecisionRegistry::new()),
            outbound_cancel_registry: Arc::new(OutboundCancelRegistry::new()),
            discovery_cache,
            session_channels: Arc::new(Mutex::new(HashMap::new())),
            session_admissions: Mutex::new(HashMap::new()),
            session_tasks: session_lifecycle::SessionTasks::new(),
            admission_places: Arc::new(Mutex::new(HashMap::new())),
            connections: Arc::new(Mutex::new(HashMap::new())),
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
            providers,
            processes,
            terminal,
            clipboard,
            files,
            agent,
            agent_sessions,
            files_put_ahead: std::sync::atomic::AtomicU64::new(0),
            in_flight_grants: Arc::new(Mutex::new(HashMap::new())),
            changes,
            dial_gates: Mutex::new(HashMap::new()),
            route_write: Arc::new(tokio::sync::Mutex::new(())),
            local_probe: Mutex::new(Arc::new(network::local_status::probe_local)),
            local_injected: std::sync::atomic::AtomicBool::new(false),
            local_gate: tokio::sync::Mutex::new(()),
            dial_count: std::sync::atomic::AtomicU64::new(0),
            probe_count: std::sync::atomic::AtomicU64::new(0),
            local_watch: Mutex::new(std::sync::Weak::new()),
            overlay_peers: Arc::new(Mutex::new(HashMap::new())),
            profile_locks: Mutex::new(HashMap::new()),
            pending_closes: Mutex::new(HashMap::new()),
            tailcat_retries: Mutex::new(HashMap::new()),
            #[cfg(feature = "net-tailcat")]
            session_carry: Mutex::new(()),
            tailcat_paths,
            #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
            join_holds: Mutex::new(HashMap::new()),
            #[cfg(all(target_os = "linux", any(test, feature = "test-util")))]
            local_open_fails: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "test-util"))]
            step_pauses: session_lifecycle::StepPauses::default(),
            #[cfg(test)]
            retire_fails: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "test-util"))]
            key_update_triggers: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            echo_streams: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-util"))]
            session_write_stall: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            dialer_credit_hold: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            files_write_end_bound: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            files_input_hold: Mutex::new(None),
            #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
            rejoin_results: Mutex::new(HashMap::new()),
            #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
            add_ids: Mutex::new(HashMap::new()),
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
            Some(identity) => Ok(Some(Self::with_identity(
                data_dir,
                identity,
                lptr_ipc::WATCH_QUEUE_EVENTS,
            )?)),
            None => Ok(None),
        }
    }

    /// Return a reference to the device identity.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Return the shared link manager.
    pub fn link_manager(&self) -> &Arc<Mutex<LinkManager>> {
        &self.link_manager
    }

    /// Return the shared trust store.
    pub fn trust_store(&self) -> &Arc<Mutex<TrustStore>> {
        &self.trust_store
    }

    /// Return the shared provider registry.
    pub fn providers(&self) -> &Arc<Mutex<ProviderRegistry>> {
        &self.providers
    }

    /// Decide one capability request of a peer.
    ///
    /// The check reads the local trust store only. The Controller sends
    /// no policy claim, and this Point reads none. The order is fixed:
    /// the grant first, the provider second. A peer without a grant
    /// therefore learns nothing about the provider set.
    ///
    /// A poisoned lock refuses the request: the check fails closed.
    pub fn authorize(&self, peer: &DeviceId, capability: Capability) -> Result<(), AuthzError> {
        authorize_from_state(&self.trust_store, &self.providers, peer, capability)
    }

    /// Take the place of one `grant add` command in the flow of a key.
    ///
    /// The Service keeps one flow per key. The first command owns that
    /// flow and publishes its outcome. A command that arrives while the
    /// flow runs waits for the same outcome, so two commands leave one
    /// record. A candidate of an overlay carries no Device ID. Its key
    /// holds the profile and the address of the candidate.
    ///
    /// A poisoned map gives an owner without an entry. The command then
    /// runs its own flow, which is the answer of a Service without the
    /// map.
    pub fn grant_add_entry(&self, key: GrantAddKey) -> GrantAddEntry {
        let (sender, receiver) = tokio::sync::watch::channel(None);
        let Ok(mut entries) = self.in_flight_grants.lock() else {
            return GrantAddEntry::Owner(GrantAddOwner {
                key,
                sender,
                entries: Arc::clone(&self.in_flight_grants),
            });
        };
        if let Some(running) = entries.get(&key) {
            return GrantAddEntry::Waiter(running.clone());
        }
        entries.insert(key.clone(), receiver);
        GrantAddEntry::Owner(GrantAddOwner {
            key,
            sender,
            entries: Arc::clone(&self.in_flight_grants),
        })
    }

    /// Build the stream gate of this Service.
    ///
    /// Every admitted linked Session carries one gate. The gate reads
    /// the trust store and the provider registry of this Service.
    pub fn stream_gate(&self) -> StreamGate {
        #[allow(unused_mut)]
        let mut gate = StreamGate::new(
            Arc::clone(&self.trust_store),
            Arc::clone(&self.providers),
            Arc::clone(&self.terminal),
            Arc::clone(&self.files),
        )
        .with_clipboard(Some(Arc::clone(&self.clipboard)))
        .with_agent(Some(Arc::clone(&self.agent)))
        .with_agent_sessions(Some(Arc::clone(&self.agent_sessions)))
        .with_paths(Some(Arc::clone(&self.tailcat_paths)));
        #[cfg(any(test, feature = "test-util"))]
        {
            gate.echo = Arc::clone(&self.echo_streams);
        }
        gate
    }

    /// Return the path exchange of the Service.
    pub fn tailcat_paths(&self) -> &Arc<network::tailcat::TailcatPaths> {
        &self.tailcat_paths
    }

    /// Open a path exchange with one linked Point, when one is due.
    ///
    /// An exchange is due while a Tailcat node runs and the Point did not
    /// confirm the current own offer. The exchange runs on the open
    /// linked Session of the Point. It dials nothing. A Point with no
    /// open Session gets no exchange here. The exchange never blocks the
    /// caller, and it never closes a Session. A trigger that meets an
    /// open exchange with the Point is kept. The end of that exchange
    /// then opens one more exchange on the Session that is open then.
    pub fn offer_path(self: &Arc<Self>, peer: &DeviceId) {
        self.tailcat_paths.offer_path(&self.session_channels, peer);
    }

    /// Name the tunnel of the active Session of `peer` to its Tailcat
    /// node.
    ///
    /// The node then shows that tunnel in the row of the Point. A Point
    /// with no active Session, and a Session over another network,
    /// change nothing.
    ///
    /// Each call holds the lock `session_carry` from its read of the
    /// Sessions to its write to the node. Two calls
    /// thus write in the order of their reads. The lock comes first.
    /// The call then takes the Session table, the overlay state, and
    /// the node lock in that order. It holds one of them at a time.
    /// No other call takes `session_carry`. The call holds it across no `await`,
    /// and nothing that it calls reaches this function again.
    pub(crate) fn carry_session(&self, peer: &DeviceId) {
        #[cfg(feature = "net-tailcat")]
        {
            let _order = self
                .session_carry
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let facts = self.sessions.lock().ok().and_then(|table| {
                let session = table.get(peer)?;
                let profile = session.connected_profile()?.to_string();
                let (address, _) = session.connected_addr()?;
                Some((profile, address.to_string(), session.is_initiator()))
            });
            let Some((profile, address, initiator)) = facts else {
                return;
            };
            let stack = self
                .overlay_state
                .lock()
                .ok()
                .and_then(|state| state.stacks.get(&profile).cloned());
            if let Some(node) = stack.as_deref().and_then(|stack| stack.as_tailcat()) {
                node.carry_session(&address, initiator);
            }
        }
        #[cfg(not(feature = "net-tailcat"))]
        let _ = peer;
    }

    /// Open a path exchange with each linked Point that has an open
    /// Session. The own offer changed, or a node started.
    ///
    /// Each other linked Point that did not confirm the own offer gets
    /// one dial in a background task. The call does not wait for a dial.
    pub fn offer_path_to_open_sessions(self: &Arc<Self>) {
        let peers: Vec<DeviceId> = self
            .session_channels
            .lock()
            .map(|channels| channels.keys().cloned().collect())
            .unwrap_or_default();
        for peer in &peers {
            self.offer_path(peer);
        }
        self.dial_for_offer(&peers);
    }

    /// Dial each linked Point that gets one dial for the own offer.
    ///
    /// `open` holds the Points with an open linked Session. Each dial
    /// runs in its own task, through the dial walk with no network named.
    /// It takes the dial gate of the Point, as the dial of a command does.
    /// A dial that passes starts a linked Session, and the start of that
    /// Session opens the exchange. A dial that fails does nothing more:
    /// no retry, no timer, and no state. The stop of the Service waits a
    /// short time for each task, and then it ends the task.
    fn dial_for_offer(self: &Arc<Self>, open: &[DeviceId]) {
        for peer in self.tailcat_paths.dials_due(open) {
            self.spawn_offer_dial(peer);
        }
    }

    /// Start the task of one dial of [`Self::dial_for_offer`].
    fn spawn_offer_dial(self: &Arc<Self>, peer: DeviceId) {
        let daemon = Arc::clone(self);
        let task = tokio::spawn(async move {
            let _ = router::dial_under_gate(&daemon, &peer, None, DIAL_GATE_WAIT).await;
        });
        match self.overlay_state.lock() {
            Ok(mut os) if !os.shutting_down => os.tasks.push(task),
            _ => task.abort(),
        }
    }

    /// Open a path stream on the open linked Session of one Point, and
    /// read the answer of its gate. Test use only.
    ///
    /// A test sends its own bodies on the stream. The call dials
    /// nothing.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn open_path_stream_for_test(
        &self,
        peer: &DeviceId,
    ) -> Result<StreamHandle, PathOpenEnd> {
        let sender = self
            .session_channels
            .lock()
            .ok()
            .and_then(|channels| channels.get(peer).cloned())
            .ok_or(PathOpenEnd::SessionEnded)?;
        open_path_stream(&sender).await
    }

    /// Serve every admitted terminal stream with an echo. Test use only.
    ///
    /// A simulation of two Services reads the bytes of a stream back
    /// with no session holder. The gate and its grant check stay.
    #[cfg(any(test, feature = "test-util"))]
    pub fn echo_streams_for_test(&self) {
        self.echo_streams
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Set the key update triggers of every new Session. Test use only.
    ///
    /// A simulation lowers the volume trigger, so a short flow crosses
    /// a key update.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_key_update_triggers_for_test(&self, bytes: u64, time: Duration) {
        if let Ok(mut triggers) = self.key_update_triggers.lock() {
            *triggers = Some((bytes, time));
        }
    }

    /// Set the write bound of every new Session. Test use only.
    ///
    /// A case with a peer that stops reading then reads the close of
    /// the Session without a long wait.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_session_write_stall_for_test(&self, stall: Duration) {
        if let Ok(mut bound) = self.session_write_stall.lock() {
            *bound = Some(stall);
        }
    }

    /// Hold the dialer of every new Session before each credit frame.
    /// Test use only.
    ///
    /// A case with a drained peer then reads the last frames of that
    /// peer before the credit write. Without the half-close it reads the
    /// reset of the peer there.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_dialer_credit_hold_for_test(&self, hold: Duration) {
        if let Ok(mut held) = self.dialer_credit_hold.lock() {
            *held = Some(hold);
        }
    }

    /// The hold of the dialer before each credit frame. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn dialer_credit_hold(&self) -> Option<Duration> {
        self.dialer_credit_hold.lock().ok().and_then(|held| *held)
    }

    /// Set the end bound of every later `file put`. Test use only.
    ///
    /// A case with a client that stops its input then reads the end of
    /// the write without a long wait.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_files_write_end_bound_for_test(&self, bound: Duration) {
        if let Ok(mut held) = self.files_write_end_bound.lock() {
            *held = Some(bound);
        }
    }

    /// The end bound of a `file put` of this Service.
    ///
    /// A put waits this long for the next input of its client, and for
    /// the final answer of the Target.
    pub(crate) fn files_write_end_bound(&self) -> Duration {
        #[cfg(any(test, feature = "test-util"))]
        if let Ok(bound) = self.files_write_end_bound.lock()
            && let Some(bound) = *bound
        {
            return bound;
        }
        ipc_server::FILES_WRITE_END_BOUND
    }

    /// Hold every later tree `file put` relay before the send of its
    /// `input`-th input. Test use only.
    ///
    /// The inputs of the client count from one. The relay reports the
    /// hold and the close of its stream on the returned hold. A case
    /// then lets the Target end the stream, and releases the send only
    /// after that close. The send fails for certain, and the relay
    /// reads the queued messages of the Target.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_files_input_for_test(&self, input: u64) -> Arc<FilesInputHold> {
        let hold = Arc::new(FilesInputHold::new(input));
        if let Ok(mut held) = self.files_input_hold.lock() {
            *held = Some(Arc::clone(&hold));
        }
        hold
    }

    /// The hold of a tree `file put` relay before the send of one
    /// input, when a test set one.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn files_input_hold(&self) -> Option<Arc<FilesInputHold>> {
        self.files_input_hold
            .lock()
            .ok()
            .and_then(|held| held.clone())
    }

    /// The write bound of a new Session of this Service.
    ///
    /// The loop closes a Session when one write holds this long.
    pub(crate) fn session_write_stall(&self) -> Duration {
        #[cfg(any(test, feature = "test-util"))]
        if let Ok(bound) = self.session_write_stall.lock()
            && let Some(stall) = *bound
        {
            return stall;
        }
        Duration::from_secs(SESSION_WRITE_STALL_SECS)
    }

    /// The key update policy of a new Session of this Service.
    pub(crate) fn key_update_policy(&self) -> lptr_secure::KeyUpdatePolicy {
        #[cfg(any(test, feature = "test-util"))]
        if let Ok(triggers) = self.key_update_triggers.lock()
            && let Some((bytes, time)) = *triggers
        {
            return lptr_secure::KeyUpdatePolicy::with_triggers(bytes, time);
        }
        lptr_secure::KeyUpdatePolicy::new()
    }

    /// Return the dial gate of one peer.
    ///
    /// A command of this Point holds the gate while it opens a Session of
    /// that peer. A command with a stream keeps the hold until the
    /// Session holds that stream. A reverse grant keeps it until the
    /// answer of the peer. A second caller then finds the Session and
    /// its streams. A poisoned map gives a gate of its own, which is the
    /// answer of a Service without the map.
    pub fn dial_gate(&self, peer: &DeviceId) -> Arc<tokio::sync::Mutex<()>> {
        let Ok(mut gates) = self.dial_gates.lock() else {
            return Arc::new(tokio::sync::Mutex::new(()));
        };
        // A gate that no caller holds leaves the map, so the table
        // follows the peers that work now.
        gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        Arc::clone(
            gates
                .entry(peer.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Return the terminal capability of this Service.
    pub fn terminal(&self) -> &Arc<TerminalService> {
        &self.terminal
    }

    /// Return the clipboard capability of this Service.
    pub fn clipboard(&self) -> &Arc<lptr_cap_clipboard::ClipboardService> {
        &self.clipboard
    }

    /// Return the files capability of this Service.
    pub fn files(&self) -> &Arc<FilesService> {
        &self.files
    }

    /// Return the agent capability of this Service.
    pub fn agent(&self) -> &Arc<AgentService> {
        &self.agent
    }

    /// Return the Agent sessions of this Service.
    pub fn agent_sessions(&self) -> &Arc<agent_session::AgentSessions> {
        &self.agent_sessions
    }

    /// Open one agent stream to the own Point.
    ///
    /// The Target end of two local stream ends goes to the agent
    /// capability of this Service. An admitted stream of a remote
    /// Controller takes the same path. This Point is the Controller: its Device ID and its
    /// display name name the creator of a session. The answer is the
    /// Controller end.
    pub(crate) fn open_local_agent_stream(&self) -> StreamHandle {
        let (controller_end, target_end) = local_stream_ends();
        let own = self.identity.device_id().clone();
        let controller = process::terminal::controller_of(&own, self.identity.display_name());
        let flow = self.terminal.open_flow(&own);
        agent_session::serve_stream(
            Arc::clone(&self.agent_sessions),
            Arc::clone(&self.agent),
            target_end,
            controller,
            flow,
        );
        controller_end
    }

    /// Return the most `file put` input bytes that one relay held ahead
    /// of the Target credit.
    ///
    /// The relay reads the next input only after the Target took every
    /// sent byte. The value thus stays at most one window.
    pub fn files_put_ahead(&self) -> &std::sync::atomic::AtomicU64 {
        &self.files_put_ahead
    }

    /// Return the shared process registry.
    pub fn processes(&self) -> &Arc<ProcessRegistry> {
        &self.processes
    }

    /// Return the number of processes that a revoke of a peer ends now.
    ///
    /// The session holder runs every process for the peer. A revoke ends
    /// each synchronous exec child of the peer, and the count holds these
    /// children. Terminal sessions and asynchronous children stay after a
    /// revoke, so the count leaves them out. The count reads the mirror of
    /// the holder (see [`ProcessRegistry::sync_children_of`]). It thus
    /// follows the life of each child, not the relay of its messages.
    pub fn process_count(&self, peer: &DeviceId) -> usize {
        self.processes.sync_children_of(&peer.full())
    }

    /// End one process of the registry and wait for its end.
    ///
    /// The identifier names one row. The holder ends a terminal session by
    /// the close of its pty. It ends an exec child by the group rule:
    /// SIGTERM, then SIGKILL after the grace. The answer names one of three
    /// ends. It is the signal, the own exit code, or the process ID of a
    /// shell that still runs.
    ///
    /// An identifier that no row holds gives the not-found error, and
    /// nothing changes.
    pub async fn stop_process(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
        let end = self.processes.stop(id, self.terminal.as_ref()).await;
        if let Ok(end) = &end {
            tracing::debug!(process = %id, end = ?end, "the service ended a process");
        }
        end
    }

    /// Build the reply form of one row of the registry.
    ///
    /// A process of the holder keeps the name of the Controller that the
    /// holder recorded at its start. Its state is `ending` while a stop
    /// ends it, else `running`.
    pub fn row_info(&self, row: &ProcessRow) -> ProcessInfo {
        match row {
            ProcessRow::Holder(entry) => {
                let mut info = entry.to_info();
                if self.processes.is_stopping(&entry.id) {
                    info.state = process::ProcessState::Ending.as_str().to_string();
                }
                info
            }
        }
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

    /// The change hub of the watches.
    pub fn changes(&self) -> &Arc<watch::ChangeHub> {
        &self.changes
    }

    /// The reader of the host interfaces.
    pub fn local_probe(&self) -> network::local_watch::ProbeFn {
        let probe = self
            .local_probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&probe)
    }

    /// Replace the reader of the host interfaces. Test use only.
    ///
    /// A case then sets the interface state that the Service reads, and
    /// it counts the reads. The follower of the interface events then
    /// takes its readings from [`Daemon::nudge_local_interfaces`], not
    /// from the kernel.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_local_probe(&self, probe: network::local_watch::ProbeFn) {
        *self
            .local_probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = probe;
        self.local_injected
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a test replaced the reader of the host interfaces.
    pub(crate) fn local_reader_injected(&self) -> bool {
        self.local_injected
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Count one Session request of a command.
    pub(crate) fn note_dial(&self) {
        self.dial_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Count one latency probe of `ping` or of the path list.
    pub(crate) fn note_probe(&self) {
        self.probe_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The count of the Session requests so far, of the commands and of
    /// the dial for a new offer. Each take or dial of a Session of a Point
    /// counts. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn dial_count(&self) -> u64 {
        self.dial_count.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The count of the latency probes of `ping` and of the path list so
    /// far. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn probe_count(&self) -> u64 {
        self.probe_count.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The source gate of the host interface readings.
    pub(crate) fn local_gate(&self) -> &tokio::sync::Mutex<()> {
        &self.local_gate
    }

    /// Give a one-shot reading of the host to the running follower of the
    /// host interface events.
    ///
    /// The caller holds the source gate. The follower keeps the reading
    /// and publishes it when it changed. The answer is false when no
    /// follower with a source runs. The caller then gives the reading to
    /// the registry itself.
    pub(crate) fn give_local_reading(&self, reading: &network::local_status::LocalProbe) -> bool {
        let running = self
            .local_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        running.is_some_and(|running| running.take_reading(self, reading))
    }

    /// The last reading of the running follower of the host interface
    /// events. `None` means that no follower with a source runs.
    #[cfg(test)]
    pub(crate) fn followed_local_reading(&self) -> Option<network::local_status::LocalProbe> {
        let running = self
            .local_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        running.and_then(|running| running.reading())
    }

    /// Hold the follower of the host interface events.
    ///
    /// The first holder starts the follower and waits for its first
    /// reading. Every later holder shares it. The drop of the last holder
    /// ends it. A follower that ended goes to no new holder: the holder
    /// starts a fresh one. The caller holds the source gate, so two first
    /// holders never start two followers.
    pub(crate) async fn follow_local_interfaces(
        self: &Arc<Self>,
    ) -> Arc<network::local_watch::LocalWatch> {
        let running = self
            .local_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
            .filter(|running| !running.ended());
        if let Some(running) = running {
            return running;
        }
        network::local_watch::LocalWatch::start(self, |started| {
            *self
                .local_watch
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(started);
        })
        .await
    }

    /// Report one host interface event to the running follower. Test use
    /// only.
    ///
    /// The reading stands for the fresh read of the host at one kernel
    /// notice. The answer is whether a follower runs and takes the
    /// reading.
    #[cfg(any(test, feature = "test-util"))]
    pub fn nudge_local_interfaces(&self, reading: network::local_status::LocalProbe) -> bool {
        let running = self
            .local_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        running.is_some_and(|running| running.inject(reading))
    }

    /// Make the next open of the kernel source of the host interface
    /// events fail. Test use only.
    ///
    /// The follower that the open starts then counts as failed. A watch
    /// that gets it ends with the lag end, and the next holder starts a
    /// fresh follower.
    #[cfg(all(target_os = "linux", any(test, feature = "test-util")))]
    pub fn fail_next_local_open(&self) {
        self.local_open_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Take the armed failure of the next open of the kernel source.
    #[cfg(all(target_os = "linux", any(test, feature = "test-util")))]
    pub(crate) fn take_local_open_failure(&self) -> bool {
        self.local_open_fails
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Take the armed failure of the next open of the kernel source. A
    /// build without the test hooks arms none.
    #[cfg(all(target_os = "linux", not(any(test, feature = "test-util"))))]
    pub(crate) fn take_local_open_failure(&self) -> bool {
        false
    }

    /// Make the source of the running follower fail. Test use only.
    ///
    /// The follower acts as at a failed kernel socket or a failed dump.
    /// It ends every open `network local` watch with the lag end and
    /// forgets its reading. The answer is whether a follower runs and
    /// takes the failure.
    #[cfg(any(test, feature = "test-util"))]
    pub fn fail_local_interface_events(&self) -> bool {
        let running = self
            .local_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        running.is_some_and(|running| running.inject_failure())
    }

    /// The peers and the state that each overlay node reported last.
    pub(crate) fn overlay_peers(&self) -> &Arc<Mutex<HashMap<String, watch::PeerSet>>> {
        &self.overlay_peers
    }

    /// Follow the peer changes of one overlay node.
    ///
    /// A node with a peer subscription then fills the entry of its
    /// profile and publishes one change event per report. A node
    /// without a subscription leaves no entry.
    pub(crate) fn follow_peers(
        &self,
        profile_id: &str,
        stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    ) {
        watch::follow_peers(
            &self.changes,
            &self.overlay_peers,
            profile_id,
            stack.as_ref(),
        );
    }

    /// The lock of the route records.
    ///
    /// A record of a route holds it over the load, the change, and the
    /// save of the hint file. A reader that holds it reads no half
    /// written record.
    pub(crate) fn route_write(&self) -> &Arc<tokio::sync::Mutex<()>> {
        &self.route_write
    }

    /// Return the overlay pre-handshake semaphore.
    pub fn overlay_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.overlay_semaphore
    }

    /// Record the working overlay address of a Point.
    ///
    /// The next dial of that Point reads the hint and reaches it
    /// without a peer list. Both ends of a flow write the same record.
    /// A dialer writes the address that answered it. A responder
    /// writes the address of the peer that the ceremony verified.
    ///
    /// The store holds routing data alone, so the write never touches
    /// the trust file. The I/O runs on a blocking thread.
    ///
    /// The call loads the whole file, changes one entry, and saves the
    /// file again. The lock of the Service holds that transaction, so
    /// two records of one Service never drop each other.
    ///
    /// The blocking thread owns the lock guard. The transaction
    /// therefore holds the lock to the end of the save. A caller can
    /// go away in the middle of the write. The lock still stands, so
    /// no second record opens the file under that write. That caller
    /// reads no answer, because its own wait ended.
    ///
    /// The call answers the failure of the save. A ceremony that needs
    /// the route then ends with that failure. It leaves no hint of a
    /// flow that failed.
    pub async fn record_overlay_peer(
        &self,
        profile_id: &str,
        peer: &DeviceId,
        address: &str,
        port: u16,
    ) -> Result<(), std::io::Error> {
        // A Tailcat Path comes from the saved token of the peer. The
        // profile keeps no route.
        if self.is_type(profile_id, &network::NetworkType::Tailcat) {
            return Ok(());
        }
        let Some((data_dir, added)) = self.network_registry().lock().ok().map(|reg| {
            let data_dir = reg.data_dir().to_path_buf();
            let added = reg
                .file_profile(profile_id)
                .map(|fp| fp.added_utc)
                .unwrap_or(0);
            (data_dir, added)
        }) else {
            return Err(std::io::Error::other("lock the network registry"));
        };
        let device = peer.full();
        let profile_id = profile_id.to_string();
        let address = address.to_string();
        // The guard stands over the load, the change, and the save.
        // The wait for the lock runs here, so the records take the
        // lock in the order of the calls.
        let guard = Arc::clone(&self.route_write).lock_owned().await;
        let changes = Arc::clone(&self.changes);
        let written = tokio::task::spawn_blocking(move || {
            // The blocking thread owns the guard. The lock therefore
            // stands until this write ends, even when the caller
            // above went away.
            let _guard = guard;
            let mut hints = network::hints::HintStore::load(&data_dir);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let added = if added == 0 { now } else { added };
            hints.put(&device, &profile_id, &address, port, now, added);
            hints.save()?;
            // The guard still stands, so the event of this record comes
            // before the event of the next record.
            changes.publish(watch::Change::Hints {
                hints: watch::hint_rows(&hints, &device),
                device,
            });
            Ok(())
        })
        .await;
        match written {
            Ok(result) => result,
            Err(error) => Err(std::io::Error::other(format!("the record failed: {error}"))),
        }
    }

    /// Serve one inbound link-only connection to its end.
    ///
    /// Every inbound link dial of the Service reaches this call. The
    /// call owns the stream. It runs the link responder and answers the
    /// waiting command through the decision registry. It closes the
    /// stream when the flow ends. The peer therefore reads the end of
    /// the stream from this call and from nothing else.
    ///
    /// A link-only connection carries the link stream only. The
    /// responder ends the flow on every other purpose, and the close
    /// below ends the connection.
    ///
    /// `route` names the overlay address of the peer. A flow with such
    /// a route records it at the proof of the identity. The record
    /// stands before the answer of this end leaves. The command at the
    /// peer therefore finds the route when it ends. A
    /// denied, an expired, and a failed ceremony record nothing. An
    /// accept of the local network carries no route, because discovery
    /// names that path.
    ///
    /// The flow enters the connection table of its Point first. A grant
    /// revocation of that Point closes the flow. The call then cancels
    /// the request of the flow, closes the stream, and returns
    /// [`LinkOnlyEnd::Closed`].
    pub async fn serve_link_only<S>(
        &self,
        stream: S,
        outcome: lptr_secure::HandshakeOutcome,
        route: Option<OverlayRoute>,
    ) -> LinkOnlyEnd
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let Some(connection) = self.track_connection(outcome.peer_device_id()) else {
            // A revocation could not close an untracked flow. The flow
            // therefore ends here, and the stream closes.
            return LinkOnlyEnd::Failed(lptr_trust::TrustError::Io {
                context: "lock the connection table".to_string(),
                source: std::io::Error::other("poisoned"),
            });
        };
        // The call below owns the stream. The stream therefore drops
        // before this share of the connection.
        let end = self
            .serve_tracked_link(stream, outcome, route, &connection)
            .await;
        drop(connection);
        end
    }

    /// Serve one registered link-only connection to its end.
    ///
    /// The responder runs against the cancel signal of the connection.
    async fn serve_tracked_link<S>(
        &self,
        mut stream: S,
        outcome: lptr_secure::HandshakeOutcome,
        route: Option<OverlayRoute>,
        connection: &session_lifecycle::ConnectionShare,
    ) -> LinkOnlyEnd
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let registry = Arc::clone(self.decision_registry());
        let manager = Arc::clone(self.link_manager());
        let display_name = self.identity.display_name().to_string();
        let peer_id = outcome.peer_device_id().clone();

        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        // One flow sends one view: the cards of a control request, or
        // the symbols of a grant offer.
        let (view_tx, view_rx) = tokio::sync::mpsc::channel::<AllowView>(1);
        let symbols_tx = view_tx.clone();
        let (pick_tx, pick_rx) = tokio::sync::oneshot::channel();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();

        let request_id_holder: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let holder_for_callback = Arc::clone(&request_id_holder);
        let registry_for_callback = Arc::clone(&registry);

        let on_created = move |request_id: &str| {
            if let Ok(mut holder) = holder_for_callback.lock() {
                *holder = Some(request_id.to_string());
            }
            registry_for_callback
                .register(request_id, decision_tx, view_rx, pick_tx, result_rx)
                .map_err(|error| lptr_trust::TrustError::Io {
                    context: "register the decision entry".to_string(),
                    source: std::io::Error::other(error.to_string()),
                })
        };

        let decision_fut = async move {
            decision_rx
                .await
                .unwrap_or(lptr_trust::wire::ResponderDecision::Deny)
        };

        let decide_fn = move |id: String, cards: [[u8; 3]; 3], _true_index: usize| async move {
            let payload = CardsPayload {
                request_id: id,
                cards: cards.iter().map(|card| card.to_vec()).collect(),
                remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
            };
            if view_tx.send(AllowView::Cards(payload)).await.is_err() {
                return None;
            }
            pick_rx.await.ok()
        };

        // The symbols of a grant offer. The person at this end reads
        // them, and the person at the dialer picks the card.
        let on_symbols = move |id: &str, triple: &[u8; 3]| {
            let payload = SymbolsPayload {
                request_id: id.to_string(),
                triple: triple.to_vec(),
                remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
            };
            // The channel holds one value, and the handler waits for
            // it. A closed channel means the command already ended.
            let _ = symbols_tx.try_send(AllowView::Symbols(payload));
        };

        // The safety bound covers the pending window, the verification
        // window, and a margin. The bounds inside the responder are the
        // primary guards.
        let safety_bound = Duration::from_secs(lptr_trust::link::RESPONDER_FLOW_BOUND_SECS);

        // The first hook of the ceremony. A test can stop the flow
        // here, after the right pick and before the write of this end.
        let at_the_pick = move || async move {
            #[cfg(any(test, feature = "test-util"))]
            self.pause_verified_link_for_test();
        };

        // The second hook writes the route of the peer inside the
        // flow. It runs after the marker of the peer exists. In a
        // grant flow the marker of this end stands at that point too.
        // The answer of this end then follows the record. In a control
        // flow the acknowledgement of the peer comes first. The grant
        // of this end then follows the record.
        //
        // A failed record ends the ceremony at this end. No hint of a
        // failed ceremony stays, and no hint stands without the marker
        // of the peer.
        let record_route = move || async move {
            let Some(route) = route else {
                return Ok(());
            };
            self.record_overlay_peer(&route.profile_id, &peer_id, &route.address, route.port)
                .await
                .map_err(|error| lptr_trust::TrustError::Io {
                    context: "record the route of the peer".to_string(),
                    source: error,
                })
        };

        // `None` marks a flow that the cancel signal ended.
        let responded = tokio::select! {
            biased;
            () = connection.cancelled() => None,
            responded = tokio::time::timeout(
                safety_bound,
                lptr_trust::wire::run_responder_with_verify_hook(
                    &mut stream,
                    outcome,
                    &display_name,
                    &manager,
                    decision_fut,
                    decide_fn,
                    on_created,
                    on_symbols,
                    at_the_pick,
                    record_route,
                ),
            ) => Some(responded),
        };

        if let Some(Ok(Err(ref error))) = responded {
            log_link_refusal(error);
        }
        // Only the cancel signal ends a flow with no answer. The owner
        // records that end for the count of a grant revocation.
        if responded.is_none() {
            connection.acknowledge_cancel();
        }

        let registered_id = request_id_holder.lock().ok().and_then(|held| held.clone());
        if let Some(ref id) = registered_id {
            let outcome = match &responded {
                Some(Ok(Ok(result))) => ResponderOutcome {
                    linked: result.linked,
                    end: result.end,
                },
                // The safety bound ended the flow.
                Some(Err(_)) => ResponderOutcome {
                    linked: false,
                    end: lptr_trust::wire::FlowEnd::Expired,
                },
                _ => ResponderOutcome {
                    linked: false,
                    end: lptr_trust::wire::FlowEnd::Failed,
                },
            };
            let _ = result_tx.send(outcome);
            registry.remove(id);
            // A closed flow leaves its request behind. The cancel frees
            // the inbound request of the link manager for the next flow.
            if responded.is_none() {
                cancel_closed_flow_request(&self.link_manager, id);
            }
        }

        // The flow ended. The close of the stream ends the connection,
        // and the peer reads the end of the stream.
        drop(stream);

        match responded {
            Some(Ok(Ok(result))) => LinkOnlyEnd::Done(result),
            Some(Ok(Err(error))) => LinkOnlyEnd::Failed(error),
            Some(Err(_)) => LinkOnlyEnd::TimedOut,
            None => LinkOnlyEnd::Closed,
        }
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
    /// `policy` pins the target key. A linked dial names the Device ID. An
    /// overlay link without an ID learns the key of the listener.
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
    ///
    /// A failed listen of an open stack does not end the task. The task
    /// logs one line, waits, and listens again. The wait starts at
    /// [`OVERLAY_LISTEN_RETRY_FIRST`] and doubles up to
    /// [`OVERLAY_LISTEN_RETRY_MAX`]. Every connection still passes the
    /// TLS handshake, so a new listener admits no peer without a check.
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

        let sem = Arc::clone(&self.overlay_semaphore);
        let overlay_profile_id = profile_id;
        #[cfg(feature = "net-tailcat")]
        let tailcat = stack.as_tailcat().is_some();
        #[cfg(not(feature = "net-tailcat"))]
        let tailcat = false;
        let handle = tokio::spawn(async move {
            let mut retry = OVERLAY_LISTEN_RETRY_FIRST;
            loop {
                let accepted = match stack.listen(port).await {
                    Ok(c) => {
                        retry = OVERLAY_LISTEN_RETRY_FIRST;
                        c
                    }
                    Err(e) => {
                        // The close of the stack takes its listener,
                        // and every later listen of that stack fails.
                        // The loop therefore ends at the close of the
                        // node, and it leaves no listener behind.
                        if stack.is_closed() {
                            tracing::debug!(
                                "overlay accept loop of profile {overlay_profile_id} ended: {e}"
                            );
                            break;
                        }
                        // An open stack can listen again. The overlay
                        // of Tailscale retires a listener at a record
                        // of another shape. The next listen then builds
                        // a new one.
                        lptr_log::emit!(
                            lptr_log::catalog::OVERLAY_ACCEPT_ERROR,
                            profile = overlay_profile_id,
                            error = e,
                            seconds = retry.as_secs()
                        );
                        tokio::time::sleep(retry).await;
                        retry = (retry * 2).min(OVERLAY_LISTEN_RETRY_MAX);
                        continue;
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
                let admission_daemon = Arc::clone(&daemon);
                let inbound_profile = overlay_profile_id.clone();
                let lptr_transport::stack::OverlayAccept { conn, peer_address } = accepted;

                tokio::spawn(async move {
                    // The preamble of the dialer selects the policy.
                    // The log line of a version answer names the
                    // overlay address of the dialer, when the stack
                    // names one.
                    let address = peer_address
                        .as_deref()
                        .and_then(|address| address.parse::<std::net::IpAddr>().ok());
                    let result = match address {
                        Some(address) => {
                            lptr_secure::accept_from_ip(conn, configs.as_ref(), address).await
                        }
                        None => lptr_secure::accept(conn, configs.as_ref()).await,
                    };

                    // Release the pre-handshake permit now that the
                    // handshake resolved. The established session must
                    // not hold it, or 64 long sessions block new
                    // handshakes.
                    drop(permit);

                    let (stream, outcome) = match result {
                        Ok(streams) => streams,
                        Err(e) => {
                            log_handshake_refusal(&e);
                            return;
                        }
                    };
                    let peer_id = outcome.peer_device_id().clone();
                    // A block can start after the node admitted the
                    // tunnel client and before the drop of its entry. The
                    // drop of the stream closes the connection.
                    if !overlay_admits(admission_daemon.tailcat_paths(), tailcat, &peer_id) {
                        tracing::debug!(
                            "the Tailcat connection of {} is refused: its saved offer is blocked",
                            peer_id.short()
                        );
                        return;
                    }

                    match outcome.mode() {
                        lptr_secure::SessionMode::Linked => {
                            let mut session = lptr_secure::session::Session::new(
                                peer_id.clone(),
                                lptr_secure::SessionMode::Linked,
                                false,
                            );
                            // Record the overlay profile and the address
                            // of the peer. `point paths` marks the active
                            // row with the profile. `grant show` names the
                            // address. A stack that cannot name the
                            // address records an empty one.
                            session.set_connected_via(
                                inbound_profile.clone(),
                                peer_address.unwrap_or_default(),
                                port,
                            );
                            if let Err(error) = admission_daemon
                                .admit_session(stream, outcome, session)
                                .await
                            {
                                log_session_admission_failure(&error);
                            }
                        }
                        lptr_secure::SessionMode::LinkOnly => {
                            // The address of the peer is the route
                            // back to it. The call records that route
                            // inside the ceremony, so the command at
                            // the peer finds it when the command ends.
                            let route = peer_address.map(|address| OverlayRoute {
                                profile_id: inbound_profile.clone(),
                                address,
                                port,
                            });
                            // The call owns the stream and closes it at
                            // the end of the flow.
                            let _end = admission_daemon
                                .serve_link_only(stream, outcome, route)
                                .await;
                        }
                    }
                });
            }
        });
        Some(handle)
    }

    /// Rejoin all saved network profiles at startup.
    ///
    /// For each registered profile, loads its config and secret, starts
    /// the embedded stack, and spawns an overlay accept loop. A profile
    /// that fails does not stop the service; its error state is recorded.
    /// No loop retries a failed rejoin: `network reconnect` is the retry.
    /// A Tailcat profile is the one exception. Its start runs in a retry
    /// task ([`Daemon::spawn_tailcat_retry`]). The loop goes on at once.
    ///
    /// A profile with the enabled flag off is stopped. The loop records
    /// the stopped state and one `info` line, and it starts no stack.
    /// That check comes before the type check. A stopped profile of a
    /// type that this build left out therefore reads stopped, not error.
    ///
    /// Each join runs on its own blocking thread under
    /// [`NETWORK_JOIN_DEADLINE`]. A profile that never answers records
    /// the error state, and the next profile starts. A Tailscale rejoin
    /// that runs into the deadline names its cause from the node log,
    /// and the daemon then closes the node of that rejoin.
    ///
    /// A shutdown signal ends the loop before the next profile starts.
    pub async fn rejoin_saved_profiles(self: &Arc<Self>) {
        let (profiles, data_dir) = match self.network_registry().lock() {
            Ok(r) => (
                r.profiles()
                    .into_iter()
                    .filter(|p| p.origin == network::ProfileOrigin::Configured)
                    .collect::<Vec<_>>(),
                r.data_dir().to_path_buf(),
            ),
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
            log_profile_name(&profile.id, &profile.display_name);
            // The lock of the profile stands from the flag read to the
            // insert of the stack. A command on the profile waits for
            // it, so a stop never crosses the join.
            let lock = self.profile_lock(&profile.id);
            let _guard = lock.lock().await;
            // A removal can run before the lock. The loop then reads the
            // profile again, and a profile without its file entry gets
            // no join.
            let profile = match self.configured_profile(&profile.id) {
                Ok(Some(profile)) => profile,
                Ok(None) => continue,
                Err(_) => return,
            };

            // A stopped profile starts no stack. The check comes before
            // the type check.
            let enabled = match self.network_registry().lock() {
                Ok(r) => r.file_profile(&profile.id).is_none_or(|fp| fp.enabled),
                Err(_) => return,
            };
            if !enabled {
                if let Ok(mut reg) = self.network_registry().lock() {
                    reg.set_state(&profile.id, network::NetworkState::Stopped, None);
                }
                lptr_log::emit!(
                    lptr_log::catalog::PROFILE_SKIPPED_STOPPED,
                    profile = profile.id
                );
                continue;
            }

            // When the profile type is not compiled in, record an error
            // state and move on. The profile data stays in the registry
            // so it survives until a build with the feature is used.
            match type_support(&profile.network_type) {
                TypeSupport::Embedded => {}
                // Unknown types get Unsupported from the registry;
                // skip them here without overriding to Error.
                TypeSupport::Unknown => continue,
                TypeSupport::NotCompiled => {
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(&profile.id, network::NetworkState::Error, None);
                    }
                    lptr_log::emit!(
                        lptr_log::catalog::PROFILE_SKIPPED_NOT_COMPILED,
                        profile = profile.id,
                        network_type = profile.network_type
                    );
                    continue;
                }
            }

            // A Tailcat profile starts in its retry task, so the loop
            // does not wait for it. The other profiles start meanwhile.
            #[cfg(feature = "net-tailcat")]
            if profile.network_type == network::NetworkType::Tailcat {
                if let Ok(mut reg) = self.network_registry().lock() {
                    reg.set_state(&profile.id, network::NetworkState::Joining, None);
                }
                self.spawn_tailcat_retry(&profile.id, true);
                continue;
            }

            match self.join_profile(&profile, &data_dir).await {
                Ok(()) => log_rejoin_outcome(&profile.id, &data_dir, Ok(())),
                Err(ProfileStartError::ShuttingDown) => break,
                Err(ProfileStartError::Failed(e)) => {
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(&profile.id, network::NetworkState::Error, None);
                    }
                    log_rejoin_outcome(&profile.id, &data_dir, Err(&e));
                }
            }
        }
    }

    /// Start the stack of one profile from its file entry and its secret.
    ///
    /// The join runs on a blocking thread under [`NETWORK_JOIN_DEADLINE`].
    /// On success the stack is in the overlay state with its accept task
    /// and its peer watch. The profile state then reads joining. A failure
    /// names its cause; the caller records the state. A type that this
    /// build left out fails as `network add` does.
    ///
    /// The rejoin loop and `network up` share this path. A unit test
    /// hands the path the result of a join.
    async fn join_profile(
        self: &Arc<Self>,
        profile: &network::NetworkProfile,
        data_dir: &std::path::Path,
    ) -> Result<(), ProfileStartError> {
        if type_support(&profile.network_type) != TypeSupport::Embedded {
            return Err(ProfileStartError::Failed(
                lptr_transport::TransportError::UnknownNetwork {
                    name: profile.network_type.to_string(),
                }
                .to_string(),
            ));
        }
        // The join attempt only compiles when at least one overlay
        // feature is enabled. The type check above already failed
        // every type in the other build.
        #[cfg(not(any(feature = "net-tailscale", feature = "net-easytier")))]
        {
            let _ = data_dir;
            Err(ProfileStartError::Failed(format!(
                "{} has no embedded stack",
                profile.network_type
            )))
        }
        #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
        {
            // A Tailscale node starts from the state folder of its
            // profile. An old node that still closes keeps that folder,
            // so the new node waits for the end of its close.
            if profile.network_type == network::NetworkType::Tailscale {
                let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
                self.wait_for_pending_closes(&profile.id, deadline)
                    .await
                    .map_err(ProfileStartError::Failed)?;
            }
            // A unit test hands the path the result of a join. It can
            // also park the join at a hold.
            #[cfg(test)]
            let injected = self.take_rejoin_result(&profile.id);
            #[cfg(not(test))]
            let injected: Option<RejoinResult> = None;
            let result: RejoinResult = match injected {
                Some(result) => {
                    #[cfg(test)]
                    self.wait_at_join_hold(&profile.id).await;
                    result
                }
                None => self.join_from_file(profile, data_dir).await?,
            };
            match result {
                Ok(stack) => {
                    if !self.install_stack(&profile.id, &stack) {
                        return Err(ProfileStartError::ShuttingDown);
                    }
                    // A Tailscale node starts without the tailnet wait.
                    // Its settled state, such as `needs-auth`, goes to
                    // the registry.
                    let state = if profile.network_type == network::NetworkType::Tailscale {
                        let reader = Arc::clone(&stack);
                        tokio::task::spawn_blocking(move || network_state_of(&reader.state_sync()))
                            .await
                            .unwrap_or(network::NetworkState::Joining)
                    } else {
                        network::NetworkState::Joining
                    };
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(&profile.id, state, None);
                    }
                    Ok(())
                }
                Err(e) => Err(ProfileStartError::Failed(e)),
            }
        }
    }

    /// Put the stack of one profile in the overlay state, with its
    /// accept task and its peer watch.
    ///
    /// The flag check, the spawn, the insert, and the push of the task
    /// run under one guard. The spawned task body never locks the
    /// overlay state, so no deadlock follows. The answer is false when
    /// the Service shuts down. The stack then stays out, and the caller
    /// closes it.
    ///
    /// The node of a Tailcat profile takes its slot in the path exchange
    /// under the same guard. The close of the stack removes the stack
    /// first and then ends the slot. So no later step brings the slot
    /// back after the close.
    pub(crate) fn install_stack(
        self: &Arc<Self>,
        profile_id: &str,
        stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    ) -> bool {
        #[cfg(feature = "net-tailcat")]
        let tailcat_dir = match stack.as_tailcat() {
            Some(_) => self
                .network_registry()
                .lock()
                .ok()
                .map(|registry| registry.data_dir().join("net").join(profile_id)),
            None => None,
        };
        let inserted = if let Ok(mut os) = self.overlay_state.lock() {
            if os.shutting_down {
                false
            } else {
                let handle = self.spawn_overlay_accept(Arc::clone(stack), profile_id.to_string());
                os.stacks.insert(profile_id.to_string(), Arc::clone(stack));
                if let Some(h) = handle {
                    os.tasks.push(h);
                }
                #[cfg(feature = "net-tailcat")]
                if let Some(dir) = &tailcat_dir {
                    // The watch of the trust store starts before the node
                    // takes its first list. So no trust change falls
                    // between the two.
                    let events = self.changes.subscribe(&[watch::Source::Trust]);
                    // The node takes the slot before its follow task
                    // starts. A follow task ends at a plan of another
                    // node. So it must not read the slot of an old node.
                    self.tailcat_paths.set_node(profile_id, dir, stack);
                    os.tasks
                        .push(tokio::spawn(Arc::clone(&self.tailcat_paths).follow_trust(
                            Arc::clone(&self.changes),
                            events,
                            Arc::downgrade(stack),
                            Arc::clone(&self.connections),
                        )));
                }
                true
            }
        } else {
            false
        };
        if inserted {
            self.follow_peers(profile_id, stack);
            #[cfg(feature = "net-tailcat")]
            if tailcat_dir.is_some() {
                self.take_tailcat_node();
            }
        }
        inserted
    }

    /// Give the saved peer entries to the node of the path exchange.
    ///
    /// The install of the stack set the slot of the node. The node takes
    /// the saved peer entries first, through the follow task of the trust
    /// store. The own offer is new then, so each
    /// linked Point with an open Session gets an exchange. Each other
    /// linked Point with no mark of the offer gets one dial. A profile
    /// that ended before the task runs gives no entry to its node.
    #[cfg(feature = "net-tailcat")]
    fn take_tailcat_node(self: &Arc<Self>) {
        let paths = Arc::clone(&self.tailcat_paths);
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            #[cfg(any(test, feature = "test-util"))]
            {
                let paths = Arc::clone(&paths);
                let _ = tokio::task::spawn_blocking(move || {
                    paths.offers().wait_at(network::tailcat::PathStop::Install);
                })
                .await;
            }
            // The follow task of the trust store gives the list. A new
            // node has no last list, so the step waits for no Session.
            paths.submit_peers().await;
            daemon.offer_path_to_open_sessions();
        });
    }

    /// Run the blocking join of one profile from its file entry.
    ///
    /// The answer is the join result: a stack, or the cause of the
    /// failure. A missing entry or an unreadable secret is a failure.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn join_from_file(
        self: &Arc<Self>,
        profile: &network::NetworkProfile,
        data_dir: &std::path::Path,
    ) -> Result<RejoinResult, ProfileStartError> {
        let state_dir = data_dir.join("net").join(&profile.id);
        let fp = match self.network_registry().lock() {
            Ok(r) => r.file_profile(&profile.id).cloned(),
            Err(_) => return Err(ProfileStartError::Failed("lock poisoned".to_string())),
        };
        let Some(fp) = fp else {
            return Err(ProfileStartError::Failed(
                "the profile has no file entry".to_string(),
            ));
        };
        let params = fp.params.clone().unwrap_or_default();
        // Read the EasyTier secret before the blocking task
        // starts. A read failure ends this profile.
        #[cfg(feature = "net-easytier")]
        let secret = if profile.network_type == network::NetworkType::Easytier {
            let secret_path = state_dir.join("secret");
            match std::fs::read_to_string(&secret_path) {
                Ok(s) => s,
                Err(e) => {
                    lptr_log::emit!(
                        lptr_log::catalog::PROFILE_SECRET_READ_FAILED,
                        profile = profile.id,
                        error = e
                    );
                    return Err(ProfileStartError::Failed(format!(
                        "secret read failed: {e}"
                    )));
                }
            }
        } else {
            String::new()
        };
        let network_type = profile.network_type.clone();
        let profile_id = profile.id.clone();
        // Give the Tailscale rejoin its own node log record.
        // The blocking rejoin thread offers no cancel point of
        // its own. This handle, not the thread result, therefore
        // carries the cause after the deadline. The deadline
        // arm also closes the node through this handle. The
        // rejoin needs no secret, so the record holds the
        // control URL only.
        #[cfg(feature = "net-tailscale")]
        let node_log = (profile.network_type == network::NetworkType::Tailscale).then(|| {
            Arc::new(lptr_transport::tailscale::NodeLog::new(
                &tailscale_target(&params).0,
            ))
        });
        #[cfg(feature = "net-tailscale")]
        let join_log = node_log.clone();
        // Both join calls block the calling thread. Give each
        // profile its own blocking thread and its own deadline.
        // One dead profile then cannot hold back the next one.
        let handle = tokio::task::spawn_blocking(
            move || -> Result<Arc<dyn lptr_transport::stack::NetworkStack>, String> {
                match network_type {
                    #[cfg(feature = "net-tailscale")]
                    network::NetworkType::Tailscale => {
                        let (url, host) = tailscale_target(&params);
                        let log = join_log.unwrap_or_else(|| {
                            Arc::new(lptr_transport::tailscale::NodeLog::new(&url))
                        });
                        // The node starts without the tailnet wait. The
                        // caller waits for a settled state: a node that
                        // needs a login then stays.
                        lptr_transport::tailscale::TailscaleNode::start_with_log(
                            state_dir, &url, &host, log,
                        )
                        .map(|n| Arc::new(n) as Arc<dyn lptr_transport::stack::NetworkStack>)
                        .map_err(|e| e.to_string())
                    }
                    #[cfg(feature = "net-easytier")]
                    network::NetworkType::Easytier => {
                        let net_id = params
                            .get("network_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let peers = network::registry::peer_urls(&params);
                        let addr = params.get("address").and_then(|v| v.as_str());
                        lptr_transport::easytier::EasytierNode::join(
                            &profile_id,
                            net_id,
                            &secret,
                            &peers,
                            addr,
                        )
                        .map(|n| Arc::new(n) as Arc<dyn lptr_transport::stack::NetworkStack>)
                        .map_err(|e| e.to_string())
                    }
                    #[cfg(feature = "net-tailcat")]
                    network::NetworkType::Tailcat => network::tailcat::start_saved(
                        &state_dir,
                        &network::tailcat::relay_of(Some(&params)),
                    )
                    .map(|n| Arc::new(n) as Arc<dyn lptr_transport::stack::NetworkStack>),
                    // The type check of the caller already rejected
                    // these. The discard keeps the captures live in a
                    // build that enables one overlay feature only.
                    other => {
                        let _ = (&state_dir, &profile_id);
                        Err(format!("{other} has no embedded stack"))
                    }
                }
            },
        );
        // The vendored Tailscale up call offers no cancel
        // point of its own. The deadline arm therefore closes
        // the node of the abandoned rejoin.
        let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
        Ok(match tokio::time::timeout_at(deadline, handle).await {
            #[cfg(feature = "net-tailscale")]
            Ok(Ok(Ok(stack))) if profile.network_type == network::NetworkType::Tailscale => {
                settle_tailscale_node(stack, deadline, node_log.as_deref(), &profile.id).await
            }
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
        })
    }

    /// Close the stack of one profile and drop its peer rows.
    ///
    /// The close runs under [`NETWORK_CLOSE_DEADLINE`], as the shutdown
    /// does. A stack that runs past the bound gets a warning, and its
    /// close runs on by itself ([`Daemon::close_stack_bounded`]). The
    /// accept task of the stack ends on its own: the closed stack
    /// refuses every later listen.
    ///
    /// The peer set of the profile goes with the stack. A watch of the
    /// profile then sees one removed row per peer and the state line
    /// `state`. The answer is whether a stack existed.
    async fn close_profile_stack(&self, profile_id: &str, state: &str) -> bool {
        let stack = self
            .overlay_state
            .lock()
            .ok()
            .and_then(|mut os| os.stacks.remove(profile_id));
        let Some(stack) = stack else {
            return false;
        };
        self.tailcat_paths.clear_node(profile_id);
        self.close_stack_bounded(profile_id, stack).await;
        let had_peers = self
            .overlay_peers
            .lock()
            .map(|mut sets| sets.remove(profile_id).is_some())
            .unwrap_or(false);
        if had_peers {
            self.changes.publish(watch::Change::OverlayPeers {
                profile: profile_id.to_string(),
                state: state.to_string(),
                peers: Vec::new(),
            });
        }
        true
    }

    /// Close one stack of a profile under [`NETWORK_CLOSE_DEADLINE`].
    ///
    /// The close runs as a task. A close past the bound gets a warning,
    /// and its task stays in the pending closes of the profile. The next
    /// node start of the profile waits for that task
    /// (`Daemon::wait_for_pending_closes`). The answer is whether the
    /// close ended inside the bound.
    pub(crate) async fn close_stack_bounded(
        &self,
        profile_id: &str,
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
    ) -> bool {
        let mut close = tokio::spawn(async move { stack.close().await });
        if tokio::time::timeout(NETWORK_CLOSE_DEADLINE, &mut close)
            .await
            .is_ok()
        {
            return true;
        }
        lptr_log::emit!(
            lptr_log::catalog::OVERLAY_STACK_PAST_DEADLINE,
            profile = profile_id
        );
        if let Ok(mut pending) = self.pending_closes.lock() {
            pending
                .entry(profile_id.to_string())
                .or_default()
                .push(close);
        }
        false
    }

    /// Wait until every close of a profile that ran past its deadline
    /// ended, until `deadline`.
    ///
    /// A node start of the profile calls this first. The old node and
    /// the new one would else use one state folder at the same time. A
    /// close that is still running at `deadline` stays pending, and the
    /// answer names the cause.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    pub(crate) async fn wait_for_pending_closes(
        &self,
        profile_id: &str,
        deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        let closes = self
            .pending_closes
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(profile_id))
            .unwrap_or_default();
        let mut running = Vec::new();
        for mut close in closes {
            if running.is_empty() && tokio::time::timeout_at(deadline, &mut close).await.is_ok() {
                continue;
            }
            running.push(close);
        }
        if running.is_empty() {
            return Ok(());
        }
        if let Ok(mut pending) = self.pending_closes.lock() {
            pending
                .entry(profile_id.to_string())
                .or_default()
                .extend(running);
        }
        Err(format!(
            "the earlier node of the profile did not close within {} seconds",
            NETWORK_JOIN_DEADLINE.as_secs()
        ))
    }

    /// The lifecycle lock of one profile.
    ///
    /// The first call of a profile ID makes its lock. The lock stays
    /// until the removal of the profile. An add that leaves no profile
    /// drops the lock of its ID at its end.
    fn profile_lock(&self, profile_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .profile_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(locks.entry(profile_id.to_string()).or_default())
    }

    /// Read one configured profile again by its ID.
    ///
    /// A command resolves its profile before it takes the lifecycle
    /// lock, and a removal can run between the two steps. The command
    /// therefore reads the profile again under the lock. The answer is
    /// `None` when the file entry is gone.
    pub(crate) fn configured_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<network::NetworkProfile>, String> {
        let reg = self
            .network_registry()
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        if reg.file_profile(profile_id).is_none() {
            return Ok(None);
        }
        Ok(reg.profiles().into_iter().find(|p| p.id == profile_id))
    }

    /// Read the enabled flag of one profile from its file entry.
    ///
    /// A profile without a file entry reads as enabled.
    fn profile_enabled(&self, profile_id: &str) -> Result<bool, String> {
        let reg = self
            .network_registry()
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        Ok(reg.file_profile(profile_id).is_none_or(|fp| fp.enabled))
    }

    /// Report whether the overlay state holds a stack of one profile.
    fn has_stack(&self, profile_id: &str) -> bool {
        self.overlay_state
            .lock()
            .is_ok_and(|os| os.stacks.contains_key(profile_id))
    }

    /// Report whether one profile is a Tailscale profile.
    fn is_tailscale(&self, profile_id: &str) -> bool {
        self.is_type(profile_id, &network::NetworkType::Tailscale)
    }

    /// Report whether one profile has the type `network_type`.
    fn is_type(&self, profile_id: &str, network_type: &network::NetworkType) -> bool {
        self.network_registry()
            .lock()
            .ok()
            .and_then(|reg| {
                reg.file_profile(profile_id)
                    .map(|fp| fp.profile_type == *network_type)
            })
            .unwrap_or(false)
    }

    /// The stack of one profile, if the overlay state holds one.
    fn stack_of(&self, profile_id: &str) -> Option<Arc<dyn lptr_transport::stack::NetworkStack>> {
        self.overlay_state
            .lock()
            .ok()
            .and_then(|os| os.stacks.get(profile_id).cloned())
    }

    /// Stop one profile: close its Sessions, stop its node, record the
    /// stopped state, and clear the enabled flag.
    ///
    /// The call holds the lifecycle lock of the profile. A stopped
    /// profile changes nothing. The Session close waits for the end of
    /// the connections under [`SESSION_STOP_WAIT`]. The peer then reads
    /// the end before the node stops. The answer is the number of
    /// Sessions that the stop closed. A profile without a stack keeps
    /// the same path, so a profile in the error state stops too.
    ///
    /// A Tailscale node stays: its prefs turn it off, and it keeps its
    /// keys (`tailscale down`). Its next report carries no peer. Every
    /// other stack closes. A Tailscale node that refuses the prefs edit
    /// closes as well, so the stop always holds.
    pub async fn stop_profile(self: &Arc<Self>, profile_id: &str) -> Result<u32, String> {
        let lock = self.profile_lock(profile_id);
        let _guard = lock.lock().await;
        self.end_tailcat_retry(profile_id);
        let kept = if self.is_tailscale(profile_id) {
            self.stack_of(profile_id)
        } else {
            None
        };
        if !self.profile_enabled(profile_id)? && (kept.is_some() || !self.has_stack(profile_id)) {
            return Ok(0);
        }
        let closed = self
            .close_sessions_of_profile(profile_id, SESSION_STOP_WAIT)
            .await
            .map_err(|e| e.to_string())?;
        match kept {
            Some(stack) => {
                if let Err(e) = set_want_running(&stack, false).await {
                    lptr_log::emit!(
                        lptr_log::catalog::PROFILE_PREFS_EDIT_FAILED,
                        profile = profile_id,
                        error = e
                    );
                    self.close_profile_stack(profile_id, "stopped").await;
                }
            }
            None => {
                self.close_profile_stack(profile_id, "stopped").await;
            }
        }
        let mut reg = self
            .network_registry()
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        // The state is the truth of the memory: no node runs. The flag
        // write can fail, and the state still reads stopped.
        reg.set_state(profile_id, network::NetworkState::Stopped, None);
        reg.set_enabled(profile_id, false)
            .map_err(|e| format!("registry write: {e}"))?;
        lptr_log::emit!(
            lptr_log::catalog::PROFILE_STOPPED,
            profile = profile_id,
            sessions = closed
        );
        Ok(closed)
    }

    /// Start one profile: set the enabled flag and start its stack.
    ///
    /// The call holds the lifecycle lock of the profile. A profile with
    /// a running stack and the flag changes nothing and answers
    /// [`StartOutcome::Running`]. A profile with the flag but no stack,
    /// after a failed start, starts again. On success the state reads
    /// joining. On failure the flag stays set, the state reads error,
    /// and the answer names the cause.
    ///
    /// A Tailscale profile waits for the joined state under
    /// [`NETWORK_JOIN_DEADLINE`]. The node starts fresh from its state
    /// folder. A node that `down` kept closes first. A node that needs a
    /// login answers [`StartOutcome::NeedsAuth`].
    pub async fn start_profile(self: &Arc<Self>, profile_id: &str) -> Result<StartOutcome, String> {
        let lock = self.profile_lock(profile_id);
        let _guard = lock.lock().await;
        let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
        if self.is_tailscale(profile_id) {
            return self.start_tailscale_locked(profile_id).await;
        }
        if self.has_stack(profile_id) {
            return Ok(StartOutcome::Running);
        }
        self.start_stack_locked(profile_id).await?;
        self.check_after_start(profile_id, deadline).await
    }

    /// The outcome of a started stack.
    ///
    /// A Tailcat node waits for its first relay check until `deadline`,
    /// as the add does. A passed check gives [`StartOutcome::Joined`]. A
    /// failed check gives its cause, and the node stays: its own check
    /// runs again. No result at the deadline gives
    /// [`StartOutcome::Started`]. Every other stack gives
    /// [`StartOutcome::Started`] at once.
    ///
    /// Each state read runs under `deadline` too. A read that holds past
    /// it gives [`StartOutcome::Started`], and its late result stays
    /// unused.
    async fn check_after_start(
        &self,
        profile_id: &str,
        deadline: tokio::time::Instant,
    ) -> Result<StartOutcome, String> {
        #[cfg(feature = "net-tailcat")]
        if self.is_type(profile_id, &network::NetworkType::Tailcat) {
            use lptr_transport::stack::StackState;
            let stack = self
                .stack_of(profile_id)
                .ok_or_else(|| "the node left the Service".to_string())?;
            loop {
                let reader = Arc::clone(&stack);
                let read = tokio::task::spawn_blocking(move || reader.state_sync());
                let Ok(state) = tokio::time::timeout_at(deadline, read).await else {
                    break;
                };
                let state = state.unwrap_or(StackState::Joining);
                match state {
                    StackState::Joined => return Ok(StartOutcome::Joined),
                    StackState::Error(cause) => return Err(cause),
                    _ if tokio::time::Instant::now() >= deadline => break,
                    _ => tokio::time::sleep(LIFECYCLE_POLL_STEP).await,
                }
            }
        }
        #[cfg(not(feature = "net-tailcat"))]
        let _ = (profile_id, deadline);
        Ok(StartOutcome::Started)
    }

    /// Start one Tailscale profile and wait for its join.
    ///
    /// The caller holds the lifecycle lock of the profile. A profile
    /// with the flag and a node changes nothing. A node that `down` kept
    /// closes, and a fresh node starts from the state folder. The fresh
    /// node registers with its control server again. The server then
    /// reports a key that expired while the node was stopped. A kept
    /// node that only turns on again runs on its old map, and the
    /// server can keep serving it.
    async fn start_tailscale_locked(
        self: &Arc<Self>,
        profile_id: &str,
    ) -> Result<StartOutcome, String> {
        let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
        if self.has_stack(profile_id) {
            if self.profile_enabled(profile_id)? {
                return Ok(StartOutcome::Running);
            }
            // `down` closed the Sessions already, so the close ends no
            // Session.
            self.close_profile_stack(profile_id, "stopped").await;
        }
        self.start_stack_locked(profile_id).await?;
        let stack = self
            .stack_of(profile_id)
            .ok_or_else(|| "the node left the Service".to_string())?;
        self.wait_for_tailscale_join(profile_id, &stack, deadline)
            .await
    }

    /// Wait until a Tailscale node joins, or until `deadline`.
    ///
    /// The node counts as joined when it runs and its control server
    /// answers its map poll (`Self.Online`). A node that resumes from a
    /// stop runs on its old map at once. Only the control server knows
    /// that its key expired meanwhile. A node that needs a login or the
    /// approval of an admin ends the
    /// wait with [`StartOutcome::NeedsAuth`]. The registry records that
    /// state. A node that fails stays in the wait: its control server
    /// can come back. At the deadline the answer is the cause. The cause
    /// is the error text of the node, its health texts, or its control
    /// line.
    async fn wait_for_tailscale_join(
        &self,
        profile_id: &str,
        stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
        deadline: tokio::time::Instant,
    ) -> Result<StartOutcome, String> {
        use lptr_transport::stack::StackState;
        loop {
            let reader = Arc::clone(stack);
            let (state, online) = tokio::task::spawn_blocking(move || {
                let online = reader.status_detail().is_some_and(|status| {
                    status
                        .get("Self")
                        .and_then(|own| own.get("Online"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });
                (reader.state_sync(), online)
            })
            .await
            .unwrap_or_else(|e| {
                (
                    StackState::Error(format!("the status read stopped: {e}")),
                    false,
                )
            });
            match &state {
                StackState::Joined if online => return Ok(StartOutcome::Joined),
                StackState::NeedsAuth | StackState::WaitingForApproval => {
                    if let Ok(mut reg) = self.network_registry().lock() {
                        reg.set_state(profile_id, network_state_of(&state), None);
                    }
                    return Ok(StartOutcome::NeedsAuth {
                        state: state.to_string(),
                    });
                }
                _ if tokio::time::Instant::now() >= deadline => {
                    return Err(join_cause(stack, &state).await);
                }
                _ => {}
            }
            tokio::time::sleep(LIFECYCLE_POLL_STEP).await;
        }
    }

    /// Set the enabled flag and start the stack of one profile.
    ///
    /// The caller holds the lifecycle lock of the profile. A flag that
    /// is set gets no write.
    async fn start_stack_locked(self: &Arc<Self>, profile_id: &str) -> Result<(), String> {
        // A start by a command replaces the retry. A failed start of a
        // Tailcat profile hands the profile to a new retry.
        self.end_tailcat_retry(profile_id);
        let (profile, data_dir) = {
            let mut reg = self
                .network_registry()
                .lock()
                .map_err(|_| "lock poisoned".to_string())?;
            if reg.file_profile(profile_id).is_some_and(|fp| !fp.enabled) {
                reg.set_enabled(profile_id, true)
                    .map_err(|e| format!("registry write: {e}"))?;
            }
            let profile = reg
                .profiles()
                .into_iter()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| "unknown profile".to_string())?;
            (profile, reg.data_dir().to_path_buf())
        };
        match self.join_profile(&profile, &data_dir).await {
            Ok(()) => {
                lptr_log::emit!(lptr_log::catalog::PROFILE_STARTED, profile = profile_id);
                Ok(())
            }
            Err(ProfileStartError::ShuttingDown) => Err("the service is shutting down".to_string()),
            Err(ProfileStartError::Failed(e)) => {
                #[cfg(feature = "net-tailcat")]
                if profile.network_type == network::NetworkType::Tailcat {
                    self.record_tailcat_failure(profile_id, &e);
                    self.spawn_tailcat_retry(profile_id, false);
                    return Err(e);
                }
                // A type that this build does not know keeps the state
                // `unsupported` of the registry, as in the rejoin.
                if type_support(&profile.network_type) != TypeSupport::Unknown
                    && let Ok(mut reg) = self.network_registry().lock()
                {
                    reg.set_state(profile_id, network::NetworkState::Error, None);
                }
                lptr_log::emit!(
                    lptr_log::catalog::PROFILE_START_FAILED,
                    profile = profile_id,
                    error = e
                );
                Err(e)
            }
        }
    }

    /// Restart one profile in three steps. One: close its Sessions.
    /// Two: close its stack. Three: start a new stack with a fresh
    /// instance.
    ///
    /// The call holds the lifecycle lock of the profile. A stopped
    /// profile changes nothing and answers `None`. The answer is else
    /// the number of Sessions that the restart closed, with the outcome
    /// of the start. A failed start leaves the flag set, records the
    /// error state, and names the cause. The peers see a leave and a
    /// join.
    ///
    /// A Tailscale node stays. Its prefs turn it off and on again, and
    /// the node logs in to its control server again. A profile without
    /// a node starts it, as `up` does. The call then waits for the
    /// joined state, as `up` does.
    pub async fn restart_profile(
        self: &Arc<Self>,
        profile_id: &str,
    ) -> Result<Option<Restarted>, String> {
        let lock = self.profile_lock(profile_id);
        let _guard = lock.lock().await;
        if !self.profile_enabled(profile_id)? {
            return Ok(None);
        }
        if !self.is_tailscale(profile_id) {
            let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
            let closed = self.restart_locked(profile_id).await?;
            let outcome = self.check_after_start(profile_id, deadline).await?;
            return Ok(Some(Restarted {
                sessions_closed: closed,
                outcome,
            }));
        }
        let deadline = tokio::time::Instant::now() + NETWORK_JOIN_DEADLINE;
        let closed = self
            .close_sessions_of_profile(profile_id, SESSION_STOP_WAIT)
            .await
            .map_err(|e| e.to_string())?;
        let stack = match self.stack_of(profile_id) {
            Some(stack) => {
                set_want_running(&stack, false).await?;
                set_want_running(&stack, true).await?;
                stack
            }
            None => {
                self.start_stack_locked(profile_id).await?;
                self.stack_of(profile_id)
                    .ok_or_else(|| "the node left the Service".to_string())?
            }
        };
        let outcome = self
            .wait_for_tailscale_join(profile_id, &stack, deadline)
            .await?;
        Ok(Some(Restarted {
            sessions_closed: closed,
            outcome,
        }))
    }

    /// Run the three steps of a restart.
    ///
    /// The caller holds the lifecycle lock of the profile.
    async fn restart_locked(self: &Arc<Self>, profile_id: &str) -> Result<u32, String> {
        let closed = self
            .close_sessions_of_profile(profile_id, SESSION_STOP_WAIT)
            .await
            .map_err(|e| e.to_string())?;
        self.close_profile_stack(profile_id, "joining").await;
        self.start_stack_locked(profile_id).await?;
        Ok(closed)
    }

    /// Change the fields of one profile, and restart its instance when
    /// one runs.
    ///
    /// The call holds the lifecycle lock of the profile. The name goes
    /// to the registry. The peer list, the address, and the relay source
    /// go to the params of the entry. A new relay source drops the saved
    /// relay region of the key file. The secret goes to the secret file of the profile
    /// through a temporary file with mode 0600 and a rename. A change
    /// of a profile with a running stack ends in a restart, so the
    /// instance reads the new values. A profile without a stack keeps
    /// its state: the file changed, and no instance starts.
    ///
    /// The answer names the changed fields and the Session count of the
    /// restart. A restart that failed to start leaves the file changed,
    /// records the error state, and names the cause.
    pub async fn set_profile(
        self: &Arc<Self>,
        profile_id: &str,
        changes: ProfileChanges,
    ) -> Result<SetOutcome, SetError> {
        if changes.is_empty() {
            return Err(SetError::NoField);
        }
        if let Some(url) = changes.peers.as_deref().and_then(duplicate_url) {
            return Err(SetError::DuplicatePeer(url.to_string()));
        }
        changes.check_values()?;
        let lock = self.profile_lock(profile_id);
        let _guard = lock.lock().await;
        let mut changed = Vec::new();
        let mut token_changed = false;
        let data_dir = {
            let mut reg = self
                .network_registry()
                .lock()
                .map_err(|_| SetError::Failed("lock poisoned".to_string()))?;
            if let Some(name) = changes.name {
                reg.rename(profile_id, name).map_err(|e| match e {
                    network::registry::RegistryError::DuplicateName(name) => {
                        SetError::DuplicateName(name)
                    }
                    other => SetError::Failed(other.to_string()),
                })?;
                changed.push("name".to_string());
            }
            if changes.peers.is_some()
                || changes.address.is_some()
                || changes.hostname.is_some()
                || changes.relay.is_some()
            {
                // A file entry can hold params of another shape. An
                // object takes their place, so the field writes below
                // cannot panic.
                let mut params = reg
                    .file_profile(profile_id)
                    .and_then(|fp| fp.params.clone())
                    .filter(serde_json::Value::is_object)
                    .unwrap_or_else(|| serde_json::json!({}));
                if let Some(peers) = changes.peers {
                    params["peers"] = serde_json::Value::from(peers);
                    if let Some(map) = params.as_object_mut() {
                        map.remove("peer");
                    }
                    changed.push("peers".to_string());
                }
                if let Some(address) = changes.address {
                    params["address"] = serde_json::Value::String(address);
                    changed.push("address".to_string());
                }
                if let Some(hostname) = &changes.hostname {
                    params["hostname"] = serde_json::Value::String(hostname.clone());
                    changed.push("hostname".to_string());
                }
                if let Some(relay) = &changes.relay {
                    // A new relay source drops the saved region of the
                    // old source. The next start picks or names its own.
                    if network::tailcat::relay_of(Some(&params)) != *relay {
                        let dir = reg.data_dir().join("net").join(profile_id);
                        network::tailcat::clear_region(&dir).map_err(|e| {
                            SetError::Failed(format!("the key file write failed: {e}"))
                        })?;
                        token_changed = true;
                    }
                    params["relay"] = serde_json::Value::String(relay.clone());
                    changed.push("relay".to_string());
                }
                reg.update_params(profile_id, Some(params))
                    .map_err(|e| SetError::Failed(format!("registry write: {e}")))?;
            }
            reg.data_dir().to_path_buf()
        };
        if let Some(secret) = changes.secret {
            let path = data_dir.join("net").join(profile_id).join("secret");
            network::hints::replace_file(&path, secret.as_bytes())
                .map_err(|e| SetError::Failed(format!("the secret write failed: {e}")))?;
            changed.push("secret".to_string());
        }
        lptr_log::emit!(
            lptr_log::catalog::PROFILE_CHANGED,
            profile = profile_id,
            fields = changed.join(", ")
        );
        // A Tailscale node takes its new hostname live through its
        // prefs: it sends new host info to its control server. Its
        // Sessions stay, and no restart runs. Every other stack restarts,
        // so the instance reads the new values.
        if self.is_tailscale(profile_id) {
            if let (Some(hostname), Some(stack)) = (changes.hostname, self.stack_of(profile_id)) {
                let prefs = lptr_transport::stack::NodePrefs {
                    hostname: Some(hostname),
                    ..Default::default()
                };
                edit_node_prefs(&stack, prefs)
                    .await
                    .map_err(|e| SetError::Failed(format!("the hostname edit failed: {e}")))?;
            }
            return Ok(SetOutcome {
                changed,
                restarted: None,
                token_changed,
            });
        }
        let restarted =
            if self.has_stack(profile_id) {
                Some(self.restart_locked(profile_id).await.map_err(|detail| {
                    SetError::JoinFailed {
                        detail,
                        relay_saved: token_changed,
                    }
                })?)
            } else {
                None
            };
        Ok(SetOutcome {
            changed,
            restarted,
            token_changed,
        })
    }

    /// Remove one profile: close its Sessions and its stack, drop its
    /// entry, delete its folder, and delete its hints.
    ///
    /// The call holds the lifecycle lock of the profile. The registry
    /// publishes the removal, so a watch of the profile ends. The hint
    /// removal runs under the lock of the route records. It publishes
    /// the hint change of each Device that lost a hint. The answer is
    /// the number of Sessions that the removal closed.
    pub async fn remove_profile(self: &Arc<Self>, profile_id: &str) -> Result<Removed, String> {
        let lock = self.profile_lock(profile_id);
        let (closed, machine_kept) = {
            let _guard = lock.lock().await;
            self.end_tailcat_retry(profile_id);
            let closed = self
                .close_sessions_of_profile(profile_id, SESSION_STOP_WAIT)
                .await
                .map_err(|e| e.to_string())?;
            let machine_kept = if self.is_tailscale(profile_id) {
                self.logout_before_removal(profile_id).await
            } else {
                None
            };
            self.close_profile_stack(profile_id, "stopped").await;
            let data_dir = {
                let mut reg = self
                    .network_registry()
                    .lock()
                    .map_err(|_| "lock poisoned".to_string())?;
                reg.remove_by_id(profile_id)
                    .map_err(|e| format!("registry write: {e}"))?;
                reg.data_dir().to_path_buf()
            };
            let folder = data_dir.join("net").join(profile_id);
            if folder.exists()
                && let Err(e) = std::fs::remove_dir_all(&folder)
            {
                lptr_log::emit!(
                    lptr_log::catalog::PROFILE_FOLDER_REMOVE_FAILED,
                    folder = lptr_log::RelPath::new(&data_dir, &folder),
                    profile = profile_id,
                    error = lptr_log::RelText::new(&data_dir, &e)
                );
            }
            self.remove_profile_hints(profile_id).await;
            (closed, machine_kept)
        };
        self.drop_profile_lock(profile_id);
        lptr_log::emit!(
            lptr_log::catalog::PROFILE_REMOVED,
            profile = profile_id,
            sessions = closed
        );
        Ok(Removed {
            sessions_closed: closed,
            machine_kept,
        })
    }

    /// Log the node of a Tailscale profile out before its removal.
    ///
    /// The logout is best effort and runs under
    /// [`NETWORK_CLOSE_DEADLINE`]. The answer is the hostname of a
    /// machine that stays on the control server with a valid key. That
    /// is the case when the logout fails. A profile without a node can
    /// hold a node state in its state folder. It then gets a temporary
    /// node for the logout, as `network logout` does. The temporary
    /// node closes after the logout. A profile without a node state has no machine
    /// to log out. A build without the Tailscale stack runs no logout
    /// and names no machine.
    async fn logout_before_removal(&self, profile_id: &str) -> Option<String> {
        if !cfg!(feature = "net-tailscale") {
            return None;
        }
        let (params, data_dir) = {
            let reg = self.network_registry().lock().ok()?;
            (
                reg.file_profile(profile_id)
                    .and_then(|fp| fp.params.clone())
                    .unwrap_or_default(),
                reg.data_dir().to_path_buf(),
            )
        };
        let target = tailscale_target(&params);
        let hostname = target.1.clone();
        let deadline = tokio::time::Instant::now() + NETWORK_CLOSE_DEADLINE;
        let outcome = match self.stack_of(profile_id) {
            Some(stack) => logout_within(&stack, deadline).await,
            None => {
                let state = data_dir
                    .join("net")
                    .join(profile_id)
                    .join(TAILSCALE_STATE_FILE);
                if !state.exists() {
                    return None;
                }
                match router::start_tailscale_node(self, profile_id, &target, deadline).await {
                    Ok(stack) => {
                        router::settle_new_node(&stack, deadline).await;
                        let outcome = logout_within(&stack, deadline).await;
                        router::close_stack(self, &stack, profile_id).await;
                        outcome
                    }
                    Err(cause) => Err(cause),
                }
            }
        };
        match outcome {
            Ok(()) => None,
            Err(e) => {
                lptr_log::emit!(
                    lptr_log::catalog::PROFILE_LOGOUT_FAILED,
                    profile = profile_id,
                    error = e
                );
                Some(hostname)
            }
        }
    }

    /// End the retry task of a Tailcat profile, if one runs.
    ///
    /// The caller holds the lifecycle lock of the profile. A try of the
    /// retry holds that lock too, so the end never cuts a try. The task
    /// ends while it waits for its next try or for the lock.
    fn end_tailcat_retry(&self, profile_id: &str) {
        let retry = self
            .tailcat_retries
            .lock()
            .ok()
            .and_then(|mut retries| retries.remove(profile_id));
        if let Some(retry) = retry {
            retry.abort();
        }
    }

    /// Start the retry task of a Tailcat profile whose node did not
    /// start.
    ///
    /// The task tries the start after each wait of the retry
    /// ([`network::tailcat::retry`]). With `at_once`, the first try comes
    /// before the first wait: the Service start uses it. A new task ends
    /// the earlier task of the profile. The caller holds the lifecycle
    /// lock of the profile.
    #[cfg(feature = "net-tailcat")]
    fn spawn_tailcat_retry(self: &Arc<Self>, profile_id: &str, at_once: bool) {
        let daemon = Arc::clone(self);
        let id = profile_id.to_string();
        let task = tokio::spawn(async move {
            if at_once && daemon.try_tailcat_start(&id).await != network::tailcat::Try::Failed {
                return;
            }
            network::tailcat::retry(|| daemon.try_tailcat_start(&id)).await;
        });
        let earlier =
            self.tailcat_retries.lock().ok().and_then(|mut retries| {
                retries.insert(profile_id.to_string(), task.abort_handle())
            });
        if let Some(earlier) = earlier {
            earlier.abort();
        }
    }

    /// Run one try of the retry of a Tailcat profile.
    ///
    /// The try holds the lifecycle lock of the profile. A profile that
    /// is gone, stopped, or already running ends the retry, and so does a
    /// Service stop. A failed start records the `error` state with its
    /// cause.
    #[cfg(feature = "net-tailcat")]
    async fn try_tailcat_start(self: &Arc<Self>, profile_id: &str) -> network::tailcat::Try {
        use network::tailcat::Try;
        let lock = self.profile_lock(profile_id);
        let _guard = lock.lock().await;
        if self.is_shutting_down() || self.has_stack(profile_id) {
            return Try::Ended;
        }
        let profile = match self.configured_profile(profile_id) {
            Ok(Some(profile)) => profile,
            _ => return Try::Ended,
        };
        if !self.profile_enabled(profile_id).unwrap_or(false) {
            return Try::Ended;
        }
        let data_dir = self.registry_guard().data_dir().to_path_buf();
        match self.join_profile(&profile, &data_dir).await {
            Ok(()) => {
                lptr_log::emit!(lptr_log::catalog::PROFILE_STARTED, profile = profile_id);
                Try::Running
            }
            Err(ProfileStartError::ShuttingDown) => Try::Ended,
            Err(ProfileStartError::Failed(e)) => {
                self.record_tailcat_failure(profile_id, &e);
                Try::Failed
            }
        }
    }

    /// Record a failed start of a Tailcat node: the `error` state, its
    /// cause, and one log line.
    #[cfg(feature = "net-tailcat")]
    fn record_tailcat_failure(&self, profile_id: &str, error: &str) {
        self.registry_guard()
            .set_error(profile_id, network::tailcat::start_cause(error));
        lptr_log::emit!(
            lptr_log::catalog::PROFILE_START_FAILED,
            profile = profile_id,
            error = error
        );
    }

    /// Drop the lifecycle lock of a removed profile.
    ///
    /// The caller holds no guard of the lock at this point.
    fn drop_profile_lock(&self, profile_id: &str) {
        if let Ok(mut locks) = self.profile_locks.lock() {
            locks.remove(profile_id);
        }
    }

    /// Drop the lifecycle lock `held` of an add that left no profile,
    /// when no other command holds it.
    ///
    /// The caller holds `held` but no guard of it. A second add of the
    /// same profile ID can wait for the same lock. The map then keeps
    /// the entry, so the two adds keep one lock. A poisoned map gives
    /// its data: each change of the map keeps it whole.
    pub(crate) fn drop_idle_profile_lock(
        &self,
        profile_id: &str,
        held: &Arc<tokio::sync::Mutex<()>>,
    ) {
        let mut locks = self
            .profile_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The map and the caller hold the lock. A third holder waits
        // for it.
        if locks
            .get(profile_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, held) && Arc::strong_count(entry) == 2)
        {
            locks.remove(profile_id);
        }
    }

    /// The registry under its lock. A poisoned lock is recovered.
    ///
    /// Each change of the registry writes the file before memory, so the
    /// data of a poisoned lock is whole. The call clears the poison mark,
    /// so the later readers take the lock again.
    pub(crate) fn registry_guard(&self) -> std::sync::MutexGuard<'_, network::registry::Registry> {
        self.network_registry.lock().unwrap_or_else(|poisoned| {
            self.network_registry.clear_poison();
            poisoned.into_inner()
        })
    }

    /// Delete every hint of one profile from the route records.
    ///
    /// The call runs under the lock of the route records. It publishes
    /// the hint change of each Device that lost a hint. A failed write
    /// gets one `warn` line.
    pub(crate) async fn remove_profile_hints(&self, profile_id: &str) {
        let profile_id = profile_id.to_string();
        self.change_hints(move |hints| hints.remove_profile(&profile_id))
            .await;
    }

    /// Delete every hint of one Device from the route records.
    ///
    /// The call runs under the lock of the route records. It publishes
    /// the hint change of the Device when it held a hint. A failed
    /// write gets one `warn` line.
    pub(crate) async fn remove_device_hints(&self, device: &DeviceId) {
        let device = device.full();
        self.change_hints(move |hints| {
            if hints.remove_device(&device) {
                vec![device]
            } else {
                Vec::new()
            }
        })
        .await;
    }

    /// Run one change of the route records under their lock.
    ///
    /// `change` gives the Devices whose hints changed. The save and the
    /// publish of each Device follow under the same lock. The events
    /// therefore come in the order of the changes.
    async fn change_hints(
        &self,
        change: impl FnOnce(&mut network::hints::HintStore) -> Vec<String> + Send + 'static,
    ) {
        let Some(data_dir) = self
            .network_registry()
            .lock()
            .ok()
            .map(|reg| reg.data_dir().to_path_buf())
        else {
            return;
        };
        let guard = Arc::clone(&self.route_write).lock_owned().await;
        let changes = Arc::clone(&self.changes);
        let written = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut hints = network::hints::HintStore::load(&data_dir);
            let devices = change(&mut hints);
            if devices.is_empty() {
                return Ok(());
            }
            hints.save()?;
            for device in devices {
                changes.publish(watch::Change::Hints {
                    hints: watch::hint_rows(&hints, &device),
                    device,
                });
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        let failed = match written {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(error.to_string()),
        };
        if let Some(error) = failed {
            lptr_log::emit!(lptr_log::catalog::HINT_REMOVE_FAILED, error = error);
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
    /// The step sets the shutdown flag first. It then takes the lock of
    /// each profile under [`PROFILE_LOCK_STOP_WAIT`]. A login, a logout,
    /// or a removal in flight thus ends before its node closes. A
    /// command that waits behind the lock then reads the flag and stops.
    ///
    /// A lock past the bound gets a warning. The command of that lock
    /// still works on its node, so the stop does not close that stack.
    /// The stop leaks its reference to the stack, so no drop closes the
    /// node either. The process exit then ends the node.
    ///
    /// This step takes the stacks out of the overlay state. The daemon
    /// then holds no stack, so the drop of the daemon runs no close.
    /// The close call of each stack marks the stack, so the drop of an
    /// abandoned stack runs no close either. The bound therefore also
    /// holds at the end of the process.
    pub async fn shutdown_overlays(&self) {
        self.signal_shutdown();
        // The lifecycle commands end before the close. Each lock waits
        // under one shared bound, and the guards stand until the end.
        let (_held, busy) = self.take_profile_locks().await;
        if let Ok(mut retries) = self.tailcat_retries.lock() {
            for (_, retry) in retries.drain() {
                retry.abort();
            }
        }
        // Take stacks + tasks under one lock, then close and join
        // outside the lock.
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
            if busy.contains(&profile_id) {
                // The command still owns the lock, and it can still use
                // the node. The drop of the last reference would close
                // the node on this thread. The stop therefore leaks the
                // reference, and the process exit ends the node.
                std::mem::forget(stack);
                continue;
            }
            closes.spawn(async move {
                let bounded = tokio::time::timeout(NETWORK_CLOSE_DEADLINE, stack.close()).await;
                (profile_id, bounded.is_ok())
            });
        }
        while let Some(closed) = closes.join_next().await {
            match closed {
                Ok((_, true)) => {}
                Ok((profile_id, false)) => lptr_log::emit!(
                    lptr_log::catalog::OVERLAY_STACK_PAST_DEADLINE,
                    profile = profile_id
                ),
                Err(e) => {
                    lptr_log::emit!(lptr_log::catalog::OVERLAY_STACK_CLOSE_STOPPED, error = e)
                }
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

    /// Take the lock of every profile, under [`PROFILE_LOCK_STOP_WAIT`].
    ///
    /// The answer holds the guards that the wait got. It also holds the
    /// IDs of the busy profiles: a command holds their lock past the
    /// bound. Each busy profile gets a warning line.
    async fn take_profile_locks(
        &self,
    ) -> (
        Vec<tokio::sync::OwnedMutexGuard<()>>,
        std::collections::HashSet<String>,
    ) {
        let locks: Vec<(String, Arc<tokio::sync::Mutex<()>>)> = self
            .profile_locks
            .lock()
            .map(|locks| {
                locks
                    .iter()
                    .map(|(id, lock)| (id.clone(), Arc::clone(lock)))
                    .collect()
            })
            .unwrap_or_default();
        let deadline = tokio::time::Instant::now() + PROFILE_LOCK_STOP_WAIT;
        let mut guards = Vec::new();
        let mut busy = std::collections::HashSet::new();
        for (profile_id, lock) in locks {
            match tokio::time::timeout_at(deadline, lock.lock_owned()).await {
                Ok(guard) => guards.push(guard),
                Err(_) => {
                    lptr_log::emit!(
                        lptr_log::catalog::PROFILE_LOCK_PAST_STOP_DEADLINE,
                        profile = profile_id
                    );
                    busy.insert(profile_id);
                }
            }
        }
        (guards, busy)
    }

    /// Set the advertising state.
    pub fn set_advertising(&self, active: bool) {
        if let Ok(mut v) = self.advertising.lock() {
            *v = active;
            self.changes.publish(watch::Change::Advertising(active));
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
    /// stack was inserted. A stack with a peer subscription then reports
    /// its peers to the Service, as a stack of `network add` does.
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
            os.stacks.insert(profile_id.clone(), Arc::clone(&stack));
        } else {
            return false;
        }
        self.follow_peers(&profile_id, &stack);
        true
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

    /// Report whether the Service shuts down.
    ///
    /// A poisoned lock reads as a shutdown, so no command starts a node
    /// on a broken state.
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.overlay_state
            .lock()
            .map(|os| os.shutting_down)
            .unwrap_or(true)
    }

    /// Signal the cooperative shutdown flag. After this call,
    /// `rejoin_saved_profiles` will stop inserting new stacks.
    pub fn signal_shutdown(&self) {
        if let Ok(mut os) = self.overlay_state.lock() {
            os.shutting_down = true;
        }
    }

    /// Run the first step of a Service stop: end every Session.
    ///
    /// The call sets the shutdown flag first, so no pending admission
    /// adds a Session after the clear. It then drops every command
    /// channel and replaces the Session table with an empty one. Each
    /// Session task then sees its missing entry and closes its streams.
    /// The TLS state of each connection goes with them. An active
    /// Session and a draining Session end in the same way.
    ///
    /// A poisoned lock skips its clear. The process exit that follows a
    /// Service stop then drops the state.
    pub fn stop_sessions(&self) {
        self.signal_shutdown();
        if let Ok(mut channels) = self.session_channels.lock() {
            channels.clear();
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            let peers: Vec<DeviceId> = sessions
                .iter()
                .chain(sessions.iter_draining())
                .map(|session| session.peer().clone())
                .collect();
            *sessions = lptr_secure::session::SessionTable::new(self.identity.device_id().clone());
            for peer in peers {
                self.changes.publish_session(&sessions, &peer);
            }
        }
    }

    /// Run the stop of this Service, in order.
    ///
    /// The steps are the first stop step of `service run`:
    ///
    /// 1. End every Session ([`Daemon::stop_sessions`]): the shutdown
    ///    flag blocks the pending admissions, the command channels drop,
    ///    and the Session table clears. The stop then waits for the end
    ///    of each Session task under [`SESSION_STOP_WAIT`]. At that bound
    ///    it cancels each task that still runs, and it waits for their
    ///    drops under [`SESSION_CANCEL_WAIT`].
    /// 2. Wait for the rejoin task under [`REJOIN_STOP_WAIT`]. The flag
    ///    of step 1 stops its inserts; this wait lets it end.
    /// 3. Close every overlay stack ([`Daemon::shutdown_overlays`]).
    ///    A busy profile keeps its node open, so the caller ends the
    ///    process after the stop.
    /// 4. Stop the clipboard actor under [`CLIPBOARD_STOP_WAIT`]. The
    ///    actor gives up an owned selection and joins its thread.
    ///
    /// `rejoin` is the task of [`Daemon::rejoin_saved_profiles`], when
    /// the caller started one. A simulation calls this method. The
    /// discovery teardown and the socket removal stay with the caller:
    /// they hold no daemon state. `service run` uses
    /// [`Daemon::shutdown_then`] to order its discovery teardown.
    pub async fn shutdown(&self, rejoin: Option<tokio::task::JoinHandle<()>>) {
        self.shutdown_then(rejoin, || {}).await;
    }

    /// Run the stop of [`Daemon::shutdown`] and call `sessions_closed`
    /// between step 1 and step 2.
    ///
    /// After step 1 the call waits for the end of every Session task.
    /// One deadline, [`SESSION_STOP_WAIT`] after the start, covers that
    /// wait and the hook. At the deadline the call cancels each task that
    /// still runs. It waits for their drops under [`SESSION_CANCEL_WAIT`].
    /// Each task drops its stream at its end or at its cancel. The peer
    /// thus reads the end of the connection before the hook runs. A task
    /// that blocks its worker thread does not see its cancel. Such a task
    /// can still run after the cancel wait. The call then logs one `warn`
    /// line with the count, and the hook runs all the same. The hook runs
    /// on a blocking thread, and the call waits for it until the deadline.
    /// A hook that blocks thus holds the later steps until the deadline at
    /// most.
    ///
    /// The stop stays bounded only while one worker thread of the runtime
    /// is free. Tokio drives its timers on a worker thread. When every
    /// worker thread is blocked, no deadline fires, and the stop has no
    /// bound. A Session task that blocks a worker thread is thus a defect.
    ///
    /// The caller starts its discovery teardown in the hook. The stop
    /// order of the Service (Sessions closed, then the discovery
    /// unregistration) then holds by construction. The teardown still
    /// runs beside steps 2 to 4, so the stop takes no longer.
    ///
    /// A busy profile keeps its node open in step 3, so the caller ends
    /// the process after the stop.
    pub async fn shutdown_then(
        &self,
        rejoin: Option<tokio::task::JoinHandle<()>>,
        sessions_closed: impl FnOnce() + Send + 'static,
    ) {
        let deadline = tokio::time::Instant::now() + SESSION_STOP_WAIT;
        self.stop_sessions();
        let ended = self.session_tasks.end_by(deadline).await;
        if ended.cancelled > 0 {
            lptr_log::emit!(
                lptr_log::catalog::SESSION_TASKS_CANCELLED,
                count = ended.cancelled
            );
        }
        if ended.not_ended > 0 {
            lptr_log::emit!(
                lptr_log::catalog::SESSION_TASKS_NOT_ENDED,
                count = ended.not_ended
            );
        }
        let hook = tokio::task::spawn_blocking(sessions_closed);
        let _ = tokio::time::timeout_at(deadline, hook).await;
        if let Some(rejoin) = rejoin {
            let _ = tokio::time::timeout(REJOIN_STOP_WAIT, rejoin).await;
        }
        self.shutdown_overlays().await;
        let clipboard = Arc::clone(&self.clipboard);
        let _ = tokio::time::timeout(
            CLIPBOARD_STOP_WAIT,
            tokio::task::spawn_blocking(move || clipboard.stop()),
        )
        .await;
    }

    /// Return the link direction of every record that holds a marker.
    ///
    /// The map keys are the full Device IDs. A Point without a record
    /// is absent from the map, and the caller reads
    /// [`LinkDirection::None`] for it. The discover handler reads the
    /// map for the LINK column.
    ///
    /// A poisoned trust lock gives an empty map. Every Point then reads
    /// as unlinked, and no list shows a link that the store denies.
    pub fn link_directions(&self) -> HashMap<String, LinkDirection> {
        let Ok(store) = self.trust_store.lock() else {
            return HashMap::new();
        };
        store
            .peers()
            .filter_map(|record| {
                let direction = LinkDirection::from_markers(
                    record.control_link.is_some(),
                    record.control_grant.is_some(),
                );
                (direction != LinkDirection::None).then(|| (record.device_id.full(), direction))
            })
            .collect()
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
    ///
    /// The process count is the number of rows of `process list`. The
    /// caller brings the mirror of the holder up to date first.
    pub fn status_result(&self) -> StatusResult {
        self.status_from(&watch::StatusSets::read(self))
    }

    /// Build the status overview from the sets behind its counts.
    ///
    /// The one-shot `status` and the snapshot of a `status` watch both
    /// build their reply here. The two forms therefore count alike.
    pub fn status_from(&self, sets: &watch::StatusSets) -> StatusResult {
        let info = self.self_info();
        let uptime = self.started_at.elapsed().as_secs();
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
                version: lptr_build::VERSION.to_string(),
                uptime_seconds: uptime,
                build: Some(lptr_build::BUILD.to_string()),
            },
            links: sets.links(),
            requests: StatusRequests {
                pending: sets.pending(),
            },
            sessions: sets.sessions(),
            processes: sets.processes(),
            discovery: StatusDiscovery {
                advertising: sets.advertising(),
            },
        }
    }

    /// Build the service info result.
    ///
    /// The holder build comes from the mirror of the holder, as the last
    /// start of a feed found it. The call connects to no holder, so it
    /// starts none.
    pub fn service_info_result(&self) -> ServiceInfoResult {
        ServiceInfoResult {
            state: "running".to_string(),
            version: lptr_build::VERSION.to_string(),
            uptime_seconds: self.started_at.elapsed().as_secs(),
            build: Some(lptr_build::BUILD.to_string()),
            holder_build: self.processes().holder_build(),
        }
    }

    /// Count the links per direction and the online Points.
    ///
    /// A Point with both markers counts in both directions. A linked
    /// Point is online when [`Daemon::is_peer_online`] says so.
    #[cfg(test)]
    fn link_counts(&self) -> lptr_ipc::StatusLinks {
        watch::StatusSets::read(self).links()
    }

    /// Return true when a linked peer is online (has a session or is in
    /// the discovery cache). The list and show commands of the router
    /// read it.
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

/// How long a simple command waits at the dial gate of its Point.
///
/// Another command of the Point can dial at the same time. A ping, a
/// path list, and the reverse path of `grant add` wait this long for
/// the end of that dial. The two dials thus never overlap. The client
/// reply deadline (`CLIENT_REPLY_TIMEOUT_SECS` in the `lptr` crate)
/// covers this wait, so the constant is public.
pub const DIAL_GATE_WAIT: Duration = Duration::from_secs(10);

/// The bound of one write of a session, in seconds.
///
/// The session task writes one frame and then reads the next frame of
/// the peer. A peer that reads nothing fills the buffers of the
/// transport, so that write waits. The task then reads nothing, and
/// the stop of that peer never arrives.
///
/// One credit window of a stream stands between the two ends. A peer
/// that takes no byte of it for this long is gone or hostile. The task
/// closes the session at the bound, and every owner of a stream of
/// that session reads the close.
const SESSION_WRITE_STALL_SECS: u64 = 30;

/// The wait of a drained Session for the close of its peer.
///
/// A loser that carried a stream of its own end drains. It closes on
/// the wire when the second end closes it. The loop therefore ends its
/// write half first and reads the last frames of the peer until the
/// peer closes. A peer that holds the connection open longer than this
/// bound gets the drop of the socket.
const DRAIN_CLOSE_WAIT: Duration = Duration::from_secs(2);

/// The silence after which a linked Session probes its peer.
///
/// A Session that received no frame for this long sends a PING. The
/// silence counts in steps of this time.
const LIVENESS_IDLE: Duration = Duration::from_secs(15);

/// The idle times of silence that close a linked Session.
///
/// The Session sends a PING at the end of each idle time but the last.
/// At the end of the last one, it closes. A silent peer thus reads two
/// PINGs and leaves 45 seconds after its last frame.
const LIVENESS_IDLES: u32 = 3;

/// The liveness probe of one linked Session.
///
/// Every whole frame of the peer starts a new silence: a PONG or any
/// other frame. The bytes of a frame in progress do not. The silence
/// counts in idle times. The Session sends a PING at the end of each
/// idle time but the last. A PING of this end does not start a new
/// silence. At the end of the last idle time, the Session closes with
/// the reason `peer_silent`. A peer that sends frames is no silent peer,
/// so it gets no PING while it sends.
#[derive(Debug, Clone, Copy)]
struct Liveness {
    /// The length of one idle time.
    idle: Duration,
    /// The idle times of silence that close the Session.
    limit: u32,
    /// The start of the current silence: the last frame of the peer, or
    /// the start of the Session.
    last_frame: tokio::time::Instant,
    /// The PINGs of this end since the start of the silence.
    pings: u32,
}

/// What the liveness probe asks for at its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LivenessStep {
    /// Send one PING.
    Ping,
    /// Close the Session: the peer is silent.
    Close,
}

impl Liveness {
    /// Start the probe of a Session at `now`.
    fn new(now: tokio::time::Instant, idle: Duration, limit: u32) -> Self {
        Self {
            idle,
            limit,
            last_frame: now,
            pings: 0,
        }
    }

    /// The time of the next step: the end of the next idle time.
    ///
    /// The time counts from the last frame of the peer, so a late PING
    /// does not move the close.
    fn deadline(&self) -> tokio::time::Instant {
        self.last_frame + self.idle.saturating_mul(self.pings.saturating_add(1))
    }

    /// Record one whole frame of the peer.
    fn frame(&mut self, now: tokio::time::Instant) {
        self.last_frame = now;
        self.pings = 0;
    }

    /// Take the step of a deadline that passed.
    ///
    /// The end of the last idle time closes the Session. The end of each
    /// other idle time sends a PING.
    fn step(&mut self) -> LivenessStep {
        if self.pings.saturating_add(1) >= self.limit {
            return LivenessStep::Close;
        }
        self.pings += 1;
        LivenessStep::Ping
    }
}

/// Take the next read of the peer: the read that waits, or a new one.
///
/// The frame reader keeps the bytes of a frame in progress. The loop can
/// thus drop this future on any turn.
async fn next_read<S>(
    waiting: &mut Option<Result<Vec<u8>, lptr_secure::SecureError>>,
    reader: &mut lptr_secure::session::FrameReader,
    stream: &mut S,
) -> Result<Vec<u8>, lptr_secure::SecureError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    match waiting.take() {
        Some(read) => read,
        None => reader.read_frame(stream).await,
    }
}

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
        lptr_log::emit!(lptr_log::catalog::KEY_UPDATE_FAILED, error = error);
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
            lptr_log::emit!(
                lptr_log::catalog::INBOUND_CONNECTION_CLOSED,
                reason = reason.as_str()
            );
        }
        other => tracing::debug!("inbound handshake failed: {other}"),
    }
}

/// Log the refusal of an inbound link request.
///
/// The listener admitted the key for a link, and the link layer then
/// refused the request. A cooldown or a pending request closes the gate.
pub fn log_link_refusal(error: &lptr_trust::TrustError) {
    match error {
        lptr_trust::TrustError::AlreadyPending
        | lptr_trust::TrustError::LinkExists
        | lptr_trust::TrustError::CooldownActive { .. } => {
            lptr_log::emit!(
                lptr_log::catalog::INBOUND_LINK_CLOSED,
                reason = lptr_secure::RefusalReason::GateClosed.as_str()
            );
        }
        other => tracing::debug!("inbound link failed: {other}"),
    }
}

/// The overlay route that one inbound flow can record.
///
/// The accept loop of an overlay profile builds the value. It takes
/// the profile of the loop and the address of the peer. A ceremony
/// that proves the identity of that peer records the route. The new
/// Controller then reaches the Point with no second ceremony.
#[derive(Debug, Clone)]
pub struct OverlayRoute {
    /// The identifier of the overlay profile.
    pub profile_id: String,
    /// The address of the peer on that profile.
    pub address: String,
    /// The port of the overlay listener.
    pub port: u16,
}

/// How one inbound link-only connection ended.
///
/// The Service reports the end to its listener, which writes the line
/// that the user reads.
pub enum LinkOnlyEnd {
    /// The link flow ran to its end.
    Done(lptr_trust::wire::ResponderResult),
    /// The link flow failed.
    Failed(lptr_trust::TrustError),
    /// The link flow passed its safety bound.
    TimedOut,
    /// The Service closed the flow: the grant of the peer went.
    Closed,
}

impl std::fmt::Debug for LinkOnlyEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkOnlyEnd::Done(result) => f
                .debug_struct("Done")
                .field("linked", &result.linked)
                .field("end", &result.end)
                .finish(),
            LinkOnlyEnd::Failed(error) => {
                f.debug_tuple("Failed").field(&error.to_string()).finish()
            }
            LinkOnlyEnd::TimedOut => f.write_str("TimedOut"),
            LinkOnlyEnd::Closed => f.write_str("Closed"),
        }
    }
}

/// Cancel the request of a link-only flow that the Service closed.
///
/// The trust change that closed the flow can have cancelled the request
/// already. A commit can also have finished it before the close. The
/// request is then gone, and the call changes nothing. Any other failure
/// leaves the request in the link manager, so the call logs it.
fn cancel_closed_flow_request(manager: &Mutex<LinkManager>, request_id: &str) {
    let Ok(mut manager) = manager.lock() else {
        lptr_log::emit!(lptr_log::catalog::LINK_MANAGER_LOCK_POISONED);
        return;
    };
    match manager.cancel(request_id) {
        Ok(_) | Err(lptr_trust::TrustError::RequestNotFound { .. }) => {}
        Err(error) => lptr_log::emit!(lptr_log::catalog::LINK_FLOW_CANCEL_FAILED, error = error),
    }
}

/// Log a linked candidate that local admission did not activate.
pub fn log_session_admission_failure(error: &AdmissionError) {
    tracing::debug!(%error, "linked candidate refused");
}

/// A non-secret reason for the end of the linked-session loop.
#[derive(Clone, Copy)]
enum SessionCloseReason {
    ReadEof,
    ReadReset,
    ReadFailed,
    WriteFailed,
    WriteStalled,
    ProtocolViolation,
    KeyUpdateFailed,
    PeerRejected,
    SessionReplaced,
    SessionRemoved,
    CommandChannelClosed,
    LockPoisoned,
    PeerSilent,
    /// The draining Session lost its last data stream.
    Drained,
}

impl SessionCloseReason {
    /// Classify a read without retaining or formatting its error text.
    fn from_read(error: &lptr_secure::SecureError) -> Self {
        use lptr_secure::SecureError;
        match error {
            SecureError::PeerRejected => Self::PeerRejected,
            SecureError::ProtocolViolation { .. } | SecureError::Proto(_) => {
                Self::ProtocolViolation
            }
            SecureError::Io { source, .. } => match source.kind() {
                std::io::ErrorKind::UnexpectedEof => Self::ReadEof,
                std::io::ErrorKind::ConnectionReset => Self::ReadReset,
                _ => Self::ReadFailed,
            },
            _ => Self::ReadFailed,
        }
    }

    /// Stable log values contain no error, frame, or TLS state.
    fn as_str(self) -> &'static str {
        match self {
            Self::ReadEof => "read_eof",
            Self::ReadReset => "read_reset",
            Self::ReadFailed => "read_failed",
            Self::WriteFailed => "write_failed",
            Self::WriteStalled => "write_stalled",
            Self::ProtocolViolation => "protocol_violation",
            Self::KeyUpdateFailed => "key_update_failed",
            Self::PeerRejected => "peer_rejected",
            Self::SessionReplaced => "session_replaced",
            Self::SessionRemoved => "session_removed",
            Self::CommandChannelClosed => "command_channel_closed",
            Self::LockPoisoned => "lock_poisoned",
            Self::PeerSilent => "peer_silent",
            Self::Drained => "drained",
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
const SESSION_CONTEXT_CAPTURE_HOOK_DEADLINE: Duration = Duration::from_secs(2);

#[cfg(any(test, feature = "test-util"))]
struct SessionContextCaptureHook {
    table_address: usize,
    peer: DeviceId,
    established: Instant,
    state: Arc<SessionContextCaptureState>,
}

#[cfg(any(test, feature = "test-util"))]
struct SessionContextCaptureState {
    reached: std::sync::atomic::AtomicBool,
    reached_notify: tokio::sync::Notify,
    released: Mutex<bool>,
    released_cv: std::sync::Condvar,
}

#[cfg(any(test, feature = "test-util"))]
impl SessionContextCaptureState {
    fn new() -> Self {
        Self {
            reached: std::sync::atomic::AtomicBool::new(false),
            reached_notify: tokio::sync::Notify::new(),
            released: Mutex::new(false),
            released_cv: std::sync::Condvar::new(),
        }
    }

    fn reach_and_wait(&self) {
        self.reached
            .store(true, std::sync::atomic::Ordering::Release);
        self.reached_notify.notify_one();
        let Ok(released) = self.released.lock() else {
            return;
        };
        let _ = self.released_cv.wait_timeout_while(
            released,
            SESSION_CONTEXT_CAPTURE_HOOK_DEADLINE,
            |released| !*released,
        );
    }

    fn release(&self) {
        if let Ok(mut released) = self.released.lock() {
            *released = true;
            self.released_cv.notify_all();
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
static SESSION_CONTEXT_CAPTURE_HOOK: std::sync::LazyLock<Mutex<Option<SessionContextCaptureHook>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

/// A scoped pause before a caller-managed task captures its channel.
#[cfg(any(test, feature = "test-util"))]
pub struct SessionContextCaptureHold {
    state: Arc<SessionContextCaptureState>,
    active: bool,
}

#[cfg(any(test, feature = "test-util"))]
impl SessionContextCaptureHold {
    /// Wait for the selected task to reach its channel-capture boundary.
    pub async fn reached(&self) -> bool {
        if self
            .state
            .reached
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return true;
        }
        tokio::time::timeout(
            SESSION_CONTEXT_CAPTURE_HOOK_DEADLINE,
            self.state.reached_notify.notified(),
        )
        .await
        .is_ok()
    }

    /// Release the selected task.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.active {
            return;
        }
        self.state.release();
        if let Ok(mut hook) = SESSION_CONTEXT_CAPTURE_HOOK.lock()
            && hook
                .as_ref()
                .is_some_and(|hook| Arc::ptr_eq(&hook.state, &self.state))
        {
            hook.take();
        }
        self.active = false;
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Drop for SessionContextCaptureHold {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Daemon {
    /// Pause one caller-managed task before it captures its command channel.
    pub fn hold_session_context_capture_for_test(
        &self,
        peer: DeviceId,
        established: Instant,
    ) -> Result<SessionContextCaptureHold, AdmissionError> {
        let state = Arc::new(SessionContextCaptureState::new());
        let mut hook = SESSION_CONTEXT_CAPTURE_HOOK
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        if hook.is_some() {
            return Err(AdmissionError::Unavailable);
        }
        *hook = Some(SessionContextCaptureHook {
            table_address: Arc::as_ptr(&self.sessions) as usize,
            peer,
            established,
            state: Arc::clone(&state),
        });
        Ok(SessionContextCaptureHold {
            state,
            active: true,
        })
    }
}

#[cfg(any(test, feature = "test-util"))]
fn pause_before_session_context_channel_capture(
    sessions: &Mutex<lptr_secure::session::SessionTable>,
    peer: &DeviceId,
    established: Instant,
) {
    let hook = SESSION_CONTEXT_CAPTURE_HOOK
        .lock()
        .ok()
        .and_then(|mut hook| {
            let selected = hook.as_ref().is_some_and(|hook| {
                hook.table_address == sessions as *const _ as usize
                    && hook.peer == *peer
                    && hook.established == established
            });
            selected.then(|| hook.take()).flatten()
        });
    if let Some(hook) = hook {
        hook.state.reach_and_wait();
    }
}

/// Identity and terminal state owned by one invocation of the shared session loop.
struct SessionTaskContext {
    id: Option<lptr_secure::session::SessionId>,
    established: Instant,
    terminal: Option<Arc<session_lifecycle::TerminalResult>>,
    is_dialer: Option<bool>,
    invalidation:
        Option<tokio::sync::watch::Receiver<Option<lptr_secure::session::SessionInvalidation>>>,
    channel_identity: Option<tokio::sync::mpsc::WeakSender<SessionCmd>>,
    /// The stream gate of the Service that admitted this Session.
    ///
    /// Session admission sets the gate. A Session without a gate
    /// belongs to no Service, so it serves no stream. The loop then
    /// closes every stream that the peer opens. Only a test entry
    /// point of the loop builds such a Session.
    gate: Option<StreamGate>,
    /// The cancel signal of the connection of this Session.
    ///
    /// Session admission sets the signal. The removal of the peer turns
    /// it on, and the loop then ends like a removed Session.
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    /// The revocation requests of the connection of this Session.
    ///
    /// Session admission sets the signal. A grant revocation asks the
    /// loop to close the streams that the peer opened. A Session with no
    /// stream of this end then ends like a removed Session.
    peer_close: Option<session_lifecycle::PeerCloseSignal>,
    /// The bound of one write of this Session.
    ///
    /// The loop closes the Session when a write holds this long. A
    /// simulation lowers the bound, so a case reads a stalled peer
    /// without a long wait.
    write_stall: Duration,
    /// The change hub of the Service that admitted this Session.
    ///
    /// The loop publishes the removal of its table entry there. Only a
    /// test entry point of the loop builds a Session without a hub.
    changes: Option<Arc<watch::ChangeHub>>,
    /// The hold of the dialer before each credit frame. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    credit_hold: Option<Duration>,
}

impl SessionTaskContext {
    fn registered(
        peer: &DeviceId,
        session_id: lptr_secure::session::SessionId,
        established: Instant,
        sessions: &Mutex<lptr_secure::session::SessionTable>,
        session_channels: &Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>,
    ) -> Self {
        // Keep identity and optional channel capture in the same registration interval.
        let table = sessions.lock().ok();
        let registration = table.as_ref().and_then(|table| {
            table
                .get(peer)
                .filter(|session| session.id() == session_id)
                .map(|session| (session.is_initiator(), session.invalidation_receiver()))
        });
        #[cfg(any(test, feature = "test-util"))]
        if registration.is_some() {
            pause_before_session_context_channel_capture(sessions, peer, established);
        }
        let channel_identity = registration.as_ref().and_then(|_| {
            session_channels
                .lock()
                .ok()
                .and_then(|channels| channels.get(peer).map(tokio::sync::mpsc::Sender::downgrade))
        });
        drop(table);
        let (is_dialer, invalidation) = match registration {
            Some((is_dialer, invalidation)) => (Some(is_dialer), Some(invalidation)),
            None => (None, None),
        };
        Self {
            id: Some(session_id),
            established,
            terminal: None,
            is_dialer,
            invalidation,
            channel_identity,
            gate: None,
            cancel: None,
            peer_close: None,
            write_stall: Duration::from_secs(SESSION_WRITE_STALL_SECS),
            changes: None,
            #[cfg(any(test, feature = "test-util"))]
            credit_hold: None,
        }
    }
}

// ---------------------------------------------------------------------------
// The open streams of one session task
// ---------------------------------------------------------------------------

/// The session side of one handed-out stream.
///
/// The slot holds the three ends that the handle does not own. It holds
/// the one body that waits for credit. It also holds the credit that
/// waits for room in the event channel. Both are bounded, so one slow
/// owner holds one body and one number.
#[derive(Debug)]
struct StreamSlot {
    /// The message bodies of the handle.
    data: tokio::sync::mpsc::Receiver<Vec<u8>>,
    /// The control messages of the handle.
    control: tokio::sync::mpsc::Receiver<StreamControl>,
    /// The inbound events of the handle.
    events: tokio::sync::mpsc::Sender<StreamEvent>,
    /// The body that waits for the credit of the peer.
    pending: Option<Vec<u8>>,
    /// The credit that waits for room in the event channel.
    pending_credit: u32,
}

/// The open streams of one session task, keyed by stream ID.
type OpenStreams = HashMap<u32, StreamSlot>;

/// What one turn of the session loop takes from a stream owner.
#[derive(Debug)]
enum StreamWork {
    /// One message body. The session sends it as a DATA frame.
    Body(Vec<u8>),
    /// One control message of the owner.
    Control(StreamControl),
    /// The owner dropped its handle. The session closes the stream.
    Gone,
}

/// Wait for the next message of any open stream handle.
///
/// The call reads the control channel of every stream on every turn.
/// The credit report and the close therefore never wait behind a body.
/// It reads the body channel of a stream that carries no waiting body.
/// A stream without credit holds its own bodies only.
/// The cursor moves after each message. The next call therefore starts
/// at the next stream, and one busy stream starves no other stream.
async fn next_stream_message(open: &mut OpenStreams, cursor: &mut usize) -> (u32, StreamWork) {
    let work = std::future::poll_fn(|cx| {
        let count = open.len();
        if count == 0 {
            return std::task::Poll::Pending;
        }
        let start = *cursor % count;
        if let Some(work) = poll_slots(open, cx, start, count - start) {
            return std::task::Poll::Ready(work);
        }
        match poll_slots(open, cx, 0, start) {
            Some(work) => std::task::Poll::Ready(work),
            None => std::task::Poll::Pending,
        }
    })
    .await;
    *cursor = cursor.wrapping_add(1);
    work
}

/// Poll a part of the open streams for their next message.
///
/// The call visits `take` streams, from the stream at `skip`. It
/// returns the first message that it finds, or nothing.
fn poll_slots(
    open: &mut OpenStreams,
    cx: &mut std::task::Context<'_>,
    skip: usize,
    take: usize,
) -> Option<(u32, StreamWork)> {
    for (id, slot) in open.iter_mut().skip(skip).take(take) {
        // The control channel comes first, and it comes on every turn.
        // A body that waits for credit therefore holds no credit report
        // and no close.
        match slot.control.poll_recv(cx) {
            std::task::Poll::Ready(Some(message)) => {
                return Some((*id, StreamWork::Control(message)));
            }
            std::task::Poll::Ready(None) => return Some((*id, StreamWork::Gone)),
            std::task::Poll::Pending => {}
        }
        if slot.pending.is_some() {
            continue;
        }
        match slot.data.poll_recv(cx) {
            std::task::Poll::Ready(Some(body)) => return Some((*id, StreamWork::Body(body))),
            std::task::Poll::Ready(None) => return Some((*id, StreamWork::Gone)),
            std::task::Poll::Pending => {}
        }
    }
    None
}

/// Give every waiting credit to its owner.
///
/// The call never waits. A full event channel keeps the number for the
/// next turn, so a credit flood of the peer grows nothing.
fn deliver_stream_credit(open: &mut OpenStreams) {
    for slot in open.values_mut() {
        if slot.pending_credit == 0 {
            continue;
        }
        let bytes = slot.pending_credit;
        if slot.events.try_send(StreamEvent::Credit(bytes)).is_ok() {
            slot.pending_credit = 0;
        }
    }
}

/// What the stream gate needs about one live session.
///
/// The peer is the Device that the handshake authenticated. The gate
/// reads it from this value, never from a message of the peer.
#[derive(Clone, Copy)]
struct GatedSession<'a> {
    /// The table that holds the session.
    sessions: &'a Mutex<lptr_secure::session::SessionTable>,
    /// The Device that the handshake authenticated.
    peer_id: &'a DeviceId,
    /// The identifier of this session in the table.
    session_id: Option<lptr_secure::session::SessionId>,
    /// The gate of the Service that admitted the session.
    gate: Option<&'a StreamGate>,
    /// The bound of one write of this session.
    write_stall: Duration,
}

/// Answer one stream that the peer opened on a linked session.
///
/// The gate maps the purpose to a capability or to the grant stream.
/// It decides the answer from the trust store of this Point. The peer
/// is the Device that the handshake authenticated. No field of any
/// message reaches the decision.
///
/// The Target answers with the first data frame on that stream:
/// `stream_ack { ok: true }` or `stream_ack { ok: false, code }`. After
/// a refusal it closes the stream and starts nothing. A purpose outside
/// the table closes the stream without an answer, and the session
/// stays open.
///
/// The return value names the owner of an admitted stream: the
/// provider of a capability, or the path exchange. The caller then
/// gives that stream to its owner. An error is the reason that ends the
/// session.
///
/// A `refusal` code skips the gate and refuses the stream with that
/// code. A draining Session answers every open of the peer this way.
async fn answer_stream_open<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    stream_id: u32,
    purpose: &str,
    refusal: Option<&'static str>,
) -> Result<Option<Admitted>, SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let GatedSession {
        sessions,
        peer_id,
        session_id,
        gate,
        write_stall,
    } = *live;
    let answer = match (refusal, gate) {
        (Some(code), _) => GateAnswer::Refuse(code),
        (None, Some(gate)) => gate.answer(peer_id, purpose),
        // A session that no Service admitted holds no state to decide
        // with. It serves no stream.
        (None, None) => GateAnswer::NoGate,
    };

    // Every answer writes one line, and one line only.
    match answer {
        GateAnswer::Admit => {
            // The stream now goes to the provider of its capability.
            // This count is the start probe of the Service: a refused
            // stream never reaches it.
            if let Some(gate) = gate {
                gate.record_admitted_stream();
            }
        }
        GateAnswer::GrantWritten => {
            tracing::debug!(
                peer = %peer_id.short(),
                stream = stream_id,
                "the reverse grant stream wrote the control-link marker"
            );
        }
        GateAnswer::AdmitPath => {
            tracing::debug!(
                peer = %peer_id.short(),
                stream = stream_id,
                "the path stream goes to the path exchange"
            );
        }
        GateAnswer::Refuse(code) => log_stream_refusal(peer_id, purpose, code),
        GateAnswer::StoreFailed => {
            tracing::debug!(
                peer = %peer_id.short(),
                stream = stream_id,
                "stream closed: the trust store did not take the write"
            );
        }
        GateAnswer::UnknownPurpose => {
            tracing::debug!(
                peer = %peer_id.short(),
                stream = stream_id,
                purpose = ?bounded_purpose(purpose),
                "stream closed: the purpose is outside the table"
            );
        }
        GateAnswer::NoGate => {
            tracing::debug!(
                peer = %peer_id.short(),
                stream = stream_id,
                "stream closed: the session holds no stream gate"
            );
        }
    }

    // Build every frame of the answer under one table lock, and close
    // the refused stream in the same step.
    let frames = {
        let mut table = sessions
            .lock()
            .map_err(|_| SessionCloseReason::LockPoisoned)?;
        let session = session_by_id(&mut table, peer_id, session_id)?;
        let body = match answer {
            GateAnswer::Admit | GateAnswer::GrantWritten | GateAnswer::AdmitPath => {
                Some(StreamMsg::admit())
            }
            GateAnswer::Refuse(code) => Some(StreamMsg::refuse(code)),
            GateAnswer::UnknownPurpose | GateAnswer::NoGate | GateAnswer::StoreFailed => None,
        };
        let ack = match body {
            Some(msg) => {
                let body = encode_stream_msg(&msg).map_err(|_| SessionCloseReason::WriteFailed)?;
                Some(
                    session
                        .mux_mut()
                        .build_data_frame(stream_id, &body)
                        .map_err(|_| SessionCloseReason::ProtocolViolation)?,
                )
            }
            None => None,
        };
        // An admitted stream stays open for its provider. The reverse
        // grant stream carries the answer only, and the caller closes
        // it after the write of the grant. The path stream stays open
        // for the path exchange.
        let close = if matches!(
            answer,
            GateAnswer::Admit | GateAnswer::GrantWritten | GateAnswer::AdmitPath
        ) {
            None
        } else {
            let frame = session
                .mux()
                .build_close_stream(stream_id)
                .map_err(|_| SessionCloseReason::ProtocolViolation)?;
            // The stream is closed for this end too. No later frame of
            // that stream reaches the application.
            session.mux_mut().close_stream(stream_id);
            Some(frame)
        };
        [ack, close]
    };

    for frame in frames.iter().flatten() {
        write_session_frame(stream, key_update, frame, write_stall).await?;
    }
    Ok(match answer {
        GateAnswer::Admit => Capability::from_wire(purpose).map(Admitted::Capability),
        GateAnswer::AdmitPath => Some(Admitted::Path),
        _ => None,
    })
}

/// Find the Session of one task by its ID, active or draining.
///
/// A Session that left both slots gives the reason of its end. Another
/// active Session of the peer means a replacement. No active Session
/// means a removal.
fn session_by_id<'a>(
    table: &'a mut lptr_secure::session::SessionTable,
    peer: &DeviceId,
    id: Option<lptr_secure::session::SessionId>,
) -> Result<&'a mut lptr_secure::session::Session, SessionCloseReason> {
    let gone = if table.get(peer).is_some() {
        SessionCloseReason::SessionReplaced
    } else {
        SessionCloseReason::SessionRemoved
    };
    match id {
        Some(id) => table.get_by_id_mut(peer, id).ok_or(gone),
        None => Err(gone),
    }
}

/// Run one call on the mux of a live session.
///
/// The call holds the table lock while it works on the mux. The work is
/// one build or one counter change, and it never waits. The lock
/// therefore never covers an await.
///
/// The call fails when the session left the table, or when another
/// session took its place.
fn with_mux<T>(
    live: &GatedSession<'_>,
    work: impl FnOnce(&mut lptr_secure::mux::Mux) -> T,
) -> Result<T, SessionCloseReason> {
    let mut table = live
        .sessions
        .lock()
        .map_err(|_| SessionCloseReason::LockPoisoned)?;
    let session = session_by_id(&mut table, live.peer_id, live.session_id)?;
    Ok(work(session.mux_mut()))
}

/// Write one frame of the session and refresh the traffic keys.
///
/// The policy counts the bytes of the wire, so every frame of the
/// session passes one call.
///
/// One deadline covers the frame, its flush, and the refresh of the
/// same turn. The turn starts at the call. A peer that takes no byte
/// therefore holds the task for the `stall` bound alone.
/// The caller of a stalled write never goes on. No half frame
/// therefore stands on a session that carries more.
async fn write_session_frame<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    frame: &[u8],
    stall: Duration,
) -> Result<(), SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let deadline = tokio::time::Instant::now() + stall;
    match tokio::time::timeout_at(deadline, key_update.write_frame(stream, frame)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(SessionCloseReason::WriteFailed),
        Err(_) => return Err(SessionCloseReason::WriteStalled),
    }
    refresh_traffic_keys_by(key_update, stream, deadline).await
}

/// End a drained Session on the wire.
///
/// A loser that carries a stream of its own end drains. It closes on
/// the wire when the second end closes it. At the end of the drain the
/// last frames of this end are in the socket. The peer can still write
/// a credit frame for them. A drop of the socket at that point resets
/// the connection. The peer then loses the frames it did not read.
///
/// The call ends the write half, with the close alert of the
/// transport. It then reads the frames of the peer until the peer
/// closes. The wait ends at [`DRAIN_CLOSE_WAIT`]. A peer that holds the
/// connection open longer gets the drop.
async fn half_close_drained<S>(stream: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let close = async {
        if stream.shutdown().await.is_err() {
            return;
        }
        let mut sink = [0u8; 4096];
        while let Ok(read) = stream.read(&mut sink).await {
            if read == 0 {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN_CLOSE_WAIT, close).await;
}

/// Refresh the traffic keys of one session inside a deadline.
///
/// The refresh writes a KeyUpdate record and flushes the stream. A
/// peer that takes no byte holds that flush. The deadline ends the
/// wait, and the session closes through the stalled-write path.
///
/// The caller writes nothing after a cancelled refresh. The record of
/// that refresh therefore never reaches a later turn.
async fn refresh_traffic_keys_by<S>(
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(), SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    match tokio::time::timeout_at(deadline, update_traffic_keys(key_update, stream)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(SessionCloseReason::KeyUpdateFailed),
        Err(_) => Err(SessionCloseReason::WriteStalled),
    }
}

/// Wait for the next revocation request of a Session.
///
/// A Session without the signal waits on nothing.
async fn next_revoke(signal: &mut Option<session_lifecycle::PeerCloseSignal>) {
    match signal {
        Some(signal) => signal.requested().await,
        None => std::future::pending().await,
    }
}

/// Count the open data streams that this end opened on a mux.
fn own_stream_count(mux: &lptr_secure::mux::Mux) -> usize {
    mux.data_stream_ids()
        .into_iter()
        .filter(|id| !mux.is_peer_stream(*id))
        .count()
}

/// Close every open data stream that the peer opened on a Session.
///
/// The owner of each stream reads the close. The peer reads one close
/// frame for each stream. The streams of this end stay. The return
/// value is the number of closed streams.
async fn close_peer_streams<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    open: &mut OpenStreams,
) -> Result<usize, SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let peer_streams = with_mux(live, |mux| {
        mux.data_stream_ids()
            .into_iter()
            .filter(|id| mux.is_peer_stream(*id))
            .collect::<Vec<_>>()
    })?;
    for &stream_id in &peer_streams {
        if open.contains_key(&stream_id) {
            close_handed_stream(stream, key_update, live, open, stream_id).await?;
            continue;
        }
        // A stream with no owner closes on the mux alone.
        let frame = with_mux(live, |mux| {
            let frame = mux.build_close_stream(stream_id);
            mux.close_stream(stream_id);
            frame
        })?
        .map_err(|_| SessionCloseReason::ProtocolViolation)?;
        write_session_frame(stream, key_update, &frame, live.write_stall).await?;
    }
    Ok(peer_streams.len())
}

/// Close one handed-out stream from this end.
///
/// The owner reads the close event, the mux drops the stream, and the
/// peer reads CLOSE_STREAM. The slot leaves the table of open streams,
/// so the count returns to the stream cap.
async fn close_handed_stream<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    open: &mut OpenStreams,
    stream_id: u32,
) -> Result<(), SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let Some(slot) = open.remove(&stream_id) else {
        return Ok(());
    };
    let StreamSlot {
        data,
        control,
        events,
        ..
    } = slot;
    // The owner reads the close when it has room. A dropped sender
    // ends its stream in every case.
    let _ = events.try_send(StreamEvent::Closed);
    drop((data, events));
    let frame = with_mux(live, |mux| {
        let frame = mux.build_close_stream(stream_id);
        mux.close_stream(stream_id);
        frame
    })?
    .map_err(|_| SessionCloseReason::ProtocolViolation)?;
    let written = write_session_frame(stream, key_update, &frame, live.write_stall).await;
    // The control end drops after the write. A close of the owner also
    // watches this drop, so it returns only after the frame left.
    drop(control);
    written
}

/// Build the slot of one stream and return its handle.
///
/// The session task owns the slot. The owner of the handle sends its
/// bodies and its control messages through the two channels. It reads
/// the inbound events of the stream.
fn hand_out_stream(open: &mut OpenStreams, stream_id: u32) -> StreamHandle {
    let (data_tx, data_rx) = tokio::sync::mpsc::channel(STREAM_OUTBOUND_DEPTH);
    let (control_tx, control_rx) = tokio::sync::mpsc::channel(STREAM_CONTROL_DEPTH);
    let (event_tx, event_rx) = tokio::sync::mpsc::channel(STREAM_INBOUND_DEPTH);
    open.insert(
        stream_id,
        StreamSlot {
            data: data_rx,
            control: control_rx,
            events: event_tx,
            pending: None,
            pending_credit: 0,
        },
    );
    StreamHandle {
        id: stream_id,
        sender: StreamSender {
            data: data_tx,
            control: control_tx,
        },
        receiver: StreamReceiver { rx: event_rx },
    }
}

/// Build two stream handles whose ends meet inside this Service.
///
/// A command of the own Point runs the provider of its capability on the
/// path of a remote stream. One handle takes the part of the Controller,
/// and the other the part of the Target. Each body of one end reaches the
/// other end as one data event, in order. A credit report of one end
/// reaches the other end as credit. The credit rule of a Session holds.
/// A body waits until the other end granted room for its charge. The
/// first window is [`INITIAL_STREAM_CREDIT`]. A close sends the
/// bodies that wait first. A close of either end, a protocol violation,
/// and the drop of a handle close both ends.
pub(crate) fn local_stream_ends() -> (StreamHandle, StreamHandle) {
    let (controller_end, controller_side) = local_end();
    let (target_end, target_side) = local_end();
    let (closed, _) = tokio::sync::watch::channel(false);
    let closed = Arc::new(closed);
    let to_target = Arc::new(lptr_cap_terminal::spawn::CreditWindow::new(
        lptr_proto::INITIAL_STREAM_CREDIT,
    ));
    let to_controller = Arc::new(lptr_cap_terminal::spawn::CreditWindow::new(
        lptr_proto::INITIAL_STREAM_CREDIT,
    ));
    let LocalSide {
        data: controller_data,
        control: controller_control,
        events: controller_events,
    } = controller_side;
    let LocalSide {
        data: target_data,
        control: target_control,
        events: target_events,
    } = target_side;
    tokio::spawn(forward_local(
        LocalSide {
            data: controller_data,
            control: controller_control,
            events: target_events.clone(),
        },
        Arc::clone(&to_target),
        Arc::clone(&to_controller),
        Arc::clone(&closed),
    ));
    tokio::spawn(forward_local(
        LocalSide {
            data: target_data,
            control: target_control,
            events: controller_events,
        },
        to_controller,
        to_target,
        closed,
    ));
    drop(target_events);
    (controller_end, target_end)
}

/// The receivers of one end of a local stream, and the events of the
/// other end.
struct LocalSide {
    /// The bodies of the end.
    data: tokio::sync::mpsc::Receiver<Vec<u8>>,
    /// The control messages of the end.
    control: tokio::sync::mpsc::Receiver<StreamControl>,
    /// The events of the other end.
    events: tokio::sync::mpsc::Sender<StreamEvent>,
}

/// Build the handle of one local end and the receivers of its channels.
fn local_end() -> (StreamHandle, LocalSide) {
    let (data_tx, data_rx) = tokio::sync::mpsc::channel(STREAM_OUTBOUND_DEPTH);
    let (control_tx, control_rx) = tokio::sync::mpsc::channel(STREAM_CONTROL_DEPTH);
    let (event_tx, event_rx) = tokio::sync::mpsc::channel(STREAM_INBOUND_DEPTH);
    let handle = StreamHandle {
        id: 0,
        sender: StreamSender {
            data: data_tx,
            control: control_tx,
        },
        receiver: StreamReceiver { rx: event_rx },
    };
    let side = LocalSide {
        data: data_rx,
        control: control_rx,
        events: event_tx,
    };
    (handle, side)
}

/// Carry the bodies and the reports of one local end to the other end.
///
/// `send_window` holds the credit that the other end granted to this
/// end. `grant_window` holds the credit of this end to the other end. A
/// credit report of this end refills it, and the other end reads it as
/// credit. The task ends at a close, a violation, or the drop of either
/// end. The drop of its channels then ends the other end too.
async fn forward_local(
    mut side: LocalSide,
    send_window: Arc<lptr_cap_terminal::spawn::CreditWindow>,
    grant_window: Arc<lptr_cap_terminal::spawn::CreditWindow>,
    closed: Arc<tokio::sync::watch::Sender<bool>>,
) {
    /// One turn of the task.
    enum Step {
        /// The other end closed.
        Ended,
        /// A control message of this end, or the drop of its channel.
        Control(Option<StreamControl>),
        /// A body of this end, or the drop of its channel.
        Body(Option<Vec<u8>>),
    }
    let mut ended = closed.subscribe();
    loop {
        let step = tokio::select! {
            biased;
            _ = ended.wait_for(|closed| *closed) => Step::Ended,
            control = side.control.recv() => Step::Control(control),
            body = side.data.recv() => Step::Body(body),
        };
        match step {
            Step::Ended => break,
            Step::Control(Some(StreamControl::Consumed(bytes))) => {
                let charge = lptr_proto::data_charge(usize::try_from(bytes).unwrap_or(usize::MAX));
                grant_window.give(charge);
                if side.events.send(StreamEvent::Credit(charge)).await.is_err() {
                    break;
                }
            }
            Step::Control(Some(StreamControl::Close(answer))) => {
                // A close sends the bodies that wait first, as a Session
                // does, while the other end grants room for them.
                while let Ok(body) = side.data.try_recv() {
                    let charge = lptr_proto::data_charge(body.len());
                    let granted = tokio::select! {
                        _ = send_window.take(charge, charge) => true,
                        _ = ended.wait_for(|closed| *closed) => false,
                    };
                    if !granted || side.events.send(StreamEvent::Data(body)).await.is_err() {
                        break;
                    }
                }
                let _ = side.events.send(StreamEvent::Closed).await;
                if let Some(answer) = answer {
                    let _ = answer.send(());
                }
                break;
            }
            Step::Control(Some(StreamControl::Violation) | None) | Step::Body(None) => {
                let _ = side.events.send(StreamEvent::Closed).await;
                break;
            }
            Step::Body(Some(body)) => {
                let charge = lptr_proto::data_charge(body.len());
                // The body waits for the room that the other end granted.
                let granted = tokio::select! {
                    _ = send_window.take(charge, charge) => true,
                    _ = ended.wait_for(|closed| *closed) => false,
                };
                if !granted || side.events.send(StreamEvent::Data(body)).await.is_err() {
                    break;
                }
            }
        }
    }
    closed.send_replace(true);
}

/// Send what the credit allows, then close one handed-out stream.
///
/// The owner asked for the close, or it dropped its handle. The call
/// sends the waiting body and the bodies of the channel. The first body
/// that the credit refuses ends the flush, and the stream closes.
///
/// A peer that withholds credit therefore loses the rest of the flow,
/// and the slot leaves the table at once.
async fn flush_and_close_handed_stream<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    open: &mut OpenStreams,
    stream_id: u32,
) -> Result<(), SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    loop {
        let Some(slot) = open.get_mut(&stream_id) else {
            return Ok(());
        };
        let body = match slot.pending.take() {
            Some(body) => body,
            None => match slot.data.try_recv() {
                Ok(body) => body,
                Err(_) => break,
            },
        };
        match send_stream_body(stream, key_update, live, open, stream_id, body).await? {
            SendOutcome::Sent => {}
            // The credit of the peer holds the body. The close comes
            // first, so the body leaves with the stream.
            SendOutcome::Waiting | SendOutcome::Closed => {
                if let Some(slot) = open.get_mut(&stream_id) {
                    slot.pending = None;
                }
                break;
            }
        }
    }
    close_handed_stream(stream, key_update, live, open, stream_id).await
}

/// Send the message bodies that wait for the credit of the peer.
///
/// One stream holds at most one waiting body. The call runs at the top
/// of each turn of the session loop. A CREDIT of the peer therefore
/// moves the body on the next turn.
async fn flush_stream_bodies<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    open: &mut OpenStreams,
) -> Result<(), SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let waiting: Vec<u32> = open
        .iter()
        .filter(|(_, slot)| slot.pending.is_some())
        .map(|(id, _)| *id)
        .collect();
    for stream_id in waiting {
        let Some(body) = open
            .get_mut(&stream_id)
            .and_then(|slot| slot.pending.take())
        else {
            continue;
        };
        match send_stream_body(stream, key_update, live, open, stream_id, body).await? {
            SendOutcome::Sent => {}
            SendOutcome::Waiting => {}
            SendOutcome::Closed => {
                close_handed_stream(stream, key_update, live, open, stream_id).await?;
            }
        }
    }
    Ok(())
}

/// What one body of a stream handle reached.
enum SendOutcome {
    /// The frame left this end.
    Sent,
    /// The body waits for the credit of the peer.
    Waiting,
    /// The body does not fit the protocol. The stream ends.
    Closed,
}

/// Send one message body of a stream handle as a DATA frame.
///
/// A body over the credit of the stream goes back to the slot and waits
/// there. A body that no frame can carry ends the stream: the session
/// stays open, and the owner reads the close.
async fn send_stream_body<S>(
    stream: &mut S,
    key_update: &mut lptr_secure::KeyUpdatePolicy,
    live: &GatedSession<'_>,
    open: &mut OpenStreams,
    stream_id: u32,
    body: Vec<u8>,
) -> Result<SendOutcome, SessionCloseReason>
where
    S: tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let built = with_mux(live, |mux| mux.build_data_frame(stream_id, &body))?;
    match built {
        Ok(frame) => {
            write_session_frame(stream, key_update, &frame, live.write_stall).await?;
            Ok(SendOutcome::Sent)
        }
        Err(lptr_secure::SecureError::NoSendCredit { .. }) => {
            if let Some(slot) = open.get_mut(&stream_id) {
                slot.pending = Some(body);
            }
            Ok(SendOutcome::Waiting)
        }
        Err(error) => {
            lptr_log::emit!(
                lptr_log::catalog::STREAM_BODY_WITHOUT_FRAME,
                error = error,
                peer = lptr_log::ShortId::new(live.peer_id.short()),
                stream = stream_id
            );
            Ok(SendOutcome::Closed)
        }
    }
}

/// Log one refusal of the stream gate.
///
/// The line carries the short ID of the peer, the stream purpose, and
/// the code. It carries no part of the request. The peer names the
/// purpose, so the line holds the visible form of that name alone.
/// The code comes from the gate of this Point.
pub fn log_stream_refusal(peer: &DeviceId, purpose: &str, code: &str) {
    tracing::debug!(
        peer = %peer.short(),
        purpose = %bounded_purpose(purpose),
        code = %code,
        "link refused"
    );
}

/// The log form of a stream purpose.
///
/// The purpose of an unknown stream is text of the peer. The log takes
/// at most [`PURPOSE_LOG_LIMIT`] characters of it, so one line stays
/// one line.
fn bounded_purpose(purpose: &str) -> String {
    lptr_trust::sanitize::visible_for_log(purpose, PURPOSE_LOG_LIMIT)
}

/// Run the read/write loop for an established linked session.
///
/// Both inbound and outbound sessions call this function. The task does
/// four things:
///
/// - It reads frames from the TLS stream and dispatches them through the mux.
/// - It answers each inbound PING with a PONG.
/// - It accepts [`SessionCmd`] commands to send outbound PINGs.
/// - It removes the session from the table on close, error, or violation.
///
/// The caller captures both values from one Session before registration can change.
/// Pass `(session.id(), session.established_at())` as the third argument.
/// Cleanup matches only the ID. The timestamp remains available for timing and logs.
///
/// The caller then inserts the session and channel before spawning this function.
/// Cleanup removes only entries that still belong to this task.
/// It releases the TLS stream before it emits the close record.
/// A table invalidation cancels the whole loop, including a pending write or flush.
///
/// The third argument replaces the old timestamp-only argument.
/// Existing callers must capture both values from their own Session.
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
    session: (lptr_secure::session::SessionId, Instant),
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let (session_id, established) = session;
    let context = SessionTaskContext::registered(
        &peer_id,
        session_id,
        established,
        &sessions,
        &session_channels,
    );
    run_session_with_policy_inner(
        stream,
        peer_id,
        context,
        sessions,
        session_channels,
        cmd_rx,
        lptr_secure::KeyUpdatePolicy::new(),
    )
    .await;
}

/// Run the session loop with a chosen key update policy. Test use only.
///
/// The triggers of the specification are one gigabyte and one hour. A
/// test crosses neither one in a reasonable time. This entry point takes
/// a policy with lowered triggers. A case can then drive the key update
/// of the real session task.
///
/// Capture both values from one Session before registration can change.
/// Pass `(session.id(), session.established_at())` as the third argument.
/// Cleanup matches only the ID. The timestamp remains available for timing and logs.
/// The third argument replaces the old timestamp-only argument.
///
/// The `test-util` feature holds this function. The default feature set
/// leaves it out, and no build of this repository asks for every
/// feature. A build that asks for the feature holds the function in
/// every profile.
#[cfg(any(test, feature = "test-util"))]
pub async fn run_session_with_policy<S>(
    stream: S,
    peer_id: DeviceId,
    session: (lptr_secure::session::SessionId, Instant),
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
    key_update: lptr_secure::KeyUpdatePolicy,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    let (session_id, established) = session;
    let context = SessionTaskContext::registered(
        &peer_id,
        session_id,
        established,
        &sessions,
        &session_channels,
    );
    run_session_with_policy_inner(
        stream,
        peer_id,
        context,
        sessions,
        session_channels,
        cmd_rx,
        key_update,
    )
    .await;
}

/// The body of the session loop. Both entry points call it.
///
/// The call returns the reason of the end. Session admission reads it to
/// tell an end at the cancel signal from an end for another reason.
///
/// The policy comes from the caller, and the loop writes every frame
/// through it. The write and the count are therefore one call. No arm of
/// the loop can put a frame on the stream without a count.
async fn run_session_with_policy_inner<S>(
    mut stream: S,
    peer_id: DeviceId,
    context: SessionTaskContext,
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    session_channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>>,
    mut cmd_rx: tokio::sync::mpsc::Receiver<SessionCmd>,
    mut key_update: lptr_secure::KeyUpdatePolicy,
) -> SessionCloseReason
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + lptr_secure::TrafficKeys,
{
    use lptr_secure::session::{FrameReader, SessionId};
    let SessionTaskContext {
        id: session_id,
        established,
        terminal,
        is_dialer,
        invalidation,
        mut channel_identity,
        gate,
        cancel,
        peer_close,
        write_stall,
        changes,
        #[cfg(any(test, feature = "test-util"))]
        credit_hold,
    } = context;
    // A revocation reaches the end arm of the loop first. That arm
    // ends a Session with no stream of this end at once, so a held
    // write never delays it. Else it hands the close of the streams
    // of the peer to the loop.
    let peer_close_answer = peer_close
        .as_ref()
        .map(session_lifecycle::PeerCloseSignal::answer);
    let mut peer_close = peer_close;
    let close_peer_streams_now = tokio::sync::Notify::new();
    let close_peer_streams_now = &close_peer_streams_now;

    // Pending PONG waiters keyed by token.
    let mut pong_waiters: PongWaiters = HashMap::new();
    // The open reverse grant stream of this session, with the request
    // that waits for its answer. One session carries at most one.
    let mut grant_waiter: Option<(u32, tokio::sync::oneshot::Sender<GrantStreamAnswer>)> = None;
    // The next wire token of this session. Each probe takes its own
    // token, so a second request never replaces the waiter of the first.
    let mut next_token: u64 = 1;
    // The streams that this end handed to an owner. The mux cap bounds
    // the table, and every exit path of a stream removes its entry.
    let mut open_streams: OpenStreams = HashMap::new();
    // Where the next read of the stream table starts. The cursor moves
    // after each message, so one busy stream starves no other stream.
    let mut stream_cursor: usize = 0;

    // Admission captures the signal before publishing the session. This closes the race
    // where immediate replacement removes the table entry before the task can subscribe.
    let state = match (is_dialer, invalidation) {
        (Some(is_dialer), Some(invalidation)) => Ok((is_dialer, invalidation)),
        _ => (|| {
            let mut st = sessions
                .lock()
                .map_err(|_| SessionCloseReason::LockPoisoned)?;
            let session = session_by_id(&mut st, &peer_id, session_id)?;
            let ch = session_channels
                .lock()
                .map_err(|_| SessionCloseReason::LockPoisoned)?;
            channel_identity = ch.get(&peer_id).map(tokio::sync::mpsc::Sender::downgrade);
            Ok((session.is_initiator(), session.invalidation_receiver()))
        })(),
    };
    // Whether a frame of the peer arrived on this session.
    let mut peer_frame_seen = false;
    // The failure of the dial before the first frame of the peer.
    let mut dial_failure: Option<ProbeFailure> = None;
    // The frame reader of this stream. It holds the bytes of the frame in
    // progress, so the loop can drop the read future on any turn. Two
    // other arms of the select below win from time to time, and each one
    // drops that future.
    let mut reader = FrameReader::new();
    // A read of the peer that the timer arm took without a wait. The read
    // arm hands it on first, so the frame keeps its place in the order.
    let mut waiting_read: Option<Result<Vec<u8>, lptr_secure::SecureError>> = None;
    // The liveness probe of this Session. Only a linked Session runs this
    // loop, so a link-only Session never sends a PING.
    let mut liveness = Liveness::new(tokio::time::Instant::now(), LIVENESS_IDLE, LIVENESS_IDLES);

    let reason = match state {
        Err(reason) => reason,
        Ok((is_dialer, mut invalidated)) => {
            let session_loop = async {
                loop {
                    // The time trigger needs a wake-up. It shares the wake-up of
                    // the liveness probe. It never fires without an application
                    // record since the last key install. The wait then rests on
                    // the far deadline below.
                    let key_update_at = key_update
                        .time_deadline()
                        .unwrap_or_else(|| tokio::time::Instant::now() + lptr_secure::TIME_TRIGGER);
                    // The streams of this session start each turn. A
                    // body that waited for credit goes out. A credit
                    // that waited for room reaches its owner.
                    {
                        let live = GatedSession {
                            sessions: sessions.as_ref(),
                            peer_id: &peer_id,
                            session_id,
                            gate: gate.as_ref(),
                            write_stall,
                        };
                        // A draining Session closes after its last data
                        // stream. Every event that ends a stream passes
                        // this loop, so the check here sees each end.
                        if matches!(with_mux(&live, |mux| mux.is_drained()), Ok(true)) {
                            break SessionCloseReason::Drained;
                        }
                        if let Err(reason) = flush_stream_bodies(
                            &mut stream,
                            &mut key_update,
                            &live,
                            &mut open_streams,
                        )
                        .await
                        {
                            break reason;
                        }
                        deliver_stream_credit(&mut open_streams);
                    }
                    tokio::select! {
                        read_result = next_read(&mut waiting_read, &mut reader, &mut stream) => {
                            let frame = match read_result {
                                Ok(f) => f,
                                // EOF, an I/O error, or an empty frame: the session ends.
                                Err(error) => {
                                    // Only the alert is a refusal. A plain close, a
                                    // reset, or a peer crash ends the dial as a
                                    // failed connection. Both answers reach the
                                    // request that started the dial.
                                    let reason = SessionCloseReason::from_read(&error);
                                    if is_dialer && !peer_frame_seen {
                                        dial_failure = Some(probe_failure_before_first_frame(error));
                                    }
                                    break reason;
                                }
                            };
                            peer_frame_seen = true;
                            liveness.frame(tokio::time::Instant::now());

                            // Dispatch the frame through the mux of this session.
                            let event = {
                                let mut st = match sessions.lock() {
                                    Ok(g) => g,
                                    Err(_) => break SessionCloseReason::LockPoisoned,
                                };
                                let session = match session_by_id(&mut st, &peer_id, session_id) {
                                    Ok(s) => s,
                                    Err(reason) => break reason,
                                };
                                session.mux_mut().process_frame(&frame)
                            };

                            match event {
                                Ok(Some(lptr_secure::mux::MuxEvent::Ping { token })) => {
                                    // Build and send a PONG reply.
                                    let reply = {
                                        let mut st = match sessions.lock() {
                                            Ok(g) => g,
                                            Err(_) => break SessionCloseReason::LockPoisoned,
                                        };
                                        let session = match session_by_id(&mut st, &peer_id, session_id) {
                                            Ok(s) => s,
                                            Err(reason) => break reason,
                                        };
                                        session.mux_mut().build_pong(token)
                                    };
                                    match reply {
                                        Ok(frame) => {
                                            // The policy writes the frame and counts
                                            // the bytes of the wire in one call.
                                            if let Err(reason) = write_session_frame(
                                                &mut stream,
                                                &mut key_update,
                                                &frame,
                                                write_stall,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                        Err(_) => break SessionCloseReason::ProtocolViolation,
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::Pong(ping_result))) => {
                                    // The PONG is a frame, so the probe
                                    // above already started a new silence.
                                    // Notify the waiting ping probe.
                                    if let Some(tx) = pong_waiters.remove(&ping_result.token) {
                                        let _ = tx.send(Ok(ping_result.rtt));
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::StreamOpened {
                                    stream_id,
                                    purpose,
                                })) => {
                                    // The gate decides every stream of a
                                    // linked Session. The peer is the one
                                    // that the handshake authenticated.
                                    let live = GatedSession {
                                        sessions: sessions.as_ref(),
                                        peer_id: &peer_id,
                                        session_id,
                                        gate: gate.as_ref(),
                                        write_stall,
                                    };
                                    let gated = answer_stream_open(
                                        &mut stream,
                                        &mut key_update,
                                        &live,
                                        stream_id,
                                        &purpose,
                                        None,
                                    )
                                    .await;
                                    let admitted = match gated {
                                        Ok(admitted) => admitted,
                                        Err(reason) => break reason,
                                    };
                                    // The provider of the capability
                                    // owns the stream from here. A
                                    // capability without a handler
                                    // closes its stream.
                                    if let Some(admitted) = admitted {
                                        let handle =
                                            hand_out_stream(&mut open_streams, stream_id);
                                        let served = gate
                                            .as_ref()
                                            .is_some_and(|gate| match admitted {
                                                Admitted::Capability(capability) => {
                                                    gate.serve(capability, handle, &peer_id)
                                                }
                                                Admitted::Path => gate.serve_path(
                                                    handle,
                                                    &peer_id,
                                                    channel_identity.clone(),
                                                ),
                                            });
                                        if !served
                                            && let Err(reason) = close_handed_stream(
                                                &mut stream,
                                                &mut key_update,
                                                &live,
                                                &mut open_streams,
                                                stream_id,
                                            )
                                            .await
                                        {
                                            break reason;
                                        }
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::OpenRefused {
                                    stream_id,
                                    purpose,
                                })) => {
                                    // The peer opened a stream on this
                                    // draining Session. The gate refuses
                                    // it, and nothing starts for it.
                                    let live = GatedSession {
                                        sessions: sessions.as_ref(),
                                        peer_id: &peer_id,
                                        session_id,
                                        gate: gate.as_ref(),
                                        write_stall,
                                    };
                                    if let Err(reason) = answer_stream_open(
                                        &mut stream,
                                        &mut key_update,
                                        &live,
                                        stream_id,
                                        &purpose,
                                        Some(lptr_ipc::ERR_SESSION_DRAINING),
                                    )
                                    .await
                                    {
                                        break reason;
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::Data { stream_id, data }))
                                    if grant_waiter
                                        .as_ref()
                                        .is_some_and(|(open, _)| *open == stream_id) =>
                                {
                                    // The answer of the gate of the peer
                                    // on the reverse grant stream. The
                                    // request writes the grant on it.
                                    if let Some((_, reply)) = grant_waiter.take() {
                                        let _ = reply.send(grant_stream_answer(&data));
                                    }
                                    // The flow of that stream ends here.
                                    let close = {
                                        let mut st = match sessions.lock() {
                                            Ok(g) => g,
                                            Err(_) => break SessionCloseReason::LockPoisoned,
                                        };
                                        let session = match session_by_id(&mut st, &peer_id, session_id) {
                                            Ok(s) => s,
                                            Err(reason) => break reason,
                                        };
                                        let frame = session.mux().build_close_stream(stream_id);
                                        session.mux_mut().close_stream(stream_id);
                                        frame
                                    };
                                    match close {
                                        Ok(frame) => {
                                            if let Err(reason) = write_session_frame(
                                                &mut stream,
                                                &mut key_update,
                                                &frame,
                                                write_stall,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                        Err(_) => break SessionCloseReason::ProtocolViolation,
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::StreamClosed { stream_id }))
                                    if grant_waiter
                                        .as_ref()
                                        .is_some_and(|(open, _)| *open == stream_id) =>
                                {
                                    // The peer closed the stream without
                                    // an answer. The request writes
                                    // nothing.
                                    if let Some((_, reply)) = grant_waiter.take() {
                                        let _ = reply.send(GrantStreamAnswer::NoAnswer);
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::Data { stream_id, data }))
                                    if open_streams.contains_key(&stream_id) =>
                                {
                                    // The body goes to the owner of the
                                    // stream. The credit bounds the bytes
                                    // that wait here, and the channel
                                    // depth bounds the frames.
                                    let Some(slot) = open_streams.get_mut(&stream_id) else {
                                        break SessionCloseReason::ProtocolViolation;
                                    };
                                    match slot.events.try_send(StreamEvent::Data(data)) {
                                        Ok(()) => {}
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            // The peer sent more frames
                                            // than the bound of the
                                            // stream. The session closes.
                                            tracing::debug!(
                                                peer = %peer_id.short(),
                                                stream = stream_id,
                                                "the stream holds too many unread frames"
                                            );
                                            break SessionCloseReason::ProtocolViolation;
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                            // The owner dropped its
                                            // handle. The stream ends.
                                            let live = GatedSession {
                                                sessions: sessions.as_ref(),
                                                peer_id: &peer_id,
                                                session_id,
                                                gate: gate.as_ref(),
                                                write_stall,
                                            };
                                            if let Err(reason) = close_handed_stream(
                                                &mut stream,
                                                &mut key_update,
                                                &live,
                                                &mut open_streams,
                                                stream_id,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::StreamClosed { stream_id }))
                                    if open_streams.contains_key(&stream_id) =>
                                {
                                    // The peer closed the stream. The
                                    // slot leaves, and the owner reads
                                    // the close.
                                    if let Some(slot) = open_streams.remove(&stream_id) {
                                        let _ = slot.events.try_send(StreamEvent::Closed);
                                    }
                                }
                                Ok(Some(lptr_secure::mux::MuxEvent::Credit {
                                    stream_id,
                                    bytes,
                                })) => {
                                    // The mux already raised the counter.
                                    // The owner reads the number, and the
                                    // waiting body goes out on the next
                                    // turn.
                                    if let Some(slot) = open_streams.get_mut(&stream_id) {
                                        slot.pending_credit =
                                            slot.pending_credit.saturating_add(bytes);
                                    }
                                }
                                Ok(Some(_)) => {
                                    // The other events carry no work of
                                    // this session. Ignore them.
                                }
                                Ok(None) => {} // No event from this frame.
                                Err(_) => break SessionCloseReason::ProtocolViolation,
                            }
                        }
                        // The two timers of this Session share one
                        // wake-up. A due key update runs first, so the
                        // order of the two never rests on chance.
                        _ = tokio::time::sleep_until(liveness.deadline().min(key_update_at)) => {
                            let now = tokio::time::Instant::now();
                            if now >= key_update_at {
                                // The refresh flushes the stream, so it is
                                // a write of this session. The bound of one
                                // write covers it.
                                let deadline = now + write_stall;
                                if let Err(reason) = refresh_traffic_keys_by(
                                    &mut key_update,
                                    &mut stream,
                                    deadline,
                                )
                                .await
                                {
                                    break reason;
                                }
                                continue;
                            }
                            // A late wake can find this deadline and
                            // frames of the peer that wait. The loop reads
                            // one frame without a wait before it judges the
                            // silence, and that frame starts a new silence.
                            // The read arm then hands it on.
                            if waiting_read.is_none()
                                && let Ok(read) = tokio::time::timeout(
                                    Duration::ZERO,
                                    reader.read_frame(&mut stream),
                                )
                                .await
                            {
                                if read.is_ok() {
                                    liveness.frame(tokio::time::Instant::now());
                                }
                                waiting_read = Some(read);
                            }
                            if waiting_read.is_some() {
                                continue;
                            }
                            // The peer sent no frame for one more idle
                            // time.
                            if liveness.step() == LivenessStep::Close {
                                break SessionCloseReason::PeerSilent;
                            }
                            // The PING takes the next token of this
                            // Session, so it never answers a waiting
                            // probe. No caller waits for its PONG.
                            let token = next_token;
                            next_token = next_token.wrapping_add(1);
                            let live = GatedSession {
                                sessions: sessions.as_ref(),
                                peer_id: &peer_id,
                                session_id,
                                gate: gate.as_ref(),
                                write_stall,
                            };
                            let frame = match with_mux(&live, |mux| mux.build_ping(token)) {
                                Ok(Ok(frame)) => frame,
                                Ok(Err(_)) => break SessionCloseReason::ProtocolViolation,
                                Err(reason) => break reason,
                            };
                            if let Err(reason) = write_session_frame(
                                &mut stream,
                                &mut key_update,
                                &frame,
                                write_stall,
                            )
                            .await
                            {
                                break reason;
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
                                            Err(_) => break SessionCloseReason::LockPoisoned,
                                        };
                                        let session = match session_by_id(&mut st, &peer_id, session_id) {
                                            Ok(s) => s,
                                            Err(reason) => break reason,
                                        };
                                        session.mux_mut().build_ping(token)
                                    };
                                    match probe {
                                        Ok(frame) => {
                                            // The policy writes the frame and counts
                                            // the bytes of the wire in one call.
                                            // One deadline covers the probe and the
                                            // refresh that follows it.
                                            let deadline =
                                                tokio::time::Instant::now() + write_stall;
                                            let written = tokio::time::timeout_at(
                                                deadline,
                                                key_update.write_frame(&mut stream, &frame),
                                            )
                                            .await;
                                            let Ok(written) = written else {
                                                // The peer took no byte of the probe
                                                // inside the bound. The aftermath
                                                // answers this request.
                                                insert_pong_waiter(&mut pong_waiters, &peer_id, token, reply);
                                                break SessionCloseReason::WriteStalled;
                                            };
                                            if let Err(error) = written {
                                                let mut reason = SessionCloseReason::WriteFailed;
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
                                                    if matches!(failure, lptr_secure::SecureError::PeerRejected) {
                                                        reason = SessionCloseReason::PeerRejected;
                                                    }
                                                    dial_failure =
                                                        Some(probe_failure_before_first_frame(failure));
                                                }
                                                // The aftermath answers this request
                                                // after the table cleanup.
                                                insert_pong_waiter(&mut pong_waiters, &peer_id, token, reply);
                                                break reason;
                                            }
                                            insert_pong_waiter(&mut pong_waiters, &peer_id, token, reply);
                                            if let Err(reason) = refresh_traffic_keys_by(
                                                &mut key_update,
                                                &mut stream,
                                                deadline,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                        Err(_) => break SessionCloseReason::ProtocolViolation,
                                    }
                                }
                                Some(SessionCmd::OpenGrantStream { reply }) => {
                                    // One session carries one reverse
                                    // grant stream. A second request
                                    // gets no answer and writes nothing.
                                    if grant_waiter.is_some() {
                                        let _ = reply.send(GrantStreamAnswer::NoAnswer);
                                        continue;
                                    }
                                    let opened = {
                                        let mut st = match sessions.lock() {
                                            Ok(g) => g,
                                            Err(_) => break SessionCloseReason::LockPoisoned,
                                        };
                                        let session = match session_by_id(&mut st, &peer_id, session_id) {
                                            Ok(s) => s,
                                            Err(reason) => break reason,
                                        };
                                        session
                                            .mux_mut()
                                            .open_stream(GRANT_STREAM_PURPOSE)
                                            .and_then(|stream_id| {
                                                session
                                                    .mux()
                                                    .build_open_stream(
                                                        stream_id,
                                                        GRANT_STREAM_PURPOSE,
                                                    )
                                                    .map(|frame| (stream_id, frame))
                                            })
                                    };
                                    let (stream_id, frame) = match opened {
                                        Ok(opened) => opened,
                                        // A stale request met the drain. The Session
                                        // stays and the caller reads that it ended.
                                        Err(lptr_secure::SecureError::SessionDraining) => {
                                            let _ = reply.send(GrantStreamAnswer::SessionEnded);
                                            continue;
                                        }
                                        Err(_) => break SessionCloseReason::ProtocolViolation,
                                    };
                                    if let Err(reason) = write_session_frame(
                                        &mut stream,
                                        &mut key_update,
                                        &frame,
                                        write_stall,
                                    )
                                    .await
                                    {
                                        break reason;
                                    }
                                    grant_waiter = Some((stream_id, reply));
                                }
                                Some(SessionCmd::OpenStream { purpose, reply }) => {
                                    let live = GatedSession {
                                        sessions: sessions.as_ref(),
                                        peer_id: &peer_id,
                                        session_id,
                                        gate: gate.as_ref(),
                                        write_stall,
                                    };
                                    let opened = match with_mux(&live, |mux| {
                                        mux.open_stream(&purpose).and_then(|stream_id| {
                                            mux.build_open_stream(stream_id, &purpose)
                                                .map(|frame| (stream_id, frame))
                                        })
                                    }) {
                                        Ok(opened) => opened,
                                        Err(reason) => {
                                            let _ = reply.send(Err(StreamError::SessionEnded));
                                            break reason;
                                        }
                                    };
                                    // A mux that refuses the stream leaves
                                    // the session open. The caller reads
                                    // the refusal.
                                    let (stream_id, frame) = match opened {
                                        Ok(opened) => opened,
                                        Err(error) => {
                                            let _ = reply.send(Err(StreamError::Refused {
                                                detail: error.to_string(),
                                            }));
                                            continue;
                                        }
                                    };
                                    if let Err(mut reason) = write_session_frame(
                                        &mut stream,
                                        &mut key_update,
                                        &frame,
                                        write_stall,
                                    )
                                    .await
                                    {
                                        // The listener checks the key of
                                        // the dialer after the handshake
                                        // of the dialer. Its refusal
                                        // therefore waits in the stream,
                                        // and one read brings it out.
                                        let mut failed = StreamError::SessionEnded;
                                        if is_dialer && !peer_frame_seen {
                                            let alert =
                                                lptr_secure::session::refusal_after_write_failure(
                                                    &mut stream,
                                                    lptr_secure::SecureError::Io {
                                                        context: "write the stream open".to_string(),
                                                        source: std::io::Error::from(
                                                            std::io::ErrorKind::BrokenPipe,
                                                        ),
                                                    },
                                                )
                                                .await;
                                            if matches!(
                                                alert,
                                                lptr_secure::SecureError::PeerRejected
                                            ) {
                                                reason = SessionCloseReason::PeerRejected;
                                                failed = StreamError::PeerRejected;
                                            }
                                            let probe = probe_failure_before_first_frame(alert);
                                            if matches!(failed, StreamError::SessionEnded) {
                                                failed = stream_error_of(Some(&probe));
                                            }
                                            dial_failure = Some(probe);
                                        }
                                        let _ = reply.send(Err(failed));
                                        break reason;
                                    }
                                    let handle = hand_out_stream(&mut open_streams, stream_id);
                                    if reply.send(Ok(handle)).is_err() {
                                        // The caller left. The stream
                                        // closes at once.
                                        let live = GatedSession {
                                            sessions: sessions.as_ref(),
                                            peer_id: &peer_id,
                                            session_id,
                                            gate: gate.as_ref(),
                                            write_stall,
                                        };
                                        if let Err(reason) = close_handed_stream(
                                            &mut stream,
                                            &mut key_update,
                                            &live,
                                            &mut open_streams,
                                            stream_id,
                                        )
                                        .await
                                        {
                                            break reason;
                                        }
                                    }
                                }
                                None => break SessionCloseReason::CommandChannelClosed,
                            }
                        }
                        () = close_peer_streams_now.notified() => {
                            // A grant revocation closes the streams that
                            // the peer opened. The streams of this end stay.
                            let live = GatedSession {
                                sessions: sessions.as_ref(),
                                peer_id: &peer_id,
                                session_id,
                                gate: gate.as_ref(),
                                write_stall,
                            };
                            let closed = match close_peer_streams(
                                &mut stream,
                                &mut key_update,
                                &live,
                                &mut open_streams,
                            )
                            .await
                            {
                                Ok(closed) => closed,
                                Err(reason) => break reason,
                            };
                            let own = match with_mux(&live, |mux| own_stream_count(mux)) {
                                Ok(own) => own,
                                Err(reason) => break reason,
                            };
                            // The last stream of this end can end in the
                            // meantime. The Session then ends, as before.
                            if own == 0 {
                                if let Some(answer) = &peer_close_answer {
                                    answer.ended_by_revoke();
                                }
                                break SessionCloseReason::SessionRemoved;
                            }
                            if let Some(answer) = &peer_close_answer {
                                answer.keep();
                            }
                            tracing::debug!(
                                peer = %peer_id.short(),
                                session_id = session_id.map(SessionId::as_u64),
                                closed,
                                own,
                                "a revoke closed the streams of the peer; the session stays for the streams of this end"
                            );
                        }
                        (stream_id, work) = next_stream_message(&mut open_streams, &mut stream_cursor) => {
                            let live = GatedSession {
                                sessions: sessions.as_ref(),
                                peer_id: &peer_id,
                                session_id,
                                gate: gate.as_ref(),
                                write_stall,
                            };
                            match work {
                                StreamWork::Body(body) => {
                                    let outcome = send_stream_body(
                                        &mut stream,
                                        &mut key_update,
                                        &live,
                                        &mut open_streams,
                                        stream_id,
                                        body,
                                    )
                                    .await;
                                    match outcome {
                                        Ok(SendOutcome::Sent | SendOutcome::Waiting) => {}
                                        Ok(SendOutcome::Closed) => {
                                            if let Err(reason) = close_handed_stream(
                                                &mut stream,
                                                &mut key_update,
                                                &live,
                                                &mut open_streams,
                                                stream_id,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                        Err(reason) => break reason,
                                    }
                                }
                                StreamWork::Control(StreamControl::Consumed(bytes)) => {
                                    // The owner handed one message on.
                                    // The peer may send that frame
                                    // again, with the charge of a frame.
                                    let granted = lptr_secure::mux::data_charge(bytes as usize);
                                    // A case holds the credit write of
                                    // the dialer here.
                                    #[cfg(any(test, feature = "test-util"))]
                                    if is_dialer && let Some(hold) = credit_hold {
                                        tokio::time::sleep(hold).await;
                                    }
                                    let built = match with_mux(&live, |mux| {
                                        mux.build_credit(stream_id, granted)
                                    }) {
                                        Ok(built) => built,
                                        Err(reason) => break reason,
                                    };
                                    match built {
                                        Ok(Some(frame)) => {
                                            if let Err(reason) = write_session_frame(
                                                &mut stream,
                                                &mut key_update,
                                                &frame,
                                                write_stall,
                                            )
                                            .await
                                            {
                                                break reason;
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(_) => break SessionCloseReason::ProtocolViolation,
                                    }
                                }
                                StreamWork::Control(StreamControl::Violation) => {
                                    // The owner read a message that the
                                    // protocol does not allow.
                                    tracing::debug!(
                                        peer = %peer_id.short(),
                                        stream = stream_id,
                                        "the owner of the stream reported a protocol violation"
                                    );
                                    break SessionCloseReason::ProtocolViolation;
                                }
                                StreamWork::Control(StreamControl::Close(written)) => {
                                    // The owner closed the stream. It
                                    // learns that the close is on the
                                    // wire only after the write.
                                    if let Err(reason) = flush_and_close_handed_stream(
                                        &mut stream,
                                        &mut key_update,
                                        &live,
                                        &mut open_streams,
                                        stream_id,
                                    )
                                    .await
                                    {
                                        break reason;
                                    }
                                    if let Some(written) = written {
                                        let _ = written.send(());
                                    }
                                }
                                StreamWork::Gone => {
                                    // The owner dropped its handle.
                                    if let Err(reason) = flush_and_close_handed_stream(
                                        &mut stream,
                                        &mut key_update,
                                        &live,
                                        &mut open_streams,
                                        stream_id,
                                    )
                                    .await
                                    {
                                        break reason;
                                    }
                                }
                            }
                        }
                    }
                }
            };
            // A Session without a connection signal waits on nothing here.
            let cancelled = async move {
                match cancel {
                    Some(signal) => session_lifecycle::wait_for_cancel(signal).await,
                    None => std::future::pending().await,
                }
            };
            let end_sessions = Arc::clone(&sessions);
            let end_peer = peer_id.clone();
            let end_answer = peer_close_answer.clone();
            let ending = async move {
                tokio::pin!(cancelled);
                loop {
                    tokio::select! {
                        biased;
                        _ = invalidated.changed() => {
                            return match *invalidated.borrow() {
                                Some(lptr_secure::session::SessionInvalidation::Replaced) => SessionCloseReason::SessionReplaced,
                                _ => SessionCloseReason::SessionRemoved,
                            };
                        }
                        () = &mut cancelled => return SessionCloseReason::SessionRemoved,
                        () = next_revoke(&mut peer_close) => {
                            // A Session that carries a stream of this end
                            // stays. Every other Session ends here.
                            let own = end_sessions.lock().ok().and_then(|mut table| {
                                session_by_id(&mut table, &end_peer, session_id)
                                    .ok()
                                    .map(|session| own_stream_count(session.mux()))
                            });
                            if own.is_some_and(|own| own > 0) {
                                close_peer_streams_now.notify_one();
                            } else {
                                if let Some(answer) = &end_answer {
                                    answer.ended_by_revoke();
                                }
                                return SessionCloseReason::SessionRemoved;
                            }
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                reason = ending => reason,
                reason = session_loop => reason,
            }
        }
    };
    // A published managed request cannot stay active after its task selects a terminal reason.
    if let Some(terminal) = &terminal {
        terminal.retire(dial_failure.clone());
    }
    // Table removal requests closure; it does not own or drop the TLS stream.
    let table_cleanup_complete = if let Ok(mut st) = sessions.lock() {
        if let Some(id) = session_id
            && st.remove_if_id(&peer_id, id)
            && let Some(changes) = &changes
        {
            changes.publish_session(&st, &peer_id);
        }
        true
    } else {
        false
    };
    // Match the channel itself. An earlier invalidation can already have removed our table entry.
    let channel_cleanup_complete = if let Ok(mut ch) = session_channels.lock() {
        if let Some(identity) = channel_identity.and_then(|sender| sender.upgrade())
            && ch
                .get(&peer_id)
                .is_some_and(|sender| identity.same_channel(sender))
        {
            ch.remove(&peer_id);
        }
        true
    } else {
        false
    };
    drop(reader);
    if matches!(reason, SessionCloseReason::Drained) {
        half_close_drained(&mut stream).await;
    }
    drop(stream);
    if let Some(terminal) = &terminal {
        terminal.finish(dial_failure.clone());
    }
    // No sender can keep this network task alive. Shared terminal results answer later requests.
    cmd_rx.close();
    for waiter in pong_waiters.into_values() {
        if let Some(failure) = &dial_failure {
            let _ = waiter.send(Err(failure.clone()));
        }
    }
    // Drain the commands that arrived after the last poll of the loop.
    // Each one gets the answer of a session that is gone.
    while let Ok(command) = cmd_rx.try_recv() {
        match command {
            SessionCmd::PingProbe { reply } => {
                if let Some(failure) = &dial_failure {
                    let _ = reply.send(Err(failure.clone()));
                }
            }
            SessionCmd::OpenGrantStream { reply } => {
                // The Session is gone, so the peer reads no request.
                let _ = reply.send(GrantStreamAnswer::SessionEnded);
            }
            SessionCmd::OpenStream { reply, .. } => {
                // The Session is gone, so no stream can open. The
                // reason of the end follows, so the caller tells a
                // refusal of the peer from a lost connection.
                let _ = reply.send(Err(stream_error_of(dial_failure.as_ref())));
            }
        }
    }
    drop(cmd_rx);
    tracing::debug!(
        peer = %peer_id.short(),
        session = ?established,
        session_id = session_id.map(SessionId::as_u64),
        reason = reason.as_str(),
        table_cleanup_complete,
        channel_cleanup_complete,
        "linked session closed"
    );
    reason
}

// ---------------------------------------------------------------------------
// Outbound dial
// ---------------------------------------------------------------------------

/// Errors from the outbound dial.
///
/// A later release can add a variant, so a match outside this crate
/// needs a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum DialError {
    /// Another dial of the peer holds its admission or its Session.
    ///
    /// One dial of this end runs the admission of a peer at a time. The
    /// error comes when the admission place of that dial is taken. It
    /// also comes when the wait for the Session of another dial ends
    /// with no Session. A dial for a named network gives it when each of
    /// its dials ended on a Session that closed.
    AdmissionBusy,
    /// The peer is not in the trust store.
    NoLink,
    /// No address is available for the peer.
    NoAddress,
    /// The connection to the peer failed.
    ///
    /// One of four events occurred. The TCP connect failed, or the
    /// connection closed during the handshake. The listener selected no
    /// application protocol, or the handshake ran past its deadline. A
    /// listener of the retired protocol version closes
    /// the connection before any TLS byte, and the dialer reports it here.
    ConnectFailed(String),
    /// The listener refused this device.
    PeerRejected,
    /// The key of the listener does not match the dial target.
    PeerBindingMismatch,
    /// The handshake failed for another reason.
    HandshakeFailed(String),
    /// The peer answered with another wire version.
    ///
    /// The answer came in place of TLS, so the dial ended there. The walk
    /// tries no other candidate of the peer.
    PeerVersion {
        /// The wire version of this Point.
        ours: u8,
        /// The wire version of the peer.
        theirs: u8,
    },
    /// No candidate answered inside the walk budget. The value holds
    /// the budget in seconds.
    WalkTimeout(u64),
    /// A lock was poisoned.
    LockPoisoned,
    /// The named network gave no path to the peer.
    ///
    /// No candidate of that network exists, or each one failed.
    NoPathOnNetwork {
        /// The name of the network of the command.
        network: String,
        /// The names of the other networks that have a candidate.
        ///
        /// A candidate is a known address of the peer on that network,
        /// not a live path. The dial of that network can still fail.
        available: Vec<String>,
    },
    /// The live Session runs over another network and carries a stream.
    SessionOnOtherNetwork {
        /// The name of the network of the live Session.
        network: String,
    },
    /// Another command of this Point held the dial gate past the bound.
    ///
    /// No Session served the command without a dial, so the command
    /// stopped. It never dials beside the gate.
    GateBusy,
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AdmissionBusy => {
                write!(f, "{}", session_lifecycle::AdmissionError::NoAdmissionPlace)
            }
            Self::NoLink => write!(f, "the peer is not linked"),
            Self::NoAddress => write!(f, "no address available for the peer"),
            Self::ConnectFailed(d) => write!(f, "connect failed: {d}"),
            Self::PeerRejected => write!(f, "the peer rejected the connection"),
            Self::PeerBindingMismatch => {
                write!(f, "the peer key does not match the target device")
            }
            Self::HandshakeFailed(d) => write!(f, "handshake failed: {d}"),
            Self::PeerVersion { ours, theirs } => write!(
                f,
                "the peer runs wire version {theirs}, and this Point runs wire version {ours}"
            ),
            Self::WalkTimeout(secs) => {
                write!(f, "no candidate answered within {secs} seconds")
            }
            Self::LockPoisoned => write!(f, "lock poisoned"),
            Self::NoPathOnNetwork { network, available } => write!(
                f,
                "no path on the network {network}; networks with a path: {}",
                available.join(", ")
            ),
            Self::SessionOnOtherNetwork { network } => {
                write!(f, "the session runs over the network {network}")
            }
            Self::GateBusy => write!(f, "{}", router::GATE_BUSY_DETAIL),
        }
    }
}

/// The bound for the answer of the peer on the reverse grant stream.
///
/// The value stays well inside the reply deadline of the client. The
/// command therefore answers the person, and it never holds the
/// connection open.
pub const GRANT_STREAM_ANSWER_SECS: u64 = 20;

/// Why the reverse path of `grant add` did not finish.
#[derive(Debug, thiserror::Error)]
pub enum ReverseGrantError {
    /// The Session to the peer failed.
    #[error("{0}")]
    Dial(DialError),
    /// The record of the peer left the trust store during the flow.
    #[error("the peer holds no record")]
    NoRecord,
    /// The trust store did not take the grant.
    #[error("{0}")]
    Store(lptr_trust::TrustError),
}

/// Give a Point that this Point controls a grant on this Point.
///
/// This is the reverse path of `grant add`. The peer went through the
/// verification ceremony once, so its identity is pinned. The linked
/// dial admits only a key that derives the recorded Device ID. No
/// person acts at the peer, and no request appears there.
///
/// The call uses the open Session, or it dials the peer in the order of
/// the dial walk. The dial runs behind the dial gate of the Point. The
/// call then opens the `grant` stream. The peer checks its
/// own grant of this Point, writes its control-link marker, and answers.
/// This Point writes the grant of the peer on that answer, and on
/// nothing else.
///
/// The answer of the peer reaches the caller as
/// [`GrantStreamAnswer`]. Only [`GrantStreamAnswer::Written`] writes.
///
/// Another command of this Point can hold the dial gate past the bound
/// of the wait. The error is then [`DialError::GateBusy`], and the call
/// opens no stream, even on a live Session.
///
/// The first open can meet the drain of its Session, as a terminal open
/// can. It then retries once on the active Session of the peer, with
/// the same triggers and the same wait. The retry takes the gate again.
pub async fn grant_add_over_session(
    daemon: &Arc<Daemon>,
    peer: &DeviceId,
) -> Result<GrantStreamAnswer, ReverseGrantError> {
    let answer = match open_grant_stream(daemon, peer, None).await? {
        GrantOpen::Answer(answer) => answer,
        GrantOpen::Retry(failed, trigger) => {
            ipc_server::log_retry(peer, failed, trigger);
            match open_grant_stream(daemon, peer, Some(failed)).await? {
                GrantOpen::Answer(answer) => answer,
                // The retry answers each failure, so this arm takes no input.
                GrantOpen::Retry(..) => GrantStreamAnswer::SessionEnded,
            }
        }
    };

    if answer != GrantStreamAnswer::Written {
        return Ok(answer);
    }

    // The peer holds its marker now. The grant of this Point follows.
    // The record pins the key and the name of the peer, so no message
    // of the flow reaches the store.
    let mut store = daemon
        .trust_store()
        .lock()
        .map_err(|_| ReverseGrantError::NoRecord)?;
    let (key, name) = match store.get(peer) {
        Some(record) => (record.public_key_spki.clone(), record.display_name.clone()),
        None => return Err(ReverseGrantError::NoRecord),
    };
    store
        .add_grant(peer, &key, &name, lptr_trust::store::now_unix())
        .map_err(ReverseGrantError::Store)?;
    Ok(answer)
}

/// The end of one open of the reverse grant stream.
enum GrantOpen {
    /// The answer of the peer, or the end of the Session.
    Answer(GrantStreamAnswer),
    /// The open met the drain of its Session. The values name that
    /// Session and the trigger of the retry.
    Retry(lptr_secure::session::SessionId, ipc_server::RetryTrigger),
}

/// Open the reverse grant stream once, behind the dial gate of the Point.
///
/// `retry_of` is nothing on the first attempt. That attempt answers
/// [`GrantOpen::Retry`] after the triggers of a terminal open. The retry
/// names the Session of the first attempt. While that Session is still
/// active here, the retry waits for another one.
async fn open_grant_stream(
    daemon: &Arc<Daemon>,
    peer: &DeviceId,
    retry_of: Option<lptr_secure::session::SessionId>,
) -> Result<GrantOpen, ReverseGrantError> {
    // The dial gate of the Point stays held to the answer of the peer.
    // The grant stream has no local open reply, so only that answer
    // proves the stream. A command that waits at the gate then reads it.
    let Some((opened, hold)) = router::dial_under_gate(daemon, peer, None, DIAL_GATE_WAIT).await
    else {
        return Err(ReverseGrantError::Dial(DialError::GateBusy));
    };
    let request = opened.map_err(ReverseGrantError::Dial)?;
    let request = match retry_of {
        Some(failed) if request.id() == failed => {
            ipc_server::other_active_session(daemon, peer, failed)
                .await
                .unwrap_or(request)
        }
        _ => request,
    };
    let first = retry_of.is_none();

    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if request
        .try_send(SessionCmd::OpenGrantStream { reply: reply_tx })
        .is_err()
    {
        if first && ipc_server::lost_to_the_other_dialer(daemon, peer, &request).await {
            return Ok(GrantOpen::Retry(
                request.id(),
                ipc_server::RetryTrigger::TieBreakLost,
            ));
        }
        return Err(ReverseGrantError::Dial(DialError::ConnectFailed(
            "the session to the peer ended".to_string(),
        )));
    }

    let bound = Duration::from_secs(GRANT_STREAM_ANSWER_SECS);
    let answer = match tokio::time::timeout(bound, reply_rx).await {
        // The Session task dropped the channel. The Session of this
        // Point ended under the command, and the peer sent nothing.
        Ok(Err(_)) => GrantStreamAnswer::SessionEnded,
        // The bound ran out. The Session stands, so the peer holds the
        // answer back.
        Err(_) => GrantStreamAnswer::NoAnswer,
        Ok(Ok(answer)) => answer,
    };
    if first {
        match &answer {
            GrantStreamAnswer::Refused(code) if code == lptr_ipc::ERR_SESSION_DRAINING => {
                return Ok(GrantOpen::Retry(
                    request.id(),
                    ipc_server::RetryTrigger::DrainRefusal,
                ));
            }
            GrantStreamAnswer::SessionEnded
                if ipc_server::lost_to_the_other_dialer(daemon, peer, &request).await =>
            {
                return Ok(GrantOpen::Retry(
                    request.id(),
                    ipc_server::RetryTrigger::TieBreakLost,
                ));
            }
            _ => {}
        }
    }
    // The answer ends the use of the Session. The gate opens before the
    // disk write of the grant, so a slow disk holds no other command.
    drop(hold);
    Ok(GrantOpen::Answer(answer))
}

/// Dial a peer and return the original low-level command sender.
///
/// Use [`dial_session_by_id`] to retain terminal error mapping after the network task finishes.
///
/// The call takes no dial gate. A command of the Service dials through
/// `router::gated_session`, which takes the gate of the Point first.
pub async fn dial_peer_by_id(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
) -> Result<tokio::sync::mpsc::Sender<SessionCmd>, DialError> {
    dial_session_by_id(daemon, peer_id)
        .await
        .map(|request| request.sender())
}

/// Dial a specific linked peer by Device ID.
///
/// The call checks that the peer is in the trust store. It resolves an
/// address from the discovery cache and the hint store, and it opens a
/// connection. It runs the TLS handshake with the target policy. It then
/// inserts the session into the table and spawns the shared session task.
///
/// The call takes no dial gate. A command of the Service dials through
/// `router::gated_session`, which takes the gate of the Point first.
pub async fn dial_session_by_id(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
) -> Result<SessionRequest, DialError> {
    dial_session_on(daemon, peer_id, None).await
}

/// One dial candidate of a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// An address of the Local network.
    Local(std::net::IpAddr, u16),
    /// A route hint: the profile ID, the address, and the port.
    Overlay(String, String, u16),
    /// A node of the live peer list of a profile without a hint of the
    /// peer. The fields are the profile ID, the address, and the port.
    ///
    /// The node can be another Point. The walk runs the handshake of
    /// such a candidate itself and goes on when the key does not match.
    PeerList(String, String, u16),
    /// The node of a linked peer on a Tailcat profile, from the saved
    /// token of the peer. The fields are the profile ID, the tunnel
    /// address of the node, and the port.
    ///
    /// The candidate takes the place of a route hint of the profile in
    /// the walk order. Its attempt has the bound [`TAILCAT_ATTEMPT`].
    Tailcat(String, String, u16),
}

/// The bound of one attempt of a Tailcat candidate: the dial of the node
/// and the handshake. At the bound the walk goes on with its other
/// candidates.
const TAILCAT_ATTEMPT: Duration = Duration::from_secs(15);

impl Candidate {
    /// The network of the candidate.
    fn network(&self) -> PathNetwork {
        match self {
            Self::Local(..) => PathNetwork::Local,
            Self::Overlay(profile, ..)
            | Self::PeerList(profile, ..)
            | Self::Tailcat(profile, ..) => PathNetwork::Profile(profile.clone()),
        }
    }

    /// The word of the source of the candidate, for the `debug` line.
    fn source(&self) -> &'static str {
        match self {
            Self::Local(..) => "local",
            Self::Overlay(..) => "hint",
            Self::PeerList(..) => "peer_list",
            Self::Tailcat(..) => "tailcat",
        }
    }
}

/// One running profile whose live peer list can give candidates.
struct PeerListProfile {
    /// The profile ID.
    profile_id: String,
    /// The add time of the profile, for the walk order.
    added_utc: u64,
    /// The enabled flag of the profile.
    enabled: bool,
    /// True for a profile of the Tailcat type. Such a profile gives a
    /// candidate from the saved token of the peer, not from its peer
    /// list.
    tailcat: bool,
    /// The stack of the profile.
    stack: Arc<dyn lptr_transport::stack::NetworkStack>,
}

/// The profiles whose peer lists the walk reads, in the walk order.
///
/// A profile with a hint of the peer gives none: the hint serves it. A
/// profile with the flag off gives none. The later-added profile comes
/// first, as the hints do.
fn peer_list_order(mut profiles: Vec<PeerListProfile>, hinted: &[&str]) -> Vec<PeerListProfile> {
    profiles.retain(|profile| profile.enabled && !hinted.contains(&profile.profile_id.as_str()));
    profiles.sort_by_key(|profile| std::cmp::Reverse(profile.added_utc));
    profiles
}

/// The candidates of the peer list of one profile.
///
/// The addresses keep the order of the peer list. Every candidate dials
/// the service port of the overlay listener.
fn peer_list_candidates(profile_id: &str, addresses: Vec<String>) -> Vec<Candidate> {
    addresses
        .into_iter()
        .map(|address| {
            Candidate::PeerList(
                profile_id.to_string(),
                address,
                lptr_transport::DEFAULT_PORT,
            )
        })
        .collect()
}

/// The Tailcat candidates of `peer`, each with the add time of its
/// profile.
///
/// An enabled Tailcat profile with a saved token of the peer gives one
/// candidate: the node of the token. A profile with the flag off, or
/// with no saved token, gives none. A blocked saved offer gives none
/// either: `paths` holds the block. `data_dir` is the data folder of the
/// Service.
fn tailcat_candidates(
    profiles: &[PeerListProfile],
    data_dir: &std::path::Path,
    paths: &network::tailcat::TailcatPaths,
    peer: &DeviceId,
) -> Vec<(u64, Candidate)> {
    if paths.offers().blocked(peer) {
        return Vec::new();
    }
    profiles
        .iter()
        .filter(|profile| profile.enabled && profile.tailcat)
        .filter_map(|profile| {
            let dir = data_dir.join("net").join(&profile.profile_id);
            let address = network::tailcat::peer_address(&dir, peer)?;
            Some((
                profile.added_utc,
                Candidate::Tailcat(
                    profile.profile_id.clone(),
                    address,
                    lptr_transport::DEFAULT_PORT,
                ),
            ))
        })
        .collect()
}

/// Whether the overlay accept loop admits a connection of `peer`.
///
/// `tailcat` tells that the connection came in on a Tailcat node. Such a
/// node admits no Point whose saved offer is blocked. The drop of the
/// peer entry of that Point can still wait. Its tunnel client can then
/// still reach the node. The other overlay types admit each Point here.
fn overlay_admits(paths: &network::tailcat::TailcatPaths, tailcat: bool, peer: &DeviceId) -> bool {
    !(tailcat && paths.offers().blocked(peer))
}

/// Dial the node of the Tailcat candidate of `peer` through `stack`.
///
/// Two linked Points can hold one token, so one tunnel address can name
/// two entries of the node. The node therefore takes the entry of
/// `peer` by two values of its peer file in the profile folder `dir`.
/// These are the saved token and the own client key. A stack of another type dials the address
/// `addr`. A failed dial gives `None`.
///
/// The saved offer of `peer` can become blocked while the walk tries an
/// earlier candidate. So the call reads the current block of `paths`
/// right before the dial. A blocked Point gets no dial.
async fn dial_tailcat(
    stack: &dyn lptr_transport::stack::NetworkStack,
    dir: Option<&std::path::Path>,
    paths: &network::tailcat::TailcatPaths,
    peer: &DeviceId,
    addr: &str,
    port: u16,
) -> Option<Box<dyn lptr_transport::Connection>> {
    if paths.offers().blocked(peer) {
        tracing::debug!(
            "the Tailcat candidate of {} gets no dial: its saved offer is blocked",
            peer.short()
        );
        return None;
    }
    #[cfg(feature = "net-tailcat")]
    if let Some(node) = stack.as_tailcat() {
        let file = network::tailcat::load_peer(dir?, peer)?;
        return node
            .dial_entry(file.peer_token(), file.own_client_key(), port)
            .await
            .ok();
    }
    #[cfg(not(feature = "net-tailcat"))]
    let _ = (dir, peer);
    stack.dial(addr, port).await.ok()
}

/// The test hold of a Tailcat dial between the tunnel and the handshake.
///
/// A test names a hold file. A Service in the test process takes the
/// file from [`set_file`](tailcat_dial_hold::set_file). A Service process
/// takes it from [`VAR`](tailcat_dial_hold::VAR) in the environment of its
/// command. The test arms the hold with an empty file at that path.
///
/// A Tailcat dial of the walk can reach its tunnel. The dial then writes
/// its tunnel address into the file. It waits until the file is
/// gone, at most [`HOLD_BOUND`](tailcat_dial_hold::HOLD_BOUND), and goes
/// on to the handshake. At the bound, the dial deletes the file itself.
/// A file with an address thus names a dial that waits in the hold now.
/// A dial with no armed file runs with no hold. A build without the
/// test feature has no hold.
#[cfg(feature = "test-util")]
pub mod tailcat_dial_hold {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    /// The variable that names the hold file of a Service process.
    pub const VAR: &str = "LPTR_TEST_TAILCAT_DIAL_HOLD";

    /// The longest wait of one held dial.
    ///
    /// The bound stays below the bound of one Tailcat attempt. A held
    /// dial thus still has time for its handshake.
    pub const HOLD_BOUND: Duration = Duration::from_secs(10);

    /// The hold file of the Service of the test process.
    static FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

    /// Name the hold file of the Service of the test process.
    ///
    /// The call writes nothing into the environment of the process.
    pub fn set_file(path: &Path) {
        if let Ok(mut slot) = FILE.lock() {
            *slot = Some(path.to_path_buf());
        }
    }

    /// The hold file of this process, if a test named one.
    fn file() -> Option<PathBuf> {
        if let Some(path) = FILE.lock().ok().and_then(|slot| slot.clone()) {
            return Some(path);
        }
        std::env::var_os(VAR).map(PathBuf::from)
    }

    /// Hold a dial of the tunnel address `address` while the test
    /// armed the hold file.
    pub(crate) async fn hold(address: &str) {
        let Some(path) = file() else {
            return;
        };
        let armed = std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() == 0);
        if !armed || std::fs::write(&path, address).is_err() {
            return;
        }
        let deadline = tokio::time::Instant::now() + HOLD_BOUND;
        while path.exists() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The test released the hold, or the bound passed. A file that
        // stays now names no held dial.
        let _ = std::fs::remove_file(&path);
    }
}

/// The peer-list read of one profile.
///
/// The read runs on a blocking thread beside the walk. Its result is
/// the address list, or `None` when the stack gave no list within the
/// bound of the read.
struct PeerListRead {
    /// The profile ID.
    profile_id: String,
    /// The blocking read.
    read: tokio::task::JoinHandle<Option<Vec<String>>>,
}

/// Start the peer-list read of each profile, in the given order.
///
/// Each read takes the time left until `deadline` as its bound. The
/// bound starts when the blocking thread runs the read.
fn start_peer_list_reads(
    profiles: Vec<PeerListProfile>,
    deadline: std::time::Instant,
) -> Vec<PeerListRead> {
    profiles
        .into_iter()
        .map(|profile| {
            let stack = profile.stack;
            let read = tokio::task::spawn_blocking(move || {
                let bound = deadline.saturating_duration_since(std::time::Instant::now());
                stack
                    .peers_within(bound)
                    .map(|peers| peers.into_iter().map(|peer| peer.address).collect())
            });
            PeerListRead {
                profile_id: profile.profile_id,
                read,
            }
        })
        .collect()
}

/// Wait for the next peer list of the walk.
///
/// The first read in the walk order that ended gives its list. When no
/// read ended, the call waits for the first read that ends. A read
/// that gave no list in time, or whose thread failed, gives an empty
/// list. The deadline of the walk ends a wait for a read that never
/// ends. No read is left gives `None`.
async fn next_peer_list(reads: &mut Vec<PeerListRead>) -> Option<(String, Vec<String>)> {
    if reads.is_empty() {
        return None;
    }
    let (index, result) = std::future::poll_fn(|cx| {
        reads
            .iter_mut()
            .enumerate()
            .find_map(
                |(index, read)| match std::pin::Pin::new(&mut read.read).poll(cx) {
                    std::task::Poll::Ready(result) => Some((index, result)),
                    std::task::Poll::Pending => None,
                },
            )
            .map_or(std::task::Poll::Pending, std::task::Poll::Ready)
    })
    .await;
    let read = reads.remove(index);
    Some((read.profile_id, result.ok().flatten().unwrap_or_default()))
}

/// The candidates of the dial walk of one peer.
struct WalkPlan {
    /// The Local addresses and the route hints, in the walk order.
    fixed: Vec<Candidate>,
    /// The peer-list reads of the profiles without a hint of the peer,
    /// in the walk order.
    reads: Vec<PeerListRead>,
}

/// The connection of the walk that reached a candidate.
enum WalkHit<T> {
    /// A connection that still needs its handshake.
    Raw(Box<dyn lptr_transport::Connection>),
    /// A peer-list or Tailcat connection whose handshake already passed.
    Secured(T, lptr_secure::HandshakeOutcome),
    /// A peer-list or Tailcat node answered with another wire version.
    ///
    /// The walk ends here. Each node of the peer runs one build, so no
    /// other candidate gives a Session.
    VersionAnswer(lptr_secure::SecureError),
}

impl Daemon {
    /// The running profiles whose peer lists can serve the dial walk.
    ///
    /// Each running stack gives its profile, the flag, and the add time
    /// of the profile. A profile with the flag off stays out. The call
    /// reads no peer list.
    fn peer_list_profiles(&self) -> Vec<PeerListProfile> {
        let stacks: Vec<(String, Arc<dyn lptr_transport::stack::NetworkStack>)> = self
            .overlay_state()
            .lock()
            .map(|os| {
                os.stacks
                    .iter()
                    .map(|(id, stack)| (id.clone(), Arc::clone(stack)))
                    .collect()
            })
            .unwrap_or_default();
        let mut profiles = Vec::with_capacity(stacks.len());
        for (profile_id, stack) in stacks {
            let (enabled, added_utc, tailcat) = self
                .network_registry()
                .lock()
                .ok()
                .and_then(|reg| {
                    reg.file_profile(&profile_id).map(|fp| {
                        (
                            fp.enabled,
                            fp.added_utc,
                            fp.profile_type == network::NetworkType::Tailcat,
                        )
                    })
                })
                .unwrap_or((false, 0, false));
            if !enabled {
                continue;
            }
            profiles.push(PeerListProfile {
                profile_id,
                added_utc,
                enabled,
                tailcat,
                stack,
            });
        }
        profiles
    }
}

/// Keep the candidates of one network, and name the other networks.
///
/// With no network every candidate stays. The second value lists the
/// networks of the dropped candidates once each, in the walk order.
fn filter_candidates(
    candidates: Vec<Candidate>,
    wanted: Option<&PathNetwork>,
) -> (Vec<Candidate>, Vec<PathNetwork>) {
    let Some(wanted) = wanted else {
        return (candidates, Vec::new());
    };
    let mut others: Vec<PathNetwork> = Vec::new();
    let mut kept = Vec::new();
    for candidate in candidates {
        let network = candidate.network();
        if network == *wanted {
            kept.push(candidate);
        } else if !others.contains(&network) {
            others.push(network);
        }
    }
    (kept, others)
}

/// Write the `debug` line that ties a profile ID to its display name.
///
/// Every line at `info` or above names a profile by its ID. The display
/// name of a person stays at `debug`.
fn log_profile_name(profile_id: &str, display_name: &str) {
    lptr_log::emit!(
        lptr_log::catalog::PROFILE_DISPLAY_NAME,
        profile = profile_id,
        name = display_name
    );
}

/// The result of one join of a saved profile: the stack, or the error
/// text.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
type RejoinResult = Result<Arc<dyn lptr_transport::stack::NetworkStack>, String>;

/// Why the start of a profile gave no stack.
#[derive(Debug)]
enum ProfileStartError {
    /// The service shuts down, so no stack enters the overlay state.
    #[cfg_attr(
        not(any(feature = "net-tailscale", feature = "net-easytier")),
        allow(dead_code)
    )]
    ShuttingDown,
    /// The join failed, with its cause.
    Failed(String),
}

/// The outcome of [`Daemon::start_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    /// The profile had no stack, and its stack started.
    Started,
    /// The profile had a running stack, so nothing changed.
    Running,
    /// The node of the profile joined its network.
    Joined,
    /// The node of the profile needs a login or the approval of an
    /// admin. The value is the state word.
    NeedsAuth {
        /// The state word: `needs-auth` or `waiting-for-approval`.
        state: String,
    },
}

/// The outcome of [`Daemon::restart_profile`] on an enabled profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restarted {
    /// The number of Sessions that the restart closed.
    pub sessions_closed: u32,
    /// The outcome of the start after the close.
    pub outcome: StartOutcome,
}

/// The field changes of [`Daemon::set_profile`]. A field that is
/// `None` keeps its value.
#[derive(Default)]
pub struct ProfileChanges {
    /// The new display name.
    pub name: Option<String>,
    /// The new network secret.
    ///
    /// The owner wipes the secret at its drop. A change that fails before
    /// the write of the secret file thus frees no plain copy.
    pub secret: Option<zeroize::Zeroizing<String>>,
    /// The new peer list. It replaces the whole list.
    pub peers: Option<Vec<String>>,
    /// The new virtual address: `auto` or a CIDR.
    pub address: Option<String>,
    /// The new hostname of a Tailscale node.
    pub hostname: Option<String>,
    /// The new relay source of a Tailcat profile: `public` or the DNS
    /// name of one relay server of the user.
    pub relay: Option<String>,
}

impl ProfileChanges {
    /// Report whether no field changes.
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.secret.is_none()
            && self.peers.is_none()
            && self.address.is_none()
            && self.hostname.is_none()
            && self.relay.is_none()
    }

    /// Check the new values before any write.
    ///
    /// The rules of the secret and the address are those of
    /// [`check_stack_values`]. A hostname is one word of visible
    /// characters. A relay source passes the check of the add
    /// ([`lptr_ipc::is_relay_value`]).
    fn check_values(&self) -> Result<(), SetError> {
        if let Some(relay) = &self.relay
            && !lptr_ipc::is_relay_value(relay)
        {
            return Err(SetError::InvalidValue {
                field: "relay",
                detail: "the value is not public and not a DNS name".to_string(),
            });
        }
        check_stack_values(
            self.secret.as_deref().map(String::as_str),
            self.address.as_deref(),
        )
        .map_err(|(field, detail)| SetError::InvalidValue { field, detail })?;
        if let Some(hostname) = &self.hostname
            && (hostname.is_empty()
                || hostname
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(SetError::InvalidValue {
                field: "hostname",
                detail: "the value is empty, or it holds a space or a control character"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Check the secret and the address of an EasyTier profile before any
/// write.
///
/// A secret with a NUL byte cannot enter the stack configuration.
/// An address is `auto`, an IPv4 address, or an IPv4 address with a
/// prefix length of 32 or less. The error gives the name of the field
/// and the reason. It never holds the secret. `network add` and
/// `network set` both run the check.
pub(crate) fn check_stack_values(
    secret: Option<&str>,
    address: Option<&str>,
) -> Result<(), (&'static str, String)> {
    if secret.is_some_and(|s| s.contains('\0')) {
        return Err(("secret", "the value holds a NUL byte".to_string()));
    }
    if let Some(address) = address
        && !is_virtual_address(address)
    {
        return Err((
            "address",
            format!("{address} is not auto, an IPv4 address, or an IPv4 CIDR"),
        ));
    }
    Ok(())
}

/// Report whether `text` is a virtual address form of a profile.
///
/// The forms are `auto`, an IPv4 address, and an IPv4 address with a
/// prefix length from 0 to 32.
fn is_virtual_address(text: &str) -> bool {
    if text == "auto" {
        return true;
    }
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    address.parse::<std::net::Ipv4Addr>().is_ok()
        && prefix.is_none_or(|p| p.parse::<u8>().is_ok_and(|len| len <= 32))
}

impl std::fmt::Debug for ProfileChanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileChanges")
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("peers", &self.peers)
            .field("address", &self.address)
            .field("hostname", &self.hostname)
            .field("relay", &self.relay)
            .finish()
    }
}

/// The outcome of [`Daemon::remove_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The number of Sessions that the removal closed.
    pub sessions_closed: u32,
    /// The hostname of a Tailscale machine that stays on its control
    /// server with a valid key. The logout before the removal failed.
    pub machine_kept: Option<String>,
}

/// The outcome of [`Daemon::set_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOutcome {
    /// The names of the changed fields, in the order of the change.
    pub changed: Vec<String>,
    /// The Session count of the restart, when a stack ran.
    pub restarted: Option<u32>,
    /// Whether the change gave a Tailcat profile a new relay source. The
    /// token of the profile then changes.
    pub token_changed: bool,
}

/// Why [`Daemon::set_profile`] changed nothing, or why its restart
/// failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetError {
    /// The request names no field.
    #[error("no field to change")]
    NoField,
    /// The new peer list holds one URL twice.
    #[error("duplicate peer {0}")]
    DuplicatePeer(String),
    /// The new name belongs to another profile.
    #[error("a profile named {0} exists")]
    DuplicateName(String),
    /// A new value has a form that the stack cannot take. Nothing
    /// changed.
    #[error("{field}: {detail}")]
    InvalidValue {
        /// The name of the field.
        field: &'static str,
        /// Why the value is refused.
        detail: String,
    },
    /// The file or the secret write failed.
    #[error("{0}")]
    Failed(String),
    /// The file changed, and the restart of the instance failed.
    #[error("{detail}")]
    JoinFailed {
        /// Why the restart failed.
        detail: String,
        /// Whether the file holds a new relay source. The token then
        /// changes at the next start.
        relay_saved: bool,
    },
}

/// The first URL that appears twice in a list, if any.
fn duplicate_url(peers: &[String]) -> Option<&str> {
    peers
        .iter()
        .enumerate()
        .find(|(index, url)| peers[..*index].contains(url))
        .map(|(_, url)| url.as_str())
}

/// The control server and the hostname of a Tailscale profile.
///
/// The values come from the params of the file entry. A missing or an
/// empty value takes its default: [`DEFAULT_CONTROL_URL`] and
/// [`default_tailscale_hostname`].
pub(crate) fn tailscale_target(params: &serde_json::Value) -> (String, String) {
    let text = |key: &str| {
        params
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    (
        text("control_server").unwrap_or_else(|| DEFAULT_CONTROL_URL.to_string()),
        text("hostname").unwrap_or_else(default_tailscale_hostname),
    )
}

/// Whether this build can start a stack of one network type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeSupport {
    /// The build holds the embedded stack of the type.
    Embedded,
    /// The type is known, but the build left its stack out.
    NotCompiled,
    /// The type comes from a later version.
    Unknown,
}

/// The support of this build for one network type.
fn type_support(network_type: &network::NetworkType) -> TypeSupport {
    let compiled = match network_type {
        network::NetworkType::Tailscale => cfg!(feature = "net-tailscale"),
        network::NetworkType::Easytier => cfg!(feature = "net-easytier"),
        // A build without the feature does not know the type. A profile
        // of an enabled entry then reads `unsupported`, as one of a type
        // from a later version.
        network::NetworkType::Tailcat if !cfg!(feature = "net-tailcat") => {
            return TypeSupport::Unknown;
        }
        network::NetworkType::Tailcat => true,
        network::NetworkType::Local => true,
        network::NetworkType::Unknown(_) => return TypeSupport::Unknown,
    };
    if compiled {
        TypeSupport::Embedded
    } else {
        TypeSupport::NotCompiled
    }
}

#[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
impl Daemon {
    /// Hand the rejoin loop the result of the join of `profile_id`.
    fn set_rejoin_result(&self, profile_id: &str, result: RejoinResult) {
        if let Ok(mut results) = self.rejoin_results.lock() {
            results.insert(profile_id.to_string(), result);
        }
    }

    /// Take the result that a unit test set for `profile_id`.
    fn take_rejoin_result(&self, profile_id: &str) -> Option<RejoinResult> {
        self.rejoin_results.lock().ok()?.remove(profile_id)
    }

    /// Give the next add of the display name `name` the profile ID `id`.
    fn set_add_id(&self, name: &str, id: &str) {
        if let Ok(mut ids) = self.add_ids.lock() {
            ids.insert(name.to_string(), id.to_string());
        }
    }

    /// Take the profile ID that a unit test set for the add of `name`.
    fn take_add_id(&self, name: &str) -> Option<String> {
        self.add_ids.lock().ok()?.remove(name)
    }

    /// Park the next injected join of `profile_id` until the answer
    /// drops.
    fn hold_join(&self, profile_id: &str) -> tokio::sync::oneshot::Sender<()> {
        let (release, hold) = tokio::sync::oneshot::channel();
        if let Ok(mut holds) = self.join_holds.lock() {
            holds.insert(profile_id.to_string(), hold);
        }
        release
    }

    /// Wait at the hold of `profile_id`, when a test armed one.
    async fn wait_at_join_hold(&self, profile_id: &str) {
        let hold = self
            .join_holds
            .lock()
            .ok()
            .and_then(|mut holds| holds.remove(profile_id));
        if let Some(hold) = hold {
            let _ = hold.await;
        }
    }
}

/// Write the line of one rejoin of a saved profile.
///
/// The line names the profile by its ID. A failure names each path of
/// its text relative to the data directory.
#[cfg_attr(
    not(any(feature = "net-tailscale", feature = "net-easytier")),
    allow(dead_code)
)]
fn log_rejoin_outcome(profile_id: &str, data_dir: &std::path::Path, outcome: Result<(), &str>) {
    match outcome {
        Ok(()) => lptr_log::emit!(lptr_log::catalog::PROFILE_REJOINED, profile = profile_id),
        Err(error) => lptr_log::emit!(
            lptr_log::catalog::PROFILE_REJOIN_FAILED,
            profile = profile_id,
            error = lptr_log::RelText::new(data_dir, error)
        ),
    }
}

impl Daemon {
    /// The name of a network for the user: `local` or the profile name.
    ///
    /// A profile that left the registry keeps its ID as the name.
    pub fn network_name(&self, network: &PathNetwork) -> String {
        match network {
            PathNetwork::Local => "local".to_string(),
            PathNetwork::Profile(id) => self
                .network_registry()
                .lock()
                .ok()
                .and_then(|reg| reg.file_profile(id).map(|fp| fp.display_name.clone()))
                .unwrap_or_else(|| id.clone()),
        }
    }
}

/// The candidates of the dial walk of one peer.
///
/// The Local addresses of the discovery cache come first. The route
/// hints and the Tailcat candidates follow, the later-added profile
/// first. A Tailcat profile gives no hint: its candidate takes the place
/// of the hint. The peer lists of the other running profiles without a
/// hint of the peer come last. Their reads start here, each bounded by
/// `deadline`, and run beside the walk.
fn walk_plan(daemon: &Daemon, peer_id: &DeviceId, deadline: std::time::Instant) -> WalkPlan {
    let mut candidates: Vec<Candidate> = Vec::new();
    let (tailcat, others): (Vec<PeerListProfile>, Vec<PeerListProfile>) = daemon
        .peer_list_profiles()
        .into_iter()
        .partition(|profile| profile.tailcat);

    // Local candidates from the discovery cache.
    if let Ok(cache) = daemon.discovery_cache().lock()
        && let Some(point) = cache.get(peer_id)
    {
        let ordered = lptr_transport::local::order_addresses(&point.addrs);
        for &addr in &ordered {
            candidates.push(Candidate::Local(addr, point.port));
        }
    }

    // Overlay candidates from the hint store, and the Tailcat candidates
    // from the saved tokens. A hint of a Tailcat profile stays out.
    let mut hinted: Vec<String> = Vec::new();
    let mut placed: Vec<(u64, Candidate)> = Vec::new();
    if let Ok(reg) = daemon.network_registry().lock() {
        let hint_store = network::hints::HintStore::load(reg.data_dir());
        for (profile_id, hint) in hint_store.hints_for_device(&peer_id.full()) {
            let is_tailcat = reg
                .file_profile(profile_id)
                .is_some_and(|fp| fp.profile_type == network::NetworkType::Tailcat);
            if is_tailcat {
                continue;
            }
            hinted.push(profile_id.to_string());
            placed.push((
                hint.profile_added_utc,
                Candidate::Overlay(profile_id.to_string(), hint.address.clone(), hint.port),
            ));
        }
        placed.extend(tailcat_candidates(
            &tailcat,
            reg.data_dir(),
            daemon.tailcat_paths(),
            peer_id,
        ));
    }
    // The sort is stable: the hints of one profile keep their order.
    placed.sort_by_key(|(added, _)| std::cmp::Reverse(*added));
    candidates.extend(placed.into_iter().map(|(_, candidate)| candidate));

    // The peer lists of the profiles without a hint of the peer. A late
    // join of both Points gives no hint, so the walk asks the nodes.
    let hinted: Vec<&str> = hinted.iter().map(String::as_str).collect();
    let profiles = peer_list_order(others, &hinted);
    WalkPlan {
        fixed: candidates,
        reads: start_peer_list_reads(profiles, deadline),
    }
}

/// Dial a linked peer, over one network when the caller names it.
///
/// With a network, the walk tries the candidates of that network only.
/// No candidate, a failure of each, or the end of the walk budget gives
/// [`DialError::NoPathOnNetwork`]. No other network takes over.
///
/// The call takes no dial gate. A command of the Service dials through
/// `router::gated_session`, which takes the gate of the Point first.
/// Two dials of one Point without the gate meet in admission. The later
/// one then retires the Session of the earlier one.
pub async fn dial_session_on(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
) -> Result<SessionRequest, DialError> {
    // The peer must be linked. The TLS policy pins its key.
    {
        let ts = daemon
            .trust_store()
            .lock()
            .map_err(|_| DialError::LockPoisoned)?;
        if ts.get(peer_id).is_none() {
            return Err(DialError::NoLink);
        }
    }

    // One deadline covers the whole walk: the peer-list reads and every
    // candidate. An offline peer or a stalled peer read must not hold
    // the caller past the client reply deadline.
    let budget = daemon.dial_walk_deadline();
    let deadline = std::time::Instant::now() + budget;
    let plan = walk_plan(daemon, peer_id, deadline);

    let (fixed, mut others) = filter_candidates(plan.fixed, network);
    let mut reads = plan.reads;
    let no_path = |network: &PathNetwork, others: &[PathNetwork]| DialError::NoPathOnNetwork {
        network: daemon.network_name(network),
        available: others.iter().map(|n| daemon.network_name(n)).collect(),
    };

    // The TLS policy pins the key of the linked peer on every candidate.
    let config = daemon
        .dial_config(lptr_secure::ClientPolicy::Target(peer_id.clone()))
        .map_err(|e| DialError::HandshakeFailed(e.to_string()))?;

    // Try each candidate in order until one connects. The Local and the
    // hint candidates go first. A peer list joins the walk when its
    // read ends. A read that has not ended does not hold back a list
    // that ended.
    //
    // On expiry the walk future is dropped. A Tailscale dial that
    // already runs on the blocking pool stays alive there. It closes
    // its socket when it returns, as a timed-out network join does. An
    // EasyTier peer read that still runs ends at its bound.
    let peer_short = peer_id.short();
    let walk = async {
        let mut queue: std::collections::VecDeque<Candidate> = fixed.into();
        loop {
            let Some(candidate) = queue.pop_front() else {
                let (profile_id, addresses) = next_peer_list(&mut reads).await?;
                let (kept, dropped) =
                    filter_candidates(peer_list_candidates(&profile_id, addresses), network);
                for other in dropped {
                    if !others.contains(&other) {
                        others.push(other);
                    }
                }
                queue.extend(kept);
                continue;
            };
            lptr_log::emit!(
                lptr_log::catalog::DIAL_CANDIDATE,
                peer = lptr_log::ShortId::new(peer_short.clone()),
                source = candidate.source(),
                network = candidate.network().log_name()
            );
            match candidate {
                Candidate::Local(addr, port) => {
                    use std::net::SocketAddr;
                    use tokio::net::TcpStream;
                    let sock_addr = SocketAddr::new(addr, port);
                    let timeout = Duration::from_secs(lptr_transport::CONNECT_TIMEOUT_SECS);
                    if let Ok(Ok(tcp)) =
                        tokio::time::timeout(timeout, TcpStream::connect(sock_addr)).await
                    {
                        let _ = tcp.set_nodelay(true);
                        return Some((WalkHit::Raw(Box::new(tcp)), None, None));
                    }
                    // This Local candidate failed. The walk tries the next
                    // candidate of the kept list.
                }
                Candidate::Overlay(profile_id, addr, port) => {
                    let stack = daemon
                        .overlay_state()
                        .lock()
                        .ok()
                        .and_then(|os| os.stacks.get(profile_id.as_str()).cloned());
                    if let Some(stack) = stack
                        && let Ok(conn) = stack.dial(&addr, port).await
                    {
                        return Some((WalkHit::Raw(conn), Some(profile_id), Some((addr, port))));
                    }
                }
                Candidate::Tailcat(profile_id, addr, port) => {
                    let Some(stack) = daemon.stack_of(&profile_id) else {
                        continue;
                    };
                    let dir = daemon
                        .network_registry()
                        .lock()
                        .ok()
                        .map(|reg| reg.data_dir().join("net").join(&profile_id));
                    // The node makes the tunnel client of the peer from
                    // the saved token and the own client key. The bound
                    // covers the dial and the handshake.
                    let attempt = async {
                        let conn = dial_tailcat(
                            &*stack,
                            dir.as_deref(),
                            daemon.tailcat_paths(),
                            peer_id,
                            &addr,
                            port,
                        )
                        .await?;
                        #[cfg(feature = "test-util")]
                        tailcat_dial_hold::hold(&addr).await;
                        let handshake = lptr_secure::connect(
                            conn,
                            config.clone(),
                            lptr_secure::DialKind::Linked,
                        );
                        Some(handshake.await)
                    };
                    match tokio::time::timeout(TAILCAT_ATTEMPT, attempt).await {
                        Ok(Some(Ok((tls, outcome)))) => {
                            return Some((
                                WalkHit::Secured(tls, outcome),
                                Some(profile_id),
                                Some((addr, port)),
                            ));
                        }
                        // A version answer ends the walk.
                        Ok(Some(Err(answer @ lptr_secure::SecureError::PeerVersion { .. }))) => {
                            return Some((WalkHit::VersionAnswer(answer), None, None));
                        }
                        // A failed dial, another handshake error, or the
                        // end of the bound leaves the next candidate.
                        Ok(_) | Err(_) => {}
                    }
                }
                Candidate::PeerList(profile_id, addr, port) => {
                    let stack = daemon
                        .overlay_state()
                        .lock()
                        .ok()
                        .and_then(|os| os.stacks.get(profile_id.as_str()).cloned());
                    let Some(stack) = stack else {
                        continue;
                    };
                    let Ok(conn) = stack.dial(&addr, port).await else {
                        continue;
                    };
                    match lptr_secure::connect(conn, config.clone(), lptr_secure::DialKind::Linked)
                        .await
                    {
                        Ok((tls, outcome)) => {
                            return Some((
                                WalkHit::Secured(tls, outcome),
                                Some(profile_id),
                                Some((addr, port)),
                            ));
                        }
                        // A version answer ends the walk.
                        Err(answer @ lptr_secure::SecureError::PeerVersion { .. }) => {
                            return Some((WalkHit::VersionAnswer(answer), None, None));
                        }
                        // A node of another key fails the pin here. The
                        // walk then tries the next node.
                        Err(_) => {}
                    }
                }
            }
        }
    };

    // The end of the budget gives the no-path error of a named network,
    // and the walk-timeout error otherwise.
    let expired = |others: &[PathNetwork]| match network {
        Some(wanted) => no_path(wanted, others),
        None => DialError::WalkTimeout(budget.as_secs()),
    };
    let deadline = tokio::time::Instant::from_std(deadline);
    let reached = match tokio::time::timeout_at(deadline, walk).await {
        Ok(reached) => reached,
        Err(_) => return Err(expired(&others)),
    };

    let Some((stream, connected_profile, connected_addr)) = reached else {
        return Err(match network {
            Some(wanted) => no_path(wanted, &others),
            None => DialError::NoAddress,
        });
    };

    // Run the TLS handshake as the dialer. The policy pins the target key.
    // The listener checks our key after we finished our own handshake.
    // This call therefore returns before the listener decides. The session
    // task classifies the refusal on the first read or write. A peer-list
    // candidate passed its handshake inside the walk. The handshake of
    // a Local or a hint candidate runs under the deadline of the walk.
    let (stream, outcome) = match stream {
        WalkHit::Raw(stream) => {
            let handshake = lptr_secure::connect(stream, config, lptr_secure::DialKind::Linked);
            match tokio::time::timeout_at(deadline, handshake).await {
                Ok(result) => result.map_err(dial_secure_error)?,
                Err(_) => return Err(expired(&others)),
            }
        }
        WalkHit::Secured(stream, outcome) => (stream, outcome),
        WalkHit::VersionAnswer(answer) => return Err(dial_secure_error(answer)),
    };

    // Build the session (we are the initiator).
    let mut session =
        lptr_secure::session::Session::new(peer_id.clone(), lptr_secure::SessionMode::Linked, true);
    // Record which network profile and address the session connected
    // through so `point paths` can mark the active row.
    if let Some(ref profile) = connected_profile
        && let Some((ref addr, port)) = connected_addr
    {
        session.set_connected_via(profile.clone(), addr.clone(), port);
    }
    // Record the address hint for overlay paths. The next dial of the
    // peer reads it and needs no peer list. The dial stands without
    // the hint, so a failed record only costs the next peer list.
    if let Some(ref profile) = connected_profile
        && let Some((ref addr, dial_port)) = connected_addr
        && let Err(error) = daemon
            .record_overlay_peer(profile, peer_id, addr, dial_port)
            .await
    {
        lptr_log::emit!(lptr_log::catalog::OVERLAY_HINT_SAVE_FAILED, error = error);
    }

    let admitted = daemon
        .admit_session(stream, outcome, session)
        .await
        .map_err(admission_error_to_dial)?;
    // The log names the network of the new Session and no address.
    let path = PathNetwork::from_profile(connected_profile.as_deref());
    lptr_log::emit!(
        lptr_log::catalog::SESSION_DIALED,
        peer = lptr_log::ShortId::new(peer_id.short()),
        network = path.log_name()
    );
    Ok(admitted)
}

/// Keep admission failures within the existing dial and IPC error categories.
pub(crate) fn admission_error_to_dial(error: AdmissionError) -> DialError {
    match error {
        AdmissionError::TrustChanged => DialError::NoLink,
        AdmissionError::NoAdmissionPlace => DialError::AdmissionBusy,
        AdmissionError::PeerMismatch => DialError::PeerBindingMismatch,
        AdmissionError::LockPoisoned => DialError::LockPoisoned,
        other => DialError::ConnectFailed(other.to_string()),
    }
}

/// Map a channel error of the dial to the error that the user reads.
///
/// A refusal by the listener and a wrong key of the listener are two
/// different messages. The refusal message belongs to the listener alert
/// alone. A version answer names both wire versions. A closed connection,
/// an I/O failure, a missing application protocol, and the deadline are
/// dial failures. Every other failure names the handshake.
///
/// The linked dial and the two link dials share this mapping. One
/// failure therefore gives one message on every dial path.
pub(crate) fn dial_secure_error(error: lptr_secure::SecureError) -> DialError {
    use lptr_secure::SecureError;
    match error {
        SecureError::PeerRejected => DialError::PeerRejected,
        SecureError::PeerBindingMismatch => DialError::PeerBindingMismatch,
        SecureError::PeerVersion { theirs } => DialError::PeerVersion {
            ours: lptr_proto::PROTOCOL_VERSION,
            theirs,
        },
        // A listener of the retired protocol version closes the connection
        // before any TLS byte. The dialer reads that close here.
        failure @ (SecureError::Io { .. }
        | SecureError::AlpnMismatch
        | SecureError::HandshakeTimeout { .. }) => DialError::ConnectFailed(failure.to_string()),
        other => DialError::HandshakeFailed(other.to_string()),
    }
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
        TrustError::LinkExists => IpcError::simple(lptr_ipc::ERR_LINK_EXISTS, "error-link-exists"),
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
        // The listener refused this device on the link stream. The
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
    let t = UtcFields::from_unix(unix);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year, t.month, t.day, t.hour, t.minute
    )
}

/// Format a Unix timestamp as an RFC 3339 date-time in UTC.
///
/// The form is `YYYY-MM-DDTHH:MM:SSZ`. A zero timestamp gives the
/// start of the Unix epoch.
pub fn format_rfc3339_utc(unix: u64) -> String {
    let t = UtcFields::from_unix(unix);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// The calendar fields of one Unix timestamp in UTC.
struct UtcFields {
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
}

impl UtcFields {
    /// Split a Unix timestamp into its calendar fields.
    ///
    /// The method is the `civil_from_days` algorithm of Howard Hinnant.
    fn from_unix(unix: u64) -> Self {
        let secs_in_day: u64 = 86400;
        let mut days = unix / secs_in_day;
        let day_secs = unix % secs_in_day;

        days += 719_468;
        let era = days / 146_097;
        let doe = days - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if month <= 2 { y + 1 } else { y };
        Self {
            year,
            month,
            day,
            hour: day_secs / 3600,
            minute: (day_secs % 3600) / 60,
            second: day_secs % 60,
        }
    }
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

    /// A node that its prefs keep off reads `stopped` while the profile
    /// is stopped. It reads an error while the profile is enabled. Every
    /// other state keeps its word, and each state has its registry word.
    ///
    /// Falsification: drop the enabled arm of `stack_state_word`. The
    /// enabled case reads `stopped`, and the error assertion goes RED.
    #[test]
    fn the_stopped_word_follows_the_enabled_flag() {
        use lptr_transport::stack::StackState;
        assert_eq!(stack_state_word(&StackState::Stopped, false), "stopped");
        assert_eq!(
            stack_state_word(&StackState::Stopped, true),
            "error: the node is stopped"
        );
        assert_eq!(stack_state_word(&StackState::Joined, false), "joined");
        assert_eq!(
            network_state_of(&StackState::NeedsAuth),
            network::NetworkState::NeedsAuth
        );
        assert_eq!(
            network_state_of(&StackState::WaitingForApproval),
            network::NetworkState::WaitingForApproval
        );
        assert_eq!(
            network_state_of(&StackState::Stopped),
            network::NetworkState::Stopped
        );
    }

    /// The half-close of a drained Session ends at its bound with a peer
    /// that never closes.
    ///
    /// The peer keeps its end open and writes nothing. The call ends its
    /// write half, reads nothing, and returns at `DRAIN_CLOSE_WAIT`. The
    /// clock of the test is paused, so the test takes no real time.
    ///
    /// Falsification: drop the timeout of `half_close_drained`. The call
    /// then never returns, the outer bound ends the wait, and the
    /// assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_half_close_ends_at_the_bound_with_a_silent_peer() {
        let (mut ours, _theirs) = tokio::io::duplex(64);
        let started = tokio::time::Instant::now();
        let ended = tokio::time::timeout(DRAIN_CLOSE_WAIT * 3, half_close_drained(&mut ours)).await;
        assert!(ended.is_ok(), "the half-close must end at its bound");
        let waited = started.elapsed();
        assert!(
            waited >= DRAIN_CLOSE_WAIT && waited < DRAIN_CLOSE_WAIT + Duration::from_secs(1),
            "the half-close waits the bound alone: {waited:?}"
        );
    }

    /// The half-close of a drained Session ends at its bound with a peer
    /// that floods it.
    ///
    /// The peer writes without an end. The reads of the call never give
    /// zero, and the call returns at `DRAIN_CLOSE_WAIT` on the real
    /// clock.
    ///
    /// Falsification: drop the timeout of `half_close_drained`. The call
    /// then reads for ever, the outer bound ends the wait, and the
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_half_close_ends_at_the_bound_with_a_flooding_peer() {
        use tokio::io::AsyncWriteExt;
        let (mut ours, mut theirs) = tokio::io::duplex(64);
        let flood =
            tokio::spawn(async move { while theirs.write_all(&[7u8; 64]).await.is_ok() {} });
        let started = std::time::Instant::now();
        let ended = tokio::time::timeout(DRAIN_CLOSE_WAIT * 3, half_close_drained(&mut ours)).await;
        assert!(ended.is_ok(), "the half-close must end at its bound");
        let waited = started.elapsed();
        assert!(
            waited >= DRAIN_CLOSE_WAIT && waited < DRAIN_CLOSE_WAIT * 2,
            "the half-close waits the bound alone: {waited:?}"
        );
        drop(ours);
        flood.abort();
    }
    use lptr_identity::DeviceId;

    /// The profile lines name the profile by its ID at `info` and `warn`.
    /// The display name appears at `debug` only. A rejoin error names
    /// each path relative to the data directory.
    ///
    /// The case renders the real lines of the rejoin. The profile has a
    /// display name, and the error holds a home path.
    ///
    /// Falsification: pass the error text as it is to
    /// `PROFILE_REJOIN_FAILED` in `log_rejoin_outcome`. The home path then
    /// appears at `warn`, and the test goes RED.
    #[test]
    fn profile_lines_name_the_profile_id_at_info_and_warn() {
        let data_dir = std::path::Path::new("/home/alice/.local/share/looptier");
        let id = "tailscale-0123456789abcdef";
        let name = "Alice's Home Net";
        let error = "tailscale up: open /home/alice/.local/share/looptier/net/tailscale-0123456789abcdef/state: denied";
        let ((), lines) = lptr_log::capture::lines(|| {
            log_profile_name(id, name);
            log_rejoin_outcome(id, data_dir, Ok(()));
            log_rejoin_outcome(id, data_dir, Err(error));
        });
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(lines[0].0, tracing::Level::DEBUG);
        assert!(
            lines[0].1.contains(name) && lines[0].1.contains(id),
            "{lines:?}"
        );
        assert_eq!(
            lines[1],
            (tracing::Level::INFO, format!("rejoined profile: {id}"))
        );
        assert_eq!(
            lines[2],
            (
                tracing::Level::WARN,
                format!("profile {id} failed to rejoin: tailscale up: open net/{id}/state: denied")
            )
        );
        for (level, text) in &lines {
            if *level <= tracing::Level::INFO {
                assert!(!text.contains(name), "a display name at {level}: {text}");
                assert!(!text.contains("/home/"), "a home path at {level}: {text}");
            }
        }
    }

    /// The rejoin loop names a saved profile by its ID at `warn`. The
    /// display name appears in the `debug` line alone.
    ///
    /// An EasyTier profile with no secret file ends at the secret read.
    /// That end gives the secret line and the outcome line, both at
    /// `warn`. A build without EasyTier skips the profile with one
    /// `warn` line. Every `warn` line of the real loop names the ID.
    ///
    /// Falsification: pass `profile.display_name` to the secret read line
    /// or to the skip line. The name then appears at `warn`, and the test
    /// goes RED.
    #[test]
    fn the_rejoin_loop_names_a_profile_by_its_id() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "easytier-00112233445566aa";
        let name = "Alice's Home Net";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                network::NetworkType::Easytier,
                name.to_string(),
                None,
            )
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ((), lines) =
            lptr_log::capture::lines(|| runtime.block_on(daemon.rejoin_saved_profiles()));
        let warned: Vec<&(tracing::Level, String)> = lines
            .iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .collect();
        let expected = if cfg!(feature = "net-easytier") { 2 } else { 1 };
        assert_eq!(warned.len(), expected, "{lines:?}");
        for line in &warned {
            assert!(line.1.starts_with(&format!("profile {id} ")), "{warned:?}");
        }
        assert!(
            lines
                .iter()
                .any(|(level, text)| *level == tracing::Level::DEBUG && text.contains(name)),
            "the debug line names the profile: {lines:?}"
        );
        for (level, text) in &lines {
            if *level <= tracing::Level::INFO {
                assert!(!text.contains(name), "a display name at {level}: {text}");
            }
        }
    }

    /// The rejoin loop skips a stopped profile before the type check.
    ///
    /// Two stopped profiles enter the registry. One is an EasyTier
    /// profile. The other has a type that this build does not know. The
    /// loop records the stopped state for both and calls no join. It
    /// writes one `info` line per profile with its ID. The injected join
    /// result of
    /// the EasyTier profile stays in place, so the loop never took it.
    ///
    /// Falsification: move the enabled check of `rejoin_saved_profiles`
    /// after the type check. The unknown profile then gets no line, and
    /// the line count goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[test]
    fn the_rejoin_loop_skips_a_stopped_profile() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let stopped = "easytier-00112233445566bb".to_string();
        let foreign = "frobnet-00112233445566cc".to_string();
        {
            let mut registry = daemon.network_registry().lock().unwrap();
            for (id, network_type) in [
                (&stopped, network::NetworkType::Easytier),
                (
                    &foreign,
                    network::NetworkType::Unknown("frobnet".to_string()),
                ),
            ] {
                registry
                    .add(id.clone(), network_type, format!("net-{id}"), None)
                    .unwrap();
                registry.set_enabled(id, false).unwrap();
            }
        }
        daemon.set_rejoin_result(&stopped, Err("a join that must not run".to_string()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ((), lines) =
            lptr_log::capture::lines(|| runtime.block_on(daemon.rejoin_saved_profiles()));

        let registry = daemon.network_registry().lock().unwrap();
        for id in [&stopped, &foreign] {
            let profile = registry.find_by_name(id).unwrap();
            assert_eq!(profile.state, network::NetworkState::Stopped, "{id}");
            let skipped: Vec<_> = lines
                .iter()
                .filter(|(level, text)| {
                    *level == tracing::Level::INFO
                        && *text == format!("profile {id} skipped: stopped")
                })
                .collect();
            assert_eq!(skipped.len(), 1, "one info line of {id}: {lines:?}");
        }
        drop(registry);
        assert!(
            daemon.take_rejoin_result(&stopped).is_some(),
            "the loop took no join result, so it called no join"
        );
        assert!(
            !lines
                .iter()
                .any(|(level, _)| *level == tracing::Level::WARN),
            "no profile failed: {lines:?}"
        );
    }

    /// A stack double that holds no node. Every call answers the empty
    /// or the closed form.
    pub(crate) struct IdleStack;

    impl lptr_transport::stack::NetworkStack for IdleStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn is_closed(&self) -> bool {
            true
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A stack double that records its drop.
    struct DropProbe(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl lptr_transport::stack::NetworkStack for DropProbe {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The stop drops no last reference of a busy node.
    ///
    /// The overlay map holds the only reference of the node. The test
    /// holds the lock of its profile past the stop bound. The stop takes
    /// the node out of the map, and it neither closes nor drops it. The
    /// drop of a real node would run its close. A later drop of the
    /// daemon drops nothing either.
    ///
    /// Falsification: let `shutdown_overlays` drop the stack of a busy
    /// profile instead of the leak. The drop flag assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_stop_drops_no_last_reference_of_a_busy_node() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "tailscale-00112233445566d1";
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        daemon
            .overlay_state
            .lock()
            .unwrap()
            .stacks
            .insert(id.to_string(), Arc::new(DropProbe(Arc::clone(&dropped))));
        let held = daemon.profile_lock(id).lock_owned().await;
        let started = tokio::time::Instant::now();
        daemon.shutdown_overlays().await;
        assert!(
            started.elapsed() >= PROFILE_LOCK_STOP_WAIT,
            "the stop waits for the lock until its bound"
        );
        assert!(!daemon.has_stack(id), "the stop takes the node out");
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "the stop drops no last reference of a busy node"
        );
        drop(held);
        drop(daemon);
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "no later drop reaches the busy node"
        );
    }

    /// A dial for the own offer that fails does nothing more.
    ///
    /// The Point is linked and has no path, so its one walk fails. The
    /// task then ends. One hour later the count of the walks is still
    /// one, and the Service holds no other task. The Point has no
    /// Session.
    ///
    /// Falsification: let the dial task dial a second time after a walk
    /// that fails. The count of the walks is then two, and the test goes
    /// RED.
    #[tokio::test(start_paused = true)]
    async fn a_failed_dial_for_the_offer_runs_no_second_dial() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let key = lptr_identity::SpkiDer::from(vec![43u8; 91]);
        let peer = DeviceId::from_spki(key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .unwrap()
            .insert(lptr_trust::store::PeerRecord {
                device_id: peer.clone(),
                public_key_spki: key,
                display_name: "no path".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .unwrap();
        daemon.spawn_offer_dial(peer.clone());
        let ended = || {
            let os = daemon.overlay_state.lock().unwrap();
            os.tasks.len() == 1 && os.tasks.iter().all(|task| task.is_finished())
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while !ended() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ended(), "the task ends after its walk");
        assert_eq!(daemon.dial_count(), 1, "one walk");
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(daemon.dial_count(), 1, "no second walk after one hour");
        assert_eq!(
            daemon.overlay_state.lock().unwrap().tasks.len(),
            1,
            "no new task"
        );
        assert!(
            daemon.session_request(&peer).unwrap().is_none(),
            "no Session"
        );
    }

    /// Add one enabled EasyTier or Tailscale profile and return its ID.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn add_overlay_profile(daemon: &Daemon, suffix: &str) -> String {
        let (network_type, kind) = if cfg!(feature = "net-easytier") {
            (network::NetworkType::Easytier, "easytier")
        } else {
            (network::NetworkType::Tailscale, "tailscale")
        };
        let id = format!("{kind}-{suffix}");
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(id.clone(), network_type, format!("net-{suffix}"), None)
            .unwrap();
        id
    }

    /// A stack double whose node lists fixed peers and dials nothing.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    struct PeerListStack(Vec<&'static str>);

    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    impl lptr_transport::stack::NetworkStack for PeerListStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            self.0
                .iter()
                .map(|address| lptr_transport::stack::OverlayPeer {
                    name: format!("node-{address}"),
                    address: (*address).to_string(),
                    presence: "online".to_string(),
                    path: None,
                    relay: None,
                    latency_ms: None,
                })
                .collect()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(std::future::pending())
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The walk adds the peer lists of the profiles without a hint.
    ///
    /// Three profiles run: P with a hint of the peer, Q without one, and
    /// S with the flag off. The walk holds the hint of P and no peer of
    /// P. The peers of Q follow at the service port, in the order of the
    /// list. S gives none. With `--network` of Q only the peers of Q
    /// stay. Without the hint the peers of P join the walk.
    ///
    /// Falsification: pass no hinted profile to `peer_list_order` in
    /// `walk_plan`. The peers of P then stand beside its hint, and the
    /// second walk assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn the_walk_adds_peer_list_candidates_only_without_a_hint() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let hinted = add_overlay_profile(&daemon, "00112233445566a1");
        let other = add_overlay_profile(&daemon, "00112233445566a2");
        let stopped = add_overlay_profile(&daemon, "00112233445566a3");
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .set_enabled(&stopped, false)
            .unwrap();
        for (id, peers) in [
            (&hinted, vec!["198.51.100.11", "198.51.100.12"]),
            (&other, vec!["198.51.100.21", "198.51.100.22"]),
            (&stopped, vec!["198.51.100.31"]),
        ] {
            assert!(daemon.insert_test_stack(id.clone(), Arc::new(PeerListStack(peers))));
        }
        let port = lptr_transport::DEFAULT_PORT;
        let peers_of = |id: &str, addresses: &[&str]| -> Vec<Candidate> {
            addresses
                .iter()
                .map(|address| Candidate::PeerList(id.to_string(), address.to_string(), port))
                .collect()
        };

        // No hint: both enabled profiles give their peers.
        let walk = all_candidates(walk_plan(&daemon, &peer, far_deadline())).await;
        for candidate in peers_of(&hinted, &["198.51.100.11", "198.51.100.12"])
            .into_iter()
            .chain(peers_of(&other, &["198.51.100.21", "198.51.100.22"]))
        {
            assert!(walk.contains(&candidate), "{candidate:?} in {walk:?}");
        }
        assert!(
            !walk
                .iter()
                .any(|c| c.network() == PathNetwork::Profile(stopped.clone())),
            "the stopped profile gives none: {walk:?}"
        );

        daemon
            .record_overlay_peer(&hinted, &peer, "198.51.100.12", 7001)
            .await
            .unwrap();
        let walk = all_candidates(walk_plan(&daemon, &peer, far_deadline())).await;
        let mut expected = vec![Candidate::Overlay(
            hinted.clone(),
            "198.51.100.12".to_string(),
            7001,
        )];
        expected.extend(peers_of(&other, &["198.51.100.21", "198.51.100.22"]));
        assert_eq!(walk, expected, "the hint of P and the peers of Q alone");

        let (kept, _) = filter_candidates(walk, Some(&PathNetwork::Profile(other.clone())));
        assert_eq!(
            kept,
            peers_of(&other, &["198.51.100.21", "198.51.100.22"]),
            "--network keeps the peers of Q"
        );
    }

    /// The peer-list profiles follow the profile order.
    ///
    /// The later-added profile comes first. A profile with the flag off
    /// gives none, also when it is the newest. A profile with a hint
    /// gives none. Inside one profile the addresses keep the order of
    /// the list, at the service port.
    ///
    /// Falsification: sort the profiles by the add time upward in
    /// `peer_list_order`. The order assertion goes RED.
    #[test]
    fn the_peer_list_candidates_follow_the_profile_order() {
        let profile = |id: &str, added_utc: u64, enabled: bool| PeerListProfile {
            profile_id: id.to_string(),
            added_utc,
            enabled,
            tailcat: false,
            stack: Arc::new(IdleStack),
        };
        let order: Vec<String> = peer_list_order(
            vec![
                profile("old", 100, true),
                profile("new", 200, true),
                profile("off", 300, false),
                profile("hinted", 400, true),
            ],
            &["hinted"],
        )
        .into_iter()
        .map(|profile| profile.profile_id)
        .collect();
        assert_eq!(order, ["new", "old"], "the later-added profile first");

        let port = lptr_transport::DEFAULT_PORT;
        let addresses = vec!["198.51.100.2".to_string(), "198.51.100.1".to_string()];
        assert_eq!(
            peer_list_candidates("old", addresses),
            vec![
                Candidate::PeerList("old".to_string(), "198.51.100.2".to_string(), port),
                Candidate::PeerList("old".to_string(), "198.51.100.1".to_string(), port),
            ],
            "the addresses keep the order of the list"
        );
    }

    /// A deadline far enough away that no read of a test ends at it.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn far_deadline() -> std::time::Instant {
        std::time::Instant::now() + Duration::from_secs(60)
    }

    /// Every candidate of a walk plan: the fixed ones, then each peer
    /// list as its read ends.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn all_candidates(plan: WalkPlan) -> Vec<Candidate> {
        let mut candidates = plan.fixed;
        let mut reads = plan.reads;
        while let Some((profile_id, addresses)) = next_peer_list(&mut reads).await {
            candidates.extend(peer_list_candidates(&profile_id, addresses));
        }
        candidates
    }

    /// Save a peer file of `peer` in the Tailcat profile `profile_id` of
    /// the data folder `data_dir`. The answer is the tunnel address of
    /// the token in the file.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn save_tailcat_peer(
        data_dir: &std::path::Path,
        profile_id: &str,
        peer: &DeviceId,
    ) -> String {
        let token = lptr_transport::tailcat::test_token(1, &serde_json::json!([]))
            .expect("the library makes the token");
        let (own_key, _) = lptr_transport::tailcat::new_keys().expect("the library makes a key");
        let file = network::tailcat::peer_path(&data_dir.join("net").join(profile_id), peer);
        std::fs::create_dir_all(file.parent().expect("a peer file has a folder")).unwrap();
        let text = serde_json::json!({
            "v": 1,
            "peer_token": token.as_str(),
            "peer_client_key": network::tailcat::client_key_text(&[9u8; 32]),
            "own_client_key": own_key.as_str(),
        });
        std::fs::write(&file, text.to_string()).unwrap();
        lptr_transport::tailcat::token_address(&token).expect("the token names a node")
    }

    /// A path state with an empty trust store and no node. The trust store
    /// lives in the folder `store_dir/trust`.
    #[cfg(feature = "net-tailcat")]
    fn idle_paths(store_dir: &std::path::Path) -> network::tailcat::TailcatPaths {
        let store = lptr_trust::store::TrustStore::load(store_dir.join("trust"))
            .expect("the trust store loads");
        network::tailcat::TailcatPaths::new(Arc::new(Mutex::new(store)), store_dir)
    }

    /// A blocked saved offer gives no Tailcat candidate. The peer file
    /// stays, and the same peer gives its candidate again when the block
    /// ends.
    ///
    /// Falsification: drop the check of the block in
    /// `tailcat_candidates`. The blocked peer then gives a candidate, and
    /// the first assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn a_blocked_saved_offer_gives_no_tailcat_candidate() {
        let tmp = tempfile::TempDir::new().unwrap();
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let profiles = [PeerListProfile {
            profile_id: "cat".to_string(),
            added_utc: 100,
            enabled: true,
            tailcat: true,
            stack: Arc::new(IdleStack),
        }];
        save_tailcat_peer(tmp.path(), "cat", &peer);
        let paths = idle_paths(tmp.path());
        paths.offers().block_for_test(&peer);
        assert_eq!(
            tailcat_candidates(&profiles, tmp.path(), &paths, &peer),
            Vec::new(),
            "a blocked saved offer gives no candidate"
        );
        assert!(
            network::tailcat::load_peer(&tmp.path().join("net").join("cat"), &peer).is_some(),
            "the peer file stays"
        );
        let open = idle_paths(tmp.path());
        assert_eq!(
            tailcat_candidates(&profiles, tmp.path(), &open, &peer).len(),
            1,
            "the same file with no block gives the candidate"
        );
    }

    /// A stack double that counts its dials. Each dial fails.
    #[cfg(feature = "net-tailcat")]
    struct DialCount(Arc<std::sync::atomic::AtomicUsize>);

    #[cfg(feature = "net-tailcat")]
    impl lptr_transport::stack::NetworkStack for DialCount {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn is_closed(&self) -> bool {
            true
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The walk takes the Tailcat candidate of a Point, and the saved
    /// offer of that Point then becomes blocked. The dial of that queued
    /// candidate reads the block and dials nothing. The same candidate
    /// with no block dials.
    ///
    /// Falsification: drop the read of the block in `dial_tailcat`. The
    /// queued candidate then dials, and the first count assertion goes
    /// RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_queued_tailcat_candidate_of_a_blocked_point_gets_no_dial() {
        let tmp = tempfile::TempDir::new().unwrap();
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let profiles = [PeerListProfile {
            profile_id: "cat".to_string(),
            added_utc: 100,
            enabled: true,
            tailcat: true,
            stack: Arc::new(IdleStack),
        }];
        save_tailcat_peer(tmp.path(), "cat", &peer);
        let paths = idle_paths(tmp.path());
        let queued = tailcat_candidates(&profiles, tmp.path(), &paths, &peer);
        let Some((_, Candidate::Tailcat(_, addr, port))) = queued.first() else {
            panic!("the walk takes one Tailcat candidate: {queued:?}");
        };
        paths.offers().block_for_test(&peer);
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stack = DialCount(Arc::clone(&dials));
        let dir = tmp.path().join("net").join("cat");
        let dialed = dial_tailcat(&stack, Some(&dir), &paths, &peer, addr, *port).await;
        assert!(dialed.is_none(), "a blocked Point gets no connection");
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a blocked Point gets no dial"
        );
        let open = idle_paths(tmp.path());
        let _ = dial_tailcat(&stack, Some(&dir), &open, &peer, addr, *port).await;
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the same candidate with no block dials"
        );
    }

    /// An inbound connection on a Tailcat node from a Point whose saved
    /// offer is blocked is refused. The same Point with no block is
    /// admitted. A connection on another overlay type is admitted too.
    ///
    /// Falsification: let `overlay_admits` admit each Point. The blocked
    /// Point is then admitted, and the first assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn an_inbound_tailcat_connection_of_a_blocked_point_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let peer = DeviceId::from_spki(&[7u8; 16]);
        save_tailcat_peer(tmp.path(), "cat", &peer);
        let paths = idle_paths(tmp.path());
        paths.offers().block_for_test(&peer);
        assert!(
            !overlay_admits(&paths, true, &peer),
            "a Tailcat node refuses a blocked Point"
        );
        assert!(
            overlay_admits(&paths, false, &peer),
            "another overlay type admits the Point"
        );
        let open = idle_paths(tmp.path());
        assert!(
            overlay_admits(&open, true, &peer),
            "a Tailcat node admits a Point with no block"
        );
    }

    /// Write enabled profiles with fixed types and add times into the
    /// registry file, before the daemon starts. Each entry is the ID,
    /// the type name, and the add time.
    #[cfg(feature = "net-tailcat")]
    fn write_typed_profiles(data_dir: &std::path::Path, profiles: &[(&str, &str, u64)]) {
        let profiles: Vec<serde_json::Value> = profiles
            .iter()
            .map(|(id, kind, added_utc)| {
                serde_json::json!({
                    "id": id,
                    "type": kind,
                    "display_name": format!("net-{id}"),
                    "origin": "configured",
                    "enabled": true,
                    "added_utc": added_utc,
                })
            })
            .collect();
        let file = serde_json::json!({ "v": 1, "profiles": profiles });
        std::fs::write(data_dir.join("networks.json"), file.to_string()).unwrap();
    }

    /// A Tailcat candidate needs an enabled Tailcat profile and a saved
    /// token of the peer.
    ///
    /// Four profiles hold a peer file or not. Only the enabled Tailcat
    /// profile with the peer file gives a candidate. The candidate is the
    /// node of the token, at the service port. A peer with no file gets
    /// none.
    ///
    /// Falsification: drop the check of the flag in
    /// `tailcat_candidates`. The profile with the flag off then gives a
    /// candidate, and the first assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn a_tailcat_candidate_needs_an_enabled_profile_and_a_saved_token() {
        let tmp = tempfile::TempDir::new().unwrap();
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let profile = |id: &str, enabled: bool, tailcat: bool| PeerListProfile {
            profile_id: id.to_string(),
            added_utc: 100,
            enabled,
            tailcat,
            stack: Arc::new(IdleStack),
        };
        let address = save_tailcat_peer(tmp.path(), "tailcat-on", &peer);
        save_tailcat_peer(tmp.path(), "tailcat-off", &peer);
        save_tailcat_peer(tmp.path(), "easytier-on", &peer);
        let profiles = [
            profile("tailcat-on", true, true),
            profile("tailcat-off", false, true),
            profile("tailcat-empty", true, true),
            profile("easytier-on", true, false),
        ];
        let paths = idle_paths(tmp.path());
        assert_eq!(
            tailcat_candidates(&profiles, tmp.path(), &paths, &peer),
            vec![(
                100,
                Candidate::Tailcat(
                    "tailcat-on".to_string(),
                    address,
                    lptr_transport::DEFAULT_PORT
                )
            )],
            "only the enabled profile with the token"
        );
        let other = DeviceId::from_spki(&[8u8; 16]);
        assert_eq!(
            tailcat_candidates(&profiles, tmp.path(), &paths, &other),
            Vec::new(),
            "no saved token of the peer gives no candidate"
        );
    }

    /// The Tailcat candidate takes the place of a hint of its profile.
    ///
    /// Three running profiles were added in the order old, Tailcat, new.
    /// The two others hold a hint of the peer. The Tailcat profile holds
    /// an old hint and the token of the peer. The walk holds the hint of
    /// new, the Tailcat candidate, and the hint of old, in this order.
    /// The old hint of the Tailcat profile stays out. With the flag of
    /// the Tailcat profile off, its candidate goes. `--network` of the
    /// Tailcat profile keeps its candidate only.
    ///
    /// Falsification: give the Tailcat candidates the add time 0 in
    /// `tailcat_candidates`. The candidate then comes last, and the
    /// order assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn the_tailcat_candidate_takes_the_place_of_a_hint() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (old, cat, new) = (
            "easytier-00112233445566c1",
            "tailcat-00112233445566c2",
            "easytier-00112233445566c3",
        );
        write_typed_profiles(
            tmp.path(),
            &[
                (old, "easytier", 100),
                (cat, "tailcat", 200),
                (new, "easytier", 300),
            ],
        );
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let address = save_tailcat_peer(tmp.path(), cat, &peer);
        let mut hints = network::hints::HintStore::load(tmp.path());
        for (id, hinted, added) in [
            (old, "198.51.100.1", 100),
            (cat, "198.51.100.2", 200),
            (new, "198.51.100.3", 300),
        ] {
            hints.put(&peer.full(), id, hinted, 7001, 1000, added);
            assert!(daemon.insert_test_stack(id.to_string(), Arc::new(IdleStack)));
        }
        hints.save().unwrap();

        let walk = all_candidates(walk_plan(&daemon, &peer, far_deadline())).await;
        let tailcat = Candidate::Tailcat(cat.to_string(), address, lptr_transport::DEFAULT_PORT);
        let hint =
            |id: &str, address: &str| Candidate::Overlay(id.to_string(), address.to_string(), 7001);
        assert_eq!(
            walk,
            vec![
                hint(new, "198.51.100.3"),
                tailcat.clone(),
                hint(old, "198.51.100.1"),
            ],
            "the later-added profile first; no hint of the Tailcat profile"
        );
        let (kept, others) = filter_candidates(walk, Some(&PathNetwork::Profile(cat.to_string())));
        assert_eq!(
            kept,
            vec![tailcat],
            "--network keeps the Tailcat candidate only"
        );
        assert_eq!(
            others,
            vec![
                PathNetwork::Profile(new.to_string()),
                PathNetwork::Profile(old.to_string())
            ]
        );

        daemon
            .network_registry()
            .lock()
            .unwrap()
            .set_enabled(cat, false)
            .unwrap();
        let walk = all_candidates(walk_plan(&daemon, &peer, far_deadline())).await;
        assert_eq!(
            walk,
            vec![hint(new, "198.51.100.3"), hint(old, "198.51.100.1")],
            "a profile with the flag off gives no candidate"
        );
    }

    /// A Local candidate comes before the Tailcat candidate.
    ///
    /// The discovery cache holds a Local entry of the peer, and the
    /// Tailcat profile holds the token of the peer. The walk holds the
    /// Local candidate first and the Tailcat candidate second.
    ///
    /// Falsification: put the placed candidates before the Local ones in
    /// `walk_plan`. The Tailcat candidate then comes first, and the order
    /// assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_local_candidate_comes_before_the_tailcat_candidate() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cat = "tailcat-00112233445566c2";
        write_typed_profiles(tmp.path(), &[(cat, "tailcat", 200)]);
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let address = save_tailcat_peer(tmp.path(), cat, &peer);
        assert!(daemon.insert_test_stack(cat.to_string(), Arc::new(IdleStack)));
        let local: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        daemon
            .discovery_cache()
            .lock()
            .unwrap()
            .insert(lptr_transport::DiscoveredPoint {
                device_id: peer.clone(),
                addrs: vec![local],
                port: 7002,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });

        let walk = all_candidates(walk_plan(&daemon, &peer, far_deadline())).await;
        assert_eq!(
            walk,
            vec![
                Candidate::Local(local, 7002),
                Candidate::Tailcat(cat.to_string(), address, lptr_transport::DEFAULT_PORT),
            ],
            "the Local candidate first, then the Tailcat candidate"
        );
    }

    /// A named network of another type drops the Tailcat candidate.
    ///
    /// The walk holds a Local, a hint, and a Tailcat candidate. The name
    /// of the hint profile keeps the hint only. The network of the
    /// Tailcat candidate goes to the list of the other networks.
    ///
    /// Falsification: let `filter_candidates` keep each Tailcat candidate.
    /// The kept list then holds it, and the first assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn a_named_network_of_another_type_drops_the_tailcat_candidate() {
        let (et, cat) = ("easytier-00112233445566c1", "tailcat-00112233445566c2");
        let local: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let hint = Candidate::Overlay(et.to_string(), "198.51.100.1".to_string(), 7001);
        let tailcat = Candidate::Tailcat(
            cat.to_string(),
            "100.64.0.9".to_string(),
            lptr_transport::DEFAULT_PORT,
        );
        let walk = vec![Candidate::Local(local, 7002), hint.clone(), tailcat];
        let (kept, others) = filter_candidates(walk, Some(&PathNetwork::Profile(et.to_string())));
        assert_eq!(kept, vec![hint], "the named profile keeps its hint only");
        assert!(
            others.contains(&PathNetwork::Profile(cat.to_string())),
            "the Tailcat network is one of the other networks: {others:?}"
        );
    }

    /// A Tailcat profile writes no route to `paths.json`.
    ///
    /// The record of a route on a Tailcat profile leaves the store
    /// empty. The same record on an EasyTier profile writes the route.
    ///
    /// Falsification: drop the type check in `record_overlay_peer`. The
    /// Tailcat route then lands, and the first assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_tailcat_profile_writes_no_route() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (cat, other) = ("tailcat-00112233445566d2", "easytier-00112233445566d3");
        write_typed_profiles(
            tmp.path(),
            &[(cat, "tailcat", 100), (other, "easytier", 200)],
        );
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let peer = DeviceId::from_spki(&[7u8; 16]);
        let routes = || {
            network::hints::HintStore::load(tmp.path())
                .hints_for_device(&peer.full())
                .into_iter()
                .map(|(id, _)| id.to_string())
                .collect::<Vec<String>>()
        };
        daemon
            .record_overlay_peer(cat, &peer, "198.51.100.2", 7001)
            .await
            .unwrap();
        assert_eq!(
            routes(),
            Vec::<String>::new(),
            "no route of the Tailcat profile"
        );
        daemon
            .record_overlay_peer(other, &peer, "198.51.100.3", 7001)
            .await
            .unwrap();
        assert_eq!(
            routes(),
            vec![other.to_string()],
            "the EasyTier route lands"
        );
    }

    /// A stop during the join of the rejoin waits for the join, and it
    /// then closes the new stack.
    ///
    /// The rejoin of one enabled profile parks at the join hold. A stop
    /// of the profile starts while the join waits. The stop must take
    /// the lifecycle lock of the profile, so it runs after the join
    /// lands. The end state is the one that the stop asked for: no
    /// stack, the flag off, the state stopped.
    ///
    /// Falsification: drop the lock guard of `rejoin_saved_profiles`.
    /// The stop then runs during the join, and the join inserts the
    /// stack after the stop. The stack assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_rejoin_ends_in_the_stopped_state() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566cc");
        daemon.set_rejoin_result(&id, Ok(Arc::new(IdleStack)));
        let release = daemon.hold_join(&id);

        let rejoin = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.rejoin_saved_profiles().await })
        };
        // The rejoin holds the lock and waits at the hold. The stop
        // then queues behind the lock.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stop = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move { daemon.stop_profile(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !stop.is_finished(),
            "the stop waits for the lock while the join runs"
        );
        drop(release);
        rejoin.await.unwrap();
        let closed = stop.await.unwrap().expect("the stop succeeds");
        assert_eq!(closed, 0, "no Session ran over the profile");

        assert!(
            !daemon.has_stack(&id),
            "the stop closed the stack of the join"
        );
        let registry = daemon.network_registry().lock().unwrap();
        assert!(
            !registry.file_profile(&id).unwrap().enabled,
            "the flag is off"
        );
        assert_eq!(
            registry.find_by_name(&id).unwrap().state,
            network::NetworkState::Stopped
        );
    }

    /// Two starts of one stopped profile start one stack.
    ///
    /// Both calls begin at once. One takes the lock, sets the flag, and
    /// joins. The other waits, reads the flag, and changes nothing.
    ///
    /// Falsification: drop the lock guard of `start_profile`. Both
    /// calls then read the flag off and both join. The second join has
    /// no injected result, so it runs the real join and fails. The
    /// outcome assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_starts_of_one_stopped_profile_start_one_stack() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566dd");
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .set_enabled(&id, false)
            .unwrap();
        daemon.set_rejoin_result(&id, Ok(Arc::new(IdleStack)));
        let release = daemon.hold_join(&id);

        let first = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move { daemon.start_profile(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let second = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move { daemon.start_profile(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(release);
        let first = first.await.unwrap().expect("the first start succeeds");
        let second = second.await.unwrap().expect("the second start succeeds");
        assert_eq!(first, StartOutcome::Started);
        assert_eq!(second, StartOutcome::Running);
        assert!(daemon.has_stack(&id), "one stack runs");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(
            registry.file_profile(&id).unwrap().enabled,
            "the flag is on"
        );
    }

    /// Start one enabled profile with an idle stack, and park its next
    /// join at a hold. The answer is the release of the hold.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn run_and_park_the_next_join(
        daemon: &Arc<Daemon>,
        id: &str,
    ) -> tokio::sync::oneshot::Sender<()> {
        daemon.set_rejoin_result(id, Ok(Arc::new(IdleStack)));
        assert_eq!(
            daemon.start_profile(id).await.expect("the start succeeds"),
            StartOutcome::Started
        );
        assert!(daemon.has_stack(id), "the first stack runs");
        daemon.set_rejoin_result(id, Ok(Arc::new(IdleStack)));
        daemon.hold_join(id)
    }

    /// Start a stop of `id` while the join of another command waits at
    /// its hold. The stop must still wait 200 ms after its start. The
    /// answer is the task of the stop.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn stop_behind_the_join(
        daemon: &Arc<Daemon>,
        id: &str,
    ) -> tokio::task::JoinHandle<Result<u32, String>> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stop = {
            let daemon = Arc::clone(daemon);
            let id = id.to_string();
            tokio::spawn(async move { daemon.stop_profile(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !stop.is_finished(),
            "the stop waits for the lock while the join runs"
        );
        stop
    }

    /// Assert the end state of a stop: no stack, the flag off, the state
    /// stopped.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn assert_stopped(daemon: &Daemon, id: &str) {
        assert!(!daemon.has_stack(id), "the stop closed the new stack");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(
            !registry.file_profile(id).unwrap().enabled,
            "the flag is off"
        );
        assert_eq!(
            registry.find_by_name(id).unwrap().state,
            network::NetworkState::Stopped
        );
    }

    /// A stop during the join of a restart waits for the join, and it
    /// then closes the new stack.
    ///
    /// Falsification: drop the lock guard of `restart_profile`. The
    /// stop then runs during the join and ends at once. The wait
    /// assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_join_of_a_restart_ends_in_the_stopped_state() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e1");
        let release = run_and_park_the_next_join(&daemon, &id).await;
        let restart = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move { daemon.restart_profile(&id).await })
        };
        let stop = stop_behind_the_join(&daemon, &id).await;
        drop(release);
        let restarted = restart.await.unwrap().expect("the restart succeeds");
        assert_eq!(
            restarted.map(|r| r.sessions_closed),
            Some(0),
            "the restart ran"
        );
        assert_eq!(stop.await.unwrap().expect("the stop succeeds"), 0);
        assert_stopped(&daemon, &id);
    }

    /// A stop during the join of a change waits for the join, and it
    /// then closes the new stack.
    ///
    /// Falsification: drop the lock guard of `set_profile`. The stop
    /// then runs during the join and ends at once. The wait assertion
    /// goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_join_of_a_set_ends_in_the_stopped_state() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e2");
        let release = run_and_park_the_next_join(&daemon, &id).await;
        let set = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move {
                let changes = ProfileChanges {
                    address: Some("auto".to_string()),
                    ..ProfileChanges::default()
                };
                daemon.set_profile(&id, changes).await
            })
        };
        let stop = stop_behind_the_join(&daemon, &id).await;
        drop(release);
        let outcome = set.await.unwrap().expect("the change succeeds");
        assert_eq!(outcome.restarted, Some(0), "the change restarted");
        assert_eq!(stop.await.unwrap().expect("the stop succeeds"), 0);
        assert_stopped(&daemon, &id);
    }

    /// The ordered record of a restart.
    ///
    /// The record holds the Session closes, the stack closes, and the
    /// joins in the order that it saw them. A Session close shows on the
    /// invalidation signal of the Session. Each note first adds the
    /// Session closes that came before it.
    #[cfg(feature = "net-easytier")]
    struct RestartRecord {
        /// The invalidation signal of each Session of the profile.
        sessions:
            Vec<tokio::sync::watch::Receiver<Option<lptr_secure::session::SessionInvalidation>>>,
        /// The Sessions that the record counted, and the events.
        state: std::sync::Mutex<(Vec<bool>, Vec<&'static str>)>,
    }

    #[cfg(feature = "net-easytier")]
    impl RestartRecord {
        /// Make an empty record over these Session signals.
        fn new(
            sessions: Vec<
                tokio::sync::watch::Receiver<Option<lptr_secure::session::SessionInvalidation>>,
            >,
        ) -> Self {
            let counted = vec![false; sessions.len()];
            Self {
                sessions,
                state: std::sync::Mutex::new((counted, Vec::new())),
            }
        }

        /// Add the Session closes that came before `event`, then `event`.
        fn note(&self, event: &'static str) {
            let mut state = self.state.lock().unwrap();
            let (counted, events) = &mut *state;
            for (signal, counted) in self.sessions.iter().zip(counted.iter_mut()) {
                if !*counted && signal.borrow().is_some() {
                    *counted = true;
                    events.push("session close");
                }
            }
            events.push(event);
        }

        /// The events so far.
        fn events(&self) -> Vec<&'static str> {
            self.state.lock().unwrap().1.clone()
        }
    }

    /// A stack double that notes its close in a restart record.
    #[cfg(feature = "net-easytier")]
    struct RecordingStack(Arc<RestartRecord>);

    #[cfg(feature = "net-easytier")]
    impl lptr_transport::stack::NetworkStack for RecordingStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn is_closed(&self) -> bool {
            true
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async { self.0.note("stack close") })
        }
    }

    /// Restart `id` with an injected join result, and note the join in
    /// `record`.
    ///
    /// The join waits at a hold. The removal of the hold shows that the
    /// join started. The test then notes the join and releases it.
    #[cfg(feature = "net-easytier")]
    async fn restart_and_note_the_join(
        daemon: &Arc<Daemon>,
        id: &str,
        join: RejoinResult,
        record: &RestartRecord,
    ) -> Result<Option<Restarted>, String> {
        daemon.set_rejoin_result(id, join);
        let release = daemon.hold_join(id);
        let restart = {
            let daemon = Arc::clone(daemon);
            let id = id.to_string();
            tokio::spawn(async move { daemon.restart_profile(&id).await })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while daemon.join_holds.lock().unwrap().contains_key(id) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the restart reaches its join"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        record.note("join");
        drop(release);
        tokio::time::timeout(Duration::from_secs(10), restart)
            .await
            .expect("the restart ends")
            .unwrap()
    }

    /// A restart closes the Sessions of the profile, then its stack,
    /// and it then joins.
    ///
    /// Two Sessions of an EasyTier profile are in the table. The record
    /// shows both Session closes, then the stack close, then the join.
    /// The answer counts two closed Sessions, and the profile restarted.
    /// A failed join then leaves the state `error`, the flag set, and
    /// the cause in the answer.
    ///
    /// Falsification: swap the Session close and the stack close of
    /// `restart_locked`. The record then starts with the stack close.
    /// Move the join before the stack close. The record then holds the
    /// join before the stack close. Each order assertion goes RED.
    #[cfg(feature = "net-easytier")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_closes_the_sessions_then_the_stack_then_joins() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e6");
        let peers = [
            DeviceId::from_spki(&[31u8; 91]),
            DeviceId::from_spki(&[32u8; 91]),
        ];
        let mut signals = Vec::new();
        {
            let mut table = daemon.sessions.lock().unwrap();
            for (n, peer) in peers.iter().enumerate() {
                let mut session = lptr_secure::session::Session::new(
                    peer.clone(),
                    lptr_secure::SessionMode::Linked,
                    true,
                );
                session.set_connected_via(
                    id.clone(),
                    format!("10.144.0.{}", n + 2),
                    lptr_transport::DEFAULT_PORT,
                );
                signals.push(session.invalidation_receiver());
                assert!(table.insert(session).is_none(), "the Session enters");
            }
        }
        let record = Arc::new(RestartRecord::new(signals));
        daemon.set_rejoin_result(&id, Ok(Arc::new(RecordingStack(Arc::clone(&record)))));
        assert_eq!(
            daemon.start_profile(&id).await.expect("the start succeeds"),
            StartOutcome::Started
        );

        let fresh: Arc<dyn lptr_transport::stack::NetworkStack> =
            Arc::new(RecordingStack(Arc::clone(&record)));
        let restarted = restart_and_note_the_join(&daemon, &id, Ok(Arc::clone(&fresh)), &record)
            .await
            .expect("the restart succeeds");
        assert_eq!(
            record.events(),
            ["session close", "session close", "stack close", "join"],
            "the Sessions close, then the stack, then the join runs"
        );
        assert_eq!(
            restarted,
            Some(Restarted {
                sessions_closed: 2,
                outcome: StartOutcome::Started,
            }),
            "the profile restarted with two closed Sessions"
        );
        {
            let table = daemon.sessions.lock().unwrap();
            for peer in &peers {
                assert!(table.get(peer).is_none(), "the Session left the table");
            }
        }
        let running = daemon.stack_of(&id).expect("the new stack runs");
        assert!(Arc::ptr_eq(&running, &fresh), "the new stack runs");

        let cause = restart_and_note_the_join(
            &daemon,
            &id,
            Err("the seed refused the join".to_string()),
            &record,
        )
        .await
        .expect_err("the failed join fails the restart");
        assert_eq!(
            cause, "the seed refused the join",
            "the answer names the cause"
        );
        assert_eq!(
            record.events()[4..],
            ["stack close", "join"],
            "the new stack closes before the failed join"
        );
        assert!(!daemon.has_stack(&id), "no stack runs");
        let registry = daemon.network_registry().lock().unwrap();
        assert_eq!(
            registry.find_by_name(&id).unwrap().state,
            network::NetworkState::Error,
            "the failed join leaves the error state"
        );
        assert!(
            registry.file_profile(&id).unwrap().enabled,
            "the flag stays set"
        );
    }

    /// A stack double whose logout ends 20 ms after its bound, with the
    /// error of the node.
    struct BoundStack {
        /// The logout call returned.
        returned: std::sync::atomic::AtomicBool,
    }

    impl lptr_transport::stack::NetworkStack for BoundStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn logout(&self, bound: Duration) -> Result<(), lptr_transport::TransportError> {
            std::thread::sleep(bound + Duration::from_millis(20));
            self.returned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Err(lptr_transport::TransportError::Io {
                context: "logout".into(),
                source: std::io::Error::other("context deadline exceeded"),
            })
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The logout wait of a removal outlasts the bound of the node.
    ///
    /// The node ends its logout a moment after the bound that it got,
    /// with its own error. The wait of the Service runs past the bound,
    /// so it reads that error, and no blocking call stays alive.
    ///
    /// Falsification: let `logout_within` wait until `deadline` alone.
    /// The wait then ends first with its own cause, and the cause
    /// assertion goes RED.
    #[tokio::test]
    async fn the_logout_wait_outlasts_the_bound_of_the_node() {
        let node = Arc::new(BoundStack {
            returned: std::sync::atomic::AtomicBool::new(false),
        });
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        let cause = logout_within(&stack, deadline)
            .await
            .expect_err("the node fails the logout");
        assert!(
            cause.contains("context deadline exceeded"),
            "the cause is the error of the node: {cause}"
        );
        assert!(
            node.returned.load(std::sync::atomic::Ordering::SeqCst),
            "the logout call returned before the wait ended"
        );
    }

    /// A stack double of a joined node whose close waits for a permit.
    #[cfg(feature = "net-tailscale")]
    struct GateStack {
        /// The close takes one permit.
        gate: tokio::sync::Semaphore,
        /// The close ended.
        closed: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "net-tailscale")]
    impl GateStack {
        /// A node whose close finds `permits` permits.
        fn new(permits: usize) -> Self {
            Self {
                gate: tokio::sync::Semaphore::new(permits),
                closed: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    #[cfg(feature = "net-tailscale")]
    impl lptr_transport::stack::NetworkStack for GateStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({ "BackendState": "Running", "Self": { "Online": true } }))
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {
                if let Ok(permit) = self.gate.acquire().await {
                    permit.forget();
                }
                self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        }
    }

    /// A fresh `up` waits for the close of the old node of its profile.
    ///
    /// `down` kept the old node. The `up` closes it, and that close runs
    /// past its deadline. The new node must not start while the old one
    /// holds the state folder. The `up` therefore fails, and the
    /// injected node start stays unused. The old close then ends, and
    /// the next `up` starts the new node.
    ///
    /// Falsification: drop the `wait_for_pending_closes` call of
    /// `join_profile`. The first `up` then starts the new node beside
    /// the old close, and the error assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_fresh_up_waits_for_the_close_of_the_old_node() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "tailscale-00112233445566e5";
        {
            let mut reg = daemon.network_registry().lock().unwrap();
            reg.add(
                id.to_string(),
                network::NetworkType::Tailscale,
                "ts".to_string(),
                Some(serde_json::json!({ "control_server": "http://127.0.0.1:9" })),
            )
            .unwrap();
            reg.set_enabled(id, false).unwrap();
        }
        let old = Arc::new(GateStack::new(0));
        let kept: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&old) as _;
        assert!(daemon.install_stack(id, &kept), "the kept node installs");
        let fresh: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(GateStack::new(1));
        daemon.set_rejoin_result(id, Ok(Arc::clone(&fresh)));

        let cause = daemon
            .start_profile(id)
            .await
            .expect_err("the start fails while the old node closes");
        assert!(
            cause.contains("did not close"),
            "the cause names the old close: {cause}"
        );
        assert!(!daemon.has_stack(id), "no node runs");
        assert!(
            !old.closed.load(std::sync::atomic::Ordering::SeqCst),
            "the old close still runs"
        );
        let unused = daemon
            .take_rejoin_result(id)
            .expect("the start began no new node");
        daemon.set_rejoin_result(id, unused);

        old.gate.add_permits(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !old.closed.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < deadline, "the old close ends");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let outcome = daemon
            .start_profile(id)
            .await
            .expect("the next start succeeds");
        assert_eq!(outcome, StartOutcome::Joined);
        let running = daemon.stack_of(id).expect("the new node runs");
        assert!(Arc::ptr_eq(&running, &fresh), "the new node runs");
    }

    /// A stack double of a Tailcat node whose state read holds. The read
    /// signals its start, then waits for its release or for 10 s. It
    /// then reads joined.
    #[cfg(feature = "net-tailcat")]
    struct HeldStateStack {
        /// The signal of the first state read.
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        /// The release of each state read.
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    #[cfg(feature = "net-tailcat")]
    impl lptr_transport::stack::NetworkStack for HeldStateStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            if let Some(started) = self.started.lock().unwrap().take() {
                let _ = started.send(());
            }
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn is_closed(&self) -> bool {
            true
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A state read that holds past the deadline of `up` ends the wait
    /// for the first relay check. The wait ends at that deadline. The
    /// answer is the started outcome, and the late `joined` of the read
    /// stays unused.
    ///
    /// The clock of the test runtime is paused. The test moves it past
    /// the deadline while the read holds.
    ///
    /// Falsification: let `check_after_start` wait for the state read
    /// with no bound. The start then waits for the late read and answers
    /// joined, and the outcome assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test(start_paused = true)]
    async fn a_held_state_read_ends_at_the_deadline_of_the_start() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "tailcat-00112233445566f7";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                network::NetworkType::Tailcat,
                "cat".to_string(),
                Some(serde_json::json!({ "relay": "public" })),
            )
            .unwrap();
        let (started, read_started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let node: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(HeldStateStack {
            started: std::sync::Mutex::new(Some(started)),
            release: std::sync::Mutex::new(held),
        });
        daemon.set_rejoin_result(id, Ok(Arc::clone(&node)));

        let start = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.start_profile(id).await })
        };
        read_started.await.expect("the state read starts");
        tokio::time::advance(NETWORK_JOIN_DEADLINE).await;
        let outcome = start.await.unwrap();
        let _ = release.send(());
        assert_eq!(
            outcome,
            Ok(StartOutcome::Started),
            "the deadline gives the started outcome"
        );
        let running = daemon.stack_of(id).expect("the node stays");
        assert!(Arc::ptr_eq(&running, &node), "the node stays");
    }

    /// The rejoin skips a profile that a removal took while the loop
    /// waited for its lock.
    ///
    /// The loop reads the profiles first, then it takes the lock of
    /// each one. The test holds the lock and removes the entry. The loop
    /// then reads the profile again under the lock, and it starts no
    /// join. The injected join stays unused.
    ///
    /// Falsification: drop the `configured_profile` read of
    /// `rejoin_saved_profiles`. The loop reads the absent entry as
    /// enabled and joins. The stack assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_rejoin_skips_a_profile_removed_behind_its_lock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e2");
        daemon.set_rejoin_result(&id, Ok(Arc::new(IdleStack)));
        let lock = daemon.profile_lock(&id);
        let held = lock.lock().await;
        let rejoin = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.rejoin_saved_profiles().await })
        };
        // The map, the test, and the loop each hold the lock.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&lock) < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the loop must queue behind the lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .remove_by_id(&id)
            .unwrap();
        drop(held);
        tokio::time::timeout(Duration::from_secs(10), rejoin)
            .await
            .expect("the rejoin ends")
            .unwrap();
        assert!(!daemon.has_stack(&id), "the rejoin installs no stack");
        assert!(
            daemon.take_rejoin_result(&id).is_some(),
            "the rejoin starts no join"
        );
    }

    /// A removal during the join of the rejoin waits for the join, and
    /// it then closes the new stack.
    ///
    /// The end state is the one that the removal asked for: no stack
    /// and no profile.
    ///
    /// Falsification: drop the lock guard of `remove_profile`. The
    /// removal then runs during the join and ends at once. The wait
    /// assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_remove_during_the_rejoin_closes_the_new_stack() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e3");
        daemon.set_rejoin_result(&id, Ok(Arc::new(IdleStack)));
        let release = daemon.hold_join(&id);
        let rejoin = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.rejoin_saved_profiles().await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let remove = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            tokio::spawn(async move { daemon.remove_profile(&id).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !remove.is_finished(),
            "the removal waits for the lock while the join runs"
        );
        drop(release);
        rejoin.await.unwrap();
        assert_eq!(
            remove
                .await
                .unwrap()
                .expect("the removal succeeds")
                .sessions_closed,
            0
        );
        assert!(!daemon.has_stack(&id), "the removal closed the new stack");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(registry.file_profile(&id).is_none(), "the profile is gone");
    }

    /// A change of an entry whose params are no object writes an
    /// object.
    ///
    /// A loadable file entry holds `"params": []`. A change of the peer
    /// list and the address must not panic. The file then holds both
    /// fields in an object, and the registry lock is not poisoned.
    ///
    /// Falsification: drop the object filter of `set_profile`. The
    /// field write then panics on the array, and the test goes RED.
    #[tokio::test]
    async fn a_set_of_an_entry_with_array_params_writes_an_object() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "easytier-00112233445566e4".to_string();
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.clone(),
                network::NetworkType::Easytier,
                "n".to_string(),
                Some(serde_json::json!([])),
            )
            .unwrap();
        let changes = ProfileChanges {
            peers: Some(vec!["tcp://b:1".to_string()]),
            address: Some("10.1.2.3/24".to_string()),
            ..ProfileChanges::default()
        };
        let outcome = daemon.set_profile(&id, changes).await.expect("the change");
        assert_eq!(outcome.changed, vec!["peers", "address"]);
        let registry = daemon.network_registry().lock().expect("no poison");
        let params = registry.file_profile(&id).unwrap().params.clone().unwrap();
        assert_eq!(
            params,
            serde_json::json!({ "peers": ["tcp://b:1"], "address": "10.1.2.3/24" })
        );
    }

    /// A hostname must be one word of visible characters.
    ///
    /// The test uses four bad hostnames. One is empty, and the others
    /// hold a space, a tab, or a control character. Each gives the error
    /// of the hostname field.
    /// The params stay as they were. A good hostname reaches the
    /// params.
    ///
    /// Falsification: drop the hostname rule of
    /// `ProfileChanges::check_values`. The empty hostname reaches the
    /// file, and the refusal assertion goes RED.
    #[tokio::test]
    async fn a_hostname_is_one_word_of_visible_characters() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "tailscale-00112233445566e6";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                network::NetworkType::Tailscale,
                "ts".to_string(),
                None,
            )
            .unwrap();
        for bad in ["", "node a", "node\tb", "node\u{7}"] {
            let changes = ProfileChanges {
                hostname: Some(bad.to_string()),
                ..ProfileChanges::default()
            };
            match daemon.set_profile(id, changes).await {
                Err(SetError::InvalidValue { field, .. }) => {
                    assert_eq!(field, "hostname", "{bad:?}");
                }
                other => panic!("the hostname {bad:?} is refused: {other:?}"),
            }
            let registry = daemon.network_registry().lock().unwrap();
            assert!(
                registry.file_profile(id).unwrap().params.is_none(),
                "{bad:?}"
            );
        }
        let good = ProfileChanges {
            hostname: Some("node-a".to_string()),
            ..ProfileChanges::default()
        };
        let outcome = daemon.set_profile(id, good).await.expect("the change");
        assert_eq!(outcome.changed, vec!["hostname"]);
        let registry = daemon.network_registry().lock().unwrap();
        let params = registry.file_profile(id).unwrap().params.clone().unwrap();
        assert_eq!(params["hostname"], "node-a");
    }

    /// A change with a NUL byte in the secret or an unparsable address
    /// changes nothing. The error names the field.
    ///
    /// The profile runs a stack and holds a secret file. Each refused
    /// change leaves the stack, the secret, and the params as they
    /// were. The error of the secret does not hold the secret.
    ///
    /// Falsification: drop the `check_values` call of `set_profile`.
    /// The secret then reaches the file, and the content assertion
    /// goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn a_set_with_a_nul_secret_or_a_bad_address_changes_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = add_overlay_profile(&daemon, "00112233445566e5");
        let folder = tmp.path().join("net").join(&id);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("secret"), "old").unwrap();
        daemon.set_rejoin_result(&id, Ok(Arc::new(IdleStack)));
        daemon.start_profile(&id).await.expect("the start");

        let secret = ProfileChanges {
            secret: Some(zeroize::Zeroizing::new("bad\0secret".to_string())),
            ..ProfileChanges::default()
        };
        match daemon.set_profile(&id, secret).await {
            Err(SetError::InvalidValue { field, detail }) => {
                assert_eq!(field, "secret");
                assert!(!detail.contains("bad"), "no secret: {detail}");
            }
            other => panic!("the secret is refused: {other:?}"),
        }
        let address = ProfileChanges {
            address: Some("not-an-address".to_string()),
            ..ProfileChanges::default()
        };
        match daemon.set_profile(&id, address).await {
            Err(SetError::InvalidValue { field, detail }) => {
                assert_eq!(field, "address");
                assert!(detail.contains("not-an-address"), "{detail}");
            }
            other => panic!("the address is refused: {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(folder.join("secret")).unwrap(),
            "old"
        );
        assert!(daemon.has_stack(&id), "the stack still runs");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(registry.file_profile(&id).unwrap().params.is_none());
    }

    /// A profile takes three address forms: `auto`, an IPv4 address,
    /// and an IPv4 address with a prefix. The prefix length is 0 to 32.
    #[test]
    fn the_virtual_address_forms() {
        for good in [
            "auto",
            "10.0.0.1",
            "10.0.0.1/24",
            "10.0.0.1/0",
            "10.0.0.1/32",
        ] {
            assert!(is_virtual_address(good), "{good}");
        }
        for bad in [
            "",
            "Auto",
            "not-an-address",
            "10.0.0.1/33",
            "10.0.0.1/",
            "10.0.0/24",
            "fd00::1/64",
            "10.0.0.1/24/1",
        ] {
            assert!(!is_virtual_address(bad), "{bad}");
        }
    }

    /// A failed folder removal of `network remove` gives one `warn` line.
    /// The line names the profile and the folder relative to the data
    /// directory.
    ///
    /// The folder of the profile turns read-only, so the secret inside
    /// cannot go. The removal still succeeds on the registry.
    ///
    /// Falsification: emit the old rollback line in `remove_profile`.
    /// That line names no profile, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn a_failed_folder_removal_names_the_profile_and_the_folder() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let id = "easytier-00112233445566e6".to_string();
        {
            let mut registry = daemon.network_registry().lock().unwrap();
            registry
                .add(
                    id.clone(),
                    network::NetworkType::Easytier,
                    "n".to_string(),
                    None,
                )
                .unwrap();
            registry.set_enabled(&id, false).unwrap();
        }
        let folder = tmp.path().join("net").join(&id);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("secret"), "s").unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (result, lines) =
            lptr_log::capture::lines(|| runtime.block_on(daemon.remove_profile(&id)));
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            result.map(|removed| removed.sessions_closed),
            Ok(0),
            "the removal succeeds on the registry"
        );
        assert!(folder.join("secret").exists(), "the secret stays");
        let relative = format!("net/{id}");
        let warned: Vec<&String> = lines
            .iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, text)| text)
            .collect();
        assert!(
            warned
                .iter()
                .any(|text| text.contains(&relative) && text.contains(&format!("profile {id}"))),
            "one warn line names the profile and the folder: {lines:?}"
        );
        let home = tmp.path().display().to_string();
        assert!(
            !warned.iter().any(|text| text.contains(&home)),
            "no warn line holds the data directory: {warned:?}"
        );
    }

    /// The rejoin loop names each profile by its ID in the outcome lines
    /// of a joined and a failed profile. The failure names each path
    /// relative to the data directory. No line at `info` or above holds
    /// a display name or the data directory. The `debug` lines hold the
    /// display names.
    ///
    /// A test seam hands the real loop one join result for each profile:
    /// a stack and an error text. The lines come from the call sites of
    /// the loop.
    ///
    /// Falsification: pass `profile.display_name` to `log_rejoin_outcome`
    /// at one call site of the loop. The name then appears at `info` or
    /// `warn`, and the test goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[test]
    fn the_rejoin_outcome_lines_name_the_profile_id() {
        use lptr_transport::stack::{
            AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
        };

        /// A joined stack that takes no connection.
        struct ClosedStack;

        impl NetworkStack for ClosedStack {
            fn state_sync(&self) -> StackState {
                StackState::Joined
            }
            fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
                Vec::new()
            }
            fn peers_sync(&self) -> Vec<OverlayPeer> {
                Vec::new()
            }
            fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
                Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
            }
            fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
                Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
            }
            fn is_closed(&self) -> bool {
                true
            }
            fn close(&self) -> BoxFut<'_, ()> {
                Box::pin(async {})
            }
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());
        let (network_type, kind) = if cfg!(feature = "net-easytier") {
            (network::NetworkType::Easytier, "easytier")
        } else {
            (network::NetworkType::Tailscale, "tailscale")
        };
        let joined = format!("{kind}-00112233445566aa");
        let failed = format!("{kind}-8899aabbccddeeff");
        let joined_name = "Alice's Home Net";
        let failed_name = "Bob's Lab Net";
        let data_dir = {
            let mut registry = daemon.network_registry().lock().unwrap();
            for (id, name) in [(&joined, joined_name), (&failed, failed_name)] {
                registry
                    .add(id.clone(), network_type.clone(), name.to_string(), None)
                    .unwrap();
            }
            registry.data_dir().to_path_buf()
        };
        let folder = data_dir.display().to_string();
        daemon.set_rejoin_result(&joined, Ok(Arc::new(ClosedStack)));
        daemon.set_rejoin_result(
            &failed,
            Err(format!("join: open {folder}/net/{failed}/state: denied")),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ((), lines) =
            lptr_log::capture::lines(|| runtime.block_on(daemon.rejoin_saved_profiles()));
        runtime.block_on(daemon.shutdown_overlays());

        let shown: Vec<&(tracing::Level, String)> = lines
            .iter()
            .filter(|(level, _)| *level <= tracing::Level::INFO)
            .collect();
        assert_eq!(
            shown,
            [
                &(tracing::Level::INFO, format!("rejoined profile: {joined}")),
                &(
                    tracing::Level::WARN,
                    format!(
                        "profile {failed} failed to rejoin: join: open net/{failed}/state: denied"
                    )
                ),
            ],
            "{lines:?}"
        );
        for (level, text) in &shown {
            for private in [joined_name, failed_name, folder.as_str()] {
                assert!(!text.contains(private), "{private} at {level}: {text}");
            }
        }
        for name in [joined_name, failed_name] {
            assert!(
                lines
                    .iter()
                    .any(|(level, text)| *level == tracing::Level::DEBUG && text.contains(name)),
                "the debug line names {name}: {lines:?}"
            );
        }
    }

    /// A dial line names the network by its profile ID, never by the
    /// display name of the profile.
    #[test]
    fn a_network_log_name_is_local_or_the_profile_id() {
        assert_eq!(PathNetwork::Local.log_name(), "local");
        assert_eq!(
            PathNetwork::Profile("easytier-00aa".to_string()).log_name(),
            "easytier-00aa"
        );
    }

    /// A refused link dial reaches the client as the peer refusal.
    ///
    /// The catch-all of the mapping reports an internal error. A refusal by
    /// the listener is no local fault, so it must not land there.
    ///
    /// Falsification: remove the `PeerRejected` arm from
    /// `trust_error_to_ipc`. The error code then reads `internal_error` and
    /// the assertion goes RED.
    #[test]
    fn a_link_refusal_maps_to_the_peer_message() {
        let error = trust_error_to_ipc(lptr_trust::TrustError::PeerRejected);
        assert_eq!(error.code, lptr_ipc::ERR_PEER_REJECTED);
        assert_eq!(error.key, "error-peer-rejected");
    }

    /// The six capabilities carry the wire names of the security model.
    ///
    /// Falsification: change one wire name. The round trip of that name
    /// then goes RED.
    #[test]
    fn capability_wire_names_round_trip() {
        let names = ["screen", "terminal", "files", "clipboard", "agent", "input"];
        assert_eq!(Capability::ALL.len(), names.len());
        for (capability, name) in Capability::ALL.into_iter().zip(names) {
            assert_eq!(capability.as_wire(), name);
            assert_eq!(Capability::from_wire(name), Some(capability));
            assert_eq!(capability.to_string(), name);
        }
        assert_eq!(
            Capability::from_wire("shell"),
            None,
            "a name outside the table gives nothing"
        );
    }

    /// The check reads the grant first and the provider second.
    ///
    /// A peer without a grant gets `NoGrant`, even for the capability
    /// that this Service serves. A peer with a grant passes the check
    /// for the terminal capability. It meets the provider refusal for
    /// every other capability, and the error names that capability.
    ///
    /// Falsification: read the provider before the grant in `authorize`.
    /// The first assertion then reads a passed check and goes RED.
    #[test]
    fn authorize_checks_the_grant_before_the_provider() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        let peer_pk = lptr_identity::SpkiDer::from(vec![7u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());

        assert_eq!(
            daemon.authorize(&peer_id, Capability::Terminal),
            Err(AuthzError::NoGrant),
            "a peer without a grant gets the grant refusal"
        );
        assert_eq!(
            daemon.authorize(&peer_id, Capability::Screen),
            Err(AuthzError::NoGrant),
            "the grant check comes before the provider check"
        );

        {
            let mut store = daemon.trust_store().lock().expect("trust store lock");
            store
                .add_grant(&peer_id, &peer_pk, "granted", 100)
                .expect("the grant must save");
        }

        assert_eq!(
            daemon.authorize(&peer_id, Capability::Terminal),
            Ok(()),
            "the Service serves the terminal capability from its start"
        );
        assert_eq!(
            daemon.authorize(&peer_id, Capability::Screen),
            Err(AuthzError::NoProvider(Capability::Screen)),
            "a capability without a provider names itself"
        );
        let message = AuthzError::NoProvider(Capability::Screen).to_string();
        assert!(
            message.contains("screen"),
            "the refusal must name the capability: {message}"
        );
        assert_eq!(
            AuthzError::NoGrant.code(),
            lptr_ipc::ERR_NO_GRANT,
            "the grant refusal carries the stable code"
        );
        assert_eq!(
            AuthzError::NoProvider(Capability::Terminal).code(),
            lptr_ipc::ERR_NO_PROVIDER,
            "the provider refusal carries the stable code"
        );
    }

    /// The probe of a silent peer: two PINGs, then the close.
    ///
    /// The first PING comes after 15 seconds of silence, and the second
    /// after 30. The third deadline, 45 seconds after the last frame of
    /// the peer, closes the Session.
    ///
    /// Falsification: set `LIVENESS_IDLES` to 4, the timing with the close
    /// at 60 seconds. The third step then sends a PING, and the close
    /// assertion goes RED.
    #[test]
    fn liveness_pings_twice_then_closes() {
        let start = tokio::time::Instant::now();
        let mut probe = Liveness::new(start, LIVENESS_IDLE, LIVENESS_IDLES);
        assert_eq!(LIVENESS_IDLE, Duration::from_secs(15));
        for count in 1..=2u64 {
            assert_eq!(
                probe.deadline(),
                start + Duration::from_secs(15 * count),
                "PING {count} after {} seconds of silence",
                15 * count
            );
            assert_eq!(probe.step(), LivenessStep::Ping, "PING {count}");
        }
        assert_eq!(
            probe.deadline(),
            start + Duration::from_secs(45),
            "the close comes 45 seconds after the last frame"
        );
        assert_eq!(probe.step(), LivenessStep::Close, "the close");
    }

    /// Every frame of the peer starts a new silence, also a frame that is
    /// no PONG.
    ///
    /// Two PINGs go out with no answer. A frame that is no PONG then comes
    /// 40 seconds into the silence. The two PINGs and the close count from
    /// that frame again. A peer sends a frame every 20 seconds and
    /// answers no PING. It reads one PING after each frame and keeps its
    /// Session. A peer that sends within each idle time gets no PING.
    ///
    /// Falsification: let `Liveness::frame` keep the count of PINGs. The
    /// deadline after the frame then is the close, and its assertion goes
    /// RED.
    #[test]
    fn liveness_restarts_at_every_frame() {
        let start = tokio::time::Instant::now();
        let mut probe = Liveness::new(start, LIVENESS_IDLE, LIVENESS_IDLES);
        for _ in 0..2 {
            assert_eq!(probe.step(), LivenessStep::Ping);
        }
        // A frame that is no PONG, before the close.
        let sent = start + Duration::from_secs(40);
        assert!(sent < probe.deadline(), "the frame comes before the close");
        probe.frame(sent);
        for count in 1..=2u64 {
            assert_eq!(
                probe.deadline(),
                sent + Duration::from_secs(15 * count),
                "PING {count} counts from the frame"
            );
            assert_eq!(probe.step(), LivenessStep::Ping, "PING {count} again");
        }
        assert_eq!(probe.deadline(), sent + Duration::from_secs(45));
        assert_eq!(probe.step(), LivenessStep::Close);

        // A peer that sends every 20 seconds and answers no PING.
        let mut talker = Liveness::new(start, LIVENESS_IDLE, LIVENESS_IDLES);
        let mut now = start;
        for round in 0..10 {
            assert_eq!(talker.deadline(), now + LIVENESS_IDLE, "round {round}");
            assert_eq!(
                talker.step(),
                LivenessStep::Ping,
                "one PING in round {round}"
            );
            now += Duration::from_secs(20);
            assert!(now < talker.deadline(), "no close in round {round}");
            talker.frame(now);
        }

        // A peer that sends within each idle time meets no deadline.
        let mut busy = Liveness::new(start, LIVENESS_IDLE, LIVENESS_IDLES);
        let mut now = start;
        for _ in 0..10 {
            now += Duration::from_secs(14);
            assert!(now < busy.deadline(), "no PING while the peer sends");
            busy.frame(now);
        }
    }

    /// The gate hands a terminal stream or a files stream over only while
    /// the grant stands.
    ///
    /// The check of a stream and its hand-over are two steps, and a revoke
    /// can come between them. Three peers get no flow. The first has no
    /// record. This Point controls the second, which has no grant. The
    /// grant of the third went. The hand-over fails, and a close of the
    /// peer finds nothing.
    /// With the grant the flow starts, and a close of the peer finds it.
    /// The files arm and the agent arm answer the same way for each of
    /// the four peers.
    ///
    /// Falsification: drop the grant check of the files arm of
    /// `StreamGate::serve`. The hand-over of a files stream to the peer
    /// without a grant then passes, and its assertion goes RED. The grant
    /// check of the agent arm goes RED the same way.
    #[tokio::test]
    async fn the_gate_hands_over_no_stream_without_a_grant() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let gate = daemon.stream_gate();
        let peer_pk = lptr_identity::SpkiDer::from(vec![9u8; 91]);
        let peer = DeviceId::from_spki(peer_pk.as_bytes());
        let mut open = OpenStreams::new();

        let handle = hand_out_stream(&mut open, 1);
        assert!(
            !gate.serve(Capability::Terminal, handle, &peer),
            "a peer without a record gets no flow"
        );
        assert_eq!(daemon.terminal().close_flows_of(&peer), 0);
        let handle = hand_out_stream(&mut open, 2);
        assert!(
            !gate.serve(Capability::Files, handle, &peer),
            "a peer without a record gets no files stream"
        );
        let handle = hand_out_stream(&mut open, 12);
        assert!(
            !gate.serve(Capability::Agent, handle, &peer),
            "a peer without a record gets no agent stream"
        );

        // The record keeps this marker when its grant goes.
        daemon
            .trust_store()
            .lock()
            .expect("trust store lock")
            .add_link(&peer, &peer_pk, "linked", 100)
            .expect("the marker must save");
        let handle = hand_out_stream(&mut open, 7);
        assert!(
            !gate.serve(Capability::Terminal, handle, &peer),
            "a peer without a grant gets no flow"
        );
        assert_eq!(daemon.terminal().close_flows_of(&peer), 0);
        let handle = hand_out_stream(&mut open, 8);
        assert!(
            !gate.serve(Capability::Files, handle, &peer),
            "a peer without a grant gets no files stream"
        );
        let handle = hand_out_stream(&mut open, 18);
        assert!(
            !gate.serve(Capability::Agent, handle, &peer),
            "a peer without a grant gets no agent stream"
        );

        daemon
            .trust_store()
            .lock()
            .expect("trust store lock")
            .add_grant(&peer, &peer_pk, "granted", 100)
            .expect("the grant must save");
        let handle = hand_out_stream(&mut open, 3);
        assert!(
            gate.serve(Capability::Terminal, handle, &peer),
            "a peer with a grant gets its flow"
        );
        assert_eq!(daemon.terminal().close_flows_of(&peer), 1);
        let handle = hand_out_stream(&mut open, 4);
        assert!(
            gate.serve(Capability::Files, handle, &peer),
            "a peer with a grant gets its files stream"
        );
        let handle = hand_out_stream(&mut open, 14);
        assert!(
            gate.serve(Capability::Agent, handle, &peer),
            "a peer with a grant gets its agent stream"
        );

        daemon
            .trust_store()
            .lock()
            .expect("trust store lock")
            .remove_grant(&peer)
            .expect("the grant must go");
        let handle = hand_out_stream(&mut open, 5);
        assert!(
            !gate.serve(Capability::Terminal, handle, &peer),
            "a peer whose grant went gets no flow"
        );
        // The agent stream of the grant is a flow too, until a close.
        assert_eq!(daemon.terminal().close_flows_of(&peer), 1);
        let handle = hand_out_stream(&mut open, 6);
        assert!(
            !gate.serve(Capability::Files, handle, &peer),
            "a peer whose grant went gets no files stream"
        );
        let handle = hand_out_stream(&mut open, 16);
        assert!(
            !gate.serve(Capability::Agent, handle, &peer),
            "a peer whose grant went gets no agent stream"
        );
    }

    /// A close that meets the drop of its slot returns.
    ///
    /// The Session drops the slot of a stream when the peer closes the
    /// stream. The owner can reserve its place in the control channel
    /// just before that drop. The send on that place still succeeds after
    /// the drop. Nobody then reads the message, and no answer comes.
    ///
    /// Falsification: wait for the answer alone in
    /// `StreamSender::close_with`. The close then never returns, and the
    /// bound goes RED with `Elapsed`.
    #[tokio::test]
    async fn a_close_that_meets_a_dropped_slot_returns() {
        let mut open = OpenStreams::new();
        let (sender, _receiver) = hand_out_stream(&mut open, 3).split();
        let permit = sender
            .control
            .reserve()
            .await
            .expect("the slot of the stream stands");
        // The close of the peer arrives. The Session removes the slot, as
        // its arm for that close does.
        drop(open.remove(&3));
        tokio::time::timeout(Duration::from_secs(2), sender.close_with(permit))
            .await
            .expect("the close returns after the drop of the slot");
    }

    /// A Service with a holder in this process and one granted peer.
    ///
    /// The holder serves the session `s` of `/bin/sh`. The relay holds
    /// the exec start of the peer at one place until the test lets it go.
    struct HandoffFixture {
        /// The directory of the Service and of the files of the child.
        tmp: tempfile::TempDir,
        /// The Service.
        daemon: Arc<Daemon>,
        /// The granted peer.
        peer: DeviceId,
        /// The hold of the relay.
        hold: crate::process::terminal::HandoffHold,
        /// The bodies that the relay sends to the peer.
        data: tokio::sync::mpsc::Receiver<Vec<u8>>,
        /// The events of the peer for the relay.
        events: tokio::sync::mpsc::Sender<StreamEvent>,
        /// A second sender of the bodies of the relay, until the case
        /// fills the queue or reads the stream.
        filler: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
        /// The stop of the holder.
        stop: tokio::sync::oneshot::Sender<()>,
        /// The task of the holder.
        holder: tokio::task::JoinHandle<Result<(), lptr_cap_terminal::holder::HolderError>>,
    }

    impl HandoffFixture {
        /// Start the Service, the holder, and the session. Grant the peer,
        /// and hand one terminal stream of the peer to the gate.
        async fn start(point: crate::process::terminal::HandoffPoint) -> Self {
            use lptr_cap_terminal::session_msg::SessionMsg;
            let tmp = tempfile::TempDir::new().expect("the data directory must exist");
            let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("daemon start"));
            let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let holder_dir = tmp.path().to_path_buf();
            let holder = tokio::spawn(async move {
                lptr_cap_terminal::holder::serve_until(&holder_dir, async {
                    let _ = stop_rx.await;
                })
                .await
            });
            let socket = lptr_cap_terminal::holder::socket::socket_path(tmp.path());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !socket.exists() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the holder must bind its socket"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let mut setup = lptr_cap_terminal::client::connect(tmp.path())
                .await
                .expect("the holder must answer");
            setup
                .send(&SessionMsg::SessionNew {
                    name: Some("s".to_string()),
                    cwd: Some(tmp.path().display().to_string()),
                    shell: Some("/bin/sh".to_string()),
                    cols: 80,
                    rows: 24,
                    attach: false,
                    controller: None,
                    kind: None,
                    agent: None,
                    program: None,
                })
                .await
                .expect("the request must go out");
            assert!(matches!(
                setup.recv().await,
                Ok(SessionMsg::SessionStarted { .. })
            ));

            let peer_pk = lptr_identity::SpkiDer::from(vec![9u8; 91]);
            let peer = DeviceId::from_spki(peer_pk.as_bytes());
            daemon
                .trust_store()
                .lock()
                .expect("trust store lock")
                .add_grant(&peer, &peer_pk, "granted", 100)
                .expect("the grant must save");
            let hold = crate::process::terminal::HandoffHold {
                point,
                reached: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
            };
            daemon.terminal().hold_exec_start(hold.clone());
            let mut open = OpenStreams::new();
            let handle = hand_out_stream(&mut open, 3);
            let filler = Some(handle.sender.data.clone());
            assert!(
                daemon
                    .stream_gate()
                    .serve(Capability::Terminal, handle, &peer),
                "a peer with a grant gets its flow"
            );
            let StreamSlot {
                data,
                mut control,
                events,
                ..
            } = open.remove(&3).expect("the slot must stand");
            // The relay reports its credit and its close here.
            tokio::spawn(async move { while control.recv().await.is_some() {} });
            Self {
                tmp,
                daemon,
                peer,
                hold,
                data,
                events,
                filler,
                stop,
                holder,
            }
        }

        /// Fill every free place of the queue of the relay with a body of
        /// the case.
        ///
        /// A Controller without credit leaves the earlier output of a child
        /// in that queue. The next send of the relay then waits for room.
        /// The answer is the number of bodies that the case added.
        fn fill_queue(&mut self) -> usize {
            let Some(filler) = self.filler.take() else {
                return 0;
            };
            let mut added = 0;
            while filler.try_send(b"queued".to_vec()).is_ok() {
                added += 1;
            }
            added
        }

        /// The path of one file of the child.
        fn file(&self, name: &str) -> std::path::PathBuf {
            self.tmp.path().join(name)
        }

        /// Send the exec start of the peer. The child writes its process
        /// ID and waits `delay` seconds. It then creates the marker file.
        async fn start_exec(&self, run_async: bool, delay: u32) {
            use lptr_cap_terminal::session_msg::{SessionMsg, encode};
            let command = format!(
                "echo $$ > {}; sleep {delay}; touch {}",
                self.file("pid").display(),
                self.file("marker").display()
            );
            let start = encode(&SessionMsg::ExecStart {
                session: Some("s".to_string()),
                run_async,
                words: vec![command],
                cwd: None,
                controller: None,
            })
            .expect("the request must encode");
            self.events
                .send(StreamEvent::Data(start))
                .await
                .expect("the request must reach the relay");
            tokio::time::timeout(Duration::from_secs(10), self.hold.reached.notified())
                .await
                .expect("the relay must reach the hold");
        }

        /// Wait for the process ID that the child wrote.
        async fn child_pid(&self) -> i32 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(text) = std::fs::read_to_string(self.file("pid"))
                    && let Ok(pid) = text.trim().parse::<i32>()
                {
                    return pid;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the child must start"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// Read the messages of the relay until the stream ends.
        ///
        /// The second sender of the case goes first, so the stream ends
        /// with the relay. A body of the case does not decode, and the
        /// answer leaves it out.
        async fn messages_to_end(&mut self) -> Vec<lptr_cap_terminal::session_msg::SessionMsg> {
            self.filler = None;
            let mut messages = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(left, self.data.recv()).await {
                    Ok(Some(body)) => {
                        if let Ok(message) = lptr_cap_terminal::session_msg::decode(&body) {
                            messages.push(message);
                        }
                    }
                    Ok(None) => return messages,
                    Err(_) => panic!("the stream must end: {messages:?}"),
                }
            }
        }

        /// Report that no process and no registry row of the child stays,
        /// and that the child never reached its marker.
        async fn assert_nothing_runs(&self, pid: Option<i32>, delay: u32) {
            if let Some(pid) = pid {
                // SAFETY: signal 0 checks that the process exists. It
                // sends nothing.
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                assert!(!alive, "the child {pid} must not run");
            }
            let rows: Vec<String> = self
                .daemon
                .processes()
                .rows(None)
                .into_iter()
                .filter_map(|row| match row {
                    ProcessRow::Holder(entry) if entry.command.contains("marker") => Some(entry.id),
                    ProcessRow::Holder(_) => None,
                })
                .collect();
            assert!(rows.is_empty(), "no registry row of the child: {rows:?}");
            // The child would reach the marker after its delay.
            tokio::time::sleep(Duration::from_secs(u64::from(delay)) + Duration::from_millis(700))
                .await;
            assert!(
                !self.file("marker").exists(),
                "the child of the peer must not reach its marker"
            );
        }

        /// Report that the child runs on after the close of its flow.
        ///
        /// Its process lives, and its registry row stays while it runs.
        /// It then reaches its marker after its delay.
        async fn assert_child_stays(&self, pid: i32, delay: u32) {
            // SAFETY: signal 0 checks that the process exists. It sends
            // nothing.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(alive, "the child {pid} must run on");
            let rows: Vec<String> = self
                .daemon
                .processes()
                .rows(None)
                .into_iter()
                .filter_map(|row| match row {
                    ProcessRow::Holder(entry) if entry.command.contains("marker") => Some(entry.id),
                    ProcessRow::Holder(_) => None,
                })
                .collect();
            assert_eq!(rows.len(), 1, "the registry row of the child stays");
            let deadline = tokio::time::Instant::now()
                + Duration::from_secs(u64::from(delay))
                + Duration::from_secs(10);
            while !self.file("marker").exists() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the child must reach its marker"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        /// Read the result of an asynchronous child by its handle on the
        /// holder socket. The answer ends with the exit or an error.
        async fn read_result(
            &self,
            handle: &str,
        ) -> Vec<lptr_cap_terminal::session_msg::SessionMsg> {
            use lptr_cap_terminal::session_msg::SessionMsg;
            let mut reader = lptr_cap_terminal::client::connect(self.tmp.path())
                .await
                .expect("the holder must answer");
            reader
                .send(&SessionMsg::ExecResult {
                    handle: handle.to_string(),
                    controller: None,
                })
                .await
                .expect("the request must go out");
            let mut messages = Vec::new();
            loop {
                let message = tokio::time::timeout(Duration::from_secs(15), reader.recv())
                    .await
                    .expect("the result must come within its bound")
                    .expect("the holder must answer");
                let last = matches!(
                    message,
                    SessionMsg::ExecExit { .. } | SessionMsg::Error { .. }
                );
                messages.push(message);
                if last {
                    return messages;
                }
            }
        }

        /// Report that the gate gives the peer no new terminal flow.
        fn assert_no_new_flow(&self) {
            let mut open = OpenStreams::new();
            let handle = hand_out_stream(&mut open, 5);
            assert!(
                !self
                    .daemon
                    .stream_gate()
                    .serve(Capability::Terminal, handle, &self.peer),
                "the peer gets no new flow after the close"
            );
        }

        /// Stop the holder.
        async fn stop(self) {
            let _ = self.stop.send(());
            let _ = tokio::time::timeout(Duration::from_secs(10), self.holder).await;
        }
    }

    /// A revoke that meets a streamed exec after its hand-over waits for
    /// the child. Nothing of the child then runs.
    ///
    /// The relay holds the start after the write of the request, before
    /// it reads the answer. The holder starts the child, and the revoke
    /// runs. The revoke must wait for the flow: the child started before
    /// its end. When the test lets the relay go, the relay asks the
    /// holder for the end of the child. The group rule ends it with
    /// SIGTERM, and the Controller reads that end. At the end of the
    /// revoke no process and no registry row of the child stay. The child
    /// never reaches its marker. The peer gets no new flow.
    ///
    /// Falsification: let `FlowEntry::admit` put no flow in flight. The
    /// revoke then ends while the relay waits at the hold, and the wait
    /// assertion goes RED. Let the relay send no `exec_stop` at the close
    /// of a streamed exec. The child then runs to its own end, and the
    /// assertion of the group rule goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_revoke_at_the_exec_handoff_ends_the_child() {
        use crate::process::terminal::HandoffPoint;
        use lptr_cap_terminal::session_msg::SessionMsg;
        let mut fixture = HandoffFixture::start(HandoffPoint::AfterWrite).await;
        fixture.start_exec(false, 3).await;
        let pid = fixture.child_pid().await;

        let daemon = Arc::clone(&fixture.daemon);
        let prefix = fixture.peer.full();
        let revoke = tokio::spawn(async move { daemon.revoke_grant_by_prefix(&prefix).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !revoke.is_finished(),
            "the revoke must wait for the start in flight"
        );
        fixture.hold.release.notify_one();
        let revoked = tokio::time::timeout(Duration::from_secs(10), revoke)
            .await
            .expect("the revoke must end within its bound")
            .expect("the revoke task must end");
        assert!(
            matches!(revoked, Ok(Some(_))),
            "the grant must go: {revoked:?}"
        );
        fixture.assert_no_new_flow();
        fixture.assert_nothing_runs(Some(pid), 0).await;

        let messages = fixture.messages_to_end().await;
        assert!(
            messages
                .iter()
                .any(|message| matches!(message, SessionMsg::ExecStarted { .. })),
            "the Controller reads the start: {messages:?}"
        );
        assert!(
            matches!(
                messages.last(),
                Some(SessionMsg::ExecExit {
                    code: None,
                    signal: Some(libc::SIGTERM)
                })
            ),
            "the Controller reads the end by the group rule: {messages:?}"
        );
        fixture.assert_nothing_runs(None, 3).await;
        fixture.stop().await;
    }

    /// A removal of the peer before the admission of an exec start
    /// starts no child.
    ///
    /// The relay holds an asynchronous start after the holder connection
    /// opened, before the admission of the request. The removal of the
    /// peer runs. When the test lets the relay go, the relay sends
    /// nothing to the holder, and the stream ends. The child never
    /// starts: no process ID file, no registry row, no child in the
    /// session, and no marker.
    ///
    /// Falsification: let `FlowEntry::admit` admit a closed flow. The
    /// asynchronous child then starts after the removal, and the process
    /// ID assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_removal_before_the_exec_admission_starts_nothing() {
        use crate::process::terminal::HandoffPoint;
        let mut fixture = HandoffFixture::start(HandoffPoint::BeforeAdmit).await;
        fixture.start_exec(true, 0).await;
        let removed = fixture
            .daemon
            .remove_peer_by_prefix(&fixture.peer.full())
            .await;
        assert!(
            matches!(removed, Ok(Some(ref id)) if *id == fixture.peer),
            "the record must go: {removed:?}"
        );
        fixture.hold.release.notify_one();
        let messages = fixture.messages_to_end().await;
        assert!(messages.is_empty(), "no answer of a start: {messages:?}");
        fixture.assert_nothing_runs(None, 0).await;
        assert!(
            !fixture.file("pid").exists(),
            "the child of the removed peer must not start"
        );
        let mut probe = lptr_cap_terminal::client::connect(fixture.tmp.path())
            .await
            .expect("the holder must answer");
        probe
            .send(&lptr_cap_terminal::session_msg::SessionMsg::SessionShow {
                session: "s".to_string(),
                controller: None,
            })
            .await
            .expect("the request must go out");
        match probe.recv().await {
            Ok(lptr_cap_terminal::session_msg::SessionMsg::SessionInfo { children, .. }) => {
                assert!(children.is_empty(), "no child in the session: {children:?}");
            }
            other => panic!("the session must stay: {other:?}"),
        }
        fixture.stop().await;
    }

    /// A revoke that meets an asynchronous start after its hand-over to
    /// the holder keeps the child.
    ///
    /// The relay holds the start after the write of the request. The
    /// holder starts the child, and the revoke runs. The revoke must wait
    /// for the flow in flight. When the test lets the relay go, the relay
    /// sends the answer of the start, and the stream ends. The revoke then
    /// ends, and the peer gets no new flow. The child runs on: its process
    /// lives, its registry row stays, and it reaches its marker. Its result
    /// stays readable by its handle.
    ///
    /// Falsification: let the relay stop an asynchronous child whose start
    /// a close met. The child then ends at the answer, and the process
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_revoke_at_the_exec_handoff_keeps_an_async_child() {
        use crate::process::terminal::HandoffPoint;
        use lptr_cap_terminal::session_msg::SessionMsg;
        let mut fixture = HandoffFixture::start(HandoffPoint::AfterWrite).await;
        fixture.start_exec(true, 3).await;
        let pid = fixture.child_pid().await;

        let daemon = Arc::clone(&fixture.daemon);
        let prefix = fixture.peer.full();
        let revoke = tokio::spawn(async move { daemon.revoke_grant_by_prefix(&prefix).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !revoke.is_finished(),
            "the revoke must wait for the start in flight"
        );
        fixture.hold.release.notify_one();
        let revoked = tokio::time::timeout(Duration::from_secs(10), revoke)
            .await
            .expect("the revoke must end within its bound")
            .expect("the revoke task must end");
        assert!(
            matches!(revoked, Ok(Some(_))),
            "the grant must go: {revoked:?}"
        );
        let messages = fixture.messages_to_end().await;
        let handle = match messages.as_slice() {
            [SessionMsg::ExecQueued { handle, .. }] => handle.clone(),
            other => panic!("the answer of the start goes on: {other:?}"),
        };
        assert_eq!(handle, "s:1", "the child has its handle");
        fixture.assert_no_new_flow();
        fixture.assert_child_stays(pid, 3).await;
        let result = fixture.read_result(&handle).await;
        assert!(
            matches!(
                result.last(),
                Some(SessionMsg::ExecExit {
                    code: Some(0),
                    signal: None
                })
            ),
            "the result stays readable by its handle: {result:?}"
        );
        fixture.stop().await;
    }

    /// A removal that meets an asynchronous start after its hand-over to
    /// the holder keeps the child.
    ///
    /// The relay holds the start after the write of the request. The
    /// holder starts the child, and the removal of the peer runs. When
    /// the test lets the relay go, the relay sends the answer of the
    /// start, and the stream ends. The peer gets no new flow. The child
    /// runs on: its process lives, its registry row stays, and it reaches
    /// its marker. Its result stays readable by its handle.
    ///
    /// Falsification: let the relay stop an asynchronous child whose start
    /// a close met. The child then ends at the answer, and the process
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_removal_after_the_exec_handoff_keeps_the_async_child() {
        use crate::process::terminal::HandoffPoint;
        use lptr_cap_terminal::session_msg::SessionMsg;
        let mut fixture = HandoffFixture::start(HandoffPoint::AfterWrite).await;
        fixture.start_exec(true, 3).await;
        let pid = fixture.child_pid().await;
        let removed = fixture
            .daemon
            .remove_peer_by_prefix(&fixture.peer.full())
            .await;
        assert!(
            matches!(removed, Ok(Some(ref id)) if *id == fixture.peer),
            "the record must go: {removed:?}"
        );
        fixture.hold.release.notify_one();
        let messages = fixture.messages_to_end().await;
        let handle = match messages.as_slice() {
            [SessionMsg::ExecQueued { handle, .. }] => handle.clone(),
            other => panic!("the answer of the start goes on: {other:?}"),
        };
        fixture.assert_no_new_flow();
        fixture.assert_child_stays(pid, 3).await;
        let result = fixture.read_result(&handle).await;
        assert!(
            matches!(
                result.last(),
                Some(SessionMsg::ExecExit {
                    code: Some(0),
                    signal: None
                })
            ),
            "the result stays readable by its handle: {result:?}"
        );
        fixture.stop().await;
    }

    /// A revoke waits for the exit of a streamed child behind a full
    /// queue.
    ///
    /// The Controller returns its credit late, so the queue of the stream
    /// holds eight bodies. The relay holds the exit of the child as a
    /// later body. A revoke comes in that time. It waits for that body and
    /// the close of the stream. The Controller then reads the queue and
    /// gets the exit code, and the revoke ends within its bound.
    ///
    /// The case holds the relay right before the send of the exit. It
    /// fills the free places of the queue with bodies of its own. For a
    /// Controller without credit, the earlier output of a child fills
    /// them.
    ///
    /// Falsification: let the relay (`src/process/terminal.rs`) take the
    /// flow out of flight before the send of its last body. The revoke
    /// then ends while the exit waits, and the wait assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_revoke_waits_for_an_exit_behind_a_full_queue() {
        use crate::process::terminal::HandoffPoint;
        use lptr_cap_terminal::session_msg::SessionMsg;
        let mut fixture = HandoffFixture::start(HandoffPoint::ExitSend).await;
        fixture.start_exec(false, 0).await;
        let added = fixture.fill_queue();
        assert_eq!(
            added,
            crate::STREAM_OUTBOUND_DEPTH - 1,
            "the queue holds the start and the bodies of the case"
        );

        let daemon = Arc::clone(&fixture.daemon);
        let prefix = fixture.peer.full();
        let asked = tokio::time::Instant::now();
        let revoke = tokio::spawn(async move { daemon.revoke_grant_by_prefix(&prefix).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !revoke.is_finished(),
            "the revoke must wait for the exit that the relay holds"
        );
        fixture.hold.release.notify_one();
        // The Controller returns its credit late.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !revoke.is_finished(),
            "the revoke must wait for the exit behind the full queue"
        );

        let messages = fixture.messages_to_end().await;
        let revoked = tokio::time::timeout(Duration::from_secs(10), revoke)
            .await
            .expect("the revoke must end within its bound")
            .expect("the revoke task must end");
        let took = asked.elapsed();
        assert!(
            matches!(revoked, Ok(Some(_))),
            "the grant must go: {revoked:?}"
        );
        assert!(
            matches!(
                messages.as_slice(),
                [
                    SessionMsg::ExecStarted { .. },
                    SessionMsg::ExecExit {
                        code: Some(0),
                        signal: None
                    }
                ]
            ),
            "the Controller reads the start and then the exit code: {messages:?}"
        );
        assert!(
            took < crate::process::PROCESS_END_DEADLINE,
            "the revoke ends within its bound: {took:?}"
        );
        fixture.stop().await;
    }

    /// An exec start reaches the holder only after the mirror feed follows
    /// the holder.
    ///
    /// The feed writes the end line of each exec child. A child that ends
    /// before the feed follows the holder would get no end line. The relay
    /// therefore starts the feed and waits for it before the admission of
    /// an exec start. At the admission the mirror already shows the
    /// terminal session of the holder.
    ///
    /// The runtime of the case has one thread. A feed that starts beside
    /// the relay thus has not run when the case looks.
    ///
    /// Falsification: let the relay start the feed beside an exec start, as
    /// it does for every other request. At the admission the feed then
    /// still connects, and the row assertion goes RED.
    #[tokio::test]
    async fn an_exec_start_waits_for_the_mirror_feed() {
        use crate::process::terminal::HandoffPoint;
        let fixture = HandoffFixture::start(HandoffPoint::BeforeAdmit).await;
        fixture.start_exec(false, 0).await;
        let sessions: Vec<String> = fixture
            .daemon
            .processes()
            .rows(None)
            .iter()
            .filter_map(|row| match row {
                ProcessRow::Holder(entry) if !entry.child => Some(entry.id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            sessions.len(),
            1,
            "the mirror shows the session before the admission"
        );
        fixture.hold.release.notify_one();
        fixture.stop().await;
    }

    /// The Service registers the terminal, files, clipboard, and agent
    /// providers at its start.
    ///
    /// Every Service serves the four capabilities. A peer with a grant
    /// therefore never meets the provider refusal for them.
    ///
    /// Falsification: drop the `register` call of the terminal
    /// capability in `Daemon::with_identity`. The terminal assertions
    /// then go RED. Drop the call of the files capability, and the
    /// files assertions go RED. Drop the call of the agent capability,
    /// and the agent assertion goes RED.
    #[test]
    fn terminal_provider_registered_at_start() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        {
            let registry = daemon.providers().lock().expect("registry lock");
            assert!(
                registry.has(Capability::Terminal),
                "the Service must serve the terminal capability"
            );
            assert_eq!(
                registry
                    .get(Capability::Terminal)
                    .map(|provider| provider.capability()),
                Some(Capability::Terminal),
                "the provider serves the capability that it names"
            );
            assert_eq!(
                registry
                    .get(Capability::Clipboard)
                    .map(|provider| provider.capability()),
                Some(Capability::Clipboard),
                "the Service serves the clipboard capability too"
            );
            assert!(
                registry.has(Capability::Files),
                "the Service must serve the files capability"
            );
            assert_eq!(
                registry
                    .get(Capability::Files)
                    .map(|provider| provider.capability()),
                Some(Capability::Files),
                "the files provider serves the capability that it names"
            );
            assert_eq!(
                registry
                    .get(Capability::Agent)
                    .map(|provider| provider.capability()),
                Some(Capability::Agent),
                "the Service serves the agent capability"
            );
            assert_eq!(registry.len(), 4, "the Service registers four providers");
        }

        let peer_pk = lptr_identity::SpkiDer::from(vec![9u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());
        {
            let mut store = daemon.trust_store().lock().expect("trust store lock");
            store
                .add_grant(&peer_id, &peer_pk, "granted", 100)
                .expect("the grant must save");
        }
        assert_eq!(
            daemon.authorize(&peer_id, Capability::Terminal),
            Ok(()),
            "a granted peer never meets the provider refusal"
        );
    }

    /// The purpose table holds the six capabilities and the grant
    /// stream, and nothing else.
    ///
    /// The match is exact. A purpose that carries an argument or a
    /// Point name is outside the table, so the gate closes its stream.
    ///
    /// Falsification: accept a purpose by its prefix. The last three
    /// assertions then go RED.
    #[test]
    fn purpose_table_is_exact() {
        for capability in Capability::ALL {
            assert_eq!(
                GatedPurpose::from_wire(capability.as_wire()),
                Some(GatedPurpose::Capability(capability)),
                "every capability name is a purpose"
            );
        }
        assert_eq!(
            GatedPurpose::from_wire(GRANT_STREAM_PURPOSE),
            Some(GatedPurpose::Grant),
            "the grant stream is a purpose"
        );
        for outside in ["shell", "link", "", "terminal ", "terminal@abcdefgh"] {
            assert_eq!(
                GatedPurpose::from_wire(outside),
                None,
                "the purpose {outside:?} is outside the table"
            );
        }
    }

    /// The answer of the gate is one CBOR body with the stable code.
    ///
    /// The body carries the answer and no part of the request.
    ///
    /// Falsification: drop the code from the refusal. The decoded
    /// message then holds no code and the test goes RED.
    #[test]
    fn stream_ack_round_trip() {
        let admit = encode_stream_msg(&StreamMsg::admit()).expect("encode the answer");
        assert_eq!(
            decode_stream_msg(&admit).expect("decode the answer"),
            StreamMsg::StreamAck {
                ok: true,
                code: None
            }
        );

        let refusal = encode_stream_msg(&StreamMsg::refuse(lptr_ipc::ERR_NO_GRANT))
            .expect("encode the refusal");
        assert_eq!(
            decode_stream_msg(&refusal).expect("decode the refusal"),
            StreamMsg::StreamAck {
                ok: false,
                code: Some(lptr_ipc::ERR_NO_GRANT.to_string()),
            }
        );
        assert!(
            decode_stream_msg(b"not cbor").is_err(),
            "a malformed body must fail"
        );
    }

    /// The grant stream needs a grant, and it writes before it answers.
    ///
    /// A caller without a grant on this Point gets the refusal, and the
    /// store stays as it is. A caller with a grant gets the marker
    /// written first and the admit answer after it. A second call keeps
    /// the time of the first marker, so a repeat of the flow changes
    /// nothing.
    ///
    /// Falsification: answer the grant purpose without the grant check.
    /// The first assertion then reads the admit answer and goes RED.
    #[test]
    fn the_grant_stream_writes_only_for_a_holder_of_a_grant() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let gate = daemon.stream_gate();

        let peer_pk = lptr_identity::SpkiDer::from(vec![9u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());

        assert_eq!(
            gate.answer(&peer_id, GRANT_STREAM_PURPOSE),
            GateAnswer::Refuse(lptr_ipc::ERR_NO_GRANT),
            "a peer without a grant gets the grant refusal"
        );
        assert!(
            daemon
                .trust_store()
                .lock()
                .expect("trust store lock")
                .is_empty(),
            "the refusal must write nothing"
        );

        {
            let mut store = daemon.trust_store().lock().expect("trust store lock");
            store
                .add_grant(&peer_id, &peer_pk, "granted", 100)
                .expect("the grant must save");
        }

        assert_eq!(
            gate.answer(&peer_id, GRANT_STREAM_PURPOSE),
            GateAnswer::GrantWritten,
            "a caller with a grant gets the written answer"
        );
        let since = {
            let store = daemon.trust_store().lock().expect("trust store lock");
            let record = store.get(&peer_id).expect("the record must stay");
            record
                .control_link
                .as_ref()
                .expect("the gate must write the control-link marker")
                .since
        };

        assert_eq!(
            gate.answer(&peer_id, GRANT_STREAM_PURPOSE),
            GateAnswer::GrantWritten,
            "a repeat of the stream answers the same"
        );
        let store = daemon.trust_store().lock().expect("trust store lock");
        let record = store.get(&peer_id).expect("the record must stay");
        assert_eq!(
            record
                .control_link
                .as_ref()
                .expect("the marker must stay")
                .since,
            since,
            "the marker of the first write keeps its time"
        );
        assert!(
            record.control_grant.is_some(),
            "the grant of the caller must stay"
        );
    }

    /// The Service keeps one `grant add` flow per Point.
    ///
    /// The first command owns the flow. A second command for the same
    /// Point waits, and it reads the outcome that the owner publishes.
    /// A command for another Point owns a flow of its own. The end of
    /// the owner frees the Point for the next command.
    ///
    /// Falsification: give every command an owner in
    /// `grant_add_entry`. The second command then owns a flow, and the
    /// case goes RED.
    #[tokio::test]
    async fn one_grant_add_flow_serves_every_command_of_one_point() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        let peer = DeviceId::from_spki(&[21u8; 91]);
        let key = GrantAddKey::Point(peer.clone());
        let other = GrantAddKey::Point(DeviceId::from_spki(&[22u8; 91]));

        let owner = match daemon.grant_add_entry(key.clone()) {
            GrantAddEntry::Owner(owner) => owner,
            GrantAddEntry::Waiter(_) => panic!("the first command must own the flow"),
        };
        let waiter = match daemon.grant_add_entry(key.clone()) {
            GrantAddEntry::Waiter(waiter) => waiter,
            GrantAddEntry::Owner(_) => panic!("the second command must wait"),
        };
        assert!(
            matches!(daemon.grant_add_entry(other), GrantAddEntry::Owner(_)),
            "another Point must own its own flow"
        );

        let expected = lptr_ipc::GrantAddResult {
            peer_short_id: peer.short(),
            state: "granted".to_string(),
        };
        owner.publish(Ok(expected.clone()));
        let outcome = tokio::time::timeout(Duration::from_secs(5), wait_for_grant_add(waiter))
            .await
            .expect("the outcome must arrive")
            .expect("the flow must publish an outcome");
        match outcome {
            Ok(result) => {
                assert_eq!(result.state, expected.state, "the state must be the same");
                assert_eq!(
                    result.peer_short_id, expected.peer_short_id,
                    "the peer must be the same"
                );
            }
            Err(error) => panic!("the outcome must be the result: {error:?}"),
        }

        drop(owner);
        assert!(
            matches!(daemon.grant_add_entry(key), GrantAddEntry::Owner(_)),
            "the end of a flow frees the Point"
        );
    }

    /// The Service keeps one flow per unresolved overlay candidate.
    ///
    /// A candidate of an overlay carries no Device ID. The key of that
    /// flow therefore holds the profile and the address. Two commands
    /// for one candidate meet in one flow. A second spelling of the
    /// same address meets the same flow. A candidate of another
    /// profile, and a candidate of another address, own flows of their
    /// own.
    ///
    /// Falsification: give every candidate an owner in
    /// `grant_add_entry`. The second command then owns a flow of its
    /// own, and the case goes RED.
    #[tokio::test]
    async fn one_grant_add_flow_serves_every_command_of_one_candidate() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        let key = GrantAddKey::candidate("profile-a", "198.51.100.7");

        let owner = match daemon.grant_add_entry(key.clone()) {
            GrantAddEntry::Owner(owner) => owner,
            GrantAddEntry::Waiter(_) => panic!("the first command must own the flow"),
        };
        assert!(
            matches!(
                daemon.grant_add_entry(GrantAddKey::candidate("profile-a", " 198.51.100.7 ")),
                GrantAddEntry::Waiter(_)
            ),
            "a second spelling of one address must meet the same flow"
        );
        assert!(
            matches!(
                daemon.grant_add_entry(GrantAddKey::candidate("profile-b", "198.51.100.7")),
                GrantAddEntry::Owner(_)
            ),
            "a candidate of another profile must own its own flow"
        );
        assert!(
            matches!(
                daemon.grant_add_entry(GrantAddKey::candidate("profile-a", "198.51.100.8")),
                GrantAddEntry::Owner(_)
            ),
            "a candidate of another address must own its own flow"
        );

        drop(owner);
        assert!(
            matches!(daemon.grant_add_entry(key), GrantAddEntry::Owner(_)),
            "the end of a flow frees the candidate"
        );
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

    /// The RFC 3339 form carries the date, the time, and the zone mark.
    ///
    /// 1 704 067 200 is 2024-01-01 00:00:00 UTC. 951 827 696 is
    /// 2000-02-29 12:34:56 UTC, a leap day.
    ///
    /// Falsification: drop the second field from `UtcFields::from_unix`.
    /// The second assertion then goes RED.
    #[test]
    fn format_rfc3339_utc_values() {
        assert_eq!(format_rfc3339_utc(1_704_067_200), "2024-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(951_827_696), "2000-02-29T12:34:56Z");
        assert_eq!(format_unix_time(951_827_696), "2000-02-29 12:34 UTC");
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

        // Create a fake linked peer.
        let peer_pk = lptr_identity::SpkiDer::from(vec![42u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());
        {
            let mut ts = daemon.trust_store().lock().unwrap();
            let record = lptr_trust::store::PeerRecord {
                device_id: peer_id.clone(),
                public_key_spki: peer_pk,
                display_name: "test-peer".to_string(),
                linked_at: 1,
                last_seen: 1,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1 }),
            };
            ts.insert(record).unwrap();
        }

        // Neither session nor cache: offline.
        assert!(
            !daemon.is_peer_online(&peer_id),
            "peer with no session and no cache entry must be offline"
        );
        assert_eq!(
            daemon.link_counts().online,
            0,
            "online count must be 0 with no presence"
        );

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
        assert_eq!(
            daemon.link_counts().online,
            1,
            "online count must be 1 with cache presence"
        );

        // Remove from cache: offline again.
        {
            let mut cache = daemon.discovery_cache().lock().unwrap();
            cache.remove(&peer_id);
        }
        assert!(
            !daemon.is_peer_online(&peer_id),
            "peer removed from cache must be offline"
        );
        assert_eq!(
            daemon.link_counts().online,
            0,
            "online count must be 0 after cache removal"
        );
    }

    /// A record with both markers counts once in each direction.
    ///
    /// The peer holds the grant marker and the control marker. The
    /// discovery cache holds the peer, so the peer is online. The
    /// counts therefore hold one control link, one grant, and one
    /// online Point.
    ///
    /// Falsification: make the grant count an `else if` of the
    /// control count in `Daemon::link_counts` of
    /// `crates/lptr-daemon/src/lib.rs`. The run then fails on "the
    /// record counts one grant".
    #[test]
    fn both_markers_count_in_each_direction() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        let peer_pk = lptr_identity::SpkiDer::from(vec![7u8; 91]);
        let peer_id = DeviceId::from_spki(peer_pk.as_bytes());
        {
            let mut ts = daemon.trust_store().lock().unwrap();
            let record = lptr_trust::store::PeerRecord {
                device_id: peer_id.clone(),
                public_key_spki: peer_pk,
                display_name: "both-peer".to_string(),
                linked_at: 1,
                last_seen: 1,
                control_grant: Some(lptr_trust::store::ControlGrant {
                    controller_id: peer_id.clone(),
                    granted_at: 1,
                    capabilities: Vec::new(),
                }),
                control_link: Some(lptr_trust::store::ControlLink { since: 1 }),
            };
            ts.insert(record).unwrap();
        }
        {
            let mut cache = daemon.discovery_cache().lock().unwrap();
            cache.insert(lptr_transport::DiscoveredPoint {
                device_id: peer_id.clone(),
                addrs: vec!["192.168.1.2".parse().unwrap()],
                port: 47100,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });
        }

        let counts = daemon.link_counts();
        assert_eq!(counts.control, 1, "the record counts one control link");
        assert_eq!(counts.grant, 1, "the record counts one grant");
        assert_eq!(counts.online, 1, "the record counts one online Point");
    }

    /// The candidate filter keeps one network and names the others.
    ///
    /// Without a network every candidate stays in the walk order. With
    /// a network only its candidates stay. The other networks appear
    /// once each, in the walk order.
    ///
    /// Falsification: let `filter_candidates` keep every candidate. The
    /// filtered rows then hold the Local candidate.
    #[test]
    fn candidate_filter_keeps_one_network() {
        let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let walk = || {
            vec![
                Candidate::Local(local, 47100),
                Candidate::Local(local, 47101),
                Candidate::Overlay("ts-1".into(), "100.64.0.2".into(), 47100),
                Candidate::Overlay("et-1".into(), "198.51.100.2".into(), 47100),
            ]
        };
        let tailnet = PathNetwork::Profile("ts-1".to_string());
        let networks = |kept: &[Candidate]| kept.iter().map(Candidate::network).collect::<Vec<_>>();

        let (kept, others) = filter_candidates(walk(), None);
        assert_eq!(kept.len(), 4, "no network keeps every candidate");
        assert!(others.is_empty(), "no network names no other network");

        let (kept, others) = filter_candidates(walk(), Some(&tailnet));
        assert_eq!(networks(&kept), vec![tailnet.clone()]);
        assert_eq!(
            others,
            vec![PathNetwork::Local, PathNetwork::Profile("et-1".to_string())]
        );

        let (kept, others) = filter_candidates(walk(), Some(&PathNetwork::Local));
        assert_eq!(
            networks(&kept),
            vec![PathNetwork::Local, PathNetwork::Local]
        );
        assert_eq!(others.len(), 2, "both profiles are other networks");

        let absent = PathNetwork::Profile("nosuch".to_string());
        let (kept, others) = filter_candidates(walk(), Some(&absent));
        assert!(kept.is_empty(), "a network with no candidate keeps none");
        assert_eq!(others.len(), 3, "every walk network is another network");
    }

    /// The gate admits a path stream only from a Point with a record in
    /// the trust store. A Point with no record gets `no_link`.
    ///
    /// Falsification: let `StreamGate::admit_path` admit a Point with no
    /// record. The answer is then `AdmitPath`, and the test goes RED.
    #[test]
    fn a_point_with_no_record_gets_no_path_stream() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        let stranger = DeviceId::from_spki(b"a point with no record");
        assert_eq!(
            daemon.stream_gate().admit_path(&stranger),
            GateAnswer::Refuse(lptr_ipc::ERR_NO_LINK)
        );
    }
}
