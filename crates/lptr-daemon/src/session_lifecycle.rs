//! Authenticated session admission and local completion before replacement readiness.
//!
//! A replaced Session that still carries streams drains: it takes no new stream and ends after its last one.
//!
//! The per-peer slot retains the task handle after table removal. Terminal request results contain no transport.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use lptr_identity::DeviceId;
use lptr_secure::session::{Session, SessionId, SessionInvalidation};
use lptr_secure::{HandshakeOutcome, SessionMode};
use lptr_trust::link::LinkManager;
use lptr_trust::store::{TrustStore, TrustVersion};
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::process::PROCESS_END_DEADLINE;
use crate::{Daemon, ProbeFailure, SessionCmd, SessionTaskContext};

/// Errors from local session admission. None of these values contains TLS or frame data.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    /// Only a linked handshake can enter linked admission.
    #[error("the candidate is not a linked session")]
    WrongMode,
    /// The candidate metadata does not name the authenticated peer.
    #[error("the candidate does not match the authenticated peer")]
    PeerMismatch,
    /// Current linked membership no longer authorizes this candidate.
    #[error("the candidate no longer has the same linked membership")]
    TrustChanged,
    /// The daemon has started shutdown.
    #[error("the service is shutting down")]
    ShuttingDown,
    /// A required local state lock is poisoned.
    #[error("a session state lock is poisoned")]
    LockPoisoned,
    /// The session table contains work that this admission path does not own.
    #[error("the session has no matching completion owner")]
    UnmanagedSession,
    /// The retired task ended with a panic or external abort.
    #[error("the retired session task failed")]
    TaskFailed,
    /// The requested session state is not available.
    #[error("the session state is not available")]
    Unavailable,
    /// Another candidate of the peer holds the admission place.
    #[error("the peer already has a candidate in admission")]
    NoAdmissionPlace,
}

/// The per-peer owners. A short map lock only obtains the affected peer's slot.
pub(crate) type AdmissionMap = Mutex<HashMap<DeviceId, Arc<AsyncMutex<PeerSession>>>>;

/// The running Session tasks of one Service.
///
/// Each Session task starts through [`SessionTasks::spawn`] and holds
/// one [`SessionTaskMark`]. The mark drops after the whole task, so
/// after the stream of the Session. When the count is zero, every
/// Session stream of the Service is closed. A Service stop waits for
/// that state before its discovery teardown. At its deadline the stop
/// cancels the tasks that still run, through their abort handles.
pub(crate) struct SessionTasks {
    /// The count of the tasks whose mark has not dropped.
    count: watch::Sender<usize>,
    /// The abort handles of the tasks. A spawn removes the handles of
    /// the tasks that finished, so the list stays short.
    handles: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl SessionTasks {
    /// A count of zero.
    pub(crate) fn new() -> Self {
        Self {
            count: watch::Sender::new(0),
            handles: Mutex::new(Vec::new()),
        }
    }

    /// Count one more task. The mark ends the count of that task at its
    /// drop.
    pub(crate) fn enter(&self) -> SessionTaskMark {
        self.count.send_modify(|count| *count += 1);
        SessionTaskMark(self.count.clone())
    }

    /// Spawn one Session task, count it, and keep its abort handle.
    ///
    /// The mark drops after the future of the task, also when an abort
    /// drops a future that never ran. A stop that reads a count of zero
    /// thus finds every stream of the tasks closed.
    pub(crate) fn spawn<F>(&self, task: F) -> JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let tracked = TrackedTask {
            task: Box::pin(task),
            _mark: self.enter(),
        };
        let handle = tokio::spawn(tracked);
        let mut handles = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.retain(|handle| !handle.is_finished());
        handles.push(handle.abort_handle());
        handle
    }

    /// Wait until no Session task runs, for `bound` at most.
    ///
    /// The answer is true when the count reached zero within the bound.
    pub(crate) async fn wait_until_none(&self, bound: std::time::Duration) -> bool {
        self.wait_until_none_at(tokio::time::Instant::now() + bound)
            .await
    }

    /// Wait until no Session task runs, until `deadline` at most.
    async fn wait_until_none_at(&self, deadline: tokio::time::Instant) -> bool {
        let mut count = self.count.subscribe();
        matches!(
            tokio::time::timeout_at(deadline, count.wait_for(|count| *count == 0)).await,
            Ok(Ok(_))
        )
    }

    /// End every Session task by `deadline`.
    ///
    /// The call waits until no task runs, until `deadline` at most. It
    /// then cancels each task that still runs. The cancel drops the
    /// future of the task, and with it the stream of its Session. The
    /// call waits for those drops under [`crate::SESSION_CANCEL_WAIT`].
    /// The answer holds the number of cancelled tasks and the number of
    /// tasks that still run after that wait.
    pub(crate) async fn end_by(&self, deadline: tokio::time::Instant) -> TasksEnded {
        if self.wait_until_none_at(deadline).await {
            return TasksEnded::default();
        }
        let handles = std::mem::take(
            &mut *self
                .handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut cancelled = 0;
        for handle in handles {
            if !handle.is_finished() {
                handle.abort();
                cancelled += 1;
            }
        }
        let not_ended = if self.wait_until_none(crate::SESSION_CANCEL_WAIT).await {
            0
        } else {
            *self.count.borrow()
        };
        TasksEnded {
            cancelled,
            not_ended,
        }
    }
}

/// The result of [`SessionTasks::end_by`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TasksEnded {
    /// The number of tasks that the call cancelled at the deadline.
    pub(crate) cancelled: usize,
    /// The number of tasks that still ran after the cancel wait. A task
    /// that blocks its worker thread does not see its cancel, so its
    /// stream can stay open.
    pub(crate) not_ended: usize,
}

/// One Session task with its mark.
///
/// The fields drop in their order. The future of the task, with its
/// stream, thus drops before the mark ends the count of the task.
struct TrackedTask {
    /// The future of the Session task.
    task: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    /// The share of the task in the count.
    _mark: SessionTaskMark,
}

impl std::future::Future for TrackedTask {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.get_mut().task.as_mut().poll(context)
    }
}

/// The share of one Session task in [`SessionTasks`].
pub(crate) struct SessionTaskMark(watch::Sender<usize>);

impl Drop for SessionTaskMark {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count = count.saturating_sub(1));
    }
}

/// The admission places that the candidates of each Point hold.
///
/// The key is the Point and whether this end dialed the candidate.
pub(crate) type AdmissionPlaces = Arc<Mutex<HashMap<(DeviceId, bool), usize>>>;

/// The candidates of one Point and one dialer that admission holds at one time.
///
/// One candidate of each dialer runs the admission of its Point. Two
/// Points that dial each other at the same moment therefore both reach
/// the tie-break. The Service holds one Session, one dial of its own,
/// and one dial of the peer. No queue stands behind them. A further
/// candidate finds no place and ends at once. A linked peer cannot fill
/// the memory of the Service with waiting connections.
const ADMISSION_PLACES_PER_PEER: usize = 1;

/// The log code of a candidate that found no admission place.
const NO_ADMISSION_PLACE_CODE: &str = "no_admission_place";

/// The longest wait of a revoke for the end of the clipboard streams of
/// the peer.
///
/// The end code needs the credit of the Controller. A Controller that
/// gives none within this wait meets the close of its streams instead.
/// The wait lies inside the deadline of the revoke.
pub(crate) const WATCH_END_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// One reserved place in the admission of a Point.
///
/// The guard stands from the reservation to the end of the admission.
/// Its drop frees the place, so every end of an admission frees it.
struct AdmissionPlace {
    /// The places of every Point.
    places: AdmissionPlaces,
    /// The Point of this place, and whether this end dialed the candidate.
    key: (DeviceId, bool),
}

impl Drop for AdmissionPlace {
    fn drop(&mut self) {
        let Ok(mut places) = self.places.lock() else {
            return;
        };
        let Some(held) = places.get_mut(&self.key) else {
            return;
        };
        *held = held.saturating_sub(1);
        if *held == 0 {
            places.remove(&self.key);
        }
    }
}

/// The authenticated connections of the Service, keyed by Point.
///
/// A linked candidate, a linked Session task, and a link-only flow each
/// hold one entry. The entry stands from the end of the handshake to
/// the release of the transport. A removal of the Point cancels its
/// entries and waits for their ends. A grant revocation asks each
/// Session task to close the streams of the Point, and it cancels the
/// other entries.
pub(crate) type ConnectionMap = Arc<Mutex<HashMap<DeviceId, Vec<Arc<TrackedConnection>>>>>;

/// One authenticated connection of a Point.
pub(crate) struct TrackedConnection {
    /// The cancel signal. A removal of the Point sets it to true. A
    /// revocation sets it for a candidate and a link-only flow.
    cancel: watch::Sender<bool>,
    /// The end signal. Its sender closes when the last share drops.
    ended: watch::Receiver<()>,
    /// The request of the Session task. Admission sets it at activation.
    request: OnceLock<SessionRequest>,
    /// Whether the cancel signal ended the connection.
    ///
    /// The owner sets it before it drops its share. An end for another
    /// reason leaves it false.
    acknowledged: AtomicBool,
    /// The request of a grant revocation to the Session task.
    ///
    /// The revocation sets [`PeerClose::Requested`]. The Session task
    /// closes the streams that the peer opened. It then ends, or it
    /// answers [`PeerClose::Kept`].
    peer_close: watch::Sender<PeerClose>,
}

/// The state of a grant revocation at one Session task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerClose {
    /// No revocation asks the Session task for work.
    Idle,
    /// A revocation asks the Session task to close the streams of the peer.
    Requested,
    /// The streams of the peer are closed. The Session stays, because
    /// it carries a stream that this end opened.
    Kept,
}

/// The view of a Session task on the revocation requests of its connection.
pub(crate) struct PeerCloseSignal {
    /// The requests of the revocations.
    requests: watch::Receiver<PeerClose>,
    /// The answer to a request.
    answer: PeerCloseAnswer,
}

impl PeerCloseSignal {
    /// Wait for the next revocation request.
    ///
    /// The wait is cancel safe. A closed signal never gives a request.
    pub(crate) async fn requested(&mut self) {
        loop {
            if self.requests.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            if *self.requests.borrow_and_update() == PeerClose::Requested {
                return;
            }
        }
    }

    /// Return the answer side of the signal.
    pub(crate) fn answer(&self) -> PeerCloseAnswer {
        self.answer.clone()
    }
}

/// The answer of a Session task to a revocation request.
#[derive(Clone)]
pub(crate) struct PeerCloseAnswer(Arc<TrackedConnection>);

impl PeerCloseAnswer {
    /// Report that the Session stays for the streams of this end.
    pub(crate) fn keep(&self) {
        self.0.peer_close.send_replace(PeerClose::Kept);
    }

    /// Record that the revocation ended the Session.
    ///
    /// The task calls it before it releases the connection. The
    /// revocation then counts the Session as closed.
    pub(crate) fn ended_by_revoke(&self) {
        self.0.acknowledged.store(true, Ordering::SeqCst);
    }
}

impl TrackedConnection {
    /// Wait until the last share of the connection drops.
    async fn ended(&self) {
        let mut ended = self.ended.clone();
        // No value is ever sent. The wait therefore ends at the close
        // of the sender.
        while ended.changed().await.is_ok() {}
    }

    /// Return whether the owner ended the connection at the cancel
    /// signal.
    fn acknowledged(&self) -> bool {
        self.acknowledged.load(Ordering::SeqCst)
    }
}

/// Register one authenticated connection of `peer` in the table
/// `connections`.
///
/// The returned share owns the entry. The entry leaves the table when
/// the last share drops. A poisoned table gives `None`.
pub(crate) fn track_in(connections: &ConnectionMap, peer: &DeviceId) -> Option<ConnectionShare> {
    let (ended, ended_signal) = watch::channel(());
    let entry = Arc::new(TrackedConnection {
        cancel: watch::Sender::new(false),
        ended: ended_signal,
        request: OnceLock::new(),
        acknowledged: AtomicBool::new(false),
        peer_close: watch::Sender::new(PeerClose::Idle),
    });
    // The share exists before the entry enters the table. Every path
    // after this point therefore takes the entry out again.
    let share = ConnectionShare(Arc::new(ConnectionOwner {
        connections: Arc::clone(connections),
        peer: peer.clone(),
        entry: Arc::clone(&entry),
        _ended: ended,
    }));
    connections
        .lock()
        .ok()?
        .entry(peer.clone())
        .or_default()
        .push(entry);
    Some(share)
}

/// Wait for the end of each tracked connection of the Points `peers`.
///
/// The call captures the connections of the Points first. It then waits
/// for the end of each one, as the close of the Sessions of a profile
/// does. The wait ends at `bound`. A connection that starts after the
/// capture is not part of the wait. The answer is true when each
/// captured connection ended.
#[cfg(feature = "net-tailcat")]
pub(crate) async fn wait_for_connections_of(
    connections: &ConnectionMap,
    peers: &[DeviceId],
    bound: std::time::Duration,
) -> bool {
    let captured: Vec<Arc<TrackedConnection>> = match connections.lock() {
        Ok(table) => peers
            .iter()
            .filter_map(|peer| table.get(peer))
            .flatten()
            .cloned()
            .collect(),
        Err(_) => return false,
    };
    let deadline = tokio::time::Instant::now() + bound;
    let mut ended = true;
    for connection in captured {
        ended &= tokio::time::timeout_at(deadline, connection.ended())
            .await
            .is_ok();
    }
    ended
}

/// One share of the ownership of a tracked connection.
///
/// The connection ends when the last share drops. The owner of the
/// transport drops the transport before its share.
#[derive(Clone)]
pub(crate) struct ConnectionShare(Arc<ConnectionOwner>);

/// The owner of one tracked connection.
struct ConnectionOwner {
    /// The table that holds the entry.
    connections: ConnectionMap,
    /// The Point of the connection.
    peer: DeviceId,
    /// The entry of the connection in the table.
    entry: Arc<TrackedConnection>,
    /// The sender of the end signal. It closes after the entry leaves.
    _ended: watch::Sender<()>,
}

impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        // The entry leaves the table before the end signal closes. A
        // later capture therefore never finds a connection that ended.
        if let Ok(mut connections) = self.connections.lock()
            && let Some(entries) = connections.get_mut(&self.peer)
        {
            entries.retain(|entry| !Arc::ptr_eq(entry, &self.entry));
            if entries.is_empty() {
                connections.remove(&self.peer);
            }
        }
    }
}

impl ConnectionShare {
    /// Wait for the cancel signal of the connection.
    pub(crate) async fn cancelled(&self) {
        wait_for_cancel(self.cancel_signal()).await;
    }

    /// Return a receiver of the cancel signal.
    pub(crate) fn cancel_signal(&self) -> watch::Receiver<bool> {
        self.0.entry.cancel.subscribe()
    }

    /// Return whether the cancel signal is on.
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.0.entry.cancel.borrow()
    }

    /// Record that the cancel signal ended this connection.
    ///
    /// The owner calls it before it drops its share. A grant revocation
    /// counts only an end with this record. A connection that ends for
    /// another reason, such as the end of the stream of the peer, adds
    /// no count.
    pub(crate) fn acknowledge_cancel(&self) {
        self.0.entry.acknowledged.store(true, Ordering::SeqCst);
    }

    /// Return the revocation signal of this connection for its Session task.
    pub(crate) fn peer_close_signal(&self) -> PeerCloseSignal {
        PeerCloseSignal {
            requests: self.0.entry.peer_close.subscribe(),
            answer: PeerCloseAnswer(Arc::clone(&self.0.entry)),
        }
    }

    /// Record the request of the Session task of this connection.
    ///
    /// A revocation closes that request without the admission slot.
    fn set_request(&self, request: SessionRequest) {
        // Admission activates one Session for one connection, so the
        // cell is empty here.
        let _ = self.0.entry.request.set(request);
    }
}

/// Cancel the captured connections and the link request of one peer.
///
/// The caller holds the link manager and the trust store, and its trust
/// change is done. Every connection gets its cancel signal first, so a
/// failed step after the call leaves no captured connection without it.
/// A captured connection ends at its next wait. The cancelled request
/// fails at its next step. A link flow that reaches its commit with no
/// wait therefore writes no marker.
fn cancel_captured(
    manager: &mut LinkManager,
    peer: &DeviceId,
    connections: &[Arc<TrackedConnection>],
) {
    cancel_connections(connections);
    cancel_link_request(manager, peer);
}

/// Cancel every captured connection of one peer.
fn cancel_connections(connections: &[Arc<TrackedConnection>]) {
    for connection in connections {
        connection.cancel.send_replace(true);
    }
}

/// Cancel the link request of one peer.
///
/// The caller holds the link manager and the trust store, and its trust
/// change is done. A link flow that reaches its commit with no wait
/// therefore writes no marker.
fn cancel_link_request(manager: &mut LinkManager, peer: &DeviceId) {
    if manager.cancel_inbound_from(peer).is_some() {
        tracing::debug!(peer = %peer.short(), "link request of the peer cancelled");
    }
}

/// Resolve a prefix against the records of a store that hold a grant.
///
/// The answer is the Device ID and the display name of the one record
/// that the prefix names. A prefix that names no such record, or more
/// than one, gives nothing.
fn resolve_grant_in(trust: &TrustStore, prefix: &str) -> Option<(DeviceId, String)> {
    let granted: Vec<(DeviceId, String)> = trust
        .grants()
        .map(|record| (record.device_id.clone(), record.display_name.clone()))
        .collect();
    let ids: Vec<DeviceId> = granted.iter().map(|(id, _)| id.clone()).collect();
    let index = DeviceId::resolve_prefix(prefix, &ids).ok()?;
    granted.into_iter().nth(index)
}

/// Wait until a cancel signal turns true.
///
/// A closed signal never turns true. The wait then never ends.
pub(crate) async fn wait_for_cancel(mut signal: watch::Receiver<bool>) {
    if signal.wait_for(|cancelled| *cancelled).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Errors from linked peer removal and from grant revocation.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PeerRemovalError {
    /// A local state lock is poisoned.
    #[error("a peer removal state lock is poisoned")]
    LockPoisoned,
    /// Persisting the trust-store removal failed.
    #[error(transparent)]
    Trust(#[from] lptr_trust::TrustError),
}

/// The completion owner for one peer, including work that already left the session table.
#[derive(Default)]
pub(crate) struct PeerSession {
    current: Option<OwnedSession>,
    /// The draining Session of the peer: a loser that still carries
    /// streams. Its task ends after the last stream of the Session.
    draining: Option<OwnedSession>,
}

struct OwnedSession {
    request: SessionRequest,
    task: JoinHandle<()>,
    retired: bool,
}

/// The Session of one peer at the moment of a trust change.
///
/// A later Session of the same peer carries another identifier. The
/// retirement of a capture therefore leaves that Session open.
struct CapturedSession {
    /// The peer of the trust change.
    peer: DeviceId,
    /// The table row of the peer.
    row: TableRow,
    /// The admission slot of the peer.
    slot: Option<Arc<AsyncMutex<PeerSession>>>,
}

/// The Session table row of one peer at the moment of a trust change.
struct TableRow {
    /// The identifier of the Session in the table, if one was open.
    session_id: Option<SessionId>,
    /// The command channel of that Session.
    channel: Option<mpsc::Sender<SessionCmd>>,
}

/// The result of one grant revocation.
#[derive(Debug)]
pub(crate) struct GrantRevoked {
    /// The peer that lost its grant.
    pub(crate) peer: DeviceId,
    /// The display name that the record held.
    pub(crate) name: String,
    /// The number of Sessions with the peer that ended at the
    /// revocation, inside its deadline.
    ///
    /// A Session that carries a stream of this end stays, and the count
    /// leaves it out.
    pub(crate) sessions_closed: usize,
    /// The number of synchronous exec children of the peer that the
    /// revocation ended.
    ///
    /// The count comes at the close of the flows of the peer; see
    /// [`crate::Daemon::process_count`].
    pub(crate) processes_ended: usize,
}

enum RequestState {
    Active,
    Retiring(Option<ProbeFailure>),
    Closed(Option<ProbeFailure>),
}

/// The terminal result belongs to one session, never to the peer's next session.
pub(crate) struct TerminalResult {
    state: Mutex<RequestState>,
    /// Whether this end dialed the Session.
    dialed_here: bool,
    #[cfg(any(test, feature = "test-util"))]
    hold: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(any(test, feature = "test-util"))]
    at_completion: Arc<tokio::sync::Notify>,
}

impl TerminalResult {
    fn new(dialed_here: bool) -> Self {
        Self {
            state: Mutex::new(RequestState::Active),
            dialed_here,
            #[cfg(any(test, feature = "test-util"))]
            hold: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            at_completion: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Stop new requests before local task cleanup removes shared metadata.
    pub(crate) fn retire(&self, failure: Option<ProbeFailure>) {
        if let Ok(mut state) = self.state.lock()
            && matches!(*state, RequestState::Active)
        {
            *state = RequestState::Retiring(failure);
        }
    }

    /// Publish the first terminal choice before the command receiver closes.
    pub(crate) fn finish(&self, failure: Option<ProbeFailure>) {
        if let Ok(mut state) = self.state.lock() {
            let failure = match &*state {
                RequestState::Active => failure,
                RequestState::Retiring(failure) => failure.clone(),
                RequestState::Closed(_) => return,
            };
            *state = RequestState::Closed(failure);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    async fn finish_test_hold(&self) {
        let hold = self.hold.lock().ok().and_then(|mut held| held.take());
        if let Some(hold) = hold {
            self.at_completion.notify_one();
            let _ = hold.await;
        }
    }
}

/// A session-specific request handle with shared terminal failure results.
///
/// Late requests can receive the original dial failure after the network task finishes.
/// The handle retains neither a TLS stream nor a response-drain task.
#[derive(Clone)]
pub struct SessionRequest {
    peer: DeviceId,
    id: SessionId,
    sender: mpsc::Sender<SessionCmd>,
    terminal: Arc<TerminalResult>,
    // Caller-managed requests share their exact Session's existing invalidation signal.
    registration_invalidation: Option<tokio::sync::watch::Receiver<Option<SessionInvalidation>>>,
    #[cfg(any(test, feature = "test-util"))]
    task: Option<tokio::task::AbortHandle>,
}

impl std::fmt::Debug for SessionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRequest")
            .field("peer", &self.peer)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl SessionRequest {
    /// Return the session allocation that owns every request through this handle.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Return whether this end dialed the Session.
    ///
    /// The end with the larger Device ID loses the tie-break with each
    /// Session that it dialed. A registered request of a caller-managed
    /// Session reads false.
    pub fn dialed_here(&self) -> bool {
        self.terminal.dialed_here
    }

    /// Return whether the peer refused this end, by the record of the Session.
    ///
    /// Only the alert of the listener after the handshake records the
    /// refusal. A Session that lost the tie-break ends for another
    /// reason. A Session that still runs has no record.
    pub(crate) fn peer_refused(&self) -> bool {
        self.terminal.state.lock().is_ok_and(|state| {
            matches!(
                &*state,
                RequestState::Retiring(Some(ProbeFailure::PeerRejected))
                    | RequestState::Closed(Some(ProbeFailure::PeerRejected))
            )
        })
    }

    /// Return whether this session has stopped accepting new network work.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
            || !self
                .terminal
                .state
                .lock()
                .is_ok_and(|state| matches!(*state, RequestState::Active))
            || self
                .registration_invalidation
                .as_ref()
                .is_some_and(|signal| signal.borrow().is_some() || signal.has_changed().is_err())
    }

    /// Submit one command, or answer it from this session's terminal result.
    ///
    /// A full channel remains a failed submission. This method never replays a request on another session.
    pub fn try_send(
        &self,
        command: SessionCmd,
    ) -> Result<(), mpsc::error::TrySendError<SessionCmd>> {
        let state = match self.terminal.state.lock() {
            Ok(state) => state,
            Err(_) => return Err(mpsc::error::TrySendError::Closed(command)),
        };
        match &*state {
            RequestState::Retiring(Some(failure)) | RequestState::Closed(Some(failure)) => {
                match command {
                    SessionCmd::PingProbe { reply } => {
                        let _ = reply.send(Err(failure.clone()));
                        Ok(())
                    }
                    // The reverse grant stream needs a live session. A
                    // session that ended carries no answer for it, so
                    // the request reads a closed channel.
                    other => Err(mpsc::error::TrySendError::Closed(other)),
                }
            }
            RequestState::Retiring(None) | RequestState::Closed(None) => {
                Err(mpsc::error::TrySendError::Closed(command))
            }
            RequestState::Active => {
                let invalidation = self
                    .registration_invalidation
                    .as_ref()
                    .map(|signal| signal.borrow());
                if invalidation.as_ref().is_some_and(|value| value.is_some())
                    || self
                        .registration_invalidation
                        .as_ref()
                        .is_some_and(|signal| signal.has_changed().is_err())
                {
                    return Err(mpsc::error::TrySendError::Closed(command));
                }
                // The watch read guard excludes invalidation until synchronous enqueueing finishes.
                let result = self.sender.try_send(command);
                drop(invalidation);
                result
            }
        }
    }

    /// Keep the low-level sender API available for existing callers.
    pub(crate) fn sender(&self) -> mpsc::Sender<SessionCmd> {
        self.sender.clone()
    }

    fn registered(
        peer: DeviceId,
        id: SessionId,
        sender: mpsc::Sender<SessionCmd>,
        invalidation: tokio::sync::watch::Receiver<Option<SessionInvalidation>>,
    ) -> Self {
        Self {
            peer,
            id,
            sender,
            terminal: Arc::new(TerminalResult::new(false)),
            registration_invalidation: Some(invalidation),
            #[cfg(any(test, feature = "test-util"))]
            task: None,
        }
    }

    /// Observe Tokio's actual completion state, not a notification from inside the task. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn task_is_finished(&self) -> bool {
        self.task.as_ref().is_some_and(|task| task.is_finished())
    }

    /// Apply one retirement attempt without invalidating shared Session metadata. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn retire_for_test(&self, failure: Option<ProbeFailure>) {
        self.terminal.retire(failure);
    }

    /// Delay actual task completion after stream release and common cleanup. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_completion_for_test(&self) -> Result<CompletionHold, AdmissionError> {
        let (release, receiver) = tokio::sync::oneshot::channel();
        let mut held = self
            .terminal
            .hold
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        if held.is_some() {
            return Err(AdmissionError::Unavailable);
        }
        *held = Some(receiver);
        Ok(CompletionHold {
            release,
            reached: Arc::clone(&self.terminal.at_completion),
        })
    }
}

/// A test-owned delay after real stream release and before real task completion.
#[cfg(any(test, feature = "test-util"))]
pub struct CompletionHold {
    release: tokio::sync::oneshot::Sender<()>,
    reached: Arc<tokio::sync::Notify>,
}

/// A test-owned lock on one per-peer admission slot.
#[cfg(any(test, feature = "test-util"))]
pub struct AdmissionHold {
    _owner: tokio::sync::OwnedMutexGuard<PeerSession>,
}

#[cfg(any(test, feature = "test-util"))]
impl CompletionHold {
    /// Wait until the network task reaches its final test hold.
    pub async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Let the network task return and complete its actual Tokio task.
    pub fn release(self) {
        let _ = self.release.send(());
    }
}

/// The bound of one step pause.
///
/// A hold that a test never releases stops its step for this time only.
#[cfg(any(test, feature = "test-util"))]
const STEP_PAUSE_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// The shared state of one step pause. Test use only.
#[cfg(any(test, feature = "test-util"))]
#[derive(Default)]
struct StepPause {
    /// Whether the step reached the pause.
    reached: AtomicBool,
    /// Whether the test released the pause.
    released: Mutex<bool>,
    /// The wake of the paused step.
    released_cv: std::sync::Condvar,
}

#[cfg(any(test, feature = "test-util"))]
impl StepPause {
    /// Mark the pause as reached, then wait for the release or the bound.
    ///
    /// The wait blocks the thread of the step. The task of the step
    /// therefore reads no signal during the wait. On a worker of a
    /// multi-thread runtime the wait first gives the other tasks of that
    /// worker to another thread. The timer and the other tasks of the
    /// test thus run on. On any other thread the wait blocks in place.
    fn reach_and_wait(&self) {
        self.reached.store(true, Ordering::SeqCst);
        let wait = || {
            let Ok(released) = self.released.lock() else {
                return;
            };
            let _ = self
                .released_cv
                .wait_timeout_while(released, STEP_PAUSE_BOUND, |released| !*released);
        };
        let on_worker = tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        if on_worker {
            tokio::task::block_in_place(wait);
        } else {
            wait();
        }
    }

    /// Mark the pause as reached, then yield until the release or the
    /// bound.
    ///
    /// The wait gives the thread of the step to other tasks. A task that
    /// the step woke just before therefore runs during the wait.
    async fn reach_and_yield(&self) {
        self.reached.store(true, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + STEP_PAUSE_BOUND;
        while tokio::time::Instant::now() < deadline
            && !self.released.lock().map_or(true, |released| *released)
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Let the paused step go on.
    fn release(&self) {
        if let Ok(mut released) = self.released.lock() {
            *released = true;
            self.released_cv.notify_all();
        }
    }
}

/// The armed step pauses of one Service. Test use only.
#[cfg(any(test, feature = "test-util"))]
#[derive(Default)]
pub(crate) struct StepPauses {
    /// The pause of the next trust removal, at the end of its lock scope.
    removal: Mutex<Option<Arc<StepPause>>>,
    /// The pause of the next verified link-only flow, before its commit.
    verified_link: Mutex<Option<Arc<StepPause>>>,
    /// The pause of the next replacement in admission, after the lock
    /// scope that read the streams of the old Session.
    replacement: Mutex<Option<Arc<StepPause>>>,
    /// The pause of the next grant revocation, after it resolved the
    /// peer and released the trust lock.
    resolved_revoke: Mutex<Option<Arc<StepPause>>>,
    /// The pause of the next admitted Session task. The task waits
    /// there with its stream, before its loop starts.
    session_task: Mutex<Option<Arc<StepPause>>>,
}

/// A hold on one step of a Service. Test use only.
///
/// The step stops at its pause until the release. A drop of the hold
/// releases the step.
#[cfg(any(test, feature = "test-util"))]
pub struct StepHold {
    /// The pause that the step waits at.
    pause: Arc<StepPause>,
}

#[cfg(any(test, feature = "test-util"))]
impl StepHold {
    /// Arm one pause slot and return the hold on it.
    fn arm(slot: &Mutex<Option<Arc<StepPause>>>) -> Result<Self, AdmissionError> {
        let pause = Arc::new(StepPause::default());
        *slot.lock().map_err(|_| AdmissionError::LockPoisoned)? = Some(Arc::clone(&pause));
        Ok(Self { pause })
    }

    /// Return true when the step waits at the hold.
    pub fn is_reached(&self) -> bool {
        self.pause.reached.load(Ordering::SeqCst)
    }

    /// Let the step go on.
    pub fn release(self) {
        self.pause.release();
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Drop for StepHold {
    fn drop(&mut self) {
        self.pause.release();
    }
}

/// The pause at the end of the lock scope of one trust removal.
///
/// The removal declares this guard before its lock guards. The guard
/// therefore drops after both of them, and it waits there for the test.
/// Every later step of the removal comes after the wait.
#[cfg(any(test, feature = "test-util"))]
struct ScopeEndPause(Option<Arc<StepPause>>);

#[cfg(any(test, feature = "test-util"))]
impl Drop for ScopeEndPause {
    fn drop(&mut self) {
        if let Some(pause) = self.0.take() {
            pause.reach_and_wait();
        }
    }
}

/// Take one Session request out of the locked table and channel map.
///
/// The request retires first, so it takes no new command. The table
/// signals the task of the Session with the reason. The channel of the
/// peer goes only when it is the channel of this request. The answer
/// says whether the table held the Session.
fn invalidate_request_in(
    table: &mut lptr_secure::session::SessionTable,
    channels: &mut HashMap<DeviceId, mpsc::Sender<SessionCmd>>,
    request: &SessionRequest,
    reason: SessionInvalidation,
    changes: &crate::watch::ChangeHub,
) -> bool {
    request.terminal.retire(None);
    let removed = table.invalidate_if_id(&request.peer, request.id, reason);
    if removed {
        changes.publish_session(table, &request.peer);
    }
    if channels
        .get(&request.peer)
        .is_some_and(|sender| sender.same_channel(&request.sender))
    {
        channels.remove(&request.peer);
    }
    removed
}

/// Check one linked candidate against a locked trust store.
///
/// It returns the membership version of the peer for the activation
/// check.
fn candidate_version_in(
    trust: &TrustStore,
    outcome: &HandshakeOutcome,
    session: &Session,
) -> Result<TrustVersion, AdmissionError> {
    if outcome.mode() != SessionMode::Linked || session.mode() != SessionMode::Linked {
        return Err(AdmissionError::WrongMode);
    }
    if outcome.peer_device_id() != session.peer() {
        return Err(AdmissionError::PeerMismatch);
    }
    if !trust
        .get(session.peer())
        .is_some_and(|record| &record.public_key_spki == outcome.peer_spki())
    {
        return Err(AdmissionError::TrustChanged);
    }
    trust
        .version(session.peer())
        .ok_or(AdmissionError::TrustChanged)
}

impl Daemon {
    /// Lock one admission slot until the returned hold drops. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn hold_admission_for_test(
        &self,
        peer: DeviceId,
    ) -> Result<AdmissionHold, AdmissionError> {
        let slot = {
            let mut slots = self
                .session_admissions
                .lock()
                .map_err(|_| AdmissionError::LockPoisoned)?;
            self.reclaim_completed_admissions(&mut slots);
            Arc::clone(
                slots
                    .entry(peer)
                    .or_insert_with(|| Arc::new(AsyncMutex::new(PeerSession::default()))),
            )
        };
        let owner = slot.lock_owned().await;
        Ok(AdmissionHold { _owner: owner })
    }

    /// Stop the next trust removal after it releases its locks. Test use
    /// only.
    ///
    /// A grant revocation and a peer removal hold the link manager and
    /// the trust store for one scope. The next such removal stops after
    /// both locks go. It takes no later step before the release.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_removal_for_test(&self) -> Result<StepHold, AdmissionError> {
        StepHold::arm(&self.step_pauses.removal)
    }

    /// Stop the next grant revocation after it resolved the peer. Test
    /// use only.
    ///
    /// The revocation resolves the peer under a short trust lock. The
    /// stop comes after that lock goes, before the revocation takes any
    /// other lock. The stop yields the thread.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_resolved_revoke_for_test(&self) -> Result<StepHold, AdmissionError> {
        StepHold::arm(&self.step_pauses.resolved_revoke)
    }

    /// Stop the next verified link-only flow before its commit. Test use
    /// only.
    ///
    /// The flow stops after the right pick. The stop blocks the thread of
    /// the flow. In a grant flow the commit follows the stop with no wait.
    /// The commit then takes the link manager before the flow reads its
    /// cancel signal again.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_verified_link_for_test(&self) -> Result<StepHold, AdmissionError> {
        StepHold::arm(&self.step_pauses.verified_link)
    }

    /// Stop the next replacement in admission after its table lock.
    /// Test use only.
    ///
    /// Admission reads the streams of the old Session under the table
    /// lock. The stop comes after that lock goes and before the wait for
    /// the old task. The stop yields the thread, so the old task runs.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_replacement_for_test(&self) -> Result<StepHold, AdmissionError> {
        StepHold::arm(&self.step_pauses.replacement)
    }

    /// Hold the next admitted Session task before its loop. Test use only.
    ///
    /// The task keeps its stream and does not end by itself. It waits
    /// for the release, for the bound of a step pause, or for a cancel.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_session_task_for_test(&self) -> Result<StepHold, AdmissionError> {
        StepHold::arm(&self.step_pauses.session_task)
    }

    /// Wait at the armed pause of a replacement. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    async fn pause_replacement_for_test(&self) {
        let pause = self
            .step_pauses
            .replacement
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        if let Some(pause) = pause {
            pause.reach_and_yield().await;
        }
    }

    /// Wait at the armed pause of a resolved grant revocation. Test use
    /// only.
    #[cfg(any(test, feature = "test-util"))]
    async fn pause_resolved_revoke_for_test(&self) {
        let pause = self
            .step_pauses
            .resolved_revoke
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        if let Some(pause) = pause {
            pause.reach_and_yield().await;
        }
    }

    /// Make the next retire of a captured Session fail. Test use only.
    ///
    /// The retire then answers [`PeerRemovalError::LockPoisoned`] before
    /// any step.
    #[cfg(test)]
    pub(crate) fn fail_next_retire(&self) {
        self.retire_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Take the armed pause of the next trust removal. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    fn removal_scope_end_pause(&self) -> ScopeEndPause {
        ScopeEndPause(
            self.step_pauses
                .removal
                .lock()
                .ok()
                .and_then(|mut armed| armed.take()),
        )
    }

    /// Wait at the armed pause of a verified link-only flow. Test use
    /// only.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn pause_verified_link_for_test(&self) {
        let pause = self
            .step_pauses
            .verified_link
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        if let Some(pause) = pause {
            pause.reach_and_wait();
        }
    }

    /// Return the number of per-peer admission slots. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn admission_slot_count_for_test(&self) -> Result<usize, AdmissionError> {
        Ok(self
            .session_admissions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?
            .len())
    }

    /// Return the number of tracked connections of one peer. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn connection_count_for_test(&self, peer: &DeviceId) -> Result<usize, AdmissionError> {
        Ok(self
            .connections
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?
            .get(peer)
            .map_or(0, Vec::len))
    }

    /// Return the strong reference count for one admission slot. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn admission_slot_reference_count_for_test(
        &self,
        peer: &DeviceId,
    ) -> Result<Option<usize>, AdmissionError> {
        Ok(self
            .session_admissions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?
            .get(peer)
            .map(Arc::strong_count))
    }

    fn reclaim_completed_admissions(
        &self,
        slots: &mut HashMap<DeviceId, Arc<AsyncMutex<PeerSession>>>,
    ) {
        let Ok(sessions) = self.sessions.try_lock() else {
            return;
        };
        let Ok(channels) = self.session_channels.try_lock() else {
            return;
        };
        slots.retain(|peer, slot| {
            if Arc::strong_count(slot) != 1 {
                return true;
            }
            let Ok(owner) = slot.try_lock() else {
                return true;
            };
            // A draining task keeps its slot until it ends.
            if owner
                .draining
                .as_ref()
                .is_some_and(|draining| !draining.task.is_finished())
            {
                return true;
            }
            let Some(current) = owner.current.as_ref() else {
                return false;
            };
            if !current.task.is_finished() {
                return true;
            }
            let session_registered = sessions
                .get(peer)
                .is_some_and(|session| session.id() == current.request.id);
            let channel_registered = channels
                .get(peer)
                .is_some_and(|sender| sender.same_channel(&current.request.sender));
            session_registered || channel_registered
        });
    }

    fn candidate_version(
        &self,
        outcome: &HandshakeOutcome,
        session: &Session,
    ) -> Result<TrustVersion, AdmissionError> {
        let trust = self
            .trust_store
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        candidate_version_in(&trust, outcome, session)
    }

    /// Reserve the admission place of one candidate.
    ///
    /// The Service holds [`ADMISSION_PLACES_PER_PEER`] candidates of a
    /// Point and a dialer in admission. `dialed_here` names the dialer.
    /// A candidate above that number gets
    /// [`AdmissionError::NoAdmissionPlace`], and the caller drops its
    /// stream. The log line names the Point and the code of the
    /// refusal. It carries no key and no address.
    fn reserve_admission_place(
        &self,
        peer: &DeviceId,
        dialed_here: bool,
    ) -> Result<AdmissionPlace, AdmissionError> {
        let mut places = self
            .admission_places
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let key = (peer.clone(), dialed_here);
        let held = places.entry(key.clone()).or_insert(0);
        if *held >= ADMISSION_PLACES_PER_PEER {
            tracing::debug!(
                peer = %peer.short(),
                code = NO_ADMISSION_PLACE_CODE,
                "candidate refused"
            );
            return Err(AdmissionError::NoAdmissionPlace);
        }
        *held += 1;
        Ok(AdmissionPlace {
            places: Arc::clone(&self.admission_places),
            key,
        })
    }

    /// Return the admission places that one Point holds, for both dialers. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn admission_places_for_test(&self, peer: &DeviceId) -> Result<usize, AdmissionError> {
        let places = self
            .admission_places
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        Ok([true, false]
            .into_iter()
            .filter_map(|dialed_here| places.get(&(peer.clone(), dialed_here)).copied())
            .sum())
    }

    /// Register one authenticated connection of a Point.
    ///
    /// The returned share owns the entry. The entry leaves the table
    /// when the last share drops. A poisoned table gives `None`.
    pub(crate) fn track_connection(&self, peer: &DeviceId) -> Option<ConnectionShare> {
        track_in(&self.connections, peer)
    }

    /// Check one linked candidate and register its connection.
    ///
    /// The check and the registration run under one trust lock. A grant
    /// revocation captures the connections of a Point under the same
    /// lock. A candidate therefore meets the capture or the changed store.
    fn track_candidate(
        &self,
        outcome: &HandshakeOutcome,
        session: &Session,
    ) -> Result<(TrustVersion, ConnectionShare), AdmissionError> {
        let trust = self
            .trust_store
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let version = candidate_version_in(&trust, outcome, session)?;
        let connection = self
            .track_connection(session.peer())
            .ok_or(AdmissionError::LockPoisoned)?;
        Ok((version, connection))
    }

    /// Admit one locally authenticated candidate through the shared per-peer lifecycle.
    ///
    /// The stream and outcome must come from the same completed secure-channel handshake.
    /// Local, overlay, and outbound callers use this path before running linked application work.
    /// Readiness waits for actual old-task completion, but not for remote certificate acceptance.
    ///
    /// An old Session that carries streams drains when the other end dialed it. Its task runs on, and readiness does not wait for it.
    /// A same-direction reconnect replaces the old Session at once, with its streams.
    /// A losing candidate has read no frame, so it carries no stream and closes at once.
    /// A peer holds one draining Session at most. While one exists, a third candidate closes at once.
    ///
    /// The candidate takes the admission place of its Point and its
    /// dialer before it enters the connection table. Without a free
    /// place, the return drops the stream at once.
    ///
    /// The candidate enters the connection table of its Point first. A
    /// grant revocation of that Point cancels a waiting candidate. The
    /// call then drops the stream and returns `TrustChanged`.
    pub async fn admit_session<S>(
        self: &Arc<Self>,
        stream: S,
        outcome: HandshakeOutcome,
        session: Session,
    ) -> Result<SessionRequest, AdmissionError>
    where
        S: tokio::io::AsyncRead
            + tokio::io::AsyncWrite
            + Unpin
            + lptr_secure::TrafficKeys
            + Send
            + 'static,
    {
        // The place stands to the end of this call. The stream and the
        // table row of a refused candidate never exist.
        let _place = self.reserve_admission_place(session.peer(), session.is_initiator())?;
        let (version, connection) = self.track_candidate(&outcome, &session)?;
        // The call below owns the stream. The stream therefore drops
        // before this share of the connection.
        let admitted = self
            .admit_tracked(stream, outcome, session, version, &connection)
            .await;
        // A candidate that the trust change refused after the cancel
        // signal ends at that signal.
        if matches!(admitted, Err(AdmissionError::TrustChanged)) && connection.is_cancelled() {
            connection.acknowledge_cancel();
        }
        drop(connection);
        // The Session is active. A Point that did not confirm the current
        // own offer gets a path exchange on it. The exchange runs in its
        // own task, so the Session start never waits for it. The node of
        // the Session also learns the tunnel that carries it. A losing
        // candidate names the tunnel of the Session that stays.
        if let Ok(request) = &admitted {
            self.offer_path(&request.peer);
            self.carry_session(&request.peer);
        }
        admitted
    }

    /// Admit one registered candidate.
    ///
    /// Each wait of the candidate also ends at the cancel signal of its
    /// connection. The Session task holds its own share of the
    /// connection and the cancel signal.
    async fn admit_tracked<S>(
        self: &Arc<Self>,
        stream: S,
        outcome: HandshakeOutcome,
        session: Session,
        version: TrustVersion,
        connection: &ConnectionShare,
    ) -> Result<SessionRequest, AdmissionError>
    where
        S: tokio::io::AsyncRead
            + tokio::io::AsyncWrite
            + Unpin
            + lptr_secure::TrafficKeys
            + Send
            + 'static,
    {
        let peer = session.peer().clone();
        let slot = {
            let mut slots = self
                .session_admissions
                .lock()
                .map_err(|_| AdmissionError::LockPoisoned)?;
            self.reclaim_completed_admissions(&mut slots);
            Arc::clone(
                slots
                    .entry(peer.clone())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(PeerSession::default()))),
            )
        };
        let mut owner = tokio::select! {
            biased;
            () = connection.cancelled() => return Err(AdmissionError::TrustChanged),
            owner = slot.lock() => owner,
        };
        // A queued candidate does not inherit authority from a later link of the same key.
        if self.candidate_version(&outcome, &session)? != version {
            return Err(AdmissionError::TrustChanged);
        }
        // A draining task that ended leaves its owner here.
        if owner
            .draining
            .as_ref()
            .is_some_and(|draining| draining.task.is_finished())
        {
            owner.draining = None;
        }
        // A draining loser with no stream closes at once when a third
        // Session comes. Its own task closes it too, so this is rare.
        let empty_loser = {
            let mut table = self
                .sessions
                .lock()
                .map_err(|_| AdmissionError::LockPoisoned)?;
            let empty = table
                .draining(&peer)
                .is_some_and(|draining| draining.mux().data_stream_count() == 0);
            if empty {
                table.retire_draining(&peer);
                self.changes.publish_session(&table, &peer);
            }
            empty
        };
        if empty_loser && let Some(draining) = owner.draining.as_mut() {
            let ended = tokio::select! {
                biased;
                () = connection.cancelled() => return Err(AdmissionError::TrustChanged),
                ended = &mut draining.task => ended,
            };
            owner.draining = None;
            if ended.is_err() {
                return Err(AdmissionError::TaskFailed);
            }
        }
        {
            let mut table = self
                .sessions
                .lock()
                .map_err(|_| AdmissionError::LockPoisoned)?;
            if let Some(existing) = table.get(&peer) {
                let Some(current) = &owner.current else {
                    return Err(AdmissionError::UnmanagedSession);
                };
                if existing.id() != current.request.id {
                    return Err(AdmissionError::UnmanagedSession);
                }
                let existing_id = existing.id();
                let existing_streams = existing.mux().data_stream_count();
                // A drain needs two dialers. A same-direction reconnect
                // replaces the old Session at once, as released.
                let other_dialer = existing.is_initiator() != session.is_initiator();
                let live =
                    !current.retired && !current.request.is_closed() && !current.task.is_finished();
                if live && table.draining(&peer).is_some() {
                    // A third Session of the peer. The older loser keeps
                    // draining, and the candidate closes.
                    return Ok(current.request.clone());
                }
                if live && !table.permits_replacement(&session) {
                    // The authenticated loser owns only its candidate
                    // stream. It read no frame, so it holds no stream.
                    return Ok(current.request.clone());
                }
                if live && other_dialer && existing_streams > 0 {
                    // The winner replaces a Session that carries
                    // streams. That Session drains, and its task runs on.
                    let mut channels = self
                        .session_channels
                        .lock()
                        .map_err(|_| AdmissionError::LockPoisoned)?;
                    if !table.start_drain(&peer, existing_id) {
                        return Err(AdmissionError::UnmanagedSession);
                    }
                    self.changes.publish_session(&table, &peer);
                    // Every new stream of the peer goes to the winner.
                    if channels
                        .get(&peer)
                        .is_some_and(|sender| sender.same_channel(&current.request.sender))
                    {
                        channels.remove(&peer);
                    }
                    drop(channels);
                    owner.draining = owner.current.take();
                    tracing::debug!(peer = %peer.short(), session_id = existing_id.as_u64(),
                        "linked session drains");
                }
            }
            // The Session that stays in the owner slot is replaced. It
            // leaves the table under the lock that read its streams. Its
            // task thus acknowledges no open after that count.
            if let Some(current) = owner.current.as_ref() {
                let mut channels = self
                    .session_channels
                    .lock()
                    .map_err(|_| AdmissionError::LockPoisoned)?;
                invalidate_request_in(
                    &mut table,
                    &mut channels,
                    &current.request,
                    SessionInvalidation::Replaced,
                    &self.changes,
                );
            }
        }
        #[cfg(any(test, feature = "test-util"))]
        if owner.current.is_some() {
            self.pause_replacement_for_test().await;
        }
        let retired = owner.current.as_ref().map(|old| old.request.id);
        if let Some(current) = owner.current.as_mut() {
            current.retired = true;
            self.invalidate_request(&current.request, SessionInvalidation::Replaced)?;
            // Borrow the stored handle. Cancellation of this admission must not detach the old task.
            let ended = tokio::select! {
                biased;
                () = connection.cancelled() => return Err(AdmissionError::TrustChanged),
                ended = &mut current.task => ended,
            };
            owner.current = None;
            if ended.is_err() {
                return Err(AdmissionError::TaskFailed);
            }
        }

        // Removal and activation take the same trust lock. It never spans authentication or task completion.
        let mut trust = self
            .trust_store
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        if trust.version(&peer).as_ref() != Some(&version)
            || !trust
                .get(&peer)
                .is_some_and(|record| &record.public_key_spki == outcome.peer_spki())
        {
            return Err(AdmissionError::TrustChanged);
        }
        trust.touch(&peer);
        let shutdown = self
            .overlay_state
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        if shutdown.shutting_down {
            return Err(AdmissionError::ShuttingDown);
        }
        let mut table = self
            .sessions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let mut channels = self
            .session_channels
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        if table.get(&peer).is_some() {
            return Err(AdmissionError::UnmanagedSession);
        }
        let id = session.id();
        let established = session.established_at();
        let is_dialer = session.is_initiator();
        let invalidation = session.invalidation_receiver();
        let (sender, receiver) = mpsc::channel(16);
        let terminal = Arc::new(TerminalResult::new(session.is_initiator()));
        let context = SessionTaskContext {
            id: Some(id),
            established,
            terminal: Some(Arc::clone(&terminal)),
            is_dialer: Some(is_dialer),
            invalidation: Some(invalidation),
            channel_identity: Some(sender.downgrade()),
            // The session task gates every stream of this peer with
            // the trust store and the providers of this Service.
            gate: Some(self.stream_gate()),
            cancel: Some(connection.cancel_signal()),
            peer_close: Some(connection.peer_close_signal()),
            // A simulation lowers this bound, so a case reads a peer
            // that stops reading without a long wait.
            write_stall: self.session_write_stall(),
            changes: Some(Arc::clone(&self.changes)),
            #[cfg(any(test, feature = "test-util"))]
            credit_hold: self.dialer_credit_hold(),
        };
        // The Session of a simulation can carry its own triggers.
        let policy = self.key_update_policy();
        let (activate, ready) = tokio::sync::oneshot::channel();
        let task_peer = peer.clone();
        let task_sessions = Arc::clone(&self.sessions);
        let task_channels = Arc::clone(&self.session_channels);
        let task_connection = connection.clone();
        #[cfg(any(test, feature = "test-util"))]
        let task_terminal = Arc::clone(&terminal);
        #[cfg(any(test, feature = "test-util"))]
        let task_pause = self
            .step_pauses
            .session_task
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        // The count holds this task until its future drops. The shutdown
        // flag stands under the lock above. A Service stop thus refuses
        // this Session, or it waits for its task and then cancels it.
        let task = self.session_tasks.spawn(async move {
            // The share of the task drops last. The stream drops before
            // it on every path, so the end of the connection follows
            // the release of the transport.
            let connection = task_connection;
            let stream = stream;
            if ready.await.is_ok() {
                #[cfg(any(test, feature = "test-util"))]
                if let Some(pause) = task_pause {
                    pause.reach_and_yield().await;
                }
                let reason = crate::run_session_with_policy_inner(
                    stream,
                    task_peer,
                    context,
                    task_sessions,
                    task_channels,
                    receiver,
                    policy,
                )
                .await;
                // The loop ends as a removed Session at the cancel
                // signal. The end of the stream of the peer and every
                // failure give another reason.
                if matches!(reason, crate::SessionCloseReason::SessionRemoved)
                    && connection.is_cancelled()
                {
                    connection.acknowledge_cancel();
                }
                #[cfg(any(test, feature = "test-util"))]
                task_terminal.finish_test_hold().await;
            }
        });
        let request = SessionRequest {
            peer: peer.clone(),
            id,
            sender: sender.clone(),
            terminal,
            registration_invalidation: None,
            #[cfg(any(test, feature = "test-util"))]
            task: Some(task.abort_handle()),
        };
        let owned = OwnedSession {
            request: request.clone(),
            task,
            retired: false,
        };
        // The trust lock stands here. A revocation therefore finds the
        // request of every Session that it captures.
        connection.set_request(request.clone());
        owner.current = Some(owned);
        table.insert(session);
        self.changes.publish_session(&table, &peer);
        channels.insert(peer.clone(), sender);
        tracing::debug!(peer = %peer.short(), session_id = id.as_u64(),
            retired_session_id = retired.map(SessionId::as_u64), "linked session ready");
        // The start gate prevents another worker from processing a frame before the ready record.
        let _ = activate.send(());
        Ok(request)
    }

    /// Remove one linked peer and close every connection with it.
    ///
    /// The call takes the link manager before the trust store, like a
    /// grant revocation. The same locks capture every connection of the
    /// peer: each linked Session, each waiting candidate, and each
    /// link-only flow. The call removes the record first. It then cancels
    /// the connections and the link request of the peer before it
    /// releases either lock. A link flow of the peer therefore writes no
    /// marker after the removal.
    ///
    /// The call does not wait for the ends of the connections. It then
    /// retires the captured Session row through its admission slot.
    ///
    /// Trust removal finishes before this method waits for per-peer admission state.
    /// A later Session with another identifier remains active. The
    /// route records of the Device go after the trust record.
    ///
    /// The answer is the Device ID of the removed record, or nothing when
    /// no record matches the prefix.
    pub(crate) async fn remove_peer_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<DeviceId>, PeerRemovalError> {
        let captured = {
            // A test can stop the removal at the end of this scope. The
            // guard drops after both lock guards below.
            #[cfg(any(test, feature = "test-util"))]
            let _scope_end = self.removal_scope_end_pause();
            let mut manager = self
                .link_manager
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            let mut trust = self
                .trust_store
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            let known: Vec<DeviceId> = trust.peers().map(|peer| peer.device_id.clone()).collect();
            let Ok(index) = DeviceId::resolve_prefix(prefix, &known) else {
                return Ok(None);
            };
            let connections = self.capture_connections(&known[index])?;
            let captured = self.capture_session(&known[index])?;
            if trust.remove(&captured.peer)?.is_none() {
                return Ok(None);
            }
            // The record is gone, and the trust lock still stands. Every
            // terminal flow of the peer closes now. Its terminal sessions
            // stay in the holder.
            self.terminal.close_flows_of(&captured.peer);
            cancel_captured(&mut manager, &captured.peer, &connections);
            captured
        };

        let removed = captured.peer.clone();
        // The record is gone, so a watch of the paths of the Device has
        // printed `lost` and ended. The route records of the Device go
        // after the retire, under the lock of the route records. They
        // also go when the retire fails: no hint of a removed Device
        // stays.
        let retired = self.retire_captured(captured).await;
        self.remove_device_hints(&removed).await;
        retired?;
        Ok(Some(removed))
    }

    /// Close every Session that runs over one network profile.
    ///
    /// The call captures each Session of the profile under the table
    /// lock, active or draining, by its identifier. A capture holds the
    /// command channel, the admission slot, and the tracked connections.
    /// A draining capture holds no channel, and only the connection of
    /// its own Session. The slot comes from the slots lock
    /// after the table guards drop, as a peer removal reads it. The
    /// call then retires each capture as a peer
    /// removal does. A later Session of the same peer with another
    /// identifier stays open. The call then waits for the end of the
    /// captured connections, for `bound` at most. The peer thus reads
    /// the end of the connection while the stack still carries it.
    ///
    /// The answer is the number of Sessions that the call closed.
    pub(crate) async fn close_sessions_of_profile(
        &self,
        profile_id: &str,
        bound: std::time::Duration,
    ) -> Result<u32, PeerRemovalError> {
        let rows = {
            let table = self
                .sessions
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            let channels = self
                .session_channels
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            let active = table
                .iter()
                .filter(|session| session.connected_profile() == Some(profile_id))
                .map(|session| {
                    let channel = channels.get(session.peer()).cloned();
                    (session.peer().clone(), session.id(), channel, false)
                });
            // A draining Session owns no channel: the active Session of
            // the peer owns it.
            let draining = table
                .iter_draining()
                .filter(|session| session.connected_profile() == Some(profile_id))
                .map(|session| (session.peer().clone(), session.id(), None, true));
            active
                .chain(draining)
                .map(|(peer, id, channel, drains)| {
                    let row = TableRow {
                        session_id: Some(id),
                        channel,
                    };
                    (peer, row, drains)
                })
                .collect::<Vec<_>>()
        };
        let captured = {
            let mut slots = self
                .session_admissions
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            self.reclaim_completed_admissions(&mut slots);
            rows.into_iter()
                .map(|(peer, row, drains)| {
                    let capture = CapturedSession {
                        slot: slots.get(&peer).cloned(),
                        peer,
                        row,
                    };
                    (capture, drains)
                })
                .collect::<Vec<_>>()
        };
        let mut connections = Vec::new();
        let mut closed = 0;
        for (capture, drains) in captured {
            let mut tracked = self.capture_connections(&capture.peer)?;
            if drains {
                // The active Session of the peer can run over another
                // network. The call does not wait for its connection.
                let id = capture.row.session_id;
                tracked.retain(|connection| {
                    connection
                        .request
                        .get()
                        .is_some_and(|request| Some(request.id) == id)
                });
            }
            connections.extend(tracked);
            self.retire_captured(capture).await?;
            closed += 1;
        }
        let deadline = tokio::time::Instant::now() + bound;
        for connection in connections {
            let _ = tokio::time::timeout_at(deadline, connection.ended()).await;
        }
        Ok(closed)
    }

    /// Resolve a prefix to the peer of one grant, under a short trust
    /// lock.
    ///
    /// The answer is nothing when the prefix names no record with a
    /// grant, or more than one.
    fn resolve_grant(&self, prefix: &str) -> Result<Option<DeviceId>, PeerRemovalError> {
        let trust = self
            .trust_store
            .lock()
            .map_err(|_| PeerRemovalError::LockPoisoned)?;
        Ok(resolve_grant_in(&trust, prefix).map(|(peer, _)| peer))
    }

    /// Revoke the grant of one peer and close the streams that it opened.
    ///
    /// The prefix resolves against the records that hold a grant. A
    /// prefix that names no such record changes nothing and returns
    /// `None`. The record keeps its control-link marker. A record
    /// without that marker goes with the grant.
    ///
    /// The store change comes first. The stream gate therefore refuses
    /// the next capability stream of the peer at once. The same trust
    /// lock captures every connection of the peer: each linked Session,
    /// each waiting candidate, and each link-only flow.
    ///
    /// The terminal flows of the peer close first, still under both
    /// locks. These are every attachment and every streamed exec. The
    /// terminal sessions stay. A streamed exec asks the holder for the
    /// end of its child and carries that end to the Controller. The call
    /// closes the other streams of the peer after that ask. It waits for
    /// the ends of those flows first. The last message of every command
    /// therefore reaches the Controller before its stream closes.
    ///
    /// Each Session with the peer, active or draining, closes the
    /// streams that the peer opened on it. The streams that this end
    /// opened toward the peer stay. A Session that carries no stream of
    /// this end ends, as before. A draining Session that stays closes
    /// after its last stream. A waiting candidate and a link-only flow
    /// end at the cancel signal.
    ///
    /// Each clipboard stream of the peer ends in the same step as the
    /// removal. The call then waits a short time for the end codes of
    /// those streams.
    ///
    /// The call first resolves the prefix under a short trust lock, and
    /// it releases that lock. It then takes the clipboard stream list and
    /// each end state of the peer. This waits for a running hand-over of
    /// such a stream, such as one try of a platform write. The wait holds no lock of
    /// the link manager or the trust store. The call then takes the link
    /// manager and the trust store. It resolves the prefix again. When the
    /// prefix no longer names the same peer, the call changes nothing and
    /// returns `None`. Else it removes the grant and sets each end state
    /// under all of these locks.
    ///
    /// Lock order: the clipboard stream list, each end state of the peer,
    /// the link manager, then the trust store. The call releases the
    /// clipboard locks first. The terminal flow table and the registry
    /// mirror then follow under the link manager and the trust store.
    ///
    /// The call waits for the ends of the connections together under
    /// one deadline. It counts a Session as closed only after its
    /// owner released the transport and acknowledged the cancel or the
    /// revoke. A Session that stays is not counted. A later connection
    /// of the peer stays open.
    ///
    /// A link commit writes the store while it holds the link manager.
    /// The call takes the link manager before the trust store, in the
    /// same order. It cancels the link request of the peer before it
    /// releases either lock. A link flow of the peer therefore commits
    /// before the removal, or it never commits.
    pub(crate) async fn revoke_grant_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<GrantRevoked>, PeerRemovalError> {
        // One deadline covers the whole revoke. It covers the ends of
        // the streamed exec children, the last message of each command,
        // and the ends of the connections. A peer that holds its credit
        // therefore never adds the bounds of two stages.
        let deadline = tokio::time::Instant::now() + PROCESS_END_DEADLINE;
        // The peer resolves under a short trust lock. The wait for the
        // clipboard streams below then holds no trust lock.
        let Some(peer) = self.resolve_grant(prefix)? else {
            return Ok(None);
        };
        #[cfg(any(test, feature = "test-util"))]
        self.pause_resolved_revoke_for_test().await;
        let (peer, name, connections, row, processes_ended) = {
            // A test can stop the revoke at the end of this scope. The
            // guard drops after both lock guards below.
            #[cfg(any(test, feature = "test-util"))]
            let _scope_end = self.removal_scope_end_pause();
            let mut locked = None;
            // The removal and the end of every clipboard stream of the
            // peer are one step. The call holds the stream list and each
            // end state of the peer while it removes the grant. A message
            // or a write of such a stream thus comes fully before the
            // removal, or it never comes. A failed removal ends no
            // stream.
            //
            // The clipboard takes its locks first. The wait for a running
            // platform write thus holds no lock of the link manager or
            // the trust store. Both come next, in their usual order.
            let removed = self.clipboard.end_streams_with_removal(
                &peer.full(),
                || -> Result<bool, PeerRemovalError> {
                    let manager = self
                        .link_manager
                        .lock()
                        .map_err(|_| PeerRemovalError::LockPoisoned)?;
                    let mut trust = self
                        .trust_store
                        .lock()
                        .map_err(|_| PeerRemovalError::LockPoisoned)?;
                    // The store can change during the wait. The prefix must
                    // still name the same peer, and the peer must still hold
                    // its grant.
                    let Some((current, name)) = resolve_grant_in(&trust, prefix) else {
                        return Ok(false);
                    };
                    // `remove_grant` below answers false for a peer with no
                    // grant, so this check changes no result today. It
                    // stays as a guard. The capture and the removal must
                    // act only on the peer of the held clipboard locks.
                    if current != peer {
                        return Ok(false);
                    }
                    let connections = self.capture_connections(&peer)?;
                    let row = self.capture_row(&peer)?;
                    if !trust.remove_grant(&peer)? {
                        return Ok(false);
                    }
                    locked = Some((manager, trust, name, connections, row));
                    Ok(true)
                },
            )?;
            let Some((mut manager, _trust, name, connections, row)) = locked.filter(|_| removed)
            else {
                return Ok(None);
            };
            // The link manager and the trust store still stand, and the
            // grant is gone. A failed removal above therefore cancels
            // nothing.
            //
            // Every terminal flow of the peer closes at once: each
            // attachment, and each streamed exec in a terminal session.
            // No later key of the peer reaches a pane. The terminal
            // sessions and their asynchronous children stay. One take of
            // the flow table reads the count from the mirror and closes
            // the flows. The count thus holds each child that the close
            // ends.
            let processes_ended = self.terminal.close_flows_counting(&peer);

            // The link request of the peer goes now. A link flow that
            // reaches its commit with no wait writes no marker. The
            // connections stay open until the flows of the peer end.
            // The last message of every command then reaches the
            // Controller.
            cancel_link_request(&mut manager, &peer);
            (peer, name, connections, row, processes_ended)
        };

        // Each ended clipboard stream of the peer sends the end code of
        // the revoke on its own stream. It then closes that stream. The
        // Controller thus reads the revoke before the Session closes.
        // The wait is short, so the later stages keep their time.
        let watch_bound = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(WATCH_END_WAIT);
        self.clipboard
            .wait_for_stream_ends(&peer.full(), watch_bound)
            .await;
        // The gate of every Session already refuses the peer, so the
        // wait opens no new capability. A streamed exec of the peer
        // carries the end of its child to the Controller before the
        // Session closes.
        if !self.terminal.wait_flows_closed(&peer, deadline).await {
            lptr_log::emit!(
                lptr_log::catalog::TERMINAL_FLOW_PAST_REVOKE_BOUND,
                peer = lptr_log::ShortId::new(peer.short())
            );
        }
        // The revoke closes the streams that the peer opened. Each
        // Session task closes them itself. A Session with no stream of
        // this end then ends. A Session with a stream of this end stays
        // for that direction. A candidate and a link-only flow end at
        // the cancel signal.
        let mut owned_rows = Vec::new();
        for connection in &connections {
            match connection.request.get() {
                Some(request) => {
                    owned_rows.push(request.id);
                    connection.peer_close.send_replace(PeerClose::Requested);
                }
                None => {
                    connection.cancel.send_replace(true);
                }
            }
        }
        // A row that no Service task owns closes through the table.
        if !row.session_id.is_some_and(|id| owned_rows.contains(&id)) {
            self.close_row(&peer, row)?;
        }

        // The waits run together under the one deadline of the revoke.
        // A slow end therefore takes no time from the wait of another
        // connection, and the whole revoke keeps its bound.
        let mut ends = tokio::task::JoinSet::new();
        for connection in connections {
            ends.spawn(async move {
                let mut answer = connection.peer_close.subscribe();
                let kept = async move {
                    let _ = answer.wait_for(|state| *state == PeerClose::Kept).await;
                };
                tokio::select! {
                    () = connection.ended() => connection.acknowledged(),
                    // A Session that stays is not closed.
                    () = kept => false,
                }
            });
        }
        let mut sessions_closed = 0;
        while let Ok(Some(end)) = tokio::time::timeout_at(deadline, ends.join_next()).await {
            // Only an end that the owner acknowledged counts.
            if end.is_ok_and(|acknowledged| acknowledged) {
                sessions_closed += 1;
            }
        }
        // The drop of the set ends the waits that passed the deadline.
        drop(ends);
        Ok(Some(GrantRevoked {
            peer,
            name,
            sessions_closed,
            processes_ended,
        }))
    }

    /// Capture every tracked connection of one peer.
    ///
    /// The caller holds the trust lock. A candidate registers under the
    /// same lock, so the capture holds each connection that the trust
    /// change applies to.
    fn capture_connections(
        &self,
        peer: &DeviceId,
    ) -> Result<Vec<Arc<TrackedConnection>>, PeerRemovalError> {
        Ok(self
            .connections
            .lock()
            .map_err(|_| PeerRemovalError::LockPoisoned)?
            .get(peer)
            .cloned()
            .unwrap_or_default())
    }

    /// Capture the Session of one peer before a trust change.
    ///
    /// The caller holds the trust lock. Admission activates a Session
    /// under the same lock, so the capture names the Session that the
    /// change applies to.
    fn capture_session(&self, peer: &DeviceId) -> Result<CapturedSession, PeerRemovalError> {
        let row = self.capture_row(peer)?;
        let slot = {
            let mut slots = self
                .session_admissions
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            self.reclaim_completed_admissions(&mut slots);
            slots.get(peer).cloned()
        };
        Ok(CapturedSession {
            peer: peer.clone(),
            row,
            slot,
        })
    }

    /// Capture the Session table row of one peer.
    fn capture_row(&self, peer: &DeviceId) -> Result<TableRow, PeerRemovalError> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| PeerRemovalError::LockPoisoned)?;
        Ok(match sessions.get(peer) {
            Some(session) => {
                let channel = self
                    .session_channels
                    .lock()
                    .map_err(|_| PeerRemovalError::LockPoisoned)?
                    .get(peer)
                    .cloned();
                TableRow {
                    session_id: Some(session.id()),
                    channel,
                }
            }
            None => TableRow {
                session_id: None,
                channel: None,
            },
        })
    }

    /// Close a captured table row through the session table.
    ///
    /// The row closes only while it still holds the captured Session. A
    /// later Session with another identifier stays open.
    fn close_row(&self, peer: &DeviceId, row: TableRow) -> Result<(), PeerRemovalError> {
        let TableRow {
            session_id,
            channel,
        } = row;
        let Some(session_id) = session_id else {
            return Ok(());
        };
        {
            let mut table = self
                .sessions
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            if table.invalidate_if_id(peer, session_id, SessionInvalidation::Removed) {
                self.changes.publish_session(&table, peer);
            }
        }
        if let Some(channel) = channel {
            let mut channels = self
                .session_channels
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            if channels
                .get(peer)
                .is_some_and(|current| current.same_channel(&channel))
            {
                channels.remove(peer);
            }
        }
        Ok(())
    }

    /// Retire the captured Session of one peer.
    ///
    /// The managed path marks the owner of the admission slot. Without
    /// that owner, the Session closes through the session table.
    async fn retire_captured(&self, captured: CapturedSession) -> Result<(), PeerRemovalError> {
        #[cfg(test)]
        if self
            .retire_fails
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PeerRemovalError::LockPoisoned);
        }
        let CapturedSession { peer, row, slot } = captured;
        if let Some(slot) = slot {
            let mut owner = slot.lock().await;
            if let (Some(session_id), Some(current)) = (row.session_id, owner.current.as_mut())
                && current.request.id == session_id
            {
                current.retired = true;
                self.invalidate_request(&current.request, SessionInvalidation::Removed)
                    .map_err(|_| PeerRemovalError::LockPoisoned)?;
                return Ok(());
            }
        }
        self.close_row(&peer, row)
    }

    /// Return an active request handle without waiting for another peer's admission.
    pub fn session_request(
        &self,
        peer: &DeviceId,
    ) -> Result<Option<SessionRequest>, AdmissionError> {
        let slot = {
            let mut slots = self
                .session_admissions
                .lock()
                .map_err(|_| AdmissionError::LockPoisoned)?;
            self.reclaim_completed_admissions(&mut slots);
            slots.get(peer).cloned()
        };
        if let Some(slot) = slot {
            let Ok(owner) = slot.try_lock() else {
                return Ok(None);
            };
            if let Some(current) = &owner.current {
                let table = self
                    .sessions
                    .lock()
                    .map_err(|_| AdmissionError::LockPoisoned)?;
                let channels = self
                    .session_channels
                    .lock()
                    .map_err(|_| AdmissionError::LockPoisoned)?;
                if !current.retired
                    && !current.request.is_closed()
                    && table
                        .get(peer)
                        .is_some_and(|session| session.id() == current.request.id)
                    && channels
                        .get(peer)
                        .is_some_and(|sender| sender.same_channel(&current.request.sender))
                {
                    return Ok(Some(current.request.clone()));
                }
            }
            return Ok(None);
        }
        // Keep caller-managed table/channel registrations usable through the existing low-level API.
        let table = self
            .sessions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let channels = self
            .session_channels
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        Ok(table.get(peer).and_then(|session| {
            channels
                .get(peer)
                .filter(|sender| !sender.is_closed())
                .map(|sender| {
                    SessionRequest::registered(
                        peer.clone(),
                        session.id(),
                        sender.clone(),
                        session.invalidation_receiver(),
                    )
                })
        }))
    }

    /// Invalidate only the session whose request failed. This does not report task completion.
    pub fn invalidate_session(&self, request: &SessionRequest) -> Result<bool, AdmissionError> {
        self.invalidate_request(request, SessionInvalidation::Removed)
    }

    fn invalidate_request(
        &self,
        request: &SessionRequest,
        reason: SessionInvalidation,
    ) -> Result<bool, AdmissionError> {
        let mut table = self
            .sessions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let mut channels = self
            .session_channels
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        Ok(invalidate_request_in(
            &mut table,
            &mut channels,
            request,
            reason,
            &self.changes,
        ))
    }

    /// Read the path and the open streams of the Session of one request.
    ///
    /// The Session entry keeps the profile of the dial walk, so the entry
    /// names the network. The multiplexer of the entry holds every open
    /// stream, so the count needs no record of its own. The answer is
    /// nothing when the table holds no Session of the peer, or another
    /// Session of the peer.
    pub fn session_path(
        &self,
        request: &SessionRequest,
    ) -> Result<Option<SessionPath>, AdmissionError> {
        let table = self
            .sessions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        Ok(table
            .get(&request.peer)
            .filter(|session| session.id() == request.id)
            .map(SessionPath::of))
    }
}

/// The network of one path: the Local network or one network profile.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PathNetwork {
    /// The Local network. The command line names it `local`.
    Local,
    /// One network profile, by its profile ID.
    Profile(String),
}

impl PathNetwork {
    /// Name the network of the profile that a Session recorded.
    ///
    /// A Session with no profile runs over the Local network.
    pub fn from_profile(profile: Option<&str>) -> Self {
        match profile {
            Some(id) => Self::Profile(id.to_string()),
            None => Self::Local,
        }
    }

    /// The name of the network in a log line: `local` or the profile ID.
    ///
    /// A line at `info` or above never names a profile by its display
    /// name.
    pub fn log_name(&self) -> &str {
        match self {
            Self::Local => "local",
            Self::Profile(id) => id,
        }
    }
}

/// The path of one live Session and the count of its open streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPath {
    /// The network of the path that carries the Session.
    pub network: PathNetwork,
    /// The open data streams of the Session, in both directions.
    pub open_streams: usize,
}

impl SessionPath {
    /// Read the path and the stream count of one Session entry.
    fn of(session: &Session) -> Self {
        Self {
            network: PathNetwork::from_profile(session.connected_profile()),
            open_streams: session.mux().data_stream_count(),
        }
    }
}

/// What a command with a named network does with a live Session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveSessionChoice {
    /// The Session runs over the named network. The command uses it.
    Use,
    /// The Session runs over another network and carries no stream.
    /// The Service closes it and dials the named network.
    Replace,
    /// The Session runs over another network and carries a stream.
    /// The command fails, and the Session stays.
    Refuse,
}

impl LiveSessionChoice {
    /// Decide for one live Session and the network of the command.
    pub fn decide(live: &SessionPath, wanted: &PathNetwork) -> Self {
        if live.network == *wanted {
            Self::Use
        } else if live.open_streams == 0 {
            Self::Replace
        } else {
            Self::Refuse
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// The wait for the Session tasks ends when the last mark drops. A
    /// mark that stays holds the wait for its bound, not longer.
    ///
    /// Falsification: let `SessionTaskMark` keep its count at the drop.
    /// The first wait then ends at its bound, and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_session_task_wait_ends_at_zero_or_at_its_bound() {
        let tasks = SessionTasks::new();
        assert!(tasks.wait_until_none(Duration::from_secs(5)).await);
        let first = tasks.enter();
        let second = tasks.enter();
        drop(first);
        let ender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(second);
        });
        let started = tokio::time::Instant::now();
        assert!(tasks.wait_until_none(Duration::from_secs(5)).await);
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        ender.await.unwrap();

        let _held = tasks.enter();
        let started = tokio::time::Instant::now();
        assert!(!tasks.wait_until_none(Duration::from_secs(5)).await);
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    /// At the deadline, the stop cancels a Session task that does not
    /// end by itself. The call returns after the future of that task
    /// dropped. A task that ended is not counted.
    ///
    /// Falsification: drop the abort loop of `SessionTasks::end_by`. The
    /// task then stays, its future never drops, and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_stop_cancels_an_overdue_session_task_at_the_deadline() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let tasks = SessionTasks::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(Arc::clone(&dropped));
        let overdue = tasks.spawn(async move {
            let _flag = flag;
            std::future::pending::<()>().await;
        });
        let quick = tasks.spawn(async {});
        let started = tokio::time::Instant::now();
        let ended = tasks.end_by(started + Duration::from_secs(5)).await;
        let elapsed = started.elapsed();
        assert_eq!(
            ended,
            TasksEnded {
                cancelled: 1,
                not_ended: 0
            },
            "one task was overdue, and its cancel ended it"
        );
        assert!(
            elapsed >= Duration::from_secs(5)
                && elapsed < Duration::from_secs(5) + crate::SESSION_CANCEL_WAIT,
            "the cancel comes at the deadline: {elapsed:?}"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the future of the task dropped"
        );
        assert!(overdue.await.unwrap_err().is_cancelled());
        quick.await.unwrap();
        assert!(tasks.wait_until_none(Duration::ZERO).await);
    }

    /// The future of a Session task drops before its mark. The count
    /// thus still holds the task while its stream drops. A stop that
    /// reads a count of zero then finds every stream closed. A guard in
    /// the future reads the count at its drop.
    ///
    /// Falsification: swap the two fields of `TrackedTask`. The mark
    /// then drops first, the guard reads zero, and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_session_task_drops_its_future_before_its_mark() {
        struct CountAtDrop {
            count: watch::Receiver<usize>,
            seen: Arc<Mutex<Option<usize>>>,
        }
        impl Drop for CountAtDrop {
            fn drop(&mut self) {
                *self.seen.lock().unwrap() = Some(*self.count.borrow());
            }
        }
        let tasks = SessionTasks::new();
        let seen = Arc::new(Mutex::new(None));
        let guard = CountAtDrop {
            count: tasks.count.subscribe(),
            seen: Arc::clone(&seen),
        };
        let task = tasks.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        assert_eq!(*seen.lock().unwrap(), None, "the task runs");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            *seen.lock().unwrap(),
            Some(1),
            "the future drops while the mark still counts the task"
        );
        assert!(tasks.wait_until_none(Duration::ZERO).await);
    }

    /// A cancelled Session task that blocks its worker thread does not
    /// end within the cancel wait. The stop then logs one `warn` line
    /// with the count, and the hook still runs. The hook starts at the
    /// deadline plus the cancel wait, and the stop does not wait for the
    /// blocked task.
    ///
    /// Falsification: let `end_by` give zero for `not_ended`. The line
    /// is then missing, and the test goes RED. Wait for the drops with
    /// no bound. The stop then waits for the blocked task, and the time
    /// assertion goes RED.
    #[test]
    fn a_session_task_that_outlives_its_cancel_is_logged_and_the_hook_runs() {
        let temp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(temp.path().to_path_buf()).unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (entered, entered_seen) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let (hook, hook_seen) = mpsc::channel();
        let ((stopped, task_ended), lines) = lptr_log::capture::lines(|| {
            runtime.block_on(async {
                let _task = daemon.session_tasks.spawn(async move {
                    let _ = entered.send(());
                    // The block holds the worker thread, so the cancel
                    // cannot reach the task.
                    let _ = released.recv_timeout(Duration::from_secs(30));
                    std::future::pending::<()>().await;
                });
                entered_seen
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the task runs");
                let started = std::time::Instant::now();
                daemon
                    .shutdown_then(None, move || {
                        let _ = hook.send(started.elapsed());
                    })
                    .await;
                let stopped = started.elapsed();
                let _ = release.send(());
                let task_ended = daemon
                    .session_tasks
                    .wait_until_none(Duration::from_secs(5))
                    .await;
                (stopped, task_ended)
            })
        });
        let hook_at = hook_seen
            .recv_timeout(Duration::from_secs(5))
            .expect("the stop runs its hook");
        let bound = crate::SESSION_STOP_WAIT + crate::SESSION_CANCEL_WAIT;
        let slack = Duration::from_millis(900);
        assert!(
            hook_at >= bound && hook_at < bound + slack,
            "the hook starts after the cancel wait: {hook_at:?}"
        );
        assert!(
            stopped >= bound && stopped < bound + slack,
            "the stop does not wait for the blocked task: {stopped:?}"
        );
        let not_ended = lptr_log::catalog::SESSION_TASKS_NOT_ENDED.render(&[("count", &1)]);
        let warned: Vec<&(tracing::Level, String)> = lines
            .iter()
            .filter(|(_, text)| *text == not_ended)
            .collect();
        assert_eq!(
            warned,
            vec![&(tracing::Level::WARN, not_ended.clone())],
            "one warn line names the task that did not end: {lines:?}"
        );
        let cancelled = lptr_log::catalog::SESSION_TASKS_CANCELLED.render(&[("count", &1)]);
        assert!(
            lines.iter().any(|(_, text)| *text == cancelled),
            "the cancel line: {lines:?}"
        );
        assert!(task_ended, "the task ends after its block");
    }

    const HELD_LOCK_DEADLINE: Duration = Duration::from_secs(2);

    /// The close of a profile closes and counts each Session of the
    /// profile, also a draining one. The active Session of the same peer
    /// on another network stays open.
    ///
    /// Falsification: let `close_sessions_of_profile` skip the draining
    /// Sessions. The count then reads 0, and the test goes RED.
    #[tokio::test]
    async fn a_profile_close_counts_its_draining_session() {
        let temp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(temp.path().to_path_buf()).unwrap();
        let peer = daemon.identity().device_id().clone();
        let active = Session::new(peer.clone(), SessionMode::Linked, false);
        let active_id = active.id();
        let mut draining = Session::new(peer.clone(), SessionMode::Linked, true);
        draining.set_connected_via("cat".into(), "100.64.0.2".into(), 7777);
        let draining_id = draining.id();
        let signal = draining.invalidation_receiver();
        {
            let mut table = daemon.sessions.lock().unwrap();
            table.insert(active);
            assert!(table.insert_draining(draining).is_none());
            assert!(table.is_draining(&peer, draining_id));
        }

        let closed = daemon
            .close_sessions_of_profile("cat", Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(closed, 1, "the draining Session of the profile counts");
        assert!(
            matches!(*signal.borrow(), Some(SessionInvalidation::Removed)),
            "the draining Session gets the end signal"
        );
        let table = daemon.sessions.lock().unwrap();
        assert!(table.draining(&peer).is_none(), "no draining Session stays");
        assert!(
            table
                .get(&peer)
                .is_some_and(|session| session.id() == active_id),
            "the active Session of another network stays"
        );
    }

    #[test]
    fn caller_requests_observe_watch_closure_and_preserve_terminal_precedence() {
        let temp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(temp.path().to_path_buf()).unwrap();
        let peer = daemon.identity().device_id().clone();
        let session = Session::new(peer.clone(), SessionMode::Linked, false);
        let invalidation = session.invalidation_receiver();
        daemon.sessions.lock().unwrap().insert(session);
        let (sender, mut receiver) = tokio::sync::mpsc::channel(16);
        daemon
            .session_channels
            .lock()
            .unwrap()
            .insert(peer.clone(), sender.clone());
        let requests: [SessionRequest; 3] =
            std::array::from_fn(|_| daemon.session_request(&peer).unwrap().unwrap());
        // Dropping the table closes the watch without publishing an invalidation value.
        *daemon.sessions.lock().unwrap() = lptr_secure::session::SessionTable::new(peer);
        let (reply, _response) = tokio::sync::oneshot::channel();
        let closed = requests[0].is_closed();
        let rejected = matches!(
            requests[0].try_send(SessionCmd::PingProbe { reply }),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
        );
        let capacity_after_rejection = sender.capacity();
        requests[0].retire_for_test(None);
        let (reply, _response) = tokio::sync::oneshot::channel();
        let untyped_rejected = matches!(
            requests[0].try_send(SessionCmd::PingProbe { reply }),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
        );
        requests[1].retire_for_test(Some(ProbeFailure::DialFailed {
            detail: "retained dial failure".to_string(),
        }));
        requests[2].retire_for_test(Some(ProbeFailure::PeerRejected));
        let typed_replies = requests[1..]
            .iter()
            .map(|request| {
                let (reply, mut response) = tokio::sync::oneshot::channel();
                (
                    request.try_send(SessionCmd::PingProbe { reply }).is_ok(),
                    response.try_recv(),
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            *invalidation.borrow(),
            None,
            "watch closure must work without an invalidation value"
        );
        assert!(
            invalidation.has_changed().is_err(),
            "the registration watch must be closed"
        );
        assert!(
            !sender.is_closed(),
            "the caller must still own an open command receiver"
        );
        assert!(
            closed,
            "a closed registration watch must close the fallback request"
        );
        assert!(
            rejected && untyped_rejected,
            "active and untyped retired requests must reject work"
        );
        assert_eq!(
            capacity_after_rejection, 16,
            "watch closure must preserve queue capacity"
        );
        assert!(matches!(
            typed_replies[0],
            (true, Ok(Err(ProbeFailure::DialFailed { .. })))
        ));
        assert!(matches!(
            typed_replies[1],
            (true, Ok(Err(ProbeFailure::PeerRejected)))
        ));
        assert_eq!(
            sender.capacity(),
            16,
            "typed terminal replies must not enqueue commands"
        );
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    fn seed_eligible_admission(daemon: &Daemon) {
        let peer = daemon.identity().device_id().clone();
        daemon
            .session_admissions
            .lock()
            .expect("the admission map must lock")
            .insert(peer, Arc::new(AsyncMutex::new(PeerSession::default())));
    }

    fn reclaim_actual_admissions(daemon: &Daemon) -> usize {
        let mut slots = daemon
            .session_admissions
            .lock()
            .expect("the admission map must lock");
        daemon.reclaim_completed_admissions(&mut slots);
        slots.len()
    }

    #[test]
    fn reclamation_skips_a_busy_session_table() {
        let temp = tempfile::TempDir::new().expect("the test directory must exist");
        let daemon =
            Arc::new(Daemon::start(temp.path().to_path_buf()).expect("the test daemon must start"));
        seed_eligible_admission(&daemon);
        let table_guard = daemon.sessions.lock().expect("the session table must lock");
        let worker_daemon = Arc::clone(&daemon);
        let (returned_tx, returned_rx) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let remaining = reclaim_actual_admissions(&worker_daemon);
            let _ = returned_tx.send(remaining);
        });

        let returned_while_held = returned_rx.recv_timeout(HELD_LOCK_DEADLINE);
        drop(table_guard);
        let worker_result = worker.join();
        let reported_after_join = match &returned_while_held {
            Ok(remaining) => Some(*remaining),
            Err(_) => returned_rx.try_recv().ok(),
        };
        let remaining_after_cleanup = reclaim_actual_admissions(&daemon);

        assert!(worker_result.is_ok(), "the reclamation worker must join");
        assert!(
            returned_while_held.is_ok(),
            "reclamation must return while the session table is held: {returned_while_held:?}"
        );
        assert_eq!(
            reported_after_join,
            Some(1),
            "a busy session table must retain the eligible admission"
        );
        assert_eq!(
            remaining_after_cleanup, 0,
            "a later uncontended pass must reclaim the eligible admission"
        );
    }

    #[test]
    fn reclamation_skips_a_busy_channel_registry() {
        let temp = tempfile::TempDir::new().expect("the test directory must exist");
        let daemon =
            Arc::new(Daemon::start(temp.path().to_path_buf()).expect("the test daemon must start"));
        seed_eligible_admission(&daemon);
        let channels_guard = daemon
            .session_channels
            .lock()
            .expect("the channel registry must lock");
        let worker_daemon = Arc::clone(&daemon);
        let (returned_tx, returned_rx) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let remaining = reclaim_actual_admissions(&worker_daemon);
            let _ = returned_tx.send(remaining);
        });

        let returned_while_held = returned_rx.recv_timeout(HELD_LOCK_DEADLINE);
        drop(channels_guard);
        let worker_result = worker.join();
        let reported_after_join = match &returned_while_held {
            Ok(remaining) => Some(*remaining),
            Err(_) => returned_rx.try_recv().ok(),
        };
        let remaining_after_cleanup = reclaim_actual_admissions(&daemon);

        assert!(worker_result.is_ok(), "the reclamation worker must join");
        assert!(
            returned_while_held.is_ok(),
            "reclamation must return while the channel registry is held: {returned_while_held:?}"
        );
        assert_eq!(
            reported_after_join,
            Some(1),
            "a busy channel registry must retain the eligible admission"
        );
        assert_eq!(
            remaining_after_cleanup, 0,
            "a later uncontended pass must reclaim the eligible admission"
        );
    }

    /// The four transitions of a command with a named network.
    ///
    /// No Session is the dial of the caller. A Session on the named
    /// network is used with and without a stream. A Session elsewhere
    /// is replaced with no stream, and it stops the command with one.
    ///
    /// Falsification: let `decide` ignore the stream count. The
    /// `Refuse` row then reads `Replace`.
    #[test]
    fn live_session_choice_table() {
        let tailnet = PathNetwork::Profile("ts-1".to_string());
        let path = |network: PathNetwork, open_streams| SessionPath {
            network,
            open_streams,
        };
        let rows = [
            (
                path(PathNetwork::Local, 0),
                PathNetwork::Local,
                LiveSessionChoice::Use,
            ),
            (
                path(PathNetwork::Local, 2),
                PathNetwork::Local,
                LiveSessionChoice::Use,
            ),
            (
                path(PathNetwork::Local, 0),
                tailnet.clone(),
                LiveSessionChoice::Replace,
            ),
            (
                path(PathNetwork::Local, 1),
                tailnet.clone(),
                LiveSessionChoice::Refuse,
            ),
            (
                path(tailnet.clone(), 1),
                tailnet.clone(),
                LiveSessionChoice::Use,
            ),
            (
                path(tailnet.clone(), 0),
                PathNetwork::Local,
                LiveSessionChoice::Replace,
            ),
        ];
        for (live, wanted, expected) in rows {
            assert_eq!(
                LiveSessionChoice::decide(&live, &wanted),
                expected,
                "{live:?} with {wanted:?}"
            );
        }
        assert_eq!(PathNetwork::from_profile(None), PathNetwork::Local);
        assert_eq!(PathNetwork::from_profile(Some("ts-1")), tailnet);
    }
}
