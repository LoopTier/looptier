//! Authenticated session admission and local completion before replacement readiness.
//!
//! The per-peer slot retains the task handle after table removal. Terminal request results contain no transport.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use lptr_identity::DeviceId;
use lptr_secure::session::{Session, SessionId, SessionInvalidation};
use lptr_secure::{HandshakeOutcome, SessionMode};
use lptr_trust::store::TrustVersion;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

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
}

/// The per-peer owners. A short map lock only obtains the affected peer's slot.
pub(crate) type AdmissionMap = Mutex<HashMap<DeviceId, Arc<AsyncMutex<PeerSession>>>>;

/// Errors from linked peer removal.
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
}

struct OwnedSession {
    request: SessionRequest,
    task: JoinHandle<()>,
    retired: bool,
}

enum RequestState {
    Active,
    Retiring(Option<ProbeFailure>),
    Closed(Option<ProbeFailure>),
}

/// The terminal result belongs to one session, never to the peer's next session.
pub(crate) struct TerminalResult {
    state: Mutex<RequestState>,
    #[cfg(any(test, feature = "test-util"))]
    hold: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(any(test, feature = "test-util"))]
    at_completion: Arc<tokio::sync::Notify>,
}

impl TerminalResult {
    fn new() -> Self {
        Self {
            state: Mutex::new(RequestState::Active),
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
            terminal: Arc::new(TerminalResult::new()),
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

    /// Return the number of per-peer admission slots. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn admission_slot_count_for_test(&self) -> Result<usize, AdmissionError> {
        Ok(self
            .session_admissions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?
            .len())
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
        if outcome.mode() != SessionMode::Linked || session.mode() != SessionMode::Linked {
            return Err(AdmissionError::WrongMode);
        }
        if outcome.peer_device_id() != session.peer() {
            return Err(AdmissionError::PeerMismatch);
        }
        let trust = self
            .trust_store
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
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

    /// Admit one locally authenticated candidate through the shared per-peer lifecycle.
    ///
    /// The stream and outcome must come from the same completed secure-channel handshake.
    /// Local, overlay, and outbound callers use this path before running linked application work.
    /// Readiness waits for actual old-task completion, but not for remote certificate acceptance.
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
        let version = self.candidate_version(&outcome, &session)?;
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
        let mut owner = slot.lock().await;
        // A queued candidate does not inherit authority from a later link of the same key.
        if self.candidate_version(&outcome, &session)? != version {
            return Err(AdmissionError::TrustChanged);
        }
        {
            let table = self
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
                if !current.retired
                    && !current.request.is_closed()
                    && !current.task.is_finished()
                    && !table.permits_replacement(&session)
                {
                    // The authenticated loser owns only its candidate stream.
                    return Ok(current.request.clone());
                }
            }
        }
        let retired = owner.current.as_ref().map(|old| old.request.id);
        if let Some(current) = owner.current.as_mut() {
            current.retired = true;
            self.invalidate_request(&current.request, SessionInvalidation::Replaced)?;
            // Borrow the stored handle. Cancellation of this admission must not detach the old task.
            let ended = (&mut current.task).await;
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
        let terminal = Arc::new(TerminalResult::new());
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
        };
        let (activate, ready) = tokio::sync::oneshot::channel();
        let task_peer = peer.clone();
        let task_sessions = Arc::clone(&self.sessions);
        let task_channels = Arc::clone(&self.session_channels);
        #[cfg(any(test, feature = "test-util"))]
        let task_terminal = Arc::clone(&terminal);
        let task = tokio::spawn(async move {
            if ready.await.is_ok() {
                crate::run_session_with_policy_inner(
                    stream,
                    task_peer,
                    context,
                    task_sessions,
                    task_channels,
                    receiver,
                    lptr_secure::KeyUpdatePolicy::new(),
                )
                .await;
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
        owner.current = Some(OwnedSession {
            request: request.clone(),
            task,
            retired: false,
        });
        table.insert(session);
        channels.insert(peer.clone(), sender);
        tracing::debug!(peer = %peer.short(), session_id = id.as_u64(),
            retired_session_id = retired.map(SessionId::as_u64), "linked session ready");
        // The start gate prevents another worker from processing a frame before the ready record.
        let _ = activate.send(());
        Ok(request)
    }

    /// Remove one linked peer and retire its captured managed Session.
    ///
    /// Trust removal finishes before this method waits for per-peer admission state.
    /// A later Session with another identifier remains active.
    pub(crate) async fn remove_peer_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<bool, PeerRemovalError> {
        let (peer, session_id, channel, slot) = {
            let mut trust = self
                .trust_store
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?;
            let known: Vec<DeviceId> = trust.peers().map(|peer| peer.device_id.clone()).collect();
            let Ok(index) = DeviceId::resolve_prefix(prefix, &known) else {
                return Ok(false);
            };
            let peer = known[index].clone();
            let (session_id, channel) = {
                let sessions = self
                    .sessions
                    .lock()
                    .map_err(|_| PeerRemovalError::LockPoisoned)?;
                match sessions.get(&peer) {
                    Some(session) => {
                        let channel = self
                            .session_channels
                            .lock()
                            .map_err(|_| PeerRemovalError::LockPoisoned)?
                            .get(&peer)
                            .cloned();
                        (Some(session.id()), channel)
                    }
                    None => (None, None),
                }
            };
            let slot = {
                let mut slots = self
                    .session_admissions
                    .lock()
                    .map_err(|_| PeerRemovalError::LockPoisoned)?;
                self.reclaim_completed_admissions(&mut slots);
                slots.get(&peer).cloned()
            };
            if trust.remove(&peer)?.is_none() {
                return Ok(false);
            }
            (peer, session_id, channel, slot)
        };

        let mut managed = false;
        if let Some(slot) = slot {
            let mut owner = slot.lock().await;
            if let (Some(session_id), Some(current)) = (session_id, owner.current.as_mut())
                && current.request.id == session_id
            {
                current.retired = true;
                self.invalidate_request(&current.request, SessionInvalidation::Removed)
                    .map_err(|_| PeerRemovalError::LockPoisoned)?;
                managed = true;
            }
        }
        if !managed && let Some(session_id) = session_id {
            self.sessions
                .lock()
                .map_err(|_| PeerRemovalError::LockPoisoned)?
                .invalidate_if_id(&peer, session_id, SessionInvalidation::Removed);
            if let Some(channel) = channel {
                let mut channels = self
                    .session_channels
                    .lock()
                    .map_err(|_| PeerRemovalError::LockPoisoned)?;
                if channels
                    .get(&peer)
                    .is_some_and(|current| current.same_channel(&channel))
                {
                    channels.remove(&peer);
                }
            }
        }
        Ok(true)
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
        request.terminal.retire(None);
        let mut table = self
            .sessions
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let mut channels = self
            .session_channels
            .lock()
            .map_err(|_| AdmissionError::LockPoisoned)?;
        let removed = table.invalidate_if_id(&request.peer, request.id, reason);
        if channels
            .get(&request.peer)
            .is_some_and(|sender| sender.same_channel(&request.sender))
        {
            channels.remove(&request.peer);
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const HELD_LOCK_DEADLINE: Duration = Duration::from_secs(2);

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
}
