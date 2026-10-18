//! Link state machine: request lifecycle, pending window, tie-break, and
//! verification coordination.
//!
//! Pending requests live in memory only. A service restart drops them. The
//! manager holds at most one outbound and one inbound request at a time.

use crate::sanitize;
use crate::store::{self, FailureCounter, PeerRecord, TrustStore};
use crate::verify;
use lptr_identity::DeviceId;
use lptr_secure::HandshakeOutcome;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The pending request window in seconds.
pub const PENDING_WINDOW_SECS: u64 = 120;

/// The verification window in seconds.
pub const VERIFICATION_WINDOW_SECS: u64 = 30;

/// The longest wait for the outcome of one responder flow, in seconds.
///
/// The bound covers the pending window, the verification window, and a
/// margin of 30 s. It sits above the longest wait of the responder. A
/// holder of the bound thus never answers from a tie with that wait. The
/// bounds inside the responder are the primary guards.
pub const RESPONDER_FLOW_BOUND_SECS: u64 = PENDING_WINDOW_SECS + VERIFICATION_WINDOW_SECS + 30;

/// Request ID length in bytes (displayed as 8 lowercase hex chars).
const REQUEST_ID_BYTES: usize = 4;

/// The direction of a link request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// This device initiated the request.
    Outbound,
    /// This device received the request.
    Inbound,
}

/// The kind of a link flow.
///
/// The kind says which side gains control. The dialer sends it in the
/// `link_info` message, and both ends hold it on the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// The dialer asks for control of the responder.
    Control,
    /// The dialer offers control of itself to the responder.
    Grant,
}

impl LinkKind {
    /// The name of the kind on the wire.
    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Grant => "grant",
        }
    }

    /// Read a kind from its name on the wire.
    ///
    /// Another name gives `None`. The caller then ends the stream.
    pub fn from_wire(name: &str) -> Option<Self> {
        match name {
            "control" => Some(Self::Control),
            "grant" => Some(Self::Grant),
            _ => None,
        }
    }
}

impl std::fmt::Display for LinkKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_wire())
    }
}

/// The state of a link request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Waiting for the target to allow or deny.
    Pending,
    /// The verification step is running.
    Verifying,
    /// The link completed.
    Linked,
    /// The target denied the request.
    Denied,
    /// The pending window expired.
    Expired,
    /// The requester cancelled.
    Cancelled,
    /// The verification failed (wrong pick or timeout).
    Failed,
}

impl RequestState {
    /// Whether the request waits for an answer or runs the verification.
    ///
    /// An open request holds a window. Every other state is terminal.
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::Verifying)
    }
}

impl std::fmt::Display for RequestState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Pending => "pending",
            Self::Verifying => "verifying",
            Self::Linked => "linked",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        };
        f.write_str(label)
    }
}

/// A link request.
pub struct LinkRequest {
    /// The request ID (4 bytes, displayed as 8 hex characters).
    id: [u8; REQUEST_ID_BYTES],
    /// The peer's Device ID.
    pub peer: DeviceId,
    /// The direction.
    pub direction: Direction,
    /// The kind of the flow.
    pub kind: LinkKind,
    /// The current state.
    pub state: RequestState,
    /// When the request was created.
    pub created_at: Instant,
    /// The deadline for the current window (pending or verification).
    pub deadline: Instant,
    /// The handshake outcome (set after the handshake completes).
    pub handshake: Option<HandshakeOutcome>,
    /// The peer's claimed display name (sanitized).
    pub claimed_name: String,
    /// The derived verification triple (set when verification starts).
    pub triple: Option<[u8; verify::TRIPLE_LEN]>,
    /// The verification cards and true index (set on the target side).
    pub cards: Option<([[u8; verify::TRIPLE_LEN]; verify::CARD_COUNT], usize)>,
}

impl LinkRequest {
    /// The request ID as an 8-character lowercase hex string.
    pub fn id_hex(&self) -> String {
        self.id.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Return the remaining time in the current window.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Return `true` when the current window has expired.
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Clear all verification material when the request reaches a
    /// terminal state. Removes the handshake outcome (the SAS material
    /// and the peer key), the derived triple, and the card set.
    fn clear_secrets(&mut self) {
        self.handshake = None;
        self.triple = None;
        self.cards = None;
    }
}

impl std::fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkRequest")
            .field("id", &self.id_hex())
            .field("peer", &self.peer)
            .field("direction", &self.direction)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The public facts of one link request.
///
/// The facts carry the fields of the row of `grant requests`. Two more
/// fields route the event: the direction and the state. The facts carry
/// no verification material: no triple, no card, and no handshake
/// outcome. They carry the short Device ID of the peer only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFacts {
    /// The request ID as 8 hex characters.
    pub id: String,
    /// The short Device ID of the peer.
    pub peer_short_id: String,
    /// The display name that the peer claims, sanitized.
    pub peer_name: String,
    /// The direction of the request.
    pub direction: Direction,
    /// The kind of the flow.
    pub kind: LinkKind,
    /// The state of the request after the change.
    pub state: RequestState,
    /// The seconds left in the current window at the change.
    pub remaining_secs: u64,
}

impl RequestFacts {
    /// Read the public facts of one request.
    pub fn of(request: &LinkRequest) -> Self {
        Self {
            id: request.id_hex(),
            peer_short_id: request.peer.short(),
            peer_name: request.claimed_name.clone(),
            direction: request.direction,
            kind: request.kind,
            state: request.state,
            remaining_secs: request.remaining().as_secs(),
        }
    }

    /// Whether the request waits for an answer or runs the verification.
    pub fn is_open(&self) -> bool {
        self.state.is_open()
    }
}

/// One change of a request slot of the link manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    /// A new request took a slot.
    Added(RequestFacts),
    /// An open request changed and keeps its slot.
    Updated(RequestFacts),
    /// A request left its slot with a terminal state.
    Removed(RequestFacts),
}

/// The receiver of the changes of the link manager.
///
/// The manager calls it once per change, while the caller holds the lock
/// of the manager. The call must not block and must not take the lock of
/// the manager.
#[derive(Clone)]
pub struct LinkSink(Arc<dyn Fn(LinkEvent) + Send + Sync>);

impl LinkSink {
    /// Wrap one change receiver.
    pub fn new(sink: impl Fn(LinkEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }
}

/// The link manager. Holds in-memory link state and references to
/// the trust store and failure counter.
pub struct LinkManager {
    /// The local device's identity.
    local_id: DeviceId,
    /// The outbound request (at most one).
    outbound: Option<LinkRequest>,
    /// The inbound request (at most one).
    inbound: Option<LinkRequest>,
    /// The most recent terminal request (for status display).
    last_terminal: Option<LinkRequest>,
    /// Shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// Shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
    /// The verification window duration. Tests may override this value
    /// to avoid real-time waits. The default matches
    /// [`VERIFICATION_WINDOW_SECS`].
    verification_window: Duration,
    /// The pause of the next commit. Test use only.
    #[cfg(feature = "test-util")]
    commit_pause: Option<Arc<CommitPause>>,
    /// The receiver of the request changes, when one is set.
    sink: Option<LinkSink>,
}

/// The bound of one commit pause.
///
/// A hold that a test never releases stops its commit for this time
/// only.
#[cfg(feature = "test-util")]
const COMMIT_PAUSE_BOUND: Duration = Duration::from_secs(10);

/// The shared state of one commit pause. Test use only.
#[cfg(feature = "test-util")]
#[derive(Default)]
struct CommitPause {
    /// Whether the commit reached the pause.
    reached: std::sync::atomic::AtomicBool,
    /// Whether the test released the pause.
    released: Mutex<bool>,
    /// The wake of the paused commit.
    released_cv: std::sync::Condvar,
}

#[cfg(feature = "test-util")]
impl CommitPause {
    /// Mark the pause as reached, then wait for the release or the bound.
    fn reach_and_wait(&self) {
        self.reached
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let Ok(released) = self.released.lock() else {
            return;
        };
        let _ = self
            .released_cv
            .wait_timeout_while(released, COMMIT_PAUSE_BOUND, |released| !*released);
    }

    /// Let the paused commit go on.
    fn release(&self) {
        if let Ok(mut released) = self.released.lock() {
            *released = true;
            self.released_cv.notify_all();
        }
    }
}

/// A hold on the next commit of one link manager. Test use only.
///
/// The commit stops before its store write. The caller of the commit
/// holds the link manager for the whole stop. A drop of the hold
/// releases the commit.
#[cfg(feature = "test-util")]
pub struct CommitHold {
    /// The pause that the commit waits at.
    pause: Arc<CommitPause>,
}

#[cfg(feature = "test-util")]
impl CommitHold {
    /// Return true when the commit waits at the hold.
    pub fn is_reached(&self) -> bool {
        self.pause.reached.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Let the commit write the store.
    pub fn release(self) {
        self.pause.release();
    }
}

#[cfg(feature = "test-util")]
impl Drop for CommitHold {
    fn drop(&mut self) {
        self.pause.release();
    }
}

impl LinkManager {
    /// Create a new link manager.
    pub fn new(
        local_id: DeviceId,
        trust_store: Arc<Mutex<TrustStore>>,
        failure_counter: Arc<Mutex<FailureCounter>>,
    ) -> Self {
        Self {
            local_id,
            outbound: None,
            inbound: None,
            last_terminal: None,
            trust_store,
            failure_counter,
            verification_window: Duration::from_secs(VERIFICATION_WINDOW_SECS),
            #[cfg(feature = "test-util")]
            commit_pause: None,
            sink: None,
        }
    }

    /// Send every later change of a request slot to `sink`.
    ///
    /// The manager calls the sink under its own lock, in the order of the
    /// changes. A new request gives `Added`. A new state of an open
    /// request gives `Updated`. The end of a request gives `Removed`.
    pub fn set_sink(&mut self, sink: LinkSink) {
        self.sink = Some(sink);
    }

    /// Override the verification window duration. This method exists
    /// for tests only.
    #[cfg(feature = "test-util")]
    pub fn set_verification_window(&mut self, duration: Duration) {
        self.verification_window = duration;
    }

    /// Stop the next commit of this manager before its store write.
    /// Test use only.
    #[cfg(feature = "test-util")]
    pub fn hold_next_commit(&mut self) -> CommitHold {
        let pause = Arc::new(CommitPause::default());
        self.commit_pause = Some(Arc::clone(&pause));
        CommitHold { pause }
    }

    /// Return `true` when the service may start a link right now.
    ///
    /// This is the answer of the [`TrustLinkGate`](crate::TrustLinkGate).
    /// The gate opens when no cooldown runs and the inbound slot is free (or
    /// the existing inbound request has expired).
    pub fn may_link_now(&self) -> bool {
        // Check cooldown.
        if let Ok(fc) = self.failure_counter.lock()
            && fc.is_in_cooldown()
        {
            return false;
        }
        // Check the inbound slot.
        match &self.inbound {
            None => true,
            Some(req) => req.is_expired() || req.state != RequestState::Pending,
        }
    }

    /// Create an outbound link request.
    ///
    /// Checks: the local record holds no marker of this flow, no outbound
    /// pending, peer binding via the handshake outcome.
    pub fn create_outbound(
        &mut self,
        peer: &DeviceId,
        outcome: HandshakeOutcome,
        kind: LinkKind,
    ) -> Result<String, crate::TrustError> {
        // The stop applies per direction. Only the marker that this
        // flow writes stops the flow. Fail closed on a poisoned lock.
        {
            let ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            if holds_flow_marker(ts.get(peer), Direction::Outbound, kind) {
                return Err(crate::TrustError::LinkExists);
            }
        }

        // Check cooldown. Fail closed on a poisoned lock.
        {
            let fc = self
                .failure_counter
                .lock()
                .map_err(|_| crate::TrustError::Io {
                    context: "lock failure counter".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
            if fc.is_in_cooldown() {
                let remaining = fc.remaining_cooldown().unwrap_or_default();
                return Err(crate::TrustError::CooldownActive {
                    remaining_secs: remaining.as_secs(),
                });
            }
        }

        // Peer binding check.
        if outcome.peer_device_id() != peer {
            return Err(crate::TrustError::PeerBindingMismatch);
        }

        // Expire stale outbound.
        self.expire_stale_outbound();

        // Check the outbound slot.
        if let Some(ref req) = self.outbound
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            return Err(crate::TrustError::AlreadyPending);
        }

        let id = generate_request_id();
        let now = Instant::now();
        let req = LinkRequest {
            id,
            peer: peer.clone(),
            direction: Direction::Outbound,
            kind,
            state: RequestState::Pending,
            created_at: now,
            deadline: now + Duration::from_secs(PENDING_WINDOW_SECS),
            handshake: Some(outcome),
            claimed_name: String::new(),
            triple: None,
            cards: None,
        };
        let id_hex = req.id_hex();
        let facts = RequestFacts::of(&req);
        self.outbound = Some(req);
        self.emit(LinkEvent::Added(facts));
        Ok(id_hex)
    }

    /// Register an inbound link request (after the handshake on the
    /// target side).
    ///
    /// A record that already holds the marker of this flow answers
    /// [`crate::TrustError::LinkExists`]. The caller then denies the
    /// request with that reason and writes nothing.
    pub fn create_inbound(
        &mut self,
        peer: &DeviceId,
        outcome: HandshakeOutcome,
        claimed_name: &str,
        kind: LinkKind,
    ) -> Result<String, crate::TrustError> {
        // The stop applies per direction. Only the marker that this
        // flow writes stops the flow. Fail closed on a poisoned lock.
        {
            let ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            if holds_flow_marker(ts.get(peer), Direction::Inbound, kind) {
                return Err(crate::TrustError::LinkExists);
            }
        }

        // Check cooldown. Fail closed on a poisoned lock.
        {
            let fc = self
                .failure_counter
                .lock()
                .map_err(|_| crate::TrustError::Io {
                    context: "lock failure counter".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
            if fc.is_in_cooldown() {
                let remaining = fc.remaining_cooldown().unwrap_or_default();
                return Err(crate::TrustError::CooldownActive {
                    remaining_secs: remaining.as_secs(),
                });
            }
        }

        // Expire stale inbound.
        self.expire_stale_inbound();

        // Check the inbound slot.
        if let Some(ref req) = self.inbound
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            // Tie-break: when both devices request each other at the same
            // time, keep the request whose requester has the smaller Device
            // ID (byte order).
            if req.direction == Direction::Inbound {
                return Err(crate::TrustError::AlreadyPending);
            }
        }

        // Handle simultaneous requests: if we have an outbound to this same
        // peer, apply the tie-break.
        if let Some(ref out_req) = self.outbound
            && out_req.peer == *peer
            && (out_req.state == RequestState::Pending || out_req.state == RequestState::Verifying)
        {
            // Tie-break: keep the request from the smaller Device ID.
            if self.local_id.as_bytes() < peer.as_bytes() {
                // We are smaller: keep outbound, reject inbound.
                return Err(crate::TrustError::AlreadyPending);
            }
            // Peer is smaller: cancel outbound, accept inbound.
            if let Some(mut out) = self.outbound.take() {
                out.state = RequestState::Cancelled;
                self.archive(Some(out));
            }
        }

        let sanitized =
            sanitize::sanitize_display_name(claimed_name).unwrap_or_else(|| peer.short());

        let id = generate_request_id();
        let now = Instant::now();
        let req = LinkRequest {
            id,
            peer: peer.clone(),
            direction: Direction::Inbound,
            kind,
            state: RequestState::Pending,
            created_at: now,
            deadline: now + Duration::from_secs(PENDING_WINDOW_SECS),
            handshake: Some(outcome),
            claimed_name: sanitized,
            triple: None,
            cards: None,
        };
        let id_hex = req.id_hex();
        let facts = RequestFacts::of(&req);
        self.inbound = Some(req);
        self.emit(LinkEvent::Added(facts));
        Ok(id_hex)
    }

    /// Set the claimed display name on the outbound request (received from
    /// the peer's link_info message).
    pub fn set_outbound_name(&mut self, name: &str) {
        if let Some(ref mut req) = self.outbound {
            let peer_id = req.peer.clone();
            req.claimed_name =
                sanitize::sanitize_display_name(name).unwrap_or_else(|| peer_id.short());
            let facts = RequestFacts::of(req);
            self.emit(LinkEvent::Updated(facts));
        }
    }

    /// Allow an inbound request of the control kind: start the
    /// verification step.
    ///
    /// Returns the verification cards (3 triples) and the true index. The
    /// IPC reply carries the cards with NO true-card marker.
    ///
    /// The dialer of a control flow asks for control, so this end
    /// writes the grant. The end that writes the grant validates the
    /// pick. The person at this end therefore picks the card.
    ///
    /// A request of the grant kind takes
    /// [`LinkManager::allow_grant_offer`] instead. This call refuses
    /// it, because the person at this end takes no pick in that flow.
    #[allow(clippy::type_complexity)]
    pub fn allow(
        &mut self,
        request_id: &str,
    ) -> Result<
        (
            [u8; verify::TRIPLE_LEN],
            [[u8; verify::TRIPLE_LEN]; verify::CARD_COUNT],
            usize,
        ),
        crate::TrustError,
    > {
        let window = self.verification_window;
        let req = self.find_inbound_mut(request_id)?;
        if req.kind != LinkKind::Control {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.kind.to_string(),
                expected: LinkKind::Control.to_string(),
            });
        }
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }
        let material = req
            .handshake
            .as_ref()
            .and_then(|outcome| outcome.sas_material())
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::triple_from_material(material);
        let (cards, true_index) = verify::build_cards(triple);

        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);
        req.cards = Some((cards, true_index));
        let facts = RequestFacts::of(req);
        self.emit(LinkEvent::Updated(facts));

        Ok((triple, cards, true_index))
    }

    /// Allow an inbound offer of the grant kind: show the symbols.
    ///
    /// The dialer of a grant flow offers control of itself, so the
    /// dialer writes the grant. The end that writes the grant validates
    /// the pick. This end therefore shows the three symbols and takes
    /// no pick. The person at the dialer reads them from the screen of
    /// this Point.
    ///
    /// The call starts the verification window of this end. It builds
    /// no cards, so the true card never exists here.
    pub fn allow_grant_offer(
        &mut self,
        request_id: &str,
    ) -> Result<[u8; verify::TRIPLE_LEN], crate::TrustError> {
        let window = self.verification_window;
        let req = self.find_inbound_mut(request_id)?;
        if req.kind != LinkKind::Grant {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.kind.to_string(),
                expected: LinkKind::Grant.to_string(),
            });
        }
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }

        let material = req
            .handshake
            .as_ref()
            .and_then(|outcome| outcome.sas_material())
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::triple_from_material(material);
        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);
        let facts = RequestFacts::of(req);
        self.emit(LinkEvent::Updated(facts));

        Ok(triple)
    }

    /// Start the verification on the requester side (after receiving
    /// verify_start from the target).
    ///
    /// The person at this end reads the three symbols, and the person
    /// at the target picks the card. A dialer of the grant kind takes
    /// [`LinkManager::start_grant_verification`] instead, because the
    /// pick runs at this end there.
    pub fn start_verification(
        &mut self,
        request_id: &str,
    ) -> Result<[u8; verify::TRIPLE_LEN], crate::TrustError> {
        let window = self.verification_window;
        let req = self.find_outbound_mut(request_id)?;
        if req.kind != LinkKind::Control {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.kind.to_string(),
                expected: LinkKind::Control.to_string(),
            });
        }
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }

        let material = req
            .handshake
            .as_ref()
            .and_then(|outcome| outcome.sas_material())
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::triple_from_material(material);
        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);
        let facts = RequestFacts::of(req);
        self.emit(LinkEvent::Updated(facts));

        Ok(triple)
    }

    /// Start the verification of an outbound grant offer.
    ///
    /// The dialer of a grant flow writes the grant, so it validates the
    /// pick. The call builds the cards of this end and keeps the true
    /// index on the request. The reply to the client carries the cards
    /// with NO true-card marker.
    ///
    /// A dialer of the control kind takes
    /// [`LinkManager::start_verification`] instead.
    #[allow(clippy::type_complexity)]
    pub fn start_grant_verification(
        &mut self,
        request_id: &str,
    ) -> Result<
        (
            [u8; verify::TRIPLE_LEN],
            [[u8; verify::TRIPLE_LEN]; verify::CARD_COUNT],
            usize,
        ),
        crate::TrustError,
    > {
        let window = self.verification_window;
        let req = self.find_outbound_mut(request_id)?;
        if req.kind != LinkKind::Grant {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.kind.to_string(),
                expected: LinkKind::Grant.to_string(),
            });
        }
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }

        let material = req
            .handshake
            .as_ref()
            .and_then(|outcome| outcome.sas_material())
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::triple_from_material(material);
        let (cards, true_index) = verify::build_cards(triple);

        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);
        req.cards = Some((cards, true_index));
        let facts = RequestFacts::of(req);
        self.emit(LinkEvent::Updated(facts));

        Ok((triple, cards, true_index))
    }

    /// Validate the pick of the person at this end.
    ///
    /// `direction` names the request of this end. Only the end that
    /// writes the grant validates a pick. That end is the responder of
    /// a control flow, or the dialer of a grant flow. The call refuses
    /// the other end, so a peer can never move the check away.
    ///
    /// Returns `Ok(true)` on a correct pick. A wrong pick records the
    /// failure, transitions the request to [`RequestState::Failed`], and
    /// clears the slot so the true card is not findable in subsequent
    /// calls. `Ok(false)` therefore always follows the end of the
    /// request.
    pub fn validate_pick(
        &mut self,
        request_id: &str,
        pick: usize,
        direction: Direction,
    ) -> Result<bool, crate::TrustError> {
        let req = match direction {
            Direction::Inbound => self.find_inbound_mut(request_id)?,
            Direction::Outbound => self.find_outbound_mut(request_id)?,
        };
        if !grants_control(direction, req.kind) {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.kind.to_string(),
                expected: "the end that writes the grant".to_string(),
            });
        }
        if req.state != RequestState::Verifying {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "verifying".to_string(),
            });
        }

        let (_, true_index) = req
            .cards
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        if pick == true_index {
            Ok(true)
        } else {
            // Wrong pick: record failure, transition to Failed, clear slot.
            req.state = RequestState::Failed;
            count_failure(&self.failure_counter);
            let finished = match direction {
                Direction::Inbound => self.inbound.take(),
                Direction::Outbound => self.outbound.take(),
            };
            self.archive(finished);
            Ok(false)
        }
    }

    /// Complete the link: write the marker of this side.
    ///
    /// Called after a successful pick. A new record pins the public key
    /// of the peer and the Device ID that the key derives. A record of
    /// the other direction gains the marker and keeps its Device ID,
    /// key, name, and link time. The controlled side writes the grant of
    /// the peer, and the controlling side writes the control-link
    /// marker. The direction and the kind of the flow select the side.
    /// The dialer of a control flow controls the peer. The dialer of a
    /// grant flow offers control of itself.
    pub fn complete_link(
        &mut self,
        request_id: &str,
        direction: Direction,
    ) -> Result<(), crate::TrustError> {
        let req = match direction {
            Direction::Inbound => self.find_inbound_mut(request_id)?,
            Direction::Outbound => self.find_outbound_mut(request_id)?,
        };

        let peer_id = req.peer.clone();
        let peer_key = req
            .handshake
            .as_ref()
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?
            .peer_spki()
            .clone();
        let peer_name = req.claimed_name.clone();
        let now = store::now_unix();
        let grants_control = grants_control(direction, req.kind);

        // A test can stop the commit here. The caller holds the link
        // manager, and the store write has not started.
        #[cfg(feature = "test-util")]
        if let Some(pause) = self.commit_pause.take() {
            pause.reach_and_wait();
        }

        // Write the trust record to disk first. Set state to Linked only
        // on success so the in-memory state does not advance past the disk.
        //
        // The write adds the marker of this side. A record of the other
        // direction keeps its Device ID, key, name, and link time.
        {
            let mut ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            if grants_control {
                ts.add_grant(&peer_id, &peer_key, &peer_name, now)?;
            } else {
                ts.add_link(&peer_id, &peer_key, &peer_name, now)?;
            }
        }

        // The store write succeeded. Set the state.
        let req = match direction {
            Direction::Inbound => {
                self.inbound
                    .as_mut()
                    .ok_or_else(|| crate::TrustError::RequestNotFound {
                        id: request_id.to_string(),
                    })?
            }
            Direction::Outbound => {
                self.outbound
                    .as_mut()
                    .ok_or_else(|| crate::TrustError::RequestNotFound {
                        id: request_id.to_string(),
                    })?
            }
        };
        req.state = RequestState::Linked;

        // The link is committed. Reset the failure counter as a
        // courtesy. A reset error must not fail the committed link
        // or block the reply to the peer.
        if let Ok(mut fc) = self.failure_counter.lock()
            && let Err(e) = fc.reset()
        {
            lptr_log::emit!(
                lptr_log::catalog::FAILURE_COUNTER_RESET_FAILED,
                error = lptr_log::RelText::new(fc.data_dir(), &e)
            );
        }

        // Move the request to the terminal archive.
        let finished = match direction {
            Direction::Inbound => self.inbound.take(),
            Direction::Outbound => self.outbound.take(),
        };
        self.archive(finished);

        Ok(())
    }

    /// Record a verification failure (wrong pick or timeout).
    ///
    /// The counter rises at the end that validates the pick. That end
    /// is the responder of a control flow, or the dialer of a grant
    /// flow. The cooldown then protects the end that a wrong pick
    /// attacks.
    ///
    /// The window of the request can run out at the same moment. The
    /// lookup of the kind therefore reads the archive too. A failure at
    /// the end of the window still counts.
    ///
    /// `Ok` means that the request left its slot. Only a request that the
    /// manager does not know gives an error.
    pub fn record_failure(
        &mut self,
        request_id: &str,
        direction: Direction,
    ) -> Result<(), crate::TrustError> {
        let kind = self.kind_of(request_id, direction)?;

        if grants_control(direction, kind) {
            count_failure(&self.failure_counter);
        }

        // The slot of the direction still holds the request. A window
        // that ran out moved it to the archive already.
        let held = match direction {
            Direction::Inbound => self.inbound.as_mut(),
            Direction::Outbound => self.outbound.as_mut(),
        };
        let Some(req) = held.filter(|req| req.id_hex() == request_id) else {
            return Ok(());
        };
        req.state = RequestState::Failed;
        let finished = match direction {
            Direction::Inbound => self.inbound.take(),
            Direction::Outbound => self.outbound.take(),
        };
        self.archive(finished);
        Ok(())
    }

    /// Return the kind of one request of this end.
    ///
    /// The lookup reads the slot of the direction and the archive of
    /// the last terminal request. It expires nothing.
    fn kind_of(
        &self,
        request_id: &str,
        direction: Direction,
    ) -> Result<LinkKind, crate::TrustError> {
        let held = match direction {
            Direction::Inbound => self.inbound.as_ref(),
            Direction::Outbound => self.outbound.as_ref(),
        };
        held.into_iter()
            .chain(self.last_terminal.as_ref())
            .find(|req| req.id_hex() == request_id && req.direction == direction)
            .map(|req| req.kind)
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })
    }

    /// Deny an inbound request.
    pub fn deny(&mut self, request_id: &str) -> Result<(), crate::TrustError> {
        let req = self.find_inbound_mut(request_id)?;
        // Only a Pending request can be denied. A request that already
        // moved to Verifying is mid-pick; denying it would archive the
        // slot and cause the in-flight validate_pick to fail with a
        // confusing RequestNotFound.
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }
        req.state = RequestState::Denied;
        let finished = self.inbound.take();
        self.archive(finished);
        Ok(())
    }

    /// Mark an outbound request as denied by the peer.
    ///
    /// A deny is not a verification failure and does not bump the cooldown
    /// counter.
    pub fn deny_outbound(&mut self, request_id: &str) -> Result<(), crate::TrustError> {
        let req = self.find_outbound_mut(request_id)?;
        req.state = RequestState::Denied;
        let finished = self.outbound.take();
        self.archive(finished);
        Ok(())
    }

    /// Cancel a request (works for both directions).
    pub fn cancel(&mut self, request_id: &str) -> Result<Direction, crate::TrustError> {
        // Try outbound first.
        if let Some(ref mut req) = self.outbound
            && req.id_hex() == request_id
        {
            req.state = RequestState::Cancelled;
            let finished = self.outbound.take();
            self.archive(finished);
            return Ok(Direction::Outbound);
        }
        // Try inbound.
        if let Some(ref mut req) = self.inbound
            && req.id_hex() == request_id
        {
            req.state = RequestState::Cancelled;
            let finished = self.inbound.take();
            self.archive(finished);
            return Ok(Direction::Inbound);
        }
        Err(crate::TrustError::RequestNotFound {
            id: request_id.to_string(),
        })
    }

    /// Cancel the active inbound request of one peer.
    ///
    /// A pending request and a verifying request are active. A request
    /// of another peer stays. The call returns the ID of the cancelled
    /// request, or `None` when the peer holds no active inbound request.
    ///
    /// Each later step of the cancelled request fails with
    /// [`crate::TrustError::RequestNotFound`]. Its commit therefore
    /// writes no marker.
    pub fn cancel_inbound_from(&mut self, peer: &DeviceId) -> Option<String> {
        self.expire_stale_inbound();
        let active = self.inbound.as_ref().is_some_and(|request| {
            request.peer == *peer
                && matches!(
                    request.state,
                    RequestState::Pending | RequestState::Verifying
                )
        });
        if !active {
            return None;
        }
        let mut request = self.inbound.take()?;
        request.state = RequestState::Cancelled;
        let id = request.id_hex();
        self.archive(Some(request));
        Some(id)
    }

    /// Mark a request as expired.
    pub fn expire(&mut self, request_id: &str) -> Result<Direction, crate::TrustError> {
        // Try outbound.
        if let Some(ref mut req) = self.outbound
            && req.id_hex() == request_id
        {
            req.state = RequestState::Expired;
            let finished = self.outbound.take();
            self.archive(finished);
            return Ok(Direction::Outbound);
        }
        // Try inbound.
        if let Some(ref mut req) = self.inbound
            && req.id_hex() == request_id
        {
            req.state = RequestState::Expired;
            let finished = self.inbound.take();
            self.archive(finished);
            return Ok(Direction::Inbound);
        }
        Err(crate::TrustError::RequestNotFound {
            id: request_id.to_string(),
        })
    }

    /// Look up a request by ID (either direction).
    pub fn find(&self, request_id: &str) -> Option<&LinkRequest> {
        if let Some(ref req) = self.outbound
            && req.id_hex() == request_id
        {
            return Some(req);
        }
        if let Some(ref req) = self.inbound
            && req.id_hex() == request_id
        {
            return Some(req);
        }
        if let Some(ref req) = self.last_terminal
            && req.id_hex() == request_id
        {
            return Some(req);
        }
        None
    }

    /// Return the current or most recent request (for `control status` with
    /// no ID).
    pub fn current_or_recent(&self) -> Option<&LinkRequest> {
        // Prefer an active request.
        if let Some(ref req) = self.outbound
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            return Some(req);
        }
        if let Some(ref req) = self.inbound
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            return Some(req);
        }
        // Fall back to the most recent terminal request.
        self.last_terminal.as_ref()
    }

    /// Count the open link requests of both directions.
    ///
    /// A request is open while it waits for the answer of the person or
    /// runs the verification. The status overview reads this count.
    pub fn open_requests(&self) -> usize {
        [self.outbound.as_ref(), self.inbound.as_ref()]
            .into_iter()
            .flatten()
            .filter(|request| request.state.is_open())
            .count()
    }

    /// Read the facts of every open request of both directions.
    ///
    /// The list holds the requests that [`LinkManager::open_requests`]
    /// counts. A watch reads it for its snapshot.
    pub fn open_request_facts(&self) -> Vec<RequestFacts> {
        [self.outbound.as_ref(), self.inbound.as_ref()]
            .into_iter()
            .flatten()
            .filter(|request| request.state.is_open())
            .map(RequestFacts::of)
            .collect()
    }

    /// List all inbound pending requests (for `grant requests`).
    pub fn inbound_requests(&self) -> Vec<&LinkRequest> {
        let mut result = Vec::new();
        if let Some(ref req) = self.inbound
            && req.state == RequestState::Pending
        {
            result.push(req);
        }
        result
    }

    /// Return a reference to the trust store.
    pub fn trust_store(&self) -> &Arc<Mutex<TrustStore>> {
        &self.trust_store
    }

    /// Return a reference to the failure counter.
    pub fn failure_counter(&self) -> &Arc<Mutex<FailureCounter>> {
        &self.failure_counter
    }

    /// The local Device ID.
    pub fn local_id(&self) -> &DeviceId {
        &self.local_id
    }

    // -- Internal helpers --

    /// Store a finished request in the terminal archive. Clear all
    /// verification material first so the archive never holds
    /// transport secrets, remote static keys, triples, or cards.
    fn archive(&mut self, finished: Option<LinkRequest>) {
        if let Some(mut req) = finished {
            req.clear_secrets();
            let facts = RequestFacts::of(&req);
            self.last_terminal = Some(req);
            self.emit(LinkEvent::Removed(facts));
        }
    }

    /// Send one change to the sink, when one is set.
    fn emit(&self, event: LinkEvent) {
        if let Some(sink) = &self.sink {
            (sink.0)(event);
        }
    }

    fn expire_stale_outbound(&mut self) {
        if let Some(ref req) = self.outbound
            && req.is_expired()
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            let mut expired = self.outbound.take().unwrap();
            expired.state = RequestState::Expired;
            self.archive(Some(expired));
        }
    }

    fn expire_stale_inbound(&mut self) {
        if let Some(ref req) = self.inbound
            && req.is_expired()
            && (req.state == RequestState::Pending || req.state == RequestState::Verifying)
        {
            let mut expired = self.inbound.take().unwrap();
            expired.state = RequestState::Expired;
            self.archive(Some(expired));
        }
    }

    fn find_inbound_mut(
        &mut self,
        request_id: &str,
    ) -> Result<&mut LinkRequest, crate::TrustError> {
        // Expire stale first.
        self.expire_stale_inbound();
        match self.inbound {
            Some(ref mut req) if req.id_hex() == request_id => Ok(req),
            _ => Err(crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            }),
        }
    }

    fn find_outbound_mut(
        &mut self,
        request_id: &str,
    ) -> Result<&mut LinkRequest, crate::TrustError> {
        // Expire stale first.
        self.expire_stale_outbound();
        match self.outbound {
            Some(ref mut req) if req.id_hex() == request_id => Ok(req),
            _ => Err(crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            }),
        }
    }
}

impl std::fmt::Debug for LinkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkManager")
            .field("local_id", &self.local_id)
            .field("outbound", &self.outbound)
            .field("inbound", &self.inbound)
            .finish_non_exhaustive()
    }
}

/// Count one verification failure and save the counter.
///
/// The count in memory rises even when the save fails, so the cooldown
/// of this run holds. A failed save reaches the log at warn level with
/// the path of the state file. The next save writes the whole counter
/// again.
///
/// A panic under the lock of the counter leaves its state readable. A
/// skipped count would open the cooldown, so the call takes that state
/// and counts. The caller then always ends the request.
fn count_failure(counter: &Mutex<FailureCounter>) {
    let mut counter = counter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(error) = counter.record_failure() {
        lptr_log::emit!(
            lptr_log::catalog::FAILURE_COUNTER_SAVE_FAILED,
            error = lptr_log::RelText::new(counter.data_dir(), &error),
            rel_path = lptr_log::RelPath::file_name(&counter.state_file())
        );
    }
}

/// Return true when this side of the flow writes the grant of the peer.
///
/// The controlled side writes the grant. The dialer of a control flow
/// asks for control, so the responder is the controlled side. The dialer
/// of a grant flow offers control of itself, so the dialer is the
/// controlled side.
fn grants_control(direction: Direction, kind: LinkKind) -> bool {
    match kind {
        LinkKind::Control => direction == Direction::Inbound,
        LinkKind::Grant => direction == Direction::Outbound,
    }
}

/// Return true when the record holds the marker that this side writes.
///
/// The stop of a flow applies per direction. A record with the marker of
/// the other direction only runs the full flow.
///
/// The responder of a grant flow never stops. Its marker alone does not
/// say that the dialer holds the grant, because a lost message leaves
/// exactly that state. The ceremony therefore runs again, and the person
/// at this end confirms the offer again. The dialer stops that flow on
/// its own record when both ends agree.
fn holds_flow_marker(record: Option<&PeerRecord>, direction: Direction, kind: LinkKind) -> bool {
    if direction == Direction::Inbound && kind == LinkKind::Grant {
        return false;
    }
    let Some(record) = record else {
        return false;
    };
    if grants_control(direction, kind) {
        record.control_grant.is_some()
    } else {
        record.control_link.is_some()
    }
}

/// Generate a random request ID (4 bytes).
fn generate_request_id() -> [u8; REQUEST_ID_BYTES] {
    let mut id = [0u8; REQUEST_ID_BYTES];
    getrandom::fill(&mut id).expect("CSPRNG must be available");
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_test_env() -> (
        DeviceId,
        Arc<Mutex<TrustStore>>,
        Arc<Mutex<FailureCounter>>,
        TempDir,
    ) {
        let tmp = TempDir::new().unwrap();
        let local_id = DeviceId::from_spki(make_spki(1).as_bytes());
        let ts = Arc::new(Mutex::new(
            TrustStore::load(tmp.path().to_path_buf()).unwrap(),
        ));
        let fc = Arc::new(Mutex::new(FailureCounter::load(tmp.path().to_path_buf())));
        (local_id, ts, fc, tmp)
    }

    /// Build a peer key in the P-256 form from a seed.
    fn make_spki(seed: u8) -> lptr_identity::SpkiDer {
        let mut der = vec![0u8; 91];
        der[..27].copy_from_slice(&lptr_secure::verifier::P256_SPKI_PREFIX);
        for (index, byte) in der[27..].iter_mut().enumerate() {
            *byte = seed.wrapping_mul(31).wrapping_add(index as u8) | 1;
        }
        lptr_identity::SpkiDer::from(der)
    }

    /// Build a link-only outcome for a peer key.
    ///
    /// The material stands for the 32 exporter bytes of a real handshake.
    fn make_outcome(seed: u8) -> (DeviceId, HandshakeOutcome) {
        let spki = make_spki(seed);
        let peer_id = DeviceId::from_spki(spki.as_bytes());
        let outcome = HandshakeOutcome::from_parts(
            spki,
            lptr_secure::SessionMode::LinkOnly,
            Some([seed; 32]),
        );
        (peer_id, outcome)
    }

    /// The sink of the manager gets one event per slot change. The new
    /// request, its move to the verification, and its end each send one. The events
    /// carry the public facts only, and the open list follows them.
    ///
    /// The facts hold the fields of the request row and the two routing
    /// fields. The debug form names every field, so a field put back
    /// shows there. The full Device ID of the peer never leaves.
    ///
    /// Falsification: drop the `emit` call of `archive`. The event list
    /// assertion goes RED. Put the full `peer` back into `RequestFacts`.
    /// The field set assertion goes RED.
    #[test]
    fn sink_reports_every_slot_change() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&events);
        mgr.set_sink(LinkSink::new(move |event| {
            seen.lock().expect("the event list").push(event);
        }));
        let (peer_id, outcome) = make_outcome(20);
        let id = mgr
            .create_inbound(&peer_id, outcome, "peer", LinkKind::Control)
            .expect("the request");
        assert_eq!(mgr.open_request_facts().len(), 1, "one open request");
        mgr.allow(&id).expect("the allow");
        mgr.expire(&id).expect("the expiry");
        assert!(mgr.open_request_facts().is_empty(), "no open request");
        let taken = events.lock().expect("the event list").clone();
        let words: Vec<(&str, RequestState)> = taken
            .iter()
            .map(|event| match event {
                LinkEvent::Added(facts) => ("added", facts.state),
                LinkEvent::Updated(facts) => ("updated", facts.state),
                LinkEvent::Removed(facts) => ("removed", facts.state),
            })
            .collect();
        assert_eq!(
            words,
            [
                ("added", RequestState::Pending),
                ("updated", RequestState::Verifying),
                ("removed", RequestState::Expired),
            ]
        );
        let LinkEvent::Added(facts) = &taken[0] else {
            panic!("the first event adds the request");
        };
        assert_eq!(facts.id, id);
        assert_eq!(facts.peer_short_id, peer_id.short());
        assert_eq!(facts.peer_name, "peer");
        assert_eq!(facts.direction, Direction::Inbound);
        assert!(facts.is_open());
        assert_eq!(
            format!("{facts:?}"),
            format!(
                "RequestFacts {{ id: {id:?}, peer_short_id: {:?}, peer_name: \"peer\", \
                 direction: Inbound, kind: Control, state: Pending, remaining_secs: {} }}",
                peer_id.short(),
                facts.remaining_secs
            ),
            "the facts hold the row fields and the routing fields alone"
        );
    }

    #[test]
    fn outbound_request_lifecycle() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(2);

        let id = mgr
            .create_outbound(&peer_id, outcome, LinkKind::Control)
            .unwrap();
        assert_eq!(id.len(), 8);

        let req = mgr.find(&id).unwrap();
        assert_eq!(req.state, RequestState::Pending);
        assert_eq!(req.direction, Direction::Outbound);
    }

    #[test]
    fn duplicate_outbound_rejected() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(3);

        mgr.create_outbound(&peer_id, outcome, LinkKind::Control)
            .unwrap();

        let (_, outcome2) = make_outcome(3);
        let err = mgr
            .create_outbound(&peer_id, outcome2, LinkKind::Control)
            .unwrap_err();
        assert!(matches!(err, crate::TrustError::AlreadyPending));
    }

    #[test]
    fn cancel_clears_slot() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(4);

        let id = mgr
            .create_outbound(&peer_id, outcome, LinkKind::Control)
            .unwrap();
        mgr.cancel(&id).unwrap();

        // The slot is now free for a new request.
        let (_, outcome2) = make_outcome(4);
        mgr.create_outbound(&peer_id, outcome2, LinkKind::Control)
            .unwrap();
    }

    /// A wrong pick must clear all verification material from the
    /// archived terminal request. Without the clear, the transport
    /// secret, triple, and cards stay in memory until the next
    /// terminal request overwrites the slot.
    #[test]
    fn wrong_pick_clears_secrets_in_terminal() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(10);

        let id = mgr
            .create_inbound(&peer_id, outcome, "test", LinkKind::Control)
            .unwrap();

        // Allow moves the request to Verifying and sets the cards.
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();

        // Pick the wrong card.
        let wrong_pick = (true_index + 1) % verify::CARD_COUNT;
        let result = mgr
            .validate_pick(&id, wrong_pick, Direction::Inbound)
            .unwrap();
        assert!(!result, "a wrong pick must return false");

        // The archived terminal request must have no verification material.
        let terminal = mgr
            .last_terminal
            .as_ref()
            .expect("last_terminal must hold the finished request");
        assert_eq!(terminal.state, RequestState::Failed);
        assert!(
            terminal.handshake.is_none(),
            "handshake must be cleared on a wrong pick"
        );
        assert!(
            terminal.triple.is_none(),
            "triple must be cleared on a wrong pick"
        );
        assert!(
            terminal.cards.is_none(),
            "cards must be cleared on a wrong pick"
        );
    }

    /// A successful link must clear all verification material from
    /// the archived terminal request. The trust record must exist on
    /// disk.
    #[test]
    fn complete_link_clears_secrets_in_terminal() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(12);

        let id = mgr
            .create_inbound(&peer_id, outcome, "linked-peer", LinkKind::Control)
            .unwrap();

        // Allow moves the request to Verifying and sets the cards.
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();

        // Pick the correct card.
        let result = mgr
            .validate_pick(&id, true_index, Direction::Inbound)
            .unwrap();
        assert!(result, "a correct pick must return true");

        // Complete the link on the inbound (target) side.
        mgr.complete_link(&id, Direction::Inbound).unwrap();

        // The trust record must exist.
        let store = mgr.trust_store().lock().unwrap();
        assert!(
            store.get(&peer_id).is_some(),
            "trust record must exist after the link"
        );
        drop(store);

        // The archived terminal request must have no verification material.
        let terminal = mgr
            .last_terminal
            .as_ref()
            .expect("last_terminal must hold the finished request");
        assert_eq!(terminal.state, RequestState::Linked);
        assert!(
            terminal.handshake.is_none(),
            "handshake must be cleared after the link"
        );
        assert!(
            terminal.triple.is_none(),
            "triple must be cleared after the link"
        );
        assert!(
            terminal.cards.is_none(),
            "cards must be cleared after the link"
        );
    }

    /// The inbound side of a grant flow writes the control-link marker.
    ///
    /// The dialer offers control of itself, so this end gains control.
    /// The record of the peer therefore carries the control-link marker
    /// and no grant.
    ///
    /// Falsification: give `grants_control` the same answer for both
    /// kinds. The completion then writes a grant, and the case goes RED.
    #[test]
    fn grant_kind_writes_the_control_link_marker() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(14);
        let id = mgr
            .create_inbound(&peer_id, outcome, "peer", LinkKind::Grant)
            .unwrap();

        // The inbound side of a grant flow shows the symbols alone.
        // The dialer validates the pick, so this end builds no cards.
        mgr.allow_grant_offer(&id).unwrap();
        assert!(
            mgr.allow(&id).is_err(),
            "the inbound side of a grant flow must build no cards"
        );
        mgr.complete_link(&id, Direction::Inbound).unwrap();

        let store = mgr.trust_store().lock().unwrap();
        let record = store
            .get(&peer_id)
            .expect("the inbound side must write its record");
        assert!(
            record.control_link.is_some(),
            "the inbound side of a grant flow must hold the control-link marker"
        );
        assert!(
            record.control_grant.is_none(),
            "the inbound side of a grant flow must write no grant"
        );
    }

    /// A failure at the end of the window still counts.
    ///
    /// The window of the request and the wait of the flow run out at
    /// the same second. The request then leaves its slot, and the
    /// failure must still reach the counter of this end.
    ///
    /// Falsification: read the kind of the request through
    /// `find_outbound_mut` again in `record_failure`. The lookup then
    /// expires the request first, the counter stays at zero, and the
    /// case goes RED.
    #[test]
    fn a_failure_at_the_end_of_the_window_still_counts() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);
        // The window of the request ends at once.
        mgr.set_verification_window(Duration::from_secs(0));

        let (peer_id, outcome) = make_outcome(18);
        let id = mgr
            .create_outbound(&peer_id, outcome, LinkKind::Grant)
            .unwrap();
        mgr.start_grant_verification(&id).unwrap();

        mgr.record_failure(&id, Direction::Outbound).unwrap();

        let fc = mgr.failure_counter().lock().unwrap();
        assert_eq!(
            fc.consecutive, 1,
            "the end that validates the pick must count the failure"
        );
    }

    /// The outbound side of a grant flow writes the grant of the peer.
    ///
    /// The dialer offers control of itself, so the peer gains control.
    /// The record of the peer carries the grant with an empty capability
    /// list.
    ///
    /// Falsification: give `grants_control` the same answer for both
    /// kinds. The completion then writes the control-link marker, and
    /// the case goes RED.
    #[test]
    fn grant_kind_writes_the_grant_on_the_dialer() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(15);
        let id = mgr
            .create_outbound(&peer_id, outcome, LinkKind::Grant)
            .unwrap();
        // The dialer of a grant flow writes the grant. It builds the
        // cards and validates the pick of its own person.
        let (_triple, _cards, true_index) = mgr.start_grant_verification(&id).unwrap();
        assert!(
            mgr.validate_pick(&id, true_index, Direction::Outbound)
                .unwrap(),
            "the correct pick must pass at the dialer"
        );
        mgr.complete_link(&id, Direction::Outbound).unwrap();

        let store = mgr.trust_store().lock().unwrap();
        let record = store
            .get(&peer_id)
            .expect("the outbound side must write its record");
        let grant = record
            .control_grant
            .as_ref()
            .expect("the outbound side of a grant flow must hold the grant");
        assert_eq!(grant.controller_id, peer_id, "the grant names the peer");
        assert!(
            grant.capabilities.is_empty(),
            "the grant must carry an empty capability list"
        );
        assert!(
            record.control_link.is_none(),
            "the outbound side of a grant flow must write no control-link marker"
        );
    }

    /// A cancel for one peer ends the active inbound request of that peer
    /// only.
    ///
    /// A cancel for another peer leaves the verifying request alone. The
    /// cancel for the peer moves the request to the archive. The commit
    /// of the request then fails and writes no record. A second cancel
    /// finds no request.
    ///
    /// Falsification: return `None` at the start of
    /// `cancel_inbound_from`. The commit then writes the record, and the
    /// case goes RED.
    #[test]
    fn cancel_inbound_from_ends_the_request_of_that_peer_only() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(16);
        let (other_id, _) = make_outcome(17);
        let id = mgr
            .create_inbound(&peer_id, outcome, "peer", LinkKind::Grant)
            .unwrap();
        mgr.allow_grant_offer(&id).unwrap();

        assert_eq!(
            mgr.cancel_inbound_from(&other_id),
            None,
            "a cancel for another peer must find no request"
        );
        assert_eq!(
            mgr.find(&id).map(|request| request.state),
            Some(RequestState::Verifying),
            "a cancel for another peer must leave the request active"
        );

        assert_eq!(
            mgr.cancel_inbound_from(&peer_id),
            Some(id.clone()),
            "the cancel must name the request of the peer"
        );
        assert_eq!(
            mgr.find(&id).map(|request| request.state),
            Some(RequestState::Cancelled),
            "the cancelled request must reach the archive"
        );
        let commit = mgr.complete_link(&id, Direction::Inbound);
        assert!(
            matches!(commit, Err(crate::TrustError::RequestNotFound { .. })),
            "the commit of a cancelled request must fail: {commit:?}"
        );
        assert!(
            mgr.trust_store().lock().unwrap().get(&peer_id).is_none(),
            "the commit of a cancelled request must write no record"
        );
        assert_eq!(
            mgr.cancel_inbound_from(&peer_id),
            None,
            "a second cancel must find no request"
        );
    }

    #[test]
    fn display_name_sanitized() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        let (peer_id, outcome) = make_outcome(5);

        let id = mgr
            .create_inbound(&peer_id, outcome, "hello\x1B[31mworld", LinkKind::Control)
            .unwrap();

        let req = mgr.find(&id).unwrap();
        // The escape sequence should be stripped (ESC is control char).
        assert!(!req.claimed_name.contains('\x1B'));
    }

    /// A completed link clears the failure counter on disk. A
    /// reloaded counter observes the cleared state.
    #[test]
    fn cooldown_escalates_and_caps() {
        let (local_id, ts, fc, tmp) = make_test_env();
        let mut mgr = LinkManager::new(local_id, ts, fc);

        // Record 3 failures to trigger the cooldown.
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            assert!(fc.is_in_cooldown(), "3 failures must trigger cooldown");
        }

        // Drive a full link flow to clear the counter.
        let (peer_id, outcome) = make_outcome(20);

        // Reset the cooldown so create_inbound succeeds (the cooldown
        // check is inside create_inbound).
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.reset().unwrap();
        }

        let id = mgr
            .create_inbound(&peer_id, outcome, "peer", LinkKind::Control)
            .unwrap();
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();
        let result = mgr
            .validate_pick(&id, true_index, Direction::Inbound)
            .unwrap();
        assert!(result);

        // Re-trigger failures before complete_link so the reset
        // inside complete_link has work to do.
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            assert!(fc.is_in_cooldown());
        }

        mgr.complete_link(&id, Direction::Inbound).unwrap();

        // The in-memory counter must be cleared.
        {
            let fc = mgr.failure_counter().lock().unwrap();
            assert_eq!(fc.consecutive, 0, "complete_link must reset failures");
            assert!(!fc.is_in_cooldown(), "complete_link must clear cooldown");
        }

        // Reload the counter from disk and verify the cleared state.
        let reloaded = FailureCounter::load(tmp.path().to_path_buf());
        assert_eq!(
            reloaded.consecutive, 0,
            "persisted failures must be zero after the link"
        );
        assert!(
            !reloaded.is_in_cooldown(),
            "persisted cooldown must be clear after the link"
        );
    }
}
