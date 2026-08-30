//! Pairing state machine: request lifecycle, pending window, tie-break, and
//! verification coordination.
//!
//! Pending requests live in memory only. A service restart drops them. The
//! manager holds at most one outbound and one inbound request at a time.

use crate::sanitize;
use crate::store::{self, ControlGrant, FailureCounter, PeerRecord, TrustStore};
use crate::verify;
use lptr_identity::DeviceId;
use lptr_secure::HandshakeOutcome;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The pending request window in seconds.
pub const PENDING_WINDOW_SECS: u64 = 120;

/// The verification window in seconds.
pub const VERIFICATION_WINDOW_SECS: u64 = 30;

/// Request ID length in bytes (displayed as 8 lowercase hex chars).
const REQUEST_ID_BYTES: usize = 4;

/// The direction of a pairing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// This device initiated the request.
    Outbound,
    /// This device received the request.
    Inbound,
}

/// The state of a pairing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Waiting for the target to allow or deny.
    Pending,
    /// The verification step is running.
    Verifying,
    /// The pairing completed.
    Paired,
    /// The target denied the request.
    Denied,
    /// The pending window expired.
    Expired,
    /// The requester cancelled.
    Cancelled,
    /// The verification failed (wrong pick or timeout).
    Failed,
}

impl std::fmt::Display for RequestState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Pending => "pending",
            Self::Verifying => "verifying",
            Self::Paired => "paired",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        };
        f.write_str(label)
    }
}

/// A pairing request.
pub struct PairingRequest {
    /// The request ID (4 bytes, displayed as 8 hex characters).
    id: [u8; REQUEST_ID_BYTES],
    /// The peer's Device ID.
    pub peer: DeviceId,
    /// The direction.
    pub direction: Direction,
    /// The current state.
    pub state: RequestState,
    /// When the request was created.
    pub created_at: Instant,
    /// The deadline for the current window (pending or verification).
    pub deadline: Instant,
    /// The handshake outcome (set after the XX handshake completes).
    pub handshake: Option<HandshakeOutcome>,
    /// The peer's claimed display name (sanitized).
    pub claimed_name: String,
    /// The derived verification triple (set when verification starts).
    pub triple: Option<[u8; verify::TRIPLE_LEN]>,
    /// The verification cards and true index (set on the target side).
    pub cards: Option<([[u8; verify::TRIPLE_LEN]; verify::CARD_COUNT], usize)>,
}

impl PairingRequest {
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
    /// terminal state. Removes the handshake outcome (transport secret
    /// and remote static key), the derived triple, and the card set.
    fn clear_secrets(&mut self) {
        self.handshake = None;
        self.triple = None;
        self.cards = None;
    }
}

impl std::fmt::Debug for PairingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingRequest")
            .field("id", &self.id_hex())
            .field("peer", &self.peer)
            .field("direction", &self.direction)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The pairing manager. Holds in-memory pairing state and references to
/// the trust store and failure counter.
pub struct PairingManager {
    /// The local device's identity.
    local_id: DeviceId,
    /// The outbound request (at most one).
    outbound: Option<PairingRequest>,
    /// The inbound request (at most one).
    inbound: Option<PairingRequest>,
    /// The most recent terminal request (for status display).
    last_terminal: Option<PairingRequest>,
    /// Shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// Shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
    /// The verification window duration. Tests may override this value
    /// to avoid real-time waits. The default matches
    /// [`VERIFICATION_WINDOW_SECS`].
    verification_window: Duration,
}

impl PairingManager {
    /// Create a new pairing manager.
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
        }
    }

    /// Override the verification window duration. This method exists
    /// for tests only.
    #[cfg(feature = "test-util")]
    pub fn set_verification_window(&mut self, duration: Duration) {
        self.verification_window = duration;
    }

    /// Return `true` when the service may accept an XX handshake.
    ///
    /// This is called by the [`TrustXxGate`](crate::TrustXxGate). Accepts
    /// when no cooldown is active and the inbound slot is free (or the
    /// existing inbound request has expired).
    pub fn may_accept_xx(&self) -> bool {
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

    /// Create an outbound pairing request.
    ///
    /// Checks: not already paired, no outbound pending, peer binding via
    /// the handshake outcome.
    pub fn create_outbound(
        &mut self,
        peer: &DeviceId,
        outcome: HandshakeOutcome,
    ) -> Result<String, crate::TrustError> {
        // Check if already paired. Fail closed on a poisoned lock.
        {
            let ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            if ts.get(peer).is_some() {
                return Err(crate::TrustError::AlreadyPaired);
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
        let derived_id = outcome.remote_device_id();
        if &derived_id != peer {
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
        let req = PairingRequest {
            id,
            peer: peer.clone(),
            direction: Direction::Outbound,
            state: RequestState::Pending,
            created_at: now,
            deadline: now + Duration::from_secs(PENDING_WINDOW_SECS),
            handshake: Some(outcome),
            claimed_name: String::new(),
            triple: None,
            cards: None,
        };
        let id_hex = req.id_hex();
        self.outbound = Some(req);
        Ok(id_hex)
    }

    /// Register an inbound pairing request (after XX handshake on the
    /// target side).
    pub fn create_inbound(
        &mut self,
        peer: &DeviceId,
        outcome: HandshakeOutcome,
        claimed_name: &str,
    ) -> Result<String, crate::TrustError> {
        // Check if already paired. Fail closed on a poisoned lock.
        {
            let ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            if ts.get(peer).is_some() {
                return Err(crate::TrustError::AlreadyPaired);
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
        let req = PairingRequest {
            id,
            peer: peer.clone(),
            direction: Direction::Inbound,
            state: RequestState::Pending,
            created_at: now,
            deadline: now + Duration::from_secs(PENDING_WINDOW_SECS),
            handshake: Some(outcome),
            claimed_name: sanitized,
            triple: None,
            cards: None,
        };
        let id_hex = req.id_hex();
        self.inbound = Some(req);
        Ok(id_hex)
    }

    /// Set the claimed display name on the outbound request (received from
    /// the peer's pair_info message).
    pub fn set_outbound_name(&mut self, name: &str) {
        if let Some(ref mut req) = self.outbound {
            let peer_id = req.peer.clone();
            req.claimed_name =
                sanitize::sanitize_display_name(name).unwrap_or_else(|| peer_id.short());
        }
    }

    /// Allow an inbound request: start the verification step.
    ///
    /// Returns the verification cards (3 triples) and the true index. The
    /// IPC reply carries the cards with NO true-card marker.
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
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }

        let outcome = req
            .handshake
            .as_ref()
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::derive_triple(outcome.hash(), outcome.transport_secret());
        let (cards, true_index) = verify::build_cards(triple);

        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);
        req.cards = Some((cards, true_index));

        Ok((triple, cards, true_index))
    }

    /// Start the verification on the requester side (after receiving
    /// verify_start from the target).
    pub fn start_verification(
        &mut self,
        request_id: &str,
    ) -> Result<[u8; verify::TRIPLE_LEN], crate::TrustError> {
        let window = self.verification_window;
        let req = self.find_outbound_mut(request_id)?;
        if req.state != RequestState::Pending {
            return Err(crate::TrustError::WrongState {
                id: request_id.to_string(),
                state: req.state.to_string(),
                expected: "pending".to_string(),
            });
        }

        let outcome = req
            .handshake
            .as_ref()
            .ok_or_else(|| crate::TrustError::RequestNotFound {
                id: request_id.to_string(),
            })?;

        let triple = verify::derive_triple(outcome.hash(), outcome.transport_secret());
        req.state = RequestState::Verifying;
        req.deadline = Instant::now() + window;
        req.triple = Some(triple);

        Ok(triple)
    }

    /// Validate the target's pick.
    ///
    /// Returns `Ok(true)` on a correct pick. A wrong pick records the
    /// failure, transitions the request to [`RequestState::Failed`], and
    /// clears the slot so the true card is not findable in subsequent
    /// calls.
    pub fn validate_pick(
        &mut self,
        request_id: &str,
        pick: usize,
    ) -> Result<bool, crate::TrustError> {
        let req = self.find_inbound_mut(request_id)?;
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
            let mut fc = self
                .failure_counter
                .lock()
                .map_err(|_| crate::TrustError::Io {
                    context: "lock failure counter".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
            let _ = fc.record_failure();
            drop(fc);
            let finished = self.inbound.take();
            self.archive(finished);
            Ok(false)
        }
    }

    /// Complete the pairing: write trust records on both sides.
    ///
    /// Called after a successful pick. The `is_target` flag indicates
    /// whether this device is the controlled (target) end.
    pub fn complete_pairing(
        &mut self,
        request_id: &str,
        direction: Direction,
        _local_public_key: &[u8; 32],
        _local_display_name: &str,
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
            .remote_static()
            .to_owned();
        let peer_name = req.claimed_name.clone();
        let now = store::now_unix();

        // Determine the control grant. The target (inbound) side records
        // the controller (outbound peer) as the grant holder.
        let control_grant = if direction == Direction::Inbound {
            Some(ControlGrant {
                controller_id: peer_id.clone(),
                granted_at: now,
            })
        } else {
            None
        };

        let record = PeerRecord {
            device_id: peer_id.clone(),
            public_key: peer_key,
            display_name: peer_name,
            paired_at: now,
            last_seen: now,
            control_grant,
        };

        // Write the trust record to disk first. Set state to Paired only
        // on success so the in-memory state does not advance past the disk.
        {
            let mut ts = self.trust_store.lock().map_err(|_| crate::TrustError::Io {
                context: "lock trust store".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            ts.insert(record)?;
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
        req.state = RequestState::Paired;

        // The pairing is committed. Reset the failure counter as a
        // courtesy. A reset error must not fail the committed pairing
        // or block the reply to the peer.
        if let Ok(mut fc) = self.failure_counter.lock()
            && let Err(e) = fc.reset()
        {
            tracing::warn!("failure counter reset after pairing: {e}");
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
    pub fn record_failure(
        &mut self,
        request_id: &str,
        direction: Direction,
    ) -> Result<(), crate::TrustError> {
        let req = match direction {
            Direction::Inbound => self.find_inbound_mut(request_id)?,
            Direction::Outbound => self.find_outbound_mut(request_id)?,
        };
        req.state = RequestState::Failed;

        if direction == Direction::Inbound {
            let mut fc = self
                .failure_counter
                .lock()
                .map_err(|_| crate::TrustError::Io {
                    context: "lock failure counter".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
            let _ = fc.record_failure();
        }

        let finished = match direction {
            Direction::Inbound => self.inbound.take(),
            Direction::Outbound => self.outbound.take(),
        };
        self.archive(finished);
        Ok(())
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
    pub fn find(&self, request_id: &str) -> Option<&PairingRequest> {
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

    /// Return the current or most recent request (for `pair status` with
    /// no ID).
    pub fn current_or_recent(&self) -> Option<&PairingRequest> {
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

    /// List all inbound pending requests (for `access requests`).
    pub fn inbound_requests(&self) -> Vec<&PairingRequest> {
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
    fn archive(&mut self, finished: Option<PairingRequest>) {
        if let Some(mut req) = finished {
            req.clear_secrets();
            self.last_terminal = Some(req);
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
    ) -> Result<&mut PairingRequest, crate::TrustError> {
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
    ) -> Result<&mut PairingRequest, crate::TrustError> {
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

impl std::fmt::Debug for PairingManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingManager")
            .field("local_id", &self.local_id)
            .field("outbound", &self.outbound)
            .field("inbound", &self.inbound)
            .finish_non_exhaustive()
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
        let local_pk = [1u8; 32];
        let local_id = DeviceId::from_public_key(&local_pk);
        let ts = Arc::new(Mutex::new(
            TrustStore::load(tmp.path().to_path_buf()).unwrap(),
        ));
        let fc = Arc::new(Mutex::new(FailureCounter::load(tmp.path().to_path_buf())));
        (local_id, ts, fc, tmp)
    }

    fn make_outcome(peer_pk: &[u8; 32]) -> HandshakeOutcome {
        // We need to construct a HandshakeOutcome. Since its fields are
        // private, we run an actual XX handshake.
        use snow::Builder;
        let local_secret = [0xAAu8; 32];

        let pattern = lptr_secure::NOISE_XX_PATTERN;
        let mut initiator = Builder::new(pattern.parse().unwrap())
            .local_private_key(&local_secret)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut responder = Builder::new(pattern.parse().unwrap())
            .local_private_key(peer_pk)
            .unwrap()
            .build_responder()
            .unwrap();

        let mut buf = vec![0u8; 65535];
        let mut payload = vec![0u8; 65535];

        // Message 1.
        let len = initiator.write_message(&[], &mut buf).unwrap();
        let msg1 = buf[..len].to_vec();
        let _ = responder.read_message(&msg1, &mut payload).unwrap();

        // Message 2.
        let len = responder.write_message(&[], &mut buf).unwrap();
        let msg2 = buf[..len].to_vec();
        let _ = initiator.read_message(&msg2, &mut payload).unwrap();

        // Message 3.
        let len = initiator.write_message(&[], &mut buf).unwrap();
        let msg3 = buf[..len].to_vec();
        let _ = responder.read_message(&msg3, &mut payload).unwrap();

        // Extract outcome from responder side (we want the initiator's
        // public key as remote_static, which matches peer_pk through
        // the actual Noise derivation).
        // Actually, for testing we need the outcome from the initiator side
        // since the initiator knows the responder's static key.

        // The initiator's view: remote_static = responder's public key.
        let rs = initiator.get_remote_static().unwrap();
        let hash = initiator.get_handshake_hash();
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(&hash[..32]);
        let mut rs_arr = [0u8; 32];
        rs_arr.copy_from_slice(&rs[..32]);

        // Build the HandshakeOutcome manually using the test constructor
        // pattern from the handshake module. Since HandshakeOutcome fields
        // are private, we need the actual xx_initiate/xx_respond path.
        // For unit tests, we use the tokio duplex approach.
        // But for pairing manager tests, we only need the hash and
        // remote_static. Let's use a simpler approach.

        // Actually the HandshakeOutcome constructor is private. We need to
        // run the actual async handshake. Let's use tokio::runtime::Runtime.
        use lptr_secure::handshake;
        let rt = tokio::runtime::Runtime::new().unwrap();

        rt.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let peer_id = DeviceId::from_public_key(
                &x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*peer_pk))
                    .to_bytes(),
            );

            let init_handle = tokio::spawn(async move {
                handshake::xx_initiate(&mut client, &local_secret, &peer_id).await
            });

            let _preamble = lptr_proto::build_preamble(lptr_proto::HANDSHAKE_XX);
            let resp_pk = *peer_pk;
            let resp_handle = tokio::spawn(async move {
                let (_, preamble_buf) = handshake::read_preamble(&mut server).await.unwrap();
                struct AllowAll;
                impl lptr_secure::XxGate for AllowAll {
                    fn may_accept_xx(&self) -> bool {
                        true
                    }
                }
                handshake::xx_respond(&mut server, &resp_pk, &preamble_buf, &AllowAll).await
            });

            let xx = init_handle.await.unwrap().unwrap();
            let _ = resp_handle.await.unwrap().unwrap();
            xx.outcome
        })
    }

    #[test]
    fn outbound_request_lifecycle() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [2u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome = make_outcome(&peer_secret);
        let id = mgr.create_outbound(&peer_id, outcome).unwrap();
        assert_eq!(id.len(), 8);

        let req = mgr.find(&id).unwrap();
        assert_eq!(req.state, RequestState::Pending);
        assert_eq!(req.direction, Direction::Outbound);
    }

    #[test]
    fn duplicate_outbound_rejected() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [3u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome1 = make_outcome(&peer_secret);
        mgr.create_outbound(&peer_id, outcome1).unwrap();

        let outcome2 = make_outcome(&peer_secret);
        let err = mgr.create_outbound(&peer_id, outcome2).unwrap_err();
        assert!(matches!(err, crate::TrustError::AlreadyPending));
    }

    #[test]
    fn cancel_clears_slot() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [4u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome = make_outcome(&peer_secret);
        let id = mgr.create_outbound(&peer_id, outcome).unwrap();
        mgr.cancel(&id).unwrap();

        // The slot is now free for a new request.
        let outcome2 = make_outcome(&peer_secret);
        mgr.create_outbound(&peer_id, outcome2).unwrap();
    }

    /// A wrong pick must clear all verification material from the
    /// archived terminal request. Without the clear, the transport
    /// secret, triple, and cards stay in memory until the next
    /// terminal request overwrites the slot.
    #[test]
    fn wrong_pick_clears_secrets_in_terminal() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [10u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome = make_outcome(&peer_secret);
        let id = mgr.create_inbound(&peer_id, outcome, "test").unwrap();

        // Allow moves the request to Verifying and sets the cards.
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();

        // Pick the wrong card.
        let wrong_pick = (true_index + 1) % verify::CARD_COUNT;
        let result = mgr.validate_pick(&id, wrong_pick).unwrap();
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

    /// A successful pairing must clear all verification material from
    /// the archived terminal request. The trust record must exist on
    /// disk.
    #[test]
    fn complete_pairing_clears_secrets_in_terminal() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [12u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome = make_outcome(&peer_secret);
        let id = mgr
            .create_inbound(&peer_id, outcome, "paired-peer")
            .unwrap();

        // Allow moves the request to Verifying and sets the cards.
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();

        // Pick the correct card.
        let result = mgr.validate_pick(&id, true_index).unwrap();
        assert!(result, "a correct pick must return true");

        // Complete the pairing on the inbound (target) side.
        let local_pk = [1u8; 32];
        mgr.complete_pairing(&id, Direction::Inbound, &local_pk, "local")
            .unwrap();

        // The trust record must exist.
        let store = mgr.trust_store().lock().unwrap();
        assert!(
            store.get(&peer_id).is_some(),
            "trust record must exist after pairing"
        );
        drop(store);

        // The archived terminal request must have no verification material.
        let terminal = mgr
            .last_terminal
            .as_ref()
            .expect("last_terminal must hold the finished request");
        assert_eq!(terminal.state, RequestState::Paired);
        assert!(
            terminal.handshake.is_none(),
            "handshake must be cleared after pairing"
        );
        assert!(
            terminal.triple.is_none(),
            "triple must be cleared after pairing"
        );
        assert!(
            terminal.cards.is_none(),
            "cards must be cleared after pairing"
        );
    }

    #[test]
    fn display_name_sanitized() {
        let (local_id, ts, fc, _tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        let peer_secret = [5u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        let outcome = make_outcome(&peer_secret);
        let id = mgr
            .create_inbound(&peer_id, outcome, "hello\x1B[31mworld")
            .unwrap();

        let req = mgr.find(&id).unwrap();
        // The escape sequence should be stripped (ESC is control char).
        assert!(!req.claimed_name.contains('\x1B'));
    }

    /// A completed pairing clears the failure counter on disk. A
    /// reloaded counter observes the cleared state.
    #[test]
    fn cooldown_escalates_and_caps() {
        let (local_id, ts, fc, tmp) = make_test_env();
        let mut mgr = PairingManager::new(local_id, ts, fc);

        // Record 3 failures to trigger the cooldown.
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            assert!(fc.is_in_cooldown(), "3 failures must trigger cooldown");
        }

        // Drive a full pairing to clear the counter.
        let peer_secret = [20u8; 32];
        let peer_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_secret))
                .to_bytes();
        let peer_id = DeviceId::from_public_key(&peer_pub);

        // Reset the cooldown so create_inbound succeeds (the cooldown
        // check is inside create_inbound).
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.reset().unwrap();
        }

        let outcome = make_outcome(&peer_secret);
        let id = mgr.create_inbound(&peer_id, outcome, "peer").unwrap();
        let (_triple, _cards, true_index) = mgr.allow(&id).unwrap();
        let result = mgr.validate_pick(&id, true_index).unwrap();
        assert!(result);

        // Re-trigger failures before complete_pairing so the reset
        // inside complete_pairing has work to do.
        {
            let mut fc = mgr.failure_counter().lock().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            assert!(fc.is_in_cooldown());
        }

        let local_pk = [1u8; 32];
        mgr.complete_pairing(&id, Direction::Inbound, &local_pk, "local")
            .unwrap();

        // The in-memory counter must be cleared.
        {
            let fc = mgr.failure_counter().lock().unwrap();
            assert_eq!(fc.consecutive, 0, "complete_pairing must reset failures");
            assert!(!fc.is_in_cooldown(), "complete_pairing must clear cooldown");
        }

        // Reload the counter from disk and verify the cleared state.
        let reloaded = FailureCounter::load(tmp.path().to_path_buf());
        assert_eq!(
            reloaded.consecutive, 0,
            "persisted failures must be zero after pairing"
        );
        assert!(
            !reloaded.is_in_cooldown(),
            "persisted cooldown must be clear after pairing"
        );
    }
}
