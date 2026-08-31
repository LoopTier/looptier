//! Session lifecycle: establishment from an IK handshake, simultaneous-connect
//! tie-break, and reconnect-after-disconnect.
//!
//! A session wraps a Noise [`TransportState`] with a multiplexer that handles
//! stream management, PING/PONG, and control messages. One session exists per
//! peer at a time.

use crate::mux::Mux;
use crate::{HANDSHAKE_TIMEOUT_SECS, KnownKeys, SecureError, XxGate};
use lptr_identity::DeviceId;
use lptr_proto::{HANDSHAKE_IK, HANDSHAKE_XX};
use snow::TransportState;
use std::collections::HashMap;
use std::time::Instant;
use tokio::time::{Duration, timeout};

/// A live session with a remote peer.
///
/// Holds the encrypted transport state, the multiplexer, and metadata.
/// Once a decryption failure occurs, the session is permanently closed:
/// the transport state is dropped so that the session can no longer
/// encrypt or decrypt. Both [`encrypt`](Session::encrypt) and
/// [`decrypt`](Session::decrypt) refuse further operations.
pub struct Session {
    /// The remote peer's Device ID.
    peer: DeviceId,
    /// The Noise transport state. Set to `None` after a decryption failure
    /// so that the Noise key material is dropped immediately.
    transport: Option<TransportState>,
    /// Whether this end was the handshake initiator.
    is_initiator: bool,
    /// When this session was established.
    established_at: Instant,
    /// The multiplexer state.
    mux: Mux,
    /// Set to `true` after a decryption failure. Once set, both encrypt and
    /// decrypt refuse all operations.
    failed: bool,
    /// The network profile ID used to connect (e.g. a Tailscale profile
    /// ID). `None` for Local connections or inbound sessions.
    connected_profile: Option<String>,
    /// The overlay address and port used to connect.
    connected_addr: Option<(String, u16)>,
}

impl Session {
    /// Create a new session from a completed IK handshake.
    pub fn new(peer: DeviceId, transport: TransportState, is_initiator: bool) -> Self {
        Self {
            peer,
            mux: Mux::new(is_initiator, false),
            transport: Some(transport),
            is_initiator,
            established_at: Instant::now(),
            failed: false,
            connected_profile: None,
            connected_addr: None,
        }
    }

    /// Create a pairing-only session from a completed XX handshake.
    ///
    /// In pairing-only mode the multiplexer allows at most one data stream
    /// (the pairing stream) and forbids PING/PONG and stream reopen. Use
    /// this constructor for every XX session so the guards are active
    /// against the pre-trust peer.
    pub fn new_pairing(peer: DeviceId, transport: TransportState, is_initiator: bool) -> Self {
        Self {
            peer,
            mux: Mux::new(is_initiator, true),
            transport: Some(transport),
            is_initiator,
            established_at: Instant::now(),
            failed: false,
            connected_profile: None,
            connected_addr: None,
        }
    }

    /// Record the network profile and address used to connect.
    pub fn set_connected_via(&mut self, profile_id: String, address: String, port: u16) {
        self.connected_profile = Some(profile_id);
        self.connected_addr = Some((address, port));
    }

    /// The network profile ID used to connect, if any.
    pub fn connected_profile(&self) -> Option<&str> {
        self.connected_profile.as_deref()
    }

    /// The overlay address and port used to connect, if any.
    pub fn connected_addr(&self) -> Option<(&str, u16)> {
        self.connected_addr.as_ref().map(|(a, p)| (a.as_str(), *p))
    }

    /// Return `true` when the session is permanently closed.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Return `true` when the session still holds transport key material.
    ///
    /// After a decryption failure, the transport state is dropped so that
    /// the session can no longer encrypt or decrypt. This predicate lets
    /// callers verify the cleanup.
    pub fn has_transport(&self) -> bool {
        self.transport.is_some()
    }

    /// The remote peer's Device ID.
    pub fn peer(&self) -> &DeviceId {
        &self.peer
    }

    /// Whether this end was the handshake initiator.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// When this session was established.
    pub fn established_at(&self) -> Instant {
        self.established_at
    }

    /// Return a mutable reference to the multiplexer.
    pub fn mux_mut(&mut self) -> &mut Mux {
        &mut self.mux
    }

    /// Return a reference to the multiplexer.
    pub fn mux(&self) -> &Mux {
        &self.mux
    }

    /// Encrypt a plaintext frame and return the ciphertext.
    ///
    /// Returns [`SecureError::SessionFailed`] when a prior decryption failure
    /// has closed this session. Returns [`SecureError::PayloadTooLarge`] when
    /// the plaintext exceeds the maximum frame payload.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SecureError> {
        if self.failed {
            return Err(SecureError::SessionFailed);
        }
        if plaintext.len() > lptr_proto::MAX_PLAINTEXT {
            return Err(SecureError::PayloadTooLarge {
                len: plaintext.len(),
                max: lptr_proto::MAX_PLAINTEXT,
            });
        }
        let transport = self.transport.as_mut().ok_or(SecureError::SessionFailed)?;
        let mut out = vec![0u8; plaintext.len() + lptr_proto::NOISE_TAG_LEN];
        let len = transport.write_message(plaintext, &mut out).map_err(|e| {
            SecureError::EncryptionFailed {
                detail: format!("{e}"),
            }
        })?;
        out.truncate(len);
        Ok(out)
    }

    /// Decrypt a ciphertext frame and return the plaintext.
    ///
    /// A decryption failure permanently closes the session: the transport
    /// state is dropped so that the session can no longer encrypt or decrypt.
    /// All subsequent calls return [`SecureError::SessionFailed`].
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, SecureError> {
        if self.failed {
            return Err(SecureError::SessionFailed);
        }
        let mut out = vec![0u8; ciphertext.len()];
        let result = {
            let transport = self.transport.as_mut().ok_or(SecureError::SessionFailed)?;
            transport.read_message(ciphertext, &mut out)
        };
        match result {
            Ok(len) => {
                out.truncate(len);
                Ok(out)
            }
            Err(_) => {
                self.failed = true;
                self.transport.take();
                Err(SecureError::DecryptionFailed)
            }
        }
    }
}

/// Session keys are redacted from Debug output.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .field("is_initiator", &self.is_initiator)
            .field("established_at", &self.established_at)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Simultaneous-connect tie-break
// ---------------------------------------------------------------------------

/// Given two Device IDs that simultaneously connected to each other, return
/// which end should keep the session.
///
/// The rule: keep the session whose initiator has the smaller Device ID
/// (byte order). Both ends compute the same result.
pub fn tiebreak_keep_initiator(local: &DeviceId, remote: &DeviceId) -> bool {
    // "Keep the session whose initiator has the smaller Device ID."
    // If we are the initiator: keep iff our ID < remote ID.
    // If we are the responder: keep iff remote ID < our ID.
    // The caller decides based on this function's return.
    local.as_bytes() < remote.as_bytes()
}

// ---------------------------------------------------------------------------
// Session table: one session per peer
// ---------------------------------------------------------------------------

/// A table that holds at most one session per remote peer.
///
/// When a simultaneous connect produces two sessions for the same peer,
/// [`insert`](SessionTable::insert) resolves the tie: it keeps the session
/// whose initiator has the smaller Device ID and drops the other. Both ends
/// compute the same winner, so exactly one session survives across the pair.
pub struct SessionTable {
    /// Active sessions indexed by remote peer.
    sessions: HashMap<DeviceId, Session>,
    /// This device's own Device ID, used for tie-break comparisons.
    local_id: DeviceId,
}

impl SessionTable {
    /// Create an empty session table for the given local identity.
    pub fn new(local_id: DeviceId) -> Self {
        Self {
            sessions: HashMap::new(),
            local_id,
        }
    }

    /// Insert a session into the table.
    ///
    /// When no session exists for this peer, the session is stored and
    /// `None` is returned. When a session already exists, the tie-break
    /// rule is applied: the session whose initiator has the smaller Device
    /// ID is kept, and the other is returned to the caller for cleanup.
    pub fn insert(&mut self, session: Session) -> Option<Session> {
        use std::collections::hash_map::Entry;
        let peer = session.peer().clone();
        match self.sessions.entry(peer) {
            Entry::Vacant(e) => {
                e.insert(session);
                None
            }
            Entry::Occupied(mut e) => {
                let existing = e.get();
                if session.is_initiator() == existing.is_initiator() {
                    // Same direction (a reconnect): the newer session wins.
                    Some(e.insert(session))
                } else {
                    // Opposite directions (a simultaneous connect). Apply the
                    // tie-break: keep the session whose initiator has the
                    // smaller Device ID.
                    let keep_local_initiated =
                        tiebreak_keep_initiator(&self.local_id, existing.peer());

                    if session.is_initiator() == keep_local_initiated {
                        // The new session is the one to keep.
                        Some(e.insert(session))
                    } else {
                        // The existing session is the one to keep.
                        Some(session)
                    }
                }
            }
        }
    }

    /// Remove the session for a peer, if one exists.
    pub fn remove(&mut self, peer: &DeviceId) -> Option<Session> {
        self.sessions.remove(peer)
    }

    /// Remove the session for a peer only when its `established_at`
    /// matches the given timestamp. A reconnect may have replaced the
    /// old session with a newer one; the stale cleanup task must not
    /// evict the live replacement.
    ///
    /// `Instant` equality is sound here: two handshakes for one peer
    /// cannot complete on the same monotonic tick because each
    /// handshake takes multiple network round trips.
    ///
    /// Returns `true` when the entry was removed, `false` when the
    /// entry was absent or had a different timestamp.
    pub fn remove_if_established_at(
        &mut self,
        peer: &DeviceId,
        established: std::time::Instant,
    ) -> bool {
        match self.sessions.get(peer) {
            Some(s) if s.established_at() == established => {
                self.sessions.remove(peer);
                true
            }
            _ => false,
        }
    }

    /// Return a reference to the session for a peer, if one exists.
    pub fn get(&self, peer: &DeviceId) -> Option<&Session> {
        self.sessions.get(peer)
    }

    /// Return a mutable reference to the session for a peer, if one exists.
    pub fn get_mut(&mut self, peer: &DeviceId) -> Option<&mut Session> {
        self.sessions.get_mut(peer)
    }

    /// The number of active sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Return `true` when the table holds no sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

impl std::fmt::Debug for SessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTable")
            .field("local_id", &self.local_id)
            .field("session_count", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Full handshake dispatcher for the responder side
// ---------------------------------------------------------------------------

/// Handle an inbound connection: read the preamble, dispatch XX or IK.
///
/// The entire operation runs under one handshake timeout. When the timeout
/// fires, partial state is discarded and a clear error is returned.
///
/// Returns either:
/// - `Ok(InboundResult::Xx(outcome))` after a successful XX handshake.
/// - `Ok(InboundResult::Ik(session))` after a successful IK handshake.
/// - `Err(...)` on any failure.
pub async fn handle_inbound<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    gate: &dyn XxGate,
    known_keys: &dyn KnownKeys,
) -> Result<InboundResult, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(
        deadline,
        handle_inbound_inner(stream, local_secret, gate, known_keys),
    )
    .await
    .map_err(|_| SecureError::HandshakeTimeout {
        secs: HANDSHAKE_TIMEOUT_SECS,
    })?
}

/// Inner body of [`handle_inbound`], called inside the timeout.
async fn handle_inbound_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    gate: &dyn XxGate,
    known_keys: &dyn KnownKeys,
) -> Result<InboundResult, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::handshake;

    let (kind, preamble) = handshake::read_preamble(stream).await?;

    match kind {
        HANDSHAKE_XX => {
            let xx = handshake::xx_respond(stream, local_secret, &preamble, gate).await?;
            Ok(InboundResult::Xx(Box::new(xx)))
        }
        HANDSHAKE_IK => {
            let transport =
                handshake::ik_respond(stream, local_secret, &preamble, known_keys).await?;

            // Build the peer Device ID from the remote static key.
            let rs = transport
                .get_remote_static()
                .ok_or_else(|| SecureError::HandshakeFailed {
                    detail: "no remote static after IK".to_string(),
                })?;
            let rs_arr: [u8; 32] = rs.try_into().map_err(|_| SecureError::HandshakeFailed {
                detail: "remote static is not 32 bytes".to_string(),
            })?;
            let peer_id = DeviceId::from_public_key(&rs_arr);

            let session = Session::new(peer_id, transport, false);
            Ok(InboundResult::Ik(Box::new(session)))
        }
        _ => Err(SecureError::Proto(
            lptr_proto::ProtoError::UnknownHandshakeKind { kind },
        )),
    }
}

/// The result of an inbound handshake.
pub enum InboundResult {
    /// An XX handshake completed. The pairing layer decides the next step.
    /// Carries both the outcome (hash + remote static) and the transport
    /// state for the encrypted pairing stream.
    Xx(Box<crate::XxOutcome>),
    /// An IK handshake completed. A session is ready.
    Ik(Box<Session>),
}

impl std::fmt::Debug for InboundResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Xx(xx) => write!(f, "InboundResult::Xx({:?})", xx.as_ref().outcome),
            Self::Ik(session) => write!(f, "InboundResult::Ik({session:?})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run a synchronous IK handshake and return the initiator transport.
    fn make_transport(
        init_secret: &[u8; 32],
        resp_secret: &[u8; 32],
        resp_pub: &[u8; 32],
    ) -> TransportState {
        let pattern = crate::NOISE_IK_PATTERN;

        let init_static = x25519_dalek::StaticSecret::from(*init_secret);
        let init_pub = x25519_dalek::PublicKey::from(&init_static).to_bytes();

        let mut initiator = snow::Builder::new(pattern.parse().unwrap())
            .local_private_key(init_secret)
            .unwrap()
            .remote_public_key(resp_pub)
            .unwrap()
            .build_initiator()
            .unwrap();

        let mut responder = snow::Builder::new(pattern.parse().unwrap())
            .local_private_key(resp_secret)
            .unwrap()
            .build_responder()
            .unwrap();

        let mut buf = vec![0u8; 65535];

        // Message 1: initiator -> responder.
        let len = initiator.write_message(&[], &mut buf).unwrap();
        let msg1 = buf[..len].to_vec();

        // Message 2: responder -> initiator.
        let mut payload = vec![0u8; 65535];
        let _ = responder.read_message(&msg1, &mut payload).unwrap();
        let len = responder.write_message(&[], &mut buf).unwrap();
        let msg2 = buf[..len].to_vec();

        // Message 3: (none needed for IK -- two messages only).
        let _ = initiator.read_message(&msg2, &mut payload).unwrap();

        let _ = init_pub; // suppress unused warning
        initiator.into_transport_mode().unwrap()
    }

    /// The tie-break is deterministic: smaller ID wins.
    #[test]
    fn tiebreak_deterministic() {
        let id_small = DeviceId::from_public_key(&[0u8; 32]);
        let id_big = DeviceId::from_public_key(&[0xFFu8; 32]);

        // The end with the smaller ID keeps its initiator role.
        assert!(tiebreak_keep_initiator(&id_small, &id_big));
        assert!(!tiebreak_keep_initiator(&id_big, &id_small));
    }

    /// Session and HandshakeOutcome implement Debug.
    ///
    /// The real key-redaction assertion lives in
    /// `tests/handshake_sim.rs::debug_redaction_does_not_leak_keys`,
    /// which constructs a real session and checks the Debug output for
    /// key material. This unit test verifies the trait bound holds.
    #[test]
    fn debug_impls_exist() {
        fn assert_debug<T: std::fmt::Debug>() {}
        assert_debug::<Session>();
        assert_debug::<crate::HandshakeOutcome>();
        assert_debug::<InboundResult>();
    }

    /// A same-direction reconnect replaces the older session with the
    /// newer one. The older session is returned for cleanup.
    #[test]
    fn same_direction_reconnect_replaces_session() {
        let local_secret = [1u8; 32];
        let remote_secret = [2u8; 32];
        let remote_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(remote_secret))
                .to_bytes();
        let local_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(local_secret))
                .to_bytes();
        let local_id = DeviceId::from_public_key(&local_pub);
        let remote_id = DeviceId::from_public_key(&remote_pub);

        // --- initiator + initiator ---
        let t1 = make_transport(&local_secret, &remote_secret, &remote_pub);
        let s1 = Session::new(remote_id.clone(), t1, true);
        let t1_time = s1.established_at();

        let t2 = make_transport(&local_secret, &remote_secret, &remote_pub);
        let s2 = Session::new(remote_id.clone(), t2, true);

        let mut table = SessionTable::new(local_id.clone());
        assert!(table.insert(s1).is_none(), "first insert must succeed");

        let evicted = table.insert(s2);
        assert!(
            evicted.is_some(),
            "same-direction reconnect must return the older session"
        );
        let evicted = evicted.unwrap();
        assert_eq!(
            evicted.established_at(),
            t1_time,
            "the returned session must be the older one"
        );
        assert!(
            evicted.is_initiator(),
            "the returned session must be an initiator"
        );
        // The table keeps the newer session.
        let surviving = table.get(&remote_id).unwrap();
        assert!(surviving.is_initiator());
        assert_eq!(table.len(), 1);

        // --- responder + responder ---
        // Build responder-side transports. We swap roles: the "remote"
        // secret acts as initiator in the handshake so our local side
        // gets the responder transport.
        let t3 = make_transport(&remote_secret, &local_secret, &local_pub);
        // We need the responder transport, not the initiator. Run a
        // second handshake and take the responder side.
        let make_responder_transport =
            |init_s: &[u8; 32], resp_s: &[u8; 32], init_pub: &[u8; 32]| {
                let pattern = crate::NOISE_IK_PATTERN;
                let resp_pub_key =
                    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*resp_s))
                        .to_bytes();
                let mut initiator = snow::Builder::new(pattern.parse().unwrap())
                    .local_private_key(init_s)
                    .unwrap()
                    .remote_public_key(&resp_pub_key)
                    .unwrap()
                    .build_initiator()
                    .unwrap();
                let mut responder = snow::Builder::new(pattern.parse().unwrap())
                    .local_private_key(resp_s)
                    .unwrap()
                    .build_responder()
                    .unwrap();
                let mut buf = vec![0u8; 65535];
                let mut payload = vec![0u8; 65535];
                let len = initiator.write_message(&[], &mut buf).unwrap();
                let msg1 = buf[..len].to_vec();
                let _ = responder.read_message(&msg1, &mut payload).unwrap();
                let len = responder.write_message(&[], &mut buf).unwrap();
                let msg2 = buf[..len].to_vec();
                let _ = initiator.read_message(&msg2, &mut payload).unwrap();
                let _ = init_pub; // suppress unused
                responder.into_transport_mode().unwrap()
            };

        let t_resp1 = make_responder_transport(&remote_secret, &local_secret, &remote_pub);
        let s_resp1 = Session::new(remote_id.clone(), t_resp1, false);
        let t_resp1_time = s_resp1.established_at();

        let t_resp2 = make_responder_transport(&remote_secret, &local_secret, &remote_pub);
        let s_resp2 = Session::new(remote_id.clone(), t_resp2, false);

        let mut table2 = SessionTable::new(local_id.clone());
        assert!(table2.insert(s_resp1).is_none());

        let evicted2 = table2.insert(s_resp2);
        assert!(
            evicted2.is_some(),
            "same-direction responder reconnect must return the older session"
        );
        let evicted2 = evicted2.unwrap();
        assert_eq!(
            evicted2.established_at(),
            t_resp1_time,
            "the returned responder session must be the older one"
        );
        assert!(
            !evicted2.is_initiator(),
            "the returned session must be a responder"
        );
        assert_eq!(table2.len(), 1);

        // Cleanup: drop the unused initiator transport.
        drop(t3);
    }

    /// A stale cleanup task must not evict a newer session that a
    /// reconnect placed into the table. `remove_if_established_at`
    /// only removes when the timestamp matches.
    ///
    /// Falsification: use unconditional `remove` instead of the
    /// guarded variant -> the newer session is evicted and the test
    /// fails (RED).
    #[test]
    fn stale_cleanup_does_not_evict_newer_session() {
        let local_secret = [1u8; 32];
        let remote_secret = [2u8; 32];
        let remote_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(remote_secret))
                .to_bytes();
        let local_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(local_secret))
                .to_bytes();
        let local_id = DeviceId::from_public_key(&local_pub);
        let remote_id = DeviceId::from_public_key(&remote_pub);

        let t1 = make_transport(&local_secret, &remote_secret, &remote_pub);
        let s1 = Session::new(remote_id.clone(), t1, true);
        let old_ts = s1.established_at();

        let mut table = SessionTable::new(local_id);
        assert!(table.insert(s1).is_none());

        // Simulate a reconnect: a newer session displaces the old one.
        let t2 = make_transport(&local_secret, &remote_secret, &remote_pub);
        let s2 = Session::new(remote_id.clone(), t2, true);
        let new_ts = s2.established_at();
        let _evicted = table.insert(s2);

        // The stale cleanup task holds the OLD timestamp. It must
        // NOT evict the new session.
        let removed = table.remove_if_established_at(&remote_id, old_ts);
        assert!(!removed, "stale cleanup must not evict the newer session");
        assert_eq!(
            table.len(),
            1,
            "the table must still hold the newer session"
        );

        // The newer timestamp DOES match and removes it.
        let removed2 = table.remove_if_established_at(&remote_id, new_ts);
        assert!(removed2, "matching timestamp must remove the session");
        assert!(table.is_empty(), "the table must be empty");
    }
}
