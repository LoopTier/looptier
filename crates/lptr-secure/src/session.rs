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
use std::time::Instant;
use tokio::time::{Duration, timeout};

/// A live session with a remote peer.
///
/// Holds the encrypted transport state, the multiplexer, and metadata.
/// Once a decryption failure occurs, the session is permanently closed:
/// both [`encrypt`](Session::encrypt) and [`decrypt`](Session::decrypt)
/// refuse further operations.
pub struct Session {
    /// The remote peer's Device ID.
    peer: DeviceId,
    /// The Noise transport state.
    transport: TransportState,
    /// Whether this end was the handshake initiator.
    is_initiator: bool,
    /// When this session was established.
    established_at: Instant,
    /// The multiplexer state.
    mux: Mux,
    /// Set to `true` after a decryption failure. Once set, both encrypt and
    /// decrypt refuse all operations.
    failed: bool,
}

impl Session {
    /// Create a new session from a completed IK handshake.
    pub fn new(peer: DeviceId, transport: TransportState, is_initiator: bool) -> Self {
        Self {
            peer,
            mux: Mux::new(is_initiator, false),
            transport,
            is_initiator,
            established_at: Instant::now(),
            failed: false,
        }
    }

    /// Return `true` when the session is permanently closed.
    pub fn is_failed(&self) -> bool {
        self.failed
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
        let mut out = vec![0u8; plaintext.len() + lptr_proto::NOISE_TAG_LEN];
        let len = self
            .transport
            .write_message(plaintext, &mut out)
            .map_err(|e| SecureError::EncryptionFailed {
                detail: format!("{e}"),
            })?;
        out.truncate(len);
        Ok(out)
    }

    /// Decrypt a ciphertext frame and return the plaintext.
    ///
    /// A decryption failure permanently closes the session. All subsequent
    /// calls to encrypt or decrypt return [`SecureError::SessionFailed`].
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, SecureError> {
        if self.failed {
            return Err(SecureError::SessionFailed);
        }
        let mut out = vec![0u8; ciphertext.len()];
        let len = self
            .transport
            .read_message(ciphertext, &mut out)
            .map_err(|_| {
                self.failed = true;
                SecureError::DecryptionFailed
            })?;
        out.truncate(len);
        Ok(out)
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
            let outcome = handshake::xx_respond(stream, local_secret, &preamble, gate).await?;
            Ok(InboundResult::Xx(outcome))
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
    Xx(crate::HandshakeOutcome),
    /// An IK handshake completed. A session is ready.
    Ik(Box<Session>),
}

impl std::fmt::Debug for InboundResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Xx(outcome) => write!(f, "InboundResult::Xx({outcome:?})"),
            Self::Ik(session) => write!(f, "InboundResult::Ik({session:?})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
