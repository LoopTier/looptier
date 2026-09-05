//! Noise-based secure channel for LoopTier.
//!
//! This crate owns the Noise handshake drivers (XX for first contact, IK for
//! paired devices), the session lifecycle, and the multiplexer. The trust layer
//! enters through the [`XxGate`] and [`KnownKeys`] callback traits.

pub mod config;
pub mod handshake;
pub mod mux;
pub mod provider;
pub mod session;
pub mod signer_key;
pub mod verifier;

pub use config::{
    ALPN_V2, AlpnGatedResolver, SERVER_NAME_LABEL, client_config, require_alpn_v2, server_config,
    server_name,
};
pub use provider::{crypto_provider, install_default_provider};
pub use signer_key::{SIGNATURE_SCHEME, SignerKey, certified_key};
pub use verifier::{
    ClientPolicy, PairingGate, PeerVerifier, SessionMode, TrustLookup, TrustState,
    decide_session_mode, is_p256_spki,
};

use lptr_identity::DeviceId;

// ---------------------------------------------------------------------------
// Callback traits for the trust layer
// ---------------------------------------------------------------------------

/// Gate for XX (first-contact) handshakes.
///
/// The trust layer implements this trait. The secure channel calls
/// [`may_accept_xx`](XxGate::may_accept_xx) before accepting an inbound XX
/// handshake. A denial closes the connection.
pub trait XxGate: Send + Sync {
    /// Return `true` when the service may accept an XX handshake right now.
    ///
    /// The trust layer returns `true` only when a pairing flow is active for
    /// the connecting peer.
    fn may_accept_xx(&self) -> bool;
}

/// Lookup for known (paired) static keys.
///
/// The trust layer implements this trait. The secure channel calls
/// [`is_known`](KnownKeys::is_known) to decide whether an IK handshake
/// from a given static key should be accepted.
pub trait KnownKeys: Send + Sync {
    /// Return `true` when the 32-byte X25519 static key belongs to a paired
    /// device.
    fn is_known(&self, static_key: &[u8; 32]) -> bool;
}

// ---------------------------------------------------------------------------
// Handshake outcome
// ---------------------------------------------------------------------------

/// The full result of an XX handshake: the outcome plus the transport state.
///
/// The pairing layer uses the [`HandshakeOutcome`] for verification (hash)
/// and identity (remote static key). The transport state drives the
/// encrypted pairing stream.
pub struct XxOutcome {
    /// The outcome (hash and remote static key).
    pub outcome: HandshakeOutcome,
    /// The Noise transport state for the encrypted pairing stream.
    pub transport: snow::TransportState,
}

impl std::fmt::Debug for XxOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XxOutcome")
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// The result of a completed XX handshake.
///
/// Both ends hold the same handshake hash, the peer's static key, and a
/// transport secret. The hash and the transport secret feed the pairing
/// emoji verification. No session is created from XX alone.
#[derive(Clone)]
pub struct HandshakeOutcome {
    /// The Noise handshake hash (32 bytes). Both ends compute the same value.
    hash: [u8; 32],
    /// The remote peer's X25519 static public key (32 bytes).
    remote_static: [u8; 32],
    /// A 32-byte secret derived from the Noise split keys. Both ends hold
    /// the same value. The secret is never sent on the wire.
    transport_secret: [u8; 32],
}

impl HandshakeOutcome {
    /// The handshake hash.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The remote peer's static public key.
    pub fn remote_static(&self) -> &[u8; 32] {
        &self.remote_static
    }

    /// A 32-byte transport secret identical on both ends and never on the
    /// wire. Derived from the Noise split cipher keys via
    /// `SHA-256(initiator_key || responder_key)`.
    pub fn transport_secret(&self) -> &[u8; 32] {
        &self.transport_secret
    }

    /// Derive the Device ID from the remote static key.
    pub fn remote_device_id(&self) -> DeviceId {
        DeviceId::from_public_key(&self.remote_static)
    }

    /// Build an outcome from raw values. Test use only: the caller must
    /// provide values that are consistent with a real handshake.
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_parts(hash: [u8; 32], remote_static: [u8; 32], transport_secret: [u8; 32]) -> Self {
        Self {
            hash,
            remote_static,
            transport_secret,
        }
    }
}

impl std::fmt::Debug for HandshakeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeOutcome")
            .field("remote_device_id", &self.remote_device_id())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from the secure channel.
#[derive(Debug, thiserror::Error)]
pub enum SecureError {
    /// The preamble is invalid.
    #[error("protocol error: {0}")]
    Proto(#[from] lptr_proto::ProtoError),

    /// The Noise handshake failed.
    #[error("handshake failed: {detail}")]
    HandshakeFailed {
        /// A description of the failure.
        detail: String,
    },

    /// The XX gate denied the handshake.
    #[error("XX handshake denied: no active pairing approval")]
    XxDenied,

    /// The IK handshake came from an unknown static key.
    #[error("IK handshake rejected: unknown static key")]
    UnknownKey,

    /// The peer's static key does not match the intended Device ID.
    #[error("peer binding check failed: the static key does not match the target device")]
    PeerBindingMismatch,

    /// A TLS configuration could not be built.
    #[error("TLS configuration failed: {detail}")]
    TlsConfig {
        /// A description of the failure.
        detail: String,
    },

    /// The peer did not select the application protocol of the channel.
    #[error("application protocol check failed: the peer did not select lptr/2")]
    AlpnMismatch,

    /// The handshake timed out.
    #[error("handshake timed out after {secs} seconds")]
    HandshakeTimeout {
        /// The timeout duration in seconds.
        secs: u64,
    },

    /// A frame decryption failed.
    #[error("decryption failed")]
    DecryptionFailed,

    /// A frame encryption failed.
    #[error("encryption failed: {detail}")]
    EncryptionFailed {
        /// A description of the failure.
        detail: String,
    },

    /// The session is permanently closed after a prior failure.
    #[error("session closed: a prior decryption failure made this session unusable")]
    SessionFailed,

    /// A frame payload exceeds the maximum size.
    #[error("payload too large: {len} bytes exceeds the {max} byte limit")]
    PayloadTooLarge {
        /// The actual payload length.
        len: usize,
        /// The maximum allowed length.
        max: usize,
    },

    /// A protocol violation (unknown message type, oversize control, etc.).
    #[error("protocol violation: {detail}")]
    ProtocolViolation {
        /// A description of the violation.
        detail: String,
    },

    /// An I/O error on the underlying connection.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Handshake timeout in seconds.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 10;

/// Noise pattern for first contact (XX).
pub const NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// Noise pattern for paired devices (IK).
pub const NOISE_IK_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";

/// Number of ping probes sent by `point ping`.
pub const PING_PROBE_COUNT: u32 = 4;

/// Interval between ping probes in milliseconds.
pub const PING_INTERVAL_MS: u64 = 1000;
