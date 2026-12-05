//! The TLS 1.3 secure channel of LoopTier.
//!
//! This crate owns the channel: the TLS configuration, the peer policy, the
//! handshake drivers, the session lifecycle, and the multiplexer. Both ends
//! present a raw public key (RFC 7250). The trust layer enters through the
//! [`TrustLookup`] and [`LinkGate`] traits.
//!
//! The inner frame protocol runs on the TLS byte stream. A frame is a
//! length prefix, an inner header, and a body. The TLS record layer carries
//! the encryption, the replay protection, and the key updates.
//!
//! The dialer declares its intent in the preamble: a link dial or a linked
//! dial. The listener holds one configuration for each intent and selects one
//! before any TLS byte.

pub mod config;
pub mod handshake;
pub mod keyupdate;
pub mod mux;
pub mod provider;
pub mod session;
pub mod signer_key;
#[cfg(test)]
mod test_log;
pub mod verifier;

pub use config::{
    ALPN_V2, AlpnGatedResolver, SERVER_NAME_LABEL, ServerConfigs, client_config, require_alpn_v2,
    server_config, server_name,
};
#[cfg(any(test, feature = "test-util"))]
pub use handshake::accept_as_version;
pub use handshake::{HandshakeOutcome, accept, accept_from, accept_from_ip, connect};
/// The stream adapter that refuses every key refresh. Test use only.
#[cfg(any(test, feature = "test-util"))]
pub use keyupdate::NoTrafficKeys;
/// The stream adapter that holds the flush of a key update. Test use only.
#[cfg(any(test, feature = "test-util"))]
pub use keyupdate::StallAfterRefresh;
pub use keyupdate::{BYTES_TRIGGER, KeyUpdatePolicy, TIME_TRIGGER, TrafficKeys};
/// The dial intent of the preamble. The listener selects its policy by it.
pub use lptr_proto::DialKind;
/// The window of one gated stream and the charge of one DATA frame.
///
/// A receiver sizes its queue with [`lptr_proto::MAX_FRAMES_IN_WINDOW`].
pub use lptr_proto::{INITIAL_STREAM_CREDIT, MAX_FRAMES_IN_WINDOW, MIN_DATA_CHARGE};
pub use provider::{crypto_provider, install_default_provider};
pub use signer_key::{SIGNATURE_SCHEME, SignerKey, certified_key};
pub use verifier::{
    ClientPolicy, LinkGate, PeerVerifier, RefusalReason, SessionMode, TrustLookup, TrustState,
    is_p256_spki,
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from the secure channel.
#[derive(Debug, thiserror::Error)]
pub enum SecureError {
    /// The preamble is invalid.
    #[error("protocol error: {0}")]
    Proto(#[from] lptr_proto::ProtoError),

    /// The TLS handshake failed.
    #[error("handshake failed: {detail}")]
    HandshakeFailed {
        /// A description of the failure.
        detail: String,
    },

    /// The listener refused the peer of this connection.
    ///
    /// The listener logs the reason. The peer sees one alert for every
    /// reason, so the alert leaks no trust-store state.
    #[error("the peer is not admitted: {reason}")]
    PeerRefused {
        /// Why the listener refused the peer.
        reason: verifier::RefusalReason,
    },

    /// The listener refused this dialer after the handshake.
    ///
    /// The dialer reads the `access_denied` alert on its first read.
    #[error("the peer rejected the connection")]
    PeerRejected,

    /// The listener answered the preamble with its own wire version.
    ///
    /// The answer comes before TLS, so no key signs it. The dialer takes
    /// it as advice only: it changes no state and no trust record.
    #[error("the peer speaks wire version {theirs}")]
    PeerVersion {
        /// The wire version of the listener.
        theirs: u8,
    },

    /// The peer key does not match the intended Device ID.
    #[error("peer binding check failed: the peer key does not match the target device")]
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

    /// The peer key is missing or has the wrong form.
    #[error("the peer key is missing or is not a P-256 key")]
    BadPeerKey,

    /// The TLS exporter did not give the SAS material.
    #[error("the SAS material is not available")]
    ExporterFailed,

    /// The TLS stack refused to refresh the traffic keys.
    #[error("the traffic key update failed: {detail}")]
    KeyUpdateFailed {
        /// A description of the failure.
        detail: String,
    },

    /// A frame payload exceeds the maximum size.
    #[error("payload too large: {len} bytes exceeds the {max} byte limit")]
    PayloadTooLarge {
        /// The actual payload length.
        len: usize,
        /// The maximum allowed length.
        max: usize,
    },

    /// The Session drains, so it takes no new stream.
    ///
    /// The loser of a simultaneous dial keeps its open streams until they
    /// end. A new stream goes to the active Session of the peer.
    #[error("the session drains and takes no new stream")]
    SessionDraining,

    /// The send credit of a stream is too small for the data.
    ///
    /// The sender waits for the CREDIT of the peer. The error stops the
    /// frame; it does not close the session.
    #[error("stream {stream_id}: {len} bytes over a send credit of {credit}")]
    NoSendCredit {
        /// The stream that carries the data.
        stream_id: u32,
        /// The length of the data.
        len: usize,
        /// The credit that is left on that stream.
        credit: u32,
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

/// Number of ping probes sent by `point ping`.
pub const PING_PROBE_COUNT: u32 = 4;

/// Interval between ping probes in milliseconds.
pub const PING_INTERVAL_MS: u64 = 1000;
