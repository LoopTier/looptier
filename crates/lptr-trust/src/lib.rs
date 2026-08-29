//! Trust store, pairing state machine, emoji verification, and failure counter.
//!
//! This crate owns the pairing lifecycle, the SAS emoji verification, the
//! on-disk trust store, and the escalating failure counter. It implements the
//! [`XxGate`] and [`KnownKeys`] callback traits so the secure channel can
//! delegate trust decisions.

pub mod pairing;
pub mod sanitize;
pub mod store;
pub mod verify;
pub mod wire;

use lptr_identity::DeviceId;
use lptr_secure::{KnownKeys, XxGate};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// XxGate implementation
// ---------------------------------------------------------------------------

/// Gate for XX handshakes that checks pairing readiness.
///
/// Accepts an XX handshake only when a pairing slot is free and no cooldown
/// is active on the target side.
pub struct TrustXxGate {
    /// Shared pairing manager state.
    manager: Arc<Mutex<pairing::PairingManager>>,
}

impl TrustXxGate {
    /// Create a new gate backed by the given pairing manager.
    pub fn new(manager: Arc<Mutex<pairing::PairingManager>>) -> Self {
        Self { manager }
    }
}

impl XxGate for TrustXxGate {
    fn may_accept_xx(&self) -> bool {
        let mgr = match self.manager.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        mgr.may_accept_xx()
    }
}

// ---------------------------------------------------------------------------
// KnownKeys implementation
// ---------------------------------------------------------------------------

/// Lookup for paired static keys backed by the trust store.
pub struct TrustKnownKeys {
    /// Shared trust store.
    store: Arc<Mutex<store::TrustStore>>,
}

impl TrustKnownKeys {
    /// Create a new lookup backed by the given trust store.
    pub fn new(store: Arc<Mutex<store::TrustStore>>) -> Self {
        Self { store }
    }
}

impl KnownKeys for TrustKnownKeys {
    fn is_known(&self, static_key: &[u8; 32]) -> bool {
        let st = match self.store.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let peer_id = DeviceId::from_public_key(static_key);
        st.get(&peer_id).is_some()
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from the trust layer.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// An I/O error on the trust store or pairing state file.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// The trust store file is corrupt.
    #[error("trust store corrupt: {detail}")]
    Corrupt {
        /// What is wrong.
        detail: String,
    },

    /// A pairing request is already pending in the given direction.
    #[error("a request is already pending")]
    AlreadyPending,

    /// The target Point is already paired.
    #[error("the target is already paired")]
    AlreadyPaired,

    /// The cooldown is active.
    #[error("cooldown active: {remaining_secs} seconds remain")]
    CooldownActive {
        /// Seconds left in the cooldown.
        remaining_secs: u64,
    },

    /// The request ID is not found or has expired.
    #[error("request not found: {id}")]
    RequestNotFound {
        /// The request ID that was looked up.
        id: String,
    },

    /// The request is not in the correct state for the operation.
    #[error("request {id} is in state {state}, expected {expected}")]
    WrongState {
        /// The request ID.
        id: String,
        /// The current state label.
        state: String,
        /// The expected state label.
        expected: String,
    },

    /// The verification pick was wrong.
    #[error("wrong verification pick")]
    WrongPick,

    /// The verification window expired.
    #[error("verification timed out")]
    VerificationTimeout,

    /// The peer binding check failed (the remote static key does not match
    /// the expected Device ID).
    #[error("peer binding check failed")]
    PeerBindingMismatch,

    /// The trust store file has loose permissions.
    #[error("file {path} has mode {actual:04o}; group and other access must be removed")]
    LoosePermissions {
        /// Path to the file.
        path: String,
        /// The actual mode bits.
        actual: u32,
    },
}
