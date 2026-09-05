//! Trust store, pairing state machine, emoji verification, and failure counter.
//!
//! This crate owns the pairing lifecycle, the SAS emoji verification, the
//! on-disk trust store, and the escalating failure counter. It implements the
//! [`TrustLookup`] and [`PairingGate`] traits so the secure channel can
//! delegate trust decisions.

pub mod pairing;
pub mod sanitize;
pub mod store;
pub mod verify;
pub mod wire;

use lptr_identity::DeviceId;
use lptr_secure::{PairingGate, TrustLookup, TrustState};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// PairingGate implementation
// ---------------------------------------------------------------------------

/// The pairing gate of the service, backed by the pairing manager.
///
/// The gate opens only when no cooldown runs and the inbound slot is free.
pub struct TrustPairingGate {
    /// Shared pairing manager state.
    manager: Arc<Mutex<pairing::PairingManager>>,
}

impl TrustPairingGate {
    /// Create a new gate backed by the given pairing manager.
    pub fn new(manager: Arc<Mutex<pairing::PairingManager>>) -> Self {
        Self { manager }
    }
}

impl PairingGate for TrustPairingGate {
    fn may_pair_now(&self) -> bool {
        // A poisoned lock closes the gate.
        match self.manager.lock() {
            Ok(mgr) => mgr.may_pair_now(),
            Err(_) => false,
        }
    }
}

// ---------------------------------------------------------------------------
// TrustLookup implementation
// ---------------------------------------------------------------------------

/// The trust store as the secure channel sees it.
///
/// The lookup takes the SubjectPublicKeyInfo DER of the peer. It derives the
/// Device ID, reads the record, and compares the pinned key with the key of
/// the connection.
///
/// The store keeps no record of a removed peer, so a removed key answers
/// [`TrustState::Unknown`]. The listener refuses it in the same way as a key
/// it never saw.
pub struct TrustPeerLookup {
    /// Shared trust store.
    store: Arc<Mutex<store::TrustStore>>,
}

impl TrustPeerLookup {
    /// Create a new lookup backed by the given trust store.
    pub fn new(store: Arc<Mutex<store::TrustStore>>) -> Self {
        Self { store }
    }
}

impl TrustLookup for TrustPeerLookup {
    fn lookup(&self, spki_der: &[u8]) -> TrustState {
        // A poisoned lock knows no peer.
        let st = match self.store.lock() {
            Ok(g) => g,
            Err(_) => return TrustState::Unknown,
        };
        let peer_id = DeviceId::from_spki(spki_der);
        match st.get(&peer_id) {
            // The record pins the key. A record whose key differs from the
            // key of this connection admits nothing.
            Some(record) if record.public_key_spki.as_bytes() == spki_der => TrustState::Known,
            _ => TrustState::Unknown,
        }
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

    /// The trust file holds the retired version 1 schema.
    ///
    /// The service refuses to start. It converts no record. The user moves
    /// the three named items away and pairs again.
    #[error(
        "the trust store is in the retired version 1 form. Move these three \
         items away, then start the service again: {identity_dir}, \
         {trust_file}, {paths_file}. The network profiles stay."
    )]
    IdentityV1 {
        /// Path to the identity directory.
        identity_dir: PathBuf,
        /// Path to the trust file.
        trust_file: PathBuf,
        /// Path to the path hint file.
        paths_file: PathBuf,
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

    /// The listener refused this device after the handshake.
    ///
    /// The listener checks the dialer key after the dialer finished its own
    /// handshake. The refusal reaches the dialer on the first read or write
    /// of the pairing stream. It is a refusal of the peer, not a local
    /// fault, so it keeps its own variant.
    #[error("the peer rejected the connection")]
    PeerRejected,

    /// The connection ended before the first frame of the target.
    ///
    /// The target closed the connection, reset it, or sent no frame in
    /// time. The pairing flow never began, so the caller reports a failed
    /// dial and not a local fault.
    #[error("the dial failed: {detail}")]
    DialFailed {
        /// What the stream reported.
        detail: String,
    },

    /// The trust store file has loose permissions.
    #[error("file {path} has mode {actual:04o}; group and other access must be removed")]
    LoosePermissions {
        /// Path to the file.
        path: String,
        /// The actual mode bits.
        actual: u32,
    },
}
