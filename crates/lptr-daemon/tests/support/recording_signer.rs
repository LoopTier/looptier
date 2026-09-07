//! A device signer that keeps every signature it made.
//!
//! The channel gives no interface for the signature bytes of a handshake.
//! A leak scan needs them, so this signer wraps another one and keeps each
//! DER signature. The wrapped signer lives outside the identity crate, so
//! the scan runs on the same shape as a real App.

use std::sync::{Arc, Mutex};

use lptr_identity::{DeviceSigner, KeyResidency, SignError, SpkiDer};

/// The signer type name that the identity file records.
pub const RECORDING_SIGNER_TYPE: &str = "recording-test";

/// A signer that keeps every signature of its inner signer.
pub struct RecordingSigner {
    /// The signer that holds the key and makes the signature.
    inner: Arc<dyn DeviceSigner>,
    /// Every DER signature, in the order of production.
    signatures: Mutex<Vec<Vec<u8>>>,
}

impl RecordingSigner {
    /// Wrap one signer.
    pub fn new(inner: Arc<dyn DeviceSigner>) -> Self {
        Self {
            inner,
            signatures: Mutex::new(Vec::new()),
        }
    }

    /// Return every signature that this signer made.
    pub fn signatures(&self) -> Vec<Vec<u8>> {
        self.signatures
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }
}

impl DeviceSigner for RecordingSigner {
    fn public_key(&self) -> SpkiDer {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let signature = self.inner.sign(message)?;
        if let Ok(mut kept) = self.signatures.lock() {
            kept.push(signature.clone());
        }
        Ok(signature)
    }

    fn residency(&self) -> KeyResidency {
        self.inner.residency()
    }
}
