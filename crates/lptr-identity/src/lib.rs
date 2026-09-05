//! Device identity, key storage, and Device ID derivation for LoopTier.
//!
//! This crate owns the X25519 key pair, the self-certifying Device ID, and the
//! `KeyStore` trait with a file-based backend. It also owns the
//! [`DeviceSigner`] interface that holds the P-256 identity key.

pub mod device_id;
pub mod keystore;
pub mod signer;
pub mod software_signer;

pub use device_id::{DeviceId, ParseIdError};
pub use keystore::{DeviceIdentity, FileKeyStore, KeyStore, KeyStoreError};
pub use signer::{DeviceSigner, KeyResidency, SignError, SpkiDer};
pub use software_signer::SoftwareSigner;
