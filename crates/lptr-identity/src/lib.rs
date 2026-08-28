//! Device identity, key storage, and Device ID derivation for LoopTier.
//!
//! This crate owns the X25519 key pair, the self-certifying Device ID, and the
//! `KeyStore` trait with a file-based backend.

pub mod device_id;
pub mod keystore;

pub use device_id::{DeviceId, ParseIdError};
pub use keystore::{DeviceIdentity, FileKeyStore, KeyStore, KeyStoreError};
