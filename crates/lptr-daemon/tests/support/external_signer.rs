//! A device signer that lives outside the identity crate.
//!
//! The signer stands for the App of a platform. It owns the private key,
//! it keeps its own store, and it never gives the key to the core. The
//! core sees the three operations of the interface only.
//!
//! The key store of this signer is one file with the PKCS#8 document of
//! the key. A real App uses a hardware store instead. The place of the key
//! does not change what the core sees.

use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use lptr_identity::{DeviceSigner, KeyResidency, SignError, SpkiDer};

/// The signer type name that the identity file records.
pub const EXTERNAL_SIGNER_TYPE: &str = "external-test";

/// The file name of the key store of this signer.
const KEY_FILE: &str = "external-signer.key";

/// A P-256 signer with its own key store.
pub struct ExternalSigner {
    /// The key pair of the crypto provider.
    key_pair: EcdsaKeyPair,
    /// The public key as SubjectPublicKeyInfo DER.
    public_key: SpkiDer,
}

impl ExternalSigner {
    /// Load the key of `dir`, or create one when the store is empty.
    ///
    /// The store of this signer stands beside the data directory of the
    /// service. The service never reads it.
    pub fn open(dir: &Path) -> Result<Self, SignError> {
        let path = Self::key_path(dir);
        if path.exists() {
            let der = fs::read(&path).map_err(|_| SignError::InvalidKey)?;
            let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der)
                .map_err(|_| SignError::InvalidKey)?;
            return Self::from_key_pair(key_pair);
        }

        let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .map_err(|_| SignError::KeyCreationFailed)?;
        let document = key_pair.to_pkcs8v1().map_err(|_| SignError::ExportFailed)?;
        fs::create_dir_all(dir).map_err(|_| SignError::ExportFailed)?;
        fs::write(&path, document.as_ref()).map_err(|_| SignError::ExportFailed)?;
        Self::from_key_pair(key_pair)
    }

    /// Return the path of the key file inside `dir`.
    pub fn key_path(dir: &Path) -> PathBuf {
        dir.join(KEY_FILE)
    }

    /// Build the signer and read the public key once.
    fn from_key_pair(key_pair: EcdsaKeyPair) -> Result<Self, SignError> {
        let der =
            AsDer::as_der(key_pair.public_key()).map_err(|_| SignError::PublicKeyUnavailable)?;
        Ok(Self {
            key_pair,
            public_key: SpkiDer::from(der.as_ref().to_vec()),
        })
    }
}

impl DeviceSigner for ExternalSigner {
    fn public_key(&self) -> SpkiDer {
        self.public_key.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let rng = SystemRandom::new();
        let signature = self
            .key_pair
            .sign(&rng, message)
            .map_err(|_| SignError::SignFailed)?;
        Ok(signature.as_ref().to_vec())
    }

    fn residency(&self) -> KeyResidency {
        // The key of this signer lives in process memory, like the key of
        // the software backend. A hardware App answers `SecureEnclave`.
        KeyResidency::Software
    }
}
