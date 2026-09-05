//! The device signer interface.
//!
//! The private key of a Device stays behind the [`DeviceSigner`] trait. A
//! caller sees the public key, a signature, and the key residency. No
//! operation returns private key bytes.
//!
//! One backend implements the trait for each key store. The software backend
//! is [`crate::software_signer::SoftwareSigner`]. A hardware backend, such as
//! the Apple Secure Enclave, implements the same three operations.

use std::fmt;

/// The SubjectPublicKeyInfo DER of a public key (RFC 5280, section 4.1.2.7).
///
/// The bytes are public data. The TLS certificate message carries them as a
/// raw public key (RFC 7250). The Device ID is the hash of the same bytes.
/// The type needs no redaction.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SpkiDer(Vec<u8>);

impl SpkiDer {
    /// Return the DER bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Return the DER bytes and drop the wrapper.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for SpkiDer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SpkiDer {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Where the private key of a Device lives.
///
/// The value reaches the user through `point self`. The words are part of the
/// user interface, so they must not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyResidency {
    /// The private key lives in process memory and in the identity file.
    Software,
    /// The private key lives in the Apple Secure Enclave.
    SecureEnclave,
}

impl KeyResidency {
    /// Return the user-visible word for this residency.
    ///
    /// The words are `software` and `secure-enclave`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::SecureEnclave => "secure-enclave",
        }
    }
}

impl fmt::Display for KeyResidency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors from a device signer.
///
/// No message holds key material. A backend must not put a key, a signature,
/// or a part of either into an error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The signer could not sign the message.
    #[error("the signer failed to sign the message")]
    SignFailed,

    /// The signer could not create a key pair.
    #[error("the signer failed to create a key pair")]
    KeyCreationFailed,

    /// The key material is not a valid P-256 private key.
    #[error("the key material is not a valid P-256 private key")]
    InvalidKey,

    /// The signer could not export the private key.
    #[error("the signer failed to export the private key")]
    ExportFailed,

    /// The signer could not read its own public key.
    #[error("the signer failed to read the public key")]
    PublicKeyUnavailable,
}

/// The signing interface of one Device key.
///
/// The trait has three operations and no more. It gives no access to private
/// key bytes.
///
/// [`sign`](DeviceSigner::sign) follows three rules:
///
/// 1. The call is synchronous.
/// 2. The call needs no user interaction.
/// 3. Concurrent calls on one signer are allowed.
///
/// A backend that cannot keep these rules does not belong behind this trait.
pub trait DeviceSigner: Send + Sync {
    /// Return the SubjectPublicKeyInfo DER of the public key.
    fn public_key(&self) -> SpkiDer;

    /// Sign the message with ECDSA P-256 and SHA-256.
    ///
    /// The signer hashes the message itself. The result is an ASN.1 DER
    /// `Ecdsa-Sig-Value`, the form that TLS 1.3 needs for
    /// `ecdsa_secp256r1_sha256`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;

    /// Return where the private key lives.
    fn residency(&self) -> KeyResidency;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

    use super::*;
    use crate::software_signer::SoftwareSigner;

    /// A signer that answers without a key. It proves the trait shape only.
    #[derive(Debug)]
    struct StubSigner;

    impl DeviceSigner for StubSigner {
        fn public_key(&self) -> SpkiDer {
            SpkiDer::from(Vec::new())
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Err(SignError::SignFailed)
        }

        fn residency(&self) -> KeyResidency {
            KeyResidency::Software
        }
    }

    /// Call the three operations through a generic bound.
    ///
    /// The bound `T: DeviceSigner + Send + Sync` fails to compile when the
    /// trait loses a method or a marker.
    fn call_all<T: DeviceSigner + Send + Sync>(signer: &T) -> KeyResidency {
        let _ = signer.public_key();
        let _ = signer.sign(b"message");
        signer.residency()
    }

    /// The trait has the three operations, it is `Send + Sync` and object
    /// safe, and it allows concurrent signatures.
    #[test]
    fn trait_shape() {
        assert_eq!(call_all(&StubSigner), KeyResidency::Software);

        // Object safety: the trait works behind a shared pointer.
        let shared: Arc<dyn DeviceSigner> = Arc::new(StubSigner);
        assert_eq!(shared.residency(), KeyResidency::Software);
        assert!(shared.public_key().as_bytes().is_empty());
        assert_eq!(shared.sign(b"message"), Err(SignError::SignFailed));

        // Ten threads sign with one shared software signer at the same time.
        let signer: Arc<dyn DeviceSigner> =
            Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let spki = signer.public_key();
        let mut handles = Vec::new();
        for index in 0..10u8 {
            let signer = Arc::clone(&signer);
            handles.push(std::thread::spawn(move || {
                let message = [index; 32];
                let signature = signer.sign(&message).expect("sign must succeed");
                (message, signature)
            }));
        }
        for handle in handles {
            let (message, signature) = handle.join().expect("the thread must finish");
            // The verifier takes the SPKI DER of the P-256 key.
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, spki.as_bytes())
                .verify(&message, &signature)
                .expect("every signature must verify");
        }
    }

    /// The residency words are the words of the user interface.
    #[test]
    fn residency_words() {
        assert_eq!(KeyResidency::Software.as_str(), "software");
        assert_eq!(KeyResidency::SecureEnclave.as_str(), "secure-enclave");
        assert_eq!(KeyResidency::Software.to_string(), "software");
        assert_eq!(KeyResidency::SecureEnclave.to_string(), "secure-enclave");
    }

    /// The SPKI wrapper gives the same bytes back.
    #[test]
    fn spki_der_roundtrip() {
        let bytes = vec![0x30, 0x59, 0x30, 0x13];
        let spki = SpkiDer::from(bytes.clone());
        assert_eq!(spki.as_bytes(), bytes.as_slice());
        assert_eq!(spki.as_ref(), bytes.as_slice());
        assert_eq!(spki.clone().into_bytes(), bytes);
        assert_eq!(spki, SpkiDer::from(bytes));
    }

    /// Every error carries a fixed message and no data field.
    ///
    /// A variant without a field cannot hold key material.
    #[test]
    fn error_messages_are_fixed() {
        assert_eq!(
            SignError::SignFailed.to_string(),
            "the signer failed to sign the message"
        );
        assert_eq!(
            SignError::KeyCreationFailed.to_string(),
            "the signer failed to create a key pair"
        );
        assert_eq!(
            SignError::InvalidKey.to_string(),
            "the key material is not a valid P-256 private key"
        );
        assert_eq!(
            SignError::ExportFailed.to_string(),
            "the signer failed to export the private key"
        );
        assert_eq!(
            SignError::PublicKeyUnavailable.to_string(),
            "the signer failed to read the public key"
        );
    }
}
