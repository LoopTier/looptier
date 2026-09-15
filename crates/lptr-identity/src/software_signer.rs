//! The software signer: a P-256 private key in process memory.
//!
//! This is the only signer backend of the core. It keeps the private key in
//! the crypto provider and exports it as a PKCS#8 document for the identity
//! file. A hardware backend replaces this module and keeps the same
//! [`DeviceSigner`] interface.

use std::fmt;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::pkcs8::Document;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use crate::signer::{DeviceSigner, KeyResidency, SignError, SpkiDer};

/// A device signer with the P-256 private key in process memory.
///
/// The signer holds the private key of the crypto provider. It caches the
/// SubjectPublicKeyInfo DER, so [`DeviceSigner::public_key`] cannot fail.
pub struct SoftwareSigner {
    /// The P-256 private key. It signs with ECDSA, SHA-256, and DER output.
    key_pair: EcdsaKeyPair,
    /// The public key as SubjectPublicKeyInfo DER, read once at construction.
    public_key: SpkiDer,
}

impl SoftwareSigner {
    /// Create a signer with a new random P-256 private key.
    pub fn generate() -> Result<Self, SignError> {
        let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .map_err(|_| SignError::KeyCreationFailed)?;
        Self::from_key_pair(key_pair)
    }

    /// Load a signer from an unencrypted PKCS#8 version 1 document.
    ///
    /// The caller owns the input bytes. The caller must clear them after this
    /// call. This function keeps no reference to the input.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, SignError> {
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der)
            .map_err(|_| SignError::InvalidKey)?;
        Self::from_key_pair(key_pair)
    }

    /// Export the private key as a PKCS#8 version 1 document.
    ///
    /// The document clears its own bytes when it drops. The identity file
    /// writer encodes the bytes with base64 and drops the document at once.
    pub fn to_pkcs8(&self) -> Result<Document, SignError> {
        self.key_pair
            .to_pkcs8v1()
            .map_err(|_| SignError::ExportFailed)
    }

    /// Build the signer and read the public key once.
    fn from_key_pair(key_pair: EcdsaKeyPair) -> Result<Self, SignError> {
        let der =
            AsDer::as_der(key_pair.public_key()).map_err(|_| SignError::PublicKeyUnavailable)?;
        let public_key = SpkiDer::from(der.as_ref().to_vec());
        Ok(Self {
            key_pair,
            public_key,
        })
    }
}

impl DeviceSigner for SoftwareSigner {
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
        KeyResidency::Software
    }
}

impl fmt::Debug for SoftwareSigner {
    /// Print the type name and the residency word only.
    ///
    /// The output holds no key material, public or private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareSigner")
            .field("residency", &KeyResidency::Software.as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use data_encoding::BASE64;

    use super::*;

    /// A PKCS#8 round trip keeps the same public key.
    #[test]
    fn pkcs8_roundtrip_keeps_the_public_key() {
        let signer = SoftwareSigner::generate().expect("generate must succeed");
        let document = signer.to_pkcs8().expect("export must succeed");
        let loaded = SoftwareSigner::from_pkcs8(document.as_ref()).expect("load must succeed");
        assert_eq!(
            signer.public_key(),
            loaded.public_key(),
            "the loaded signer must hold the same public key"
        );
    }

    /// The public key is a 91-byte P-256 SubjectPublicKeyInfo.
    #[test]
    fn public_key_is_a_p256_spki() {
        let signer = SoftwareSigner::generate().expect("generate must succeed");
        let spki = signer.public_key();
        assert_eq!(spki.as_bytes().len(), 91, "a P-256 SPKI has 91 bytes");
        // SEQUENCE, id-ecPublicKey with prime256v1, BIT STRING, point marker.
        let prefix: [u8; 27] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        assert_eq!(
            &spki.as_bytes()[..27],
            &prefix,
            "the SPKI header must match"
        );
    }

    /// A signature verifies against the public key, and a changed message
    /// fails.
    #[test]
    fn sign_and_verify() {
        let signer = SoftwareSigner::generate().expect("generate must succeed");
        let message = b"the message under test";
        let signature = signer.sign(message).expect("sign must succeed");

        let spki = signer.public_key();
        let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, spki.as_bytes());
        public
            .verify(message, &signature)
            .expect("the signature must verify");
        assert!(
            public.verify(b"another message", &signature).is_err(),
            "a changed message must fail"
        );
    }

    /// A corrupt PKCS#8 document is refused.
    #[test]
    fn corrupt_pkcs8_is_refused() {
        let signer = SoftwareSigner::generate().expect("generate must succeed");
        let document = signer.to_pkcs8().expect("export must succeed");
        let mut bytes = document.as_ref().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert_eq!(
            SoftwareSigner::from_pkcs8(&bytes).unwrap_err(),
            SignError::InvalidKey,
            "a changed document must fail"
        );
        assert_eq!(
            SoftwareSigner::from_pkcs8(&[]).unwrap_err(),
            SignError::InvalidKey,
            "an empty document must fail"
        );
    }

    /// The `Debug` output holds no part of the PKCS#8 document.
    #[test]
    fn debug_holds_no_key_bytes() {
        let signer = SoftwareSigner::generate().expect("generate must succeed");
        let document = signer.to_pkcs8().expect("export must succeed");
        let raw = document.as_ref().to_vec();
        let base64 = BASE64.encode(&raw);
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();

        let text = format!("{signer:?}");
        assert!(
            text.contains("SoftwareSigner") && text.contains("software"),
            "the output must name the type and the residency: {text}"
        );
        assert!(
            !text.contains(&base64),
            "the output must hold no base64 key"
        );
        assert!(!text.contains(&hex), "the output must hold no hex key");
        // A 4-byte window of the raw key must not appear in any form.
        for window in raw.windows(4) {
            let window_hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
            assert!(
                !text.contains(&window_hex),
                "the output must hold no key fragment"
            );
        }
    }
}
