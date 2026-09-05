//! The bridge from the device signer to the TLS signing hook.
//!
//! rustls asks a `SigningKey` for a signer over the handshake transcript.
//! [`SignerKey`] answers with the device signer. The private key stays behind
//! the signer interface, so a hardware backend needs no change here.
//!
//! The channel uses raw public keys (RFC 7250). The certificate entry of the
//! key is the SubjectPublicKeyInfo DER, not an X.509 certificate.

use std::sync::Arc;

use lptr_identity::DeviceSigner;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// The one signature scheme of the channel: ECDSA P-256 with SHA-256.
pub const SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

/// A `rustls` signing key over a [`DeviceSigner`].
///
/// The key answers for the scheme `ecdsa_secp256r1_sha256` only. It refuses
/// every other scheme, so the handshake never asks the device signer for a
/// signature it cannot make.
pub struct SignerKey(Arc<dyn DeviceSigner>);

impl SignerKey {
    /// Wrap a device signer for the TLS stack.
    pub fn new(signer: Arc<dyn DeviceSigner>) -> Self {
        Self(signer)
    }
}

impl SigningKey for SignerKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SIGNATURE_SCHEME) {
            Some(Box::new(EcdsaP256Signer(Arc::clone(&self.0))))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(
            self.0.public_key().into_bytes(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl std::fmt::Debug for SignerKey {
    /// Print the type name and the key residency only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerKey")
            .field("residency", &self.0.residency().as_str())
            .finish_non_exhaustive()
    }
}

/// The chosen signer for one handshake.
struct EcdsaP256Signer(Arc<dyn DeviceSigner>);

impl Signer for EcdsaP256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0
            .sign(message)
            .map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        SIGNATURE_SCHEME
    }
}

impl std::fmt::Debug for EcdsaP256Signer {
    /// Print the type name and the key residency only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaP256Signer")
            .field("residency", &self.0.residency().as_str())
            .finish_non_exhaustive()
    }
}

/// Build the raw public key that both ends present in the handshake.
///
/// The certificate list holds one entry: the SubjectPublicKeyInfo DER of the
/// device key. That is the raw public key form of RFC 7250.
pub fn certified_key(signer: Arc<dyn DeviceSigner>) -> Arc<CertifiedKey> {
    let spki = signer.public_key().into_bytes();
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki)],
        Arc::new(SignerKey::new(signer)),
    ))
}

#[cfg(test)]
mod tests {
    use lptr_identity::SoftwareSigner;
    use rustls::DigitallySignedStruct;
    use rustls::crypto::verify_tls13_signature_with_raw_key;
    use rustls::internal::msgs::codec::{Codec, Reader};

    use super::*;
    use crate::crypto_provider;

    /// Build a signer key over a fresh software key.
    fn test_key() -> (SignerKey, Vec<u8>) {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let spki = signer.public_key().into_bytes();
        (SignerKey::new(signer), spki)
    }

    /// Build the `DigitallySignedStruct` that the handshake carries.
    ///
    /// The wire form is the scheme and then the signature with a two-byte
    /// length. The public constructor is crate private, so the test decodes
    /// the wire form instead.
    fn signed_struct(scheme: SignatureScheme, signature: &[u8]) -> DigitallySignedStruct {
        let mut encoded = Vec::new();
        scheme.encode(&mut encoded);
        let length = u16::try_from(signature.len()).expect("a signature fits in two bytes");
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(signature);
        DigitallySignedStruct::read(&mut Reader::init(&encoded))
            .expect("the encoded form must decode")
    }

    /// The key answers for P-256 only.
    #[test]
    fn choose_scheme_takes_p256_only() {
        let (key, _spki) = test_key();
        assert_eq!(key.algorithm(), SignatureAlgorithm::ECDSA);

        let chosen = key
            .choose_scheme(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ])
            .expect("a list with P-256 must give a signer");
        assert_eq!(chosen.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);

        assert!(
            key.choose_scheme(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
            ])
            .is_none(),
            "a list without P-256 must give no signer"
        );
        assert!(
            key.choose_scheme(&[]).is_none(),
            "an empty list must give no signer"
        );
    }

    /// A signature made through the key verifies as a TLS 1.3 raw-key
    /// signature.
    #[test]
    fn signature_verifies_with_the_raw_key() {
        let (key, spki) = test_key();
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("P-256 must give a signer");

        let message = b"the transcript under test";
        let signature = signer.sign(message).expect("sign must succeed");
        let signed = signed_struct(SignatureScheme::ECDSA_NISTP256_SHA256, &signature);

        let provider = crypto_provider();
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki.as_slice()),
            &signed,
            &provider.signature_verification_algorithms,
        )
        .expect("the signature must verify against the raw public key");

        assert!(
            verify_tls13_signature_with_raw_key(
                b"another transcript",
                &SubjectPublicKeyInfoDer::from(spki.as_slice()),
                &signed,
                &provider.signature_verification_algorithms,
            )
            .is_err(),
            "a changed message must fail"
        );
    }

    /// The key reports the SubjectPublicKeyInfo of the device key.
    #[test]
    fn public_key_is_the_device_spki() {
        let (key, spki) = test_key();
        let reported = key.public_key().expect("the key must report an SPKI");
        assert_eq!(reported.as_ref(), spki.as_slice());
    }

    /// The certified key presents the SPKI as its single certificate entry.
    #[test]
    fn certified_key_presents_the_spki() {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let spki = signer.public_key().into_bytes();
        let certified = certified_key(signer);
        assert_eq!(certified.cert.len(), 1, "the list holds one entry");
        assert_eq!(certified.cert[0].as_ref(), spki.as_slice());
        assert_eq!(certified.key.algorithm(), SignatureAlgorithm::ECDSA);
    }

    /// The `Debug` output holds no signature and no key bytes.
    #[test]
    fn debug_holds_no_key_bytes() {
        let (key, spki) = test_key();
        let text = format!("{key:?}");
        assert!(text.contains("SignerKey") && text.contains("software"));
        let hex: String = spki.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!text.contains(&hex), "the output must hold no key bytes");
    }
}
