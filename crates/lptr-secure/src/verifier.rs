//! The peer policy of the TLS channel.
//!
//! Both ends present a raw public key (RFC 7250). [`PeerVerifier`] carries the
//! policy that decides whether the key is acceptable. The server side answers
//! for the listener, and the client side answers for the dialer.
//!
//! The verifier decides accept or refuse only. It holds no per-connection
//! state, so one shared handle serves every connection. Every refusal returns
//! the same certificate error, so the alert leaks no state. A policy refusal
//! and a signature failure are not distinguishable.
//!
//! The listener holds one server verifier for each dial intent. The linked
//! verifier admits a key of the trust store. The link verifier admits any
//! P-256 key while the link gate is open. The mode of the session is the
//! dial intent, so no lookup follows the handshake.

use std::sync::Arc;

use lptr_identity::DeviceId;
use lptr_proto::DialKind;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::crypto_provider;
use crate::signer_key::SIGNATURE_SCHEME;

/// The byte length of a P-256 SubjectPublicKeyInfo in its canonical form.
///
/// The value is the 27-byte header of [`P256_SPKI_PREFIX`] and the 64 bytes of
/// the point coordinates.
pub const P256_SPKI_LEN: usize = 91;

/// The fixed header of a P-256 SubjectPublicKeyInfo in its canonical form.
///
/// The ASN.1 structure is:
///
/// ```text
/// SEQUENCE (0x30, 89 bytes)
///   SEQUENCE (0x30, 19 bytes)          -- AlgorithmIdentifier
///     OBJECT IDENTIFIER 1.2.840.10045.2.1     -- id-ecPublicKey
///     OBJECT IDENTIFIER 1.2.840.10045.3.1.7   -- prime256v1
///   BIT STRING (0x03, 66 bytes, 0 unused bits)
///     0x04                             -- uncompressed point marker
///     X (32 bytes) || Y (32 bytes)
/// ```
///
/// The header ends with the uncompressed point marker. The last 65 bytes of
/// the key are the SEC 1 point. Any other encoding is refused.
pub const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Return true when the bytes are a P-256 SubjectPublicKeyInfo.
///
/// The check is exact: the length and the header must match. The channel
/// accepts one key type, so a looser check would widen the attack surface.
pub fn is_p256_spki(spki_der: &[u8]) -> bool {
    spki_der.len() == P256_SPKI_LEN && spki_der.starts_with(&P256_SPKI_PREFIX)
}

/// What the trust store knows about a peer key.
///
/// A removal deletes the record, so a removed key answers `Unknown`. The
/// store keeps no third state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustState {
    /// The key belongs to a linked peer.
    Known,
    /// The trust store has no record of the key.
    Unknown,
}

/// The trust store as the channel sees it.
///
/// The trust layer implements this trait. The channel asks for one key at a
/// time and never changes the store.
pub trait TrustLookup: Send + Sync {
    /// Return what the trust store knows about the SubjectPublicKeyInfo DER.
    fn lookup(&self, spki_der: &[u8]) -> TrustState;
}

/// The link gate as the channel sees it.
///
/// The trust layer implements this trait. The gate is open only while the user
/// waits for a link. No cooldown runs, and one request is pending at most.
pub trait LinkGate: Send + Sync {
    /// Return true when the service may start a link right now.
    fn may_link_now(&self) -> bool;
}

/// How the dialer checks the key of the listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientPolicy {
    /// The Device ID of the listener key must equal this Device ID.
    Target(DeviceId),
    /// Any P-256 key is accepted, and its Device ID becomes the peer identity.
    ///
    /// The dial walk uses this policy for an overlay link that starts
    /// without a Device ID.
    Learn,
}

/// What a session may carry after the handshake.
///
/// The mode equals the dial intent of the preamble. The verifier of that
/// intent admitted the peer key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    /// The peer is in the trust store. The session carries every stream.
    Linked,
    /// The gate admitted the peer for a link. The session carries at
    /// most the link stream.
    LinkOnly,
}

impl From<DialKind> for SessionMode {
    /// The mode of a session is the intent that its dialer declared.
    fn from(kind: DialKind) -> Self {
        match kind {
            DialKind::Link => Self::LinkOnly,
            DialKind::Linked => Self::Linked,
        }
    }
}

/// Why the listener closed a connection.
///
/// The listener writes the word into its log. The peer never reads it: every
/// refusal reaches the peer as one alert. The words are diagnostics, not
/// protocol. Each word names one moment of the connection:
///
/// 1. `protocol_version_required`: the preamble named another protocol
///    version. The word names no version, so it stays right for every
///    later version.
/// 2. `bad_dial_kind`: the kind byte named no dial intent.
/// 3. `peer_unknown`: a linked dial came from a key with no trust record.
/// 4. `gate_closed`: a link dial met a closed link gate, or the
///    link layer refused the request after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// A linked dial carried a key that the trust store does not hold.
    PeerUnknown,
    /// The link gate refused the connection or the request.
    ///
    /// The verifier of a link dial reads the gate at the handshake. The
    /// link layer reads it again for the request itself. A cooldown or a
    /// pending request closes the gate at both moments.
    GateClosed,
    /// The preamble named another protocol version.
    ProtocolVersionRequired,
    /// The kind byte of the preamble named no dial intent.
    BadDialKind,
}

impl RefusalReason {
    /// Return the fixed log word of this reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PeerUnknown => "peer_unknown",
            Self::GateClosed => "gate_closed",
            Self::ProtocolVersionRequired => "protocol_version_required",
            Self::BadDialKind => "bad_dial_kind",
        }
    }
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The side that a verifier serves.
enum Role {
    /// The listener side: the policy of one dial intent decides.
    Server {
        /// The intent that this verifier serves.
        intent: DialKind,
        /// The trust store of the service.
        trust: Arc<dyn TrustLookup>,
        /// The link gate of the service.
        gate: Arc<dyn LinkGate>,
    },
    /// The dialer side: the dial policy decides.
    Client {
        /// The policy of this dial.
        policy: ClientPolicy,
    },
}

/// The peer policy of one service.
///
/// Build the listener side with [`PeerVerifier::server`] and the dialer side
/// with [`PeerVerifier::client`]. The type implements both `rustls` verifier
/// traits, and each side refuses the calls of the other side.
pub struct PeerVerifier {
    /// The side this verifier serves.
    role: Role,
    /// The provider that verifies the handshake signature.
    provider: Arc<CryptoProvider>,
}

impl PeerVerifier {
    /// Build the listener policy of one dial intent.
    ///
    /// A linked dial needs a key of the trust store. A link dial needs an
    /// open link gate. The gate admits a known key too. The link layer
    /// then answers that the peer is already linked.
    pub fn server(
        intent: DialKind,
        trust: Arc<dyn TrustLookup>,
        gate: Arc<dyn LinkGate>,
    ) -> Arc<Self> {
        Arc::new(Self {
            role: Role::Server {
                intent,
                trust,
                gate,
            },
            provider: crypto_provider(),
        })
    }

    /// Build the dialer policy for one dial.
    pub fn client(policy: ClientPolicy) -> Arc<Self> {
        Arc::new(Self {
            role: Role::Client { policy },
            provider: crypto_provider(),
        })
    }

    /// Check the raw public key and return its Device ID.
    ///
    /// The key must be a P-256 SubjectPublicKeyInfo. Every other key is
    /// refused.
    fn device_id_of(end_entity: &CertificateDer<'_>) -> Result<DeviceId, Error> {
        let spki = end_entity.as_ref();
        if !is_p256_spki(spki) {
            return Err(refusal());
        }
        Ok(DeviceId::from_spki(spki))
    }

    /// Verify a TLS 1.3 handshake signature against the raw public key.
    ///
    /// A bad signature gives the same refusal as a policy refusal. `rustls`
    /// maps its own signature error to the `decrypt_error` alert. That alert
    /// would tell the peer that the policy accepted its key, because the
    /// policy runs before the signature check. The verifier maps every
    /// signature failure to [`refusal`] instead.
    fn verify_raw_key_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if !is_p256_spki(cert.as_ref()) {
            return Err(refusal());
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
        .map_err(|_| refusal())
    }
}

/// The one refusal of the policy.
///
/// Every refusal reason gives this error, and `rustls` turns it into the
/// `access_denied` alert. A refused key, a bad signature, and a TLS 1.2
/// signature give the same alert. The peer learns nothing about the reason.
fn refusal() -> Error {
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

impl ClientCertVerifier for PeerVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let Role::Server {
            intent,
            trust,
            gate,
        } = &self.role
        else {
            return Err(refusal());
        };
        // The Device ID derivation also checks the key form.
        let device_id = Self::device_id_of(end_entity)?;
        let (admitted, reason) = match intent {
            // A linked dial needs a record. A removed peer has none.
            DialKind::Linked => (
                trust.lookup(end_entity.as_ref()) == TrustState::Known,
                RefusalReason::PeerUnknown,
            ),
            // A link dial needs an open gate. The key may be known: the
            // link layer then answers that the peer is already linked.
            DialKind::Link => (gate.may_link_now(), RefusalReason::GateClosed),
        };
        if admitted {
            return Ok(ClientCertVerified::assertion());
        }
        // The wire alert stays uniform. The listener names the reason in
        // its own log, with the short Device ID only.
        lptr_log::emit!(
            lptr_log::catalog::INBOUND_CONNECTION_CLOSED_PEER,
            reason = reason.as_str(),
            peer = lptr_log::ShortId::new(device_id.short())
        );
        Err(refusal())
    }

    /// Refuse a TLS 1.2 signature.
    ///
    /// The configuration enables TLS 1.3 only, so this call cannot happen in
    /// a real handshake. The refusal is the uniform one in any case.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(refusal())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_raw_key_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SIGNATURE_SCHEME]
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let Role::Client { policy } = &self.role else {
            return Err(refusal());
        };
        // The server name is never sent and never checked. The Device ID of
        // the key is the identity of the peer.
        let device_id = Self::device_id_of(end_entity)?;
        match policy {
            ClientPolicy::Target(expected) if device_id != *expected => Err(refusal()),
            ClientPolicy::Target(_) | ClientPolicy::Learn => Ok(ServerCertVerified::assertion()),
        }
    }

    /// Refuse a TLS 1.2 signature.
    ///
    /// The configuration enables TLS 1.3 only, so this call cannot happen in
    /// a real handshake. The refusal is the uniform one in any case.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(refusal())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_raw_key_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SIGNATURE_SCHEME]
    }
}

impl std::fmt::Debug for PeerVerifier {
    /// Print the side only. The output holds no key and no policy value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let side = match self.role {
            Role::Server { .. } => "server",
            Role::Client { .. } => "client",
        };
        f.debug_struct("PeerVerifier")
            .field("side", &side)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use lptr_identity::{DeviceSigner, SoftwareSigner};
    use rustls::internal::msgs::codec::{Codec, Reader};

    use super::*;
    use crate::test_log::{CaptureSubscriber, captured, lines};

    /// A trust store over a fixed set of keys.
    struct TestTrust {
        /// The keys that answer `Known`.
        known: Vec<Vec<u8>>,
    }

    impl TrustLookup for TestTrust {
        fn lookup(&self, spki_der: &[u8]) -> TrustState {
            if self.known.iter().any(|key| key == spki_der) {
                TrustState::Known
            } else {
                TrustState::Unknown
            }
        }
    }

    /// A link gate with a fixed answer.
    struct TestGate(bool);

    impl LinkGate for TestGate {
        fn may_link_now(&self) -> bool {
            self.0
        }
    }

    /// Return a fresh P-256 SubjectPublicKeyInfo.
    fn fresh_spki() -> Vec<u8> {
        SoftwareSigner::generate()
            .expect("generate must succeed")
            .public_key()
            .into_bytes()
    }

    /// Build a server verifier of one dial intent over the given key set.
    fn server_verifier(intent: DialKind, known: Vec<Vec<u8>>, open: bool) -> Arc<PeerVerifier> {
        PeerVerifier::server(
            intent,
            Arc::new(TestTrust { known }),
            Arc::new(TestGate(open)),
        )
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

    /// The time value that `rustls` passes to a verifier.
    fn now() -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_760_000_000))
    }

    /// The key check accepts a real key and refuses every other form.
    #[test]
    fn spki_check_accepts_p256_only() {
        let spki = fresh_spki();
        assert!(is_p256_spki(&spki), "a generated key must pass");
        assert_eq!(spki.len(), P256_SPKI_LEN);

        assert!(!is_p256_spki(&spki[..90]), "a short key must fail");

        let mut long = spki.clone();
        long.push(0x00);
        assert!(!is_p256_spki(&long), "a long key must fail");

        let mut altered = spki.clone();
        altered[1] ^= 0xFF;
        assert!(!is_p256_spki(&altered), "an altered header must fail");

        let mut point_marker = spki.clone();
        point_marker[26] = 0x02;
        assert!(
            !is_p256_spki(&point_marker),
            "a compressed point marker must fail"
        );

        assert!(!is_p256_spki(&[]), "an empty key must fail");
    }

    /// A linked dial needs a key of the trust store, gate or no gate.
    ///
    /// A removed peer keeps no record, so its key answers `Unknown` here.
    /// The open gate must not admit it: the dialer asked for a linked
    /// session.
    ///
    /// Falsification: admit an `Unknown` key on the linked arm of
    /// `verify_client_cert`. The two refusal assertions then go RED.
    #[test]
    fn linked_intent_admits_a_known_key_only() {
        let known = fresh_spki();
        let removed = fresh_spki();

        for gate_open in [false, true] {
            let verifier = server_verifier(DialKind::Linked, vec![known.clone()], gate_open);
            assert!(
                verifier
                    .verify_client_cert(&CertificateDer::from(known.clone()), &[], now())
                    .is_ok(),
                "a known key must pass a linked dial"
            );
            let error = verifier
                .verify_client_cert(&CertificateDer::from(removed.clone()), &[], now())
                .expect_err("a key without a record must fail a linked dial");
            assert!(matches!(
                error,
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            ));
        }
    }

    /// A link dial follows the gate for every key.
    ///
    /// The gate admits a known key too. The link layer then answers that
    /// the peer is already linked.
    ///
    /// Falsification: read the trust store on the link arm of
    /// `verify_client_cert`. The unknown-key assertion then goes RED.
    #[test]
    fn link_intent_follows_the_gate() {
        let known = fresh_spki();
        let unknown = fresh_spki();

        let open = server_verifier(DialKind::Link, vec![known.clone()], true);
        assert!(
            open.verify_client_cert(&CertificateDer::from(unknown.clone()), &[], now())
                .is_ok(),
            "an open gate must admit an unknown key"
        );
        assert!(
            open.verify_client_cert(&CertificateDer::from(known.clone()), &[], now())
                .is_ok(),
            "an open gate must admit a known key too"
        );

        let closed = server_verifier(DialKind::Link, vec![known.clone()], false);
        for key in [unknown, known] {
            let error = closed
                .verify_client_cert(&CertificateDer::from(key), &[], now())
                .expect_err("a closed gate must refuse a link dial");
            assert!(matches!(
                error,
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            ));
        }
    }

    /// A key that is not a P-256 SubjectPublicKeyInfo is refused.
    #[test]
    fn server_policy_refuses_a_foreign_key() {
        // The key is in the trust store, but its form is wrong.
        let foreign = vec![0x30u8; 91];
        let verifier = server_verifier(DialKind::Linked, vec![foreign.clone()], true);
        let error = verifier
            .verify_client_cert(&CertificateDer::from(foreign), &[], now())
            .expect_err("a foreign key form must fail");
        assert!(matches!(
            error,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ));
    }

    /// The target policy accepts the matching key only.
    #[test]
    fn client_target_policy() {
        let wanted = fresh_spki();
        let other = fresh_spki();
        let verifier = PeerVerifier::client(ClientPolicy::Target(DeviceId::from_spki(&wanted)));
        let name = ServerName::try_from("lptr").expect("the test name must parse");

        assert!(
            verifier
                .verify_server_cert(&CertificateDer::from(wanted), &[], &name, &[], now())
                .is_ok(),
            "the matching key must pass"
        );
        let error = verifier
            .verify_server_cert(&CertificateDer::from(other), &[], &name, &[], now())
            .expect_err("another key must fail");
        assert!(matches!(
            error,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ));
    }

    /// The learn policy accepts any P-256 key and refuses every other form.
    #[test]
    fn client_learn_policy() {
        let verifier = PeerVerifier::client(ClientPolicy::Learn);
        let name = ServerName::try_from("lptr").expect("the test name must parse");

        assert!(
            verifier
                .verify_server_cert(&CertificateDer::from(fresh_spki()), &[], &name, &[], now())
                .is_ok(),
            "the learn policy must accept a P-256 key"
        );
        let error = verifier
            .verify_server_cert(
                &CertificateDer::from(vec![0x30u8; 91]),
                &[],
                &name,
                &[],
                now(),
            )
            .expect_err("a foreign key form must fail");
        assert!(matches!(
            error,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ));
    }

    /// A verifier refuses the calls of the other side.
    #[test]
    fn each_side_refuses_the_other_role() {
        let spki = fresh_spki();
        let name = ServerName::try_from("lptr").expect("the test name must parse");

        let server = server_verifier(DialKind::Linked, vec![spki.clone()], true);
        assert!(
            ServerCertVerifier::verify_server_cert(
                server.as_ref(),
                &CertificateDer::from(spki.clone()),
                &[],
                &name,
                &[],
                now()
            )
            .is_err(),
            "a server verifier must refuse a server key check"
        );

        let client = PeerVerifier::client(ClientPolicy::Learn);
        assert!(
            ClientCertVerifier::verify_client_cert(
                client.as_ref(),
                &CertificateDer::from(spki),
                &[],
                now()
            )
            .is_err(),
            "a client verifier must refuse a client key check"
        );
    }

    /// Both sides refuse a TLS 1.2 signature and offer P-256 only.
    #[test]
    fn tls12_is_refused_and_p256_is_the_only_scheme() {
        let server = server_verifier(DialKind::Linked, Vec::new(), false);
        let client = PeerVerifier::client(ClientPolicy::Learn);

        let cert = CertificateDer::from(fresh_spki());
        let signed = signed_struct(SIGNATURE_SCHEME, &[0u8; 70]);
        assert!(
            matches!(
                ClientCertVerifier::verify_tls12_signature(
                    server.as_ref(),
                    b"transcript",
                    &cert,
                    &signed
                ),
                Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                ))
            ),
            "the listener must refuse a TLS 1.2 signature"
        );
        assert!(
            matches!(
                ServerCertVerifier::verify_tls12_signature(
                    client.as_ref(),
                    b"transcript",
                    &cert,
                    &signed
                ),
                Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                ))
            ),
            "the dialer must refuse a TLS 1.2 signature"
        );
        assert_eq!(
            ClientCertVerifier::supported_verify_schemes(server.as_ref()),
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        );
        assert_eq!(
            ServerCertVerifier::supported_verify_schemes(client.as_ref()),
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        );
        assert!(ClientCertVerifier::requires_raw_public_keys(
            server.as_ref()
        ));
        assert!(ServerCertVerifier::requires_raw_public_keys(
            client.as_ref()
        ));
        assert!(server.offer_client_auth() && server.client_auth_mandatory());
        assert!(
            ClientCertVerifier::root_hint_subjects(server.as_ref()).is_empty(),
            "the listener sends no trust anchor hint"
        );
    }

    /// A bad signature gives the uniform refusal on both sides.
    ///
    /// The raw `rustls` error would name a bad signature. Its alert is
    /// `decrypt_error`, and that alert tells the peer that the policy
    /// accepted its key.
    #[test]
    fn bad_signature_gives_the_uniform_refusal() {
        let server = server_verifier(DialKind::Linked, Vec::new(), false);
        let client = PeerVerifier::client(ClientPolicy::Learn);

        let cert = CertificateDer::from(fresh_spki());
        // The bytes are a well-formed signature field with a wrong value.
        let signed = signed_struct(SIGNATURE_SCHEME, &[0u8; 70]);

        let listener_error = ClientCertVerifier::verify_tls13_signature(
            server.as_ref(),
            b"transcript",
            &cert,
            &signed,
        )
        .expect_err("the listener must refuse a bad signature");
        assert!(
            matches!(
                listener_error,
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            ),
            "the listener refusal must be the uniform one: {listener_error:?}"
        );

        let dialer_error = ServerCertVerifier::verify_tls13_signature(
            client.as_ref(),
            b"transcript",
            &cert,
            &signed,
        )
        .expect_err("the dialer must refuse a bad signature");
        assert!(
            matches!(
                dialer_error,
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            ),
            "the dialer refusal must be the uniform one: {dialer_error:?}"
        );
    }

    /// The session mode follows the dial intent.
    ///
    /// Falsification: swap the two arms of the `From<DialKind>` body. Both
    /// assertions then go RED.
    #[test]
    fn session_mode_follows_the_dial_intent() {
        assert_eq!(SessionMode::from(DialKind::Linked), SessionMode::Linked);
        assert_eq!(SessionMode::from(DialKind::Link), SessionMode::LinkOnly);
    }

    /// Each refusal carries its fixed log word.
    #[test]
    fn refusal_reasons() {
        assert_eq!(RefusalReason::PeerUnknown.as_str(), "peer_unknown");
        assert_eq!(RefusalReason::GateClosed.as_str(), "gate_closed");
        assert_eq!(RefusalReason::BadDialKind.as_str(), "bad_dial_kind");
        assert_eq!(
            RefusalReason::ProtocolVersionRequired.to_string(),
            "protocol_version_required"
        );
    }

    /// The listener logs the reason of each refusal.
    ///
    /// The alert on the wire stays uniform, so the log is the only record
    /// of the reason. The line names the reason word and the short Device
    /// ID. It holds no key bytes.
    ///
    /// Falsification: remove the log event from `verify_client_cert`. The
    /// assertion on the reason word then goes RED.
    #[test]
    fn a_refusal_logs_its_reason() {
        let cases = [
            (DialKind::Linked, true, RefusalReason::PeerUnknown),
            (DialKind::Link, false, RefusalReason::GateClosed),
        ];
        for (intent, gate_open, reason) in cases {
            let refused = fresh_spki();
            let device_id = DeviceId::from_spki(&refused);
            let key_hex: String = refused.iter().map(|byte| format!("{byte:02x}")).collect();

            let lines = lines();
            tracing::subscriber::with_default(CaptureSubscriber::new(&lines), || {
                let verifier = server_verifier(intent, Vec::new(), gate_open);
                verifier
                    .verify_client_cert(&CertificateDer::from(refused.clone()), &[], now())
                    .expect_err("the verifier must refuse the key");
            });

            let captured = captured(&lines);
            assert!(
                captured.contains(reason.as_str()),
                "the log must name the refusal reason: {captured}"
            );
            assert!(
                captured.contains(&device_id.short()),
                "the log must name the short Device ID: {captured}"
            );
            assert!(
                captured.contains("WARN"),
                "the refusal must reach the warning level: {captured}"
            );
            assert!(
                !captured.contains(&key_hex[..32]),
                "the log must hold no key bytes: {captured}"
            );
        }
    }

    /// A known key produces no refusal log.
    #[test]
    fn an_admitted_key_logs_no_refusal() {
        let known = fresh_spki();
        let lines = lines();
        tracing::subscriber::with_default(CaptureSubscriber::new(&lines), || {
            let verifier = server_verifier(DialKind::Linked, vec![known.clone()], false);
            verifier
                .verify_client_cert(&CertificateDer::from(known.clone()), &[], now())
                .expect("a known key must pass");
        });

        let captured = captured(&lines);
        assert!(
            captured.is_empty(),
            "an admitted key must produce no log line: {captured}"
        );
    }

    /// The `Debug` output names the side only.
    #[test]
    fn debug_names_the_side() {
        let server = server_verifier(DialKind::Linked, Vec::new(), false);
        assert!(format!("{server:?}").contains("server"));
        let target = DeviceId::from_spki(&fresh_spki());
        let client = PeerVerifier::client(ClientPolicy::Target(target.clone()));
        let text = format!("{client:?}");
        assert!(text.contains("client"));
        assert!(
            !text.contains(&target.full()),
            "the output must hold no target value"
        );
    }
}
