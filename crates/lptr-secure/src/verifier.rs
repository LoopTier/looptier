//! The peer policy of the TLS channel.
//!
//! Both ends present a raw public key (RFC 7250). [`PeerVerifier`] carries the
//! policy that decides whether the key is acceptable. The server side answers
//! for the listener, and the client side answers for the dialer.
//!
//! The verifier decides accept or refuse only. It holds no per-connection
//! state, so one shared handle serves every connection. Every refusal returns
//! the same certificate error, so the alert leaks no state. A policy refusal
//! and a signature failure are not distinguishable. The listener
//! decides the session mode after the handshake with
//! [`decide_session_mode`].

use std::sync::Arc;

use lptr_identity::DeviceId;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustState {
    /// The key belongs to a paired peer.
    Known,
    /// The key belonged to a peer that the user removed.
    Revoked,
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

/// The pairing gate as the channel sees it.
///
/// The trust layer implements this trait. The gate is open only while the user
/// waits for a pairing. No cooldown runs, and one request is pending at most.
pub trait PairingGate: Send + Sync {
    /// Return true when the service may start a pairing right now.
    fn may_pair_now(&self) -> bool;
}

/// How the dialer checks the key of the listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientPolicy {
    /// The Device ID of the listener key must equal this Device ID.
    Target(DeviceId),
    /// Any P-256 key is accepted, and its Device ID becomes the peer identity.
    ///
    /// The dial walk uses this policy for an overlay pairing that starts
    /// without a Device ID.
    Learn,
}

/// What a session may carry after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    /// The peer is in the trust store. The session carries every stream.
    Paired,
    /// The peer is unknown and the gate admitted it. The session carries at
    /// most the pairing stream.
    PairingOnly,
}

/// Why the listener closed a connection.
///
/// The listener writes the word into its log. The peer never reads it: every
/// refusal reaches the peer as one alert. The words are diagnostics, not
/// protocol. Each word names one moment of the connection:
///
/// 1. `protocol_v2_required`: the preamble named protocol version 1.
/// 2. `peer_unknown`: the key has no trust record, and the gate was closed
///    at the moment of the handshake.
/// 3. `peer_revoked`: the trust store reports a removed record.
/// 4. `gate_closed`: the pairing layer refused the request after the
///    handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// The peer key has no trust record, and no pairing is open.
    PeerUnknown,
    /// The trust store reports the key of a removed peer.
    PeerRevoked,
    /// The pairing gate refused the request after the handshake.
    ///
    /// The listener admitted an unknown key for a pairing, and the pairing
    /// layer then refused the request. A cooldown or a pending request
    /// closes the gate. One trust lookup and one gate answer cannot
    /// separate this case at the handshake, so the pairing layer reports
    /// it.
    GateClosed,
    /// The preamble named another protocol version.
    ProtocolV2Required,
}

impl RefusalReason {
    /// Return the fixed log word of this reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PeerUnknown => "peer_unknown",
            Self::PeerRevoked => "peer_revoked",
            Self::GateClosed => "gate_closed",
            Self::ProtocolV2Required => "protocol_v2_required",
        }
    }
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decide the mode of a session from the peer key, or give the refusal.
///
/// The listener calls this once after the handshake, on the raw public key of
/// that connection. One trust lookup decides. An error means the listener
/// closes the session and logs the reason.
pub fn admit_session(
    peer_spki: &[u8],
    trust: &dyn TrustLookup,
    gate: &dyn PairingGate,
) -> Result<SessionMode, RefusalReason> {
    match trust.lookup(peer_spki) {
        TrustState::Known => Ok(SessionMode::Paired),
        TrustState::Revoked => Err(RefusalReason::PeerRevoked),
        TrustState::Unknown if gate.may_pair_now() => Ok(SessionMode::PairingOnly),
        TrustState::Unknown => Err(RefusalReason::PeerUnknown),
    }
}

/// Decide the mode of a session from the peer key.
///
/// `None` means the listener closes the session. Use [`admit_session`] when
/// the caller needs the reason of the refusal.
pub fn decide_session_mode(
    peer_spki: &[u8],
    trust: &dyn TrustLookup,
    gate: &dyn PairingGate,
) -> Option<SessionMode> {
    admit_session(peer_spki, trust, gate).ok()
}

/// The side that a verifier serves.
enum Role {
    /// The listener side: the trust store and the pairing gate decide.
    Server {
        /// The trust store of the service.
        trust: Arc<dyn TrustLookup>,
        /// The pairing gate of the service.
        gate: Arc<dyn PairingGate>,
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
    /// Build the listener policy over the trust store and the pairing gate.
    pub fn server(trust: Arc<dyn TrustLookup>, gate: Arc<dyn PairingGate>) -> Arc<Self> {
        Arc::new(Self {
            role: Role::Server { trust, gate },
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
        let Role::Server { trust, gate } = &self.role else {
            return Err(refusal());
        };
        // The Device ID derivation also checks the key form.
        let device_id = Self::device_id_of(end_entity)?;
        match trust.lookup(end_entity.as_ref()) {
            TrustState::Known => Ok(ClientCertVerified::assertion()),
            TrustState::Unknown if gate.may_pair_now() => Ok(ClientCertVerified::assertion()),
            TrustState::Unknown => {
                // The wire alert stays uniform. The listener names the
                // reason in its own log, with the short Device ID only.
                tracing::warn!(
                    "inbound connection closed: {} (peer {})",
                    RefusalReason::PeerUnknown.as_str(),
                    device_id.short()
                );
                Err(refusal())
            }
            TrustState::Revoked => Err(refusal()),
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
    use std::sync::Mutex;

    use lptr_identity::{DeviceSigner, SoftwareSigner};
    use rustls::internal::msgs::codec::{Codec, Reader};

    use super::*;

    /// A subscriber that keeps the text of every event.
    ///
    /// The crate needs no subscriber crate for one log assertion. This type
    /// holds the smallest subscriber that the trait allows.
    struct CaptureSubscriber {
        /// One line per event: the level and the fields.
        lines: Arc<Mutex<Vec<String>>>,
    }

    /// A field visitor that writes one event into one line.
    struct LineVisitor(String);

    impl tracing::field::Visit for LineVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
            event.record(&mut visitor);
            if let Ok(mut lines) = self.lines.lock() {
                lines.push(visitor.0);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// A trust store over a fixed set of keys.
    struct TestTrust {
        /// The keys that answer `Known`.
        known: Vec<Vec<u8>>,
        /// The keys that answer `Revoked`.
        revoked: Vec<Vec<u8>>,
    }

    impl TrustLookup for TestTrust {
        fn lookup(&self, spki_der: &[u8]) -> TrustState {
            if self.known.iter().any(|key| key == spki_der) {
                TrustState::Known
            } else if self.revoked.iter().any(|key| key == spki_der) {
                TrustState::Revoked
            } else {
                TrustState::Unknown
            }
        }
    }

    /// A pairing gate with a fixed answer.
    struct TestGate(bool);

    impl PairingGate for TestGate {
        fn may_pair_now(&self) -> bool {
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

    /// Build a server verifier over the given key sets.
    fn server_verifier(
        known: Vec<Vec<u8>>,
        revoked: Vec<Vec<u8>>,
        open: bool,
    ) -> Arc<PeerVerifier> {
        PeerVerifier::server(
            Arc::new(TestTrust { known, revoked }),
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

    /// The server accepts a known key and refuses a revoked key.
    #[test]
    fn server_policy_known_and_revoked() {
        let known = fresh_spki();
        let revoked = fresh_spki();
        let verifier = server_verifier(vec![known.clone()], vec![revoked.clone()], true);

        assert!(
            verifier
                .verify_client_cert(&CertificateDer::from(known), &[], now())
                .is_ok(),
            "a known key must pass"
        );
        let error = verifier
            .verify_client_cert(&CertificateDer::from(revoked), &[], now())
            .expect_err("a revoked key must fail");
        assert!(matches!(
            error,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ));
    }

    /// An unknown key passes only while the gate is open.
    #[test]
    fn server_policy_unknown_follows_the_gate() {
        let unknown = fresh_spki();

        let open = server_verifier(Vec::new(), Vec::new(), true);
        assert!(
            open.verify_client_cert(&CertificateDer::from(unknown.clone()), &[], now())
                .is_ok(),
            "an open gate must admit an unknown key"
        );

        let closed = server_verifier(Vec::new(), Vec::new(), false);
        let error = closed
            .verify_client_cert(&CertificateDer::from(unknown), &[], now())
            .expect_err("a closed gate must refuse an unknown key");
        assert!(matches!(
            error,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ));
    }

    /// A key that is not a P-256 SubjectPublicKeyInfo is refused.
    #[test]
    fn server_policy_refuses_a_foreign_key() {
        // The key is in the trust store, but its form is wrong.
        let foreign = vec![0x30u8; 91];
        let verifier = server_verifier(vec![foreign.clone()], Vec::new(), true);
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

        let server = server_verifier(vec![spki.clone()], Vec::new(), true);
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
        let server = server_verifier(Vec::new(), Vec::new(), false);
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
        let server = server_verifier(Vec::new(), Vec::new(), false);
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

    /// The session mode follows the trust state and the gate.
    #[test]
    fn session_mode_decision() {
        let known = fresh_spki();
        let revoked = fresh_spki();
        let unknown = fresh_spki();
        let trust = TestTrust {
            known: vec![known.clone()],
            revoked: vec![revoked.clone()],
        };

        assert_eq!(
            decide_session_mode(&known, &trust, &TestGate(false)),
            Some(SessionMode::Paired),
            "a known key gives a paired session even with a closed gate"
        );
        assert_eq!(
            decide_session_mode(&unknown, &trust, &TestGate(true)),
            Some(SessionMode::PairingOnly),
            "an unknown key with an open gate gives a pairing-only session"
        );
        assert_eq!(
            decide_session_mode(&unknown, &trust, &TestGate(false)),
            None,
            "an unknown key with a closed gate closes the session"
        );
        assert_eq!(
            decide_session_mode(&revoked, &trust, &TestGate(true)),
            None,
            "a revoked key closes the session"
        );
    }

    /// The refusal carries the log word of the reason.
    ///
    /// Falsification: return `PeerUnknown` for a revoked key in
    /// `admit_session`. The revoked assertion then goes RED.
    #[test]
    fn refusal_reasons() {
        let known = fresh_spki();
        let revoked = fresh_spki();
        let unknown = fresh_spki();
        let trust = TestTrust {
            known: vec![known.clone()],
            revoked: vec![revoked.clone()],
        };

        assert_eq!(
            admit_session(&known, &trust, &TestGate(false)),
            Ok(SessionMode::Paired)
        );
        assert_eq!(
            admit_session(&unknown, &trust, &TestGate(true)),
            Ok(SessionMode::PairingOnly)
        );
        assert_eq!(
            admit_session(&unknown, &trust, &TestGate(false)),
            Err(RefusalReason::PeerUnknown),
            "an unknown key with a closed gate names the unknown peer"
        );
        assert_eq!(
            admit_session(&revoked, &trust, &TestGate(true)),
            Err(RefusalReason::PeerRevoked),
            "a revoked key names the removed peer"
        );

        assert_eq!(RefusalReason::PeerUnknown.as_str(), "peer_unknown");
        assert_eq!(RefusalReason::PeerRevoked.as_str(), "peer_revoked");
        assert_eq!(RefusalReason::GateClosed.as_str(), "gate_closed");
        assert_eq!(
            RefusalReason::ProtocolV2Required.to_string(),
            "protocol_v2_required"
        );
    }

    /// The listener logs the refusal of an unknown key.
    ///
    /// The alert on the wire stays uniform, so the log is the only record
    /// of the reason. The line names the reason word and the short Device
    /// ID. It holds no key bytes.
    ///
    /// Falsification: remove the log event from `verify_client_cert`. The
    /// assertion on the reason word then goes RED.
    #[test]
    fn unknown_key_refusal_logs_the_reason() {
        let unknown = fresh_spki();
        let device_id = DeviceId::from_spki(&unknown);
        let key_hex: String = unknown.iter().map(|byte| format!("{byte:02x}")).collect();

        let lines = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber {
            lines: Arc::clone(&lines),
        };
        tracing::subscriber::with_default(subscriber, || {
            let closed = server_verifier(Vec::new(), Vec::new(), false);
            closed
                .verify_client_cert(&CertificateDer::from(unknown.clone()), &[], now())
                .expect_err("a closed gate must refuse an unknown key");
        });

        let captured = lines.lock().expect("the capture lock must hold").join("\n");
        assert!(
            captured.contains(RefusalReason::PeerUnknown.as_str()),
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

    /// A known key produces no refusal log.
    #[test]
    fn an_admitted_key_logs_no_refusal() {
        let known = fresh_spki();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber {
            lines: Arc::clone(&lines),
        };
        tracing::subscriber::with_default(subscriber, || {
            let verifier = server_verifier(vec![known.clone()], Vec::new(), false);
            verifier
                .verify_client_cert(&CertificateDer::from(known.clone()), &[], now())
                .expect("a known key must pass");
        });

        let captured = lines.lock().expect("the capture lock must hold").join("\n");
        assert!(
            captured.is_empty(),
            "an admitted key must produce no log line: {captured}"
        );
    }

    /// The `Debug` output names the side only.
    #[test]
    fn debug_names_the_side() {
        let server = server_verifier(Vec::new(), Vec::new(), false);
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
