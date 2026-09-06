//! Loopback tests of the TLS configuration.
//!
//! Every test runs a full TLS 1.3 handshake between two software signers over
//! an in-memory duplex stream. No multiplexer and no session code takes part.

use std::io;
use std::sync::Arc;

use lptr_identity::{DeviceId, DeviceSigner, KeyResidency, SignError, SoftwareSigner, SpkiDer};
use lptr_secure::DialKind;
use lptr_secure::config::{ALPN_V2, client_config, require_alpn_v2, server_config, server_name};
use lptr_secure::signer_key::certified_key;
use lptr_secure::verifier::{
    ClientPolicy, PairingGate, PeerVerifier, SessionMode, TrustLookup, TrustState,
};
use lptr_secure::{SecureError, crypto_provider};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::version::TLS13;
use rustls::{AlertDescription, ClientConfig, ProtocolVersion, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// The exporter label of the pairing symbols.
const SAS_LABEL: &[u8] = b"EXPERIMENTAL-LPTR-SAS-v3";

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

/// A pairing gate with a fixed answer.
struct TestGate(bool);

impl PairingGate for TestGate {
    fn may_pair_now(&self) -> bool {
        self.0
    }
}

/// One end of a test: a signer and its public key.
struct Party {
    /// The device signer of this end.
    signer: Arc<SoftwareSigner>,
    /// The SubjectPublicKeyInfo DER of the signer key.
    spki: Vec<u8>,
}

impl Party {
    /// Build an end with a fresh key.
    fn new() -> Self {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let spki = signer.public_key().into_bytes();
        Self { signer, spki }
    }

    /// Return the signer as the shared interface.
    fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
    }

    /// Return the Device ID of this end.
    fn device_id(&self) -> DeviceId {
        DeviceId::from_spki(&self.spki)
    }
}

/// Build a listener configuration of one dial intent.
///
/// The trust store holds `known`, and the pairing gate answers `gate_open`.
/// The verifier of `intent` reads one of the two.
fn listener_config(
    server: &Party,
    known: Vec<Vec<u8>>,
    gate_open: bool,
    intent: DialKind,
) -> Arc<ServerConfig> {
    server_config(
        server.signer(),
        Arc::new(TestTrust { known }),
        Arc::new(TestGate(gate_open)),
        intent,
    )
    .expect("the listener configuration must build")
}

/// A signer that returns a corrupted signature.
///
/// The double reports the real public key of the inner signer, so the peer
/// policy accepts the key. It then flips one byte inside the `r` integer of
/// the DER signature. The DER form stays valid, and the value is wrong.
struct BadSigner(Arc<SoftwareSigner>);

impl BadSigner {
    /// Wrap the signer of one end for the TLS stack.
    fn wrap(party: &Party) -> Arc<dyn DeviceSigner> {
        Arc::new(Self(Arc::clone(&party.signer))) as Arc<dyn DeviceSigner>
    }
}

impl DeviceSigner for BadSigner {
    fn public_key(&self) -> SpkiDer {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut signature = self.0.sign(message)?;
        // The DER form is: 0x30, length, 0x02, r length, r, 0x02, s length, s.
        assert_eq!(signature[0], 0x30, "the signature must be a DER sequence");
        assert_eq!(signature[2], 0x02, "the first field must be an integer");
        let r_end = 4 + usize::from(signature[3]);
        signature[r_end - 1] ^= 0x01;
        Ok(signature)
    }

    fn residency(&self) -> KeyResidency {
        self.0.residency()
    }
}

/// Build a listener configuration that selects no application protocol.
///
/// The configuration follows the listener rules. Two items differ: the
/// protocol list is empty, and the key resolver answers every ClientHello.
/// `rustls` then completes the handshake with no protocol selected.
fn silent_alpn_config(server: &Party, known: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&TLS13])
        .expect("the version list must build")
        .with_client_cert_verifier(PeerVerifier::server(
            DialKind::Paired,
            Arc::new(TestTrust { known }),
            Arc::new(TestGate(false)),
        ))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified_key(server.signer()),
        )));
    config.alpn_protocols.clear();
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Arc::new(config)
}

/// Run one handshake and return both sides.
async fn handshake(
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
) -> (
    io::Result<client::TlsStream<DuplexStream>>,
    io::Result<server::TlsStream<DuplexStream>>,
) {
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let name = server_name().expect("the fixed server name must build");
    let dial = tokio::spawn(async move {
        TlsConnector::from(client_cfg)
            .connect(name, client_io)
            .await
    });
    let listen = tokio::spawn(async move { TlsAcceptor::from(server_cfg).accept(server_io).await });
    let dialed = dial.await.expect("the dial task must finish");
    let listened = listen.await.expect("the listen task must finish");
    (dialed, listened)
}

/// Return the TLS error inside an I/O error.
fn tls_error(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref::<rustls::Error>()
}

/// Assert that the error carries the named alert.
fn assert_alert(error: &io::Error, expected: AlertDescription) {
    match tls_error(error) {
        Some(rustls::Error::AlertReceived(alert)) => {
            assert_eq!(*alert, expected, "the alert must match");
        }
        other => panic!("expected the alert {expected:?}, got {other:?}"),
    }
}

/// A paired dial completes and reports the fixed channel rules.
#[tokio::test]
async fn handshake_paired() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );

    let (dialed, listened) = handshake(client_cfg, server_cfg).await;
    let dial_stream = dialed.expect("the dial must complete");
    let listen_stream = listened.expect("the listen must complete");

    let (_, client_conn) = dial_stream.get_ref();
    assert_eq!(
        client_conn.alpn_protocol(),
        Some(ALPN_V2),
        "the dialer must see the version 2 protocol"
    );
    require_alpn_v2(client_conn).expect("the protocol check must pass on a normal dial");
    assert_eq!(
        client_conn.protocol_version(),
        Some(ProtocolVersion::TLSv1_3),
        "the channel must run TLS 1.3"
    );
    println!(
        "negotiated key exchange group: {:?}",
        client_conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    );

    let (_, server_conn) = listen_stream.get_ref();
    let peer = server_conn
        .peer_certificates()
        .expect("the listener must hold the dialer key");
    assert_eq!(peer.len(), 1, "a raw public key is one entry");
    assert_eq!(
        peer[0].as_ref(),
        dialer.spki.as_slice(),
        "the entry must be the dialer public key"
    );
    assert_eq!(
        DeviceId::from_spki(peer[0].as_ref()),
        dialer.device_id(),
        "the listener must derive the dialer Device ID"
    );
}

/// Both ends export the same pairing material, and two sessions differ.
#[tokio::test]
async fn exporter_equal() {
    let dialer = Party::new();
    let listener = Party::new();

    let mut materials = Vec::new();
    for _ in 0..2 {
        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let server_cfg = listener_config(
            &listener,
            vec![dialer.spki.clone()],
            false,
            DialKind::Paired,
        );

        let (dialed, listened) = handshake(client_cfg, server_cfg).await;
        let dial_stream = dialed.expect("the dial must complete");
        let listen_stream = listened.expect("the listen must complete");

        let client_material = dial_stream
            .get_ref()
            .1
            .export_keying_material([0u8; 32], SAS_LABEL, None)
            .expect("the dialer must export the material");
        let server_material = listen_stream
            .get_ref()
            .1
            .export_keying_material([0u8; 32], SAS_LABEL, None)
            .expect("the listener must export the material");

        assert_eq!(
            client_material, server_material,
            "both ends of one handshake must export the same material"
        );
        materials.push(client_material);
    }

    assert_ne!(
        materials[0], materials[1],
        "two handshakes must export different material"
    );
}

/// The listener answers only a dialer that offers the version 2 protocol.
#[tokio::test]
async fn alpn_required() {
    let dialer = Party::new();
    let listener = Party::new();

    // A dialer without any protocol name: the key resolver refuses.
    let mut without = Arc::into_inner(
        client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build"),
    )
    .expect("the configuration has one owner");
    without.alpn_protocols.clear();
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );
    let (dialed, listened) = handshake(Arc::new(without), server_cfg).await;
    assert_alert(
        &dialed.expect_err("a dial without a protocol name must fail"),
        AlertDescription::AccessDenied,
    );
    listened.expect_err("the listener must refuse the connection");

    // A dialer with the version 1 name: the protocol match refuses.
    let mut version_one = Arc::into_inner(
        client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build"),
    )
    .expect("the configuration has one owner");
    version_one.alpn_protocols = vec![b"lptr/1".to_vec()];
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );
    let (dialed, listened) = handshake(Arc::new(version_one), server_cfg).await;
    assert_alert(
        &dialed.expect_err("a dial with another protocol name must fail"),
        AlertDescription::NoApplicationProtocol,
    );
    listened.expect_err("the listener must refuse the connection");
}

/// The dialer refuses a listener that selects no application protocol.
///
/// `rustls` requires a selection for QUIC only. Over TCP the handshake
/// completes, so the dialer must run the check itself.
#[tokio::test]
async fn alpn_server_selects_none() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let server_cfg = silent_alpn_config(&listener, vec![dialer.spki.clone()]);

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move {
        let mut stream = TlsAcceptor::from(server_cfg).accept(server_io).await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        Ok::<usize, io::Error>(read)
    });

    let name = server_name().expect("the fixed server name must build");
    let dial_stream = TlsConnector::from(client_cfg)
        .connect(name, client_io)
        .await
        .expect("the handshake completes without a selected protocol");

    let (_, client_conn) = dial_stream.get_ref();
    assert_eq!(
        client_conn.alpn_protocol(),
        None,
        "the listener must select no protocol"
    );
    let error = require_alpn_v2(client_conn).expect_err("the check must refuse the connection");
    assert!(
        matches!(error, SecureError::AlpnMismatch),
        "the error must name the protocol problem: {error:?}"
    );

    // The dialer drops the stream, so the listener reads no application byte.
    drop(dial_stream);
    let listen_error = listen
        .await
        .expect("the listen task must finish")
        .expect_err("the listener must see the closed connection");
    assert_eq!(
        listen_error.kind(),
        io::ErrorKind::UnexpectedEof,
        "the listener must see the closed connection: {listen_error:?}"
    );
}

/// An unknown key with a closed gate delivers no application byte.
#[tokio::test]
async fn unknown_key_gate_closed() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    // The pairing gate is closed, so the pairing dial finds no policy that
    // admits it.
    let server_cfg = listener_config(&listener, Vec::new(), false, DialKind::Pairing);

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move {
        let mut stream = TlsAcceptor::from(server_cfg).accept(server_io).await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        Ok::<usize, io::Error>(read)
    });

    let name = server_name().expect("the fixed server name must build");
    let mut dial_stream = TlsConnector::from(client_cfg)
        .connect(name, client_io)
        .await
        .expect("the dialer finishes its own side before the refusal");

    // The dialer writes one frame at once. The listener must deliver none.
    dial_stream
        .write_all(b"application frame")
        .await
        .expect("the write goes into the buffer");
    let _ = dial_stream.flush().await;

    let mut buffer = [0u8; 64];
    let read_error = dial_stream
        .read(&mut buffer)
        .await
        .expect_err("the dialer must see the refusal");
    assert_alert(&read_error, AlertDescription::AccessDenied);

    let listen_error = listen
        .await
        .expect("the listen task must finish")
        .expect_err("the listener must deliver no plaintext");
    assert!(
        matches!(
            tls_error(&listen_error),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            ))
        ),
        "the listener must refuse the key: {listen_error:?}"
    );
}

/// An unknown key with an open gate gives a pairing-only session.
#[tokio::test]
async fn unknown_key_gate_open() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let server_cfg = listener_config(&listener, Vec::new(), true, DialKind::Pairing);

    let (dialed, listened) = handshake(client_cfg, server_cfg).await;
    dialed.expect("the dial must complete");
    let listen_stream = listened.expect("the listen must complete");

    let peer = listen_stream
        .get_ref()
        .1
        .peer_certificates()
        .expect("the listener must hold the dialer key")[0]
        .as_ref()
        .to_vec();
    assert_eq!(
        DeviceId::from_spki(&peer),
        dialer.device_id(),
        "the listener must derive the dialer Device ID"
    );
    assert_eq!(
        SessionMode::from(DialKind::Pairing),
        SessionMode::PairingOnly,
        "a pairing dial gives a pairing-only session"
    );
}

/// A dial to the wrong key stops before any application byte.
#[tokio::test]
async fn target_mismatch() {
    let dialer = Party::new();
    let listener = Party::new();
    let other = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(other.device_id()))
        .expect("the dialer configuration must build");
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );

    let (dialed, listened) = handshake(client_cfg, server_cfg).await;
    let dial_error = dialed.expect_err("the dial must refuse the listener key");
    assert!(
        matches!(
            tls_error(&dial_error),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            ))
        ),
        "the dialer must refuse the key: {dial_error:?}"
    );
    listened.expect_err("the listener must see a closed connection or an alert");
}

/// The learn policy accepts the listener key and derives its Device ID.
#[tokio::test]
async fn learn_policy() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );

    let (dialed, listened) = handshake(client_cfg, server_cfg).await;
    let dial_stream = dialed.expect("the dial must complete");
    listened.expect("the listen must complete");

    let peer = dial_stream
        .get_ref()
        .1
        .peer_certificates()
        .expect("the dialer must hold the listener key");
    assert_eq!(
        DeviceId::from_spki(peer[0].as_ref()),
        listener.device_id(),
        "the learn policy must derive the listener Device ID"
    );
}

/// Two connections in a row both run a full handshake.
#[tokio::test]
async fn no_resumption() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    assert!(!client_cfg.enable_early_data, "early data must be off");
    assert!(!client_cfg.enable_sni, "server name indication must be off");

    // Both connections share one dialer and one listener configuration. A
    // ticket from the first connection would reach the second one.
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );
    assert_eq!(server_cfg.max_early_data_size, 0, "early data must be off");
    assert_eq!(server_cfg.send_tls13_tickets, 0, "no ticket may leave");

    for round in 0..2 {
        let (dialed, listened) = handshake(Arc::clone(&client_cfg), Arc::clone(&server_cfg)).await;
        let mut dial_stream = dialed.expect("the dial must complete");
        let mut listen_stream = listened.expect("the listen must complete");

        assert_eq!(
            dial_stream.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "connection {round} must run a full handshake"
        );

        // Move one byte so the dialer reads every record the listener sent.
        listen_stream
            .write_all(b"x")
            .await
            .expect("the listener must write");
        listen_stream.flush().await.expect("the flush must succeed");
        let mut buffer = [0u8; 1];
        dial_stream
            .read_exact(&mut buffer)
            .await
            .expect("the dialer must read");
    }
}

/// A bad dialer signature gives the same alert as a policy refusal.
///
/// The trust store knows the dialer key, so the policy accepts it. Only the
/// signature is wrong. A `decrypt_error` alert here would tell the dialer
/// that its key is in the trust store.
#[tokio::test]
async fn bad_client_signature_gets_the_uniform_alert() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(
        BadSigner::wrap(&dialer),
        ClientPolicy::Target(listener.device_id()),
    )
    .expect("the dialer configuration must build");
    let server_cfg = listener_config(
        &listener,
        vec![dialer.spki.clone()],
        false,
        DialKind::Paired,
    );

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move { TlsAcceptor::from(server_cfg).accept(server_io).await });

    let name = server_name().expect("the fixed server name must build");
    let mut dial_stream = TlsConnector::from(client_cfg)
        .connect(name, client_io)
        .await
        .expect("the dialer finishes its own side before the refusal");

    let mut buffer = [0u8; 64];
    let read_error = dial_stream
        .read(&mut buffer)
        .await
        .expect_err("the dialer must see the refusal");
    assert!(
        !matches!(
            tls_error(&read_error),
            Some(rustls::Error::AlertReceived(AlertDescription::DecryptError))
        ),
        "the alert must not name a signature failure: {read_error:?}"
    );
    assert_alert(&read_error, AlertDescription::AccessDenied);

    let listen_error = listen
        .await
        .expect("the listen task must finish")
        .expect_err("the listener must refuse the handshake");
    assert!(
        matches!(
            tls_error(&listen_error),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            ))
        ),
        "the listener must give the uniform refusal: {listen_error:?}"
    );
}

/// A bad listener signature gives the same refusal as a policy refusal.
///
/// The listener key matches the dial target, so the policy accepts it. Only
/// the signature is wrong. The dialer sends the same alert as for a key it
/// refuses.
#[tokio::test]
async fn bad_server_signature_gets_the_uniform_alert() {
    let dialer = Party::new();
    let listener = Party::new();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let server_cfg = server_config(
        BadSigner::wrap(&listener),
        Arc::new(TestTrust {
            known: vec![dialer.spki.clone()],
        }),
        Arc::new(TestGate(false)),
        DialKind::Paired,
    )
    .expect("the listener configuration must build");

    let (dialed, listened) = handshake(client_cfg, server_cfg).await;
    let dial_error = dialed.expect_err("the dial must refuse the listener signature");
    assert!(
        matches!(
            tls_error(&dial_error),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            ))
        ),
        "the dialer must give the uniform refusal: {dial_error:?}"
    );

    let listen_error = listened.expect_err("the listener must see the alert");
    assert!(
        !matches!(
            tls_error(&listen_error),
            Some(rustls::Error::AlertReceived(AlertDescription::DecryptError))
        ),
        "the alert must not name a signature failure: {listen_error:?}"
    );
    assert_alert(&listen_error, AlertDescription::AccessDenied);
}
