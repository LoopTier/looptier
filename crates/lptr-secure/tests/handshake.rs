//! End-to-end tests of the handshake drivers.
//!
//! Every test drives the real [`lptr_secure::connect`] and
//! [`lptr_secure::accept`] over an in-memory duplex stream. Two software
//! signers stand for two Devices. The preamble, the TLS 1.3 handshake, the
//! peer policy, and the multiplexer all take part.
//!
//! The sister file `tls_config.rs` holds the configuration-level suite. It
//! covers the application protocol cases: `alpn_required` for a dialer
//! without a name and for the version 1 name, and `alpn_server_selects_none`
//! for a listener that selects nothing. This file does not repeat them.
//!
//! The unit tests inside `src/handshake.rs` cover the listener log word of
//! each refusal. This file covers what the two ends carry away, and what the
//! multiplexer of each end receives.

use std::sync::Arc;
use std::time::Duration;

use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner};
use lptr_proto::{MAGIC, PREAMBLE_LEN, PROTOCOL_VERSION, build_preamble, build_version_answer};
use lptr_secure::config::client_config;
use lptr_secure::handshake::{SAS_MATERIAL_LEN, connect};
use lptr_secure::mux::Mux;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_secure::verifier::{ClientPolicy, LinkGate, TrustLookup, TrustState};
use lptr_secure::{
    ALPN_V2, DialKind, HandshakeOutcome, PeerVerifier, SecureError, ServerConfigs, SessionMode,
    accept, accept_as_version, crypto_provider, server_name,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::{AlertDescription, ClientConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::Instant;
use tokio_rustls::{TlsConnector, client, server};

/// The buffer size of the in-memory connection.
///
/// One frame holds at most 65535 bytes and a 2-byte prefix. The buffer takes
/// a whole frame, so a write inside one task never blocks.
const DUPLEX_SIZE: usize = 1 << 18;

/// The handshake deadline of the channel, in seconds.
///
/// The specification fixes ten seconds. This test file writes the value
/// itself. A production deadline that moves therefore fails the deadline
/// case, instead of moving with it.
const EXPECTED_HANDSHAKE_SECS: u64 = 10;

/// The watchdog around one production call of the deadline case.
///
/// The watchdog ends one second after the deadline. The clock of the case is
/// paused, so the wait costs no real time. A call that never ends fails the
/// case instead of holding the test run.
const HANDSHAKE_WATCHDOG: Duration = Duration::from_secs(EXPECTED_HANDSHAKE_SECS + 1);

/// A self-signed P-256 certificate for the X.509 refusal case.
///
/// The bytes come from three `openssl` calls that ran once, offline:
///
/// ```text
/// openssl ecparam -name prime256v1 -genkey -noout -out key.pem
/// openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
/// openssl req -new -x509 -key key.pem -sha256 -days 36500 \
///     -subj "/CN=lptr-x509-refusal-fixture" -outform DER -out cert.der
/// ```
///
/// The key belongs to this fixture alone. No Device ever uses it.
const X509_CERT_DER: [u8; 419] = [
    0x30, 0x82, 0x01, 0x9f, 0x30, 0x82, 0x01, 0x45, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x08,
    0x0f, 0x36, 0x49, 0x58, 0x90, 0x57, 0x2a, 0xe5, 0x6e, 0x06, 0xdf, 0x18, 0x70, 0x8d, 0x3a, 0xca,
    0x7e, 0xbb, 0xb1, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x19, 0x6c, 0x70, 0x74, 0x72,
    0x2d, 0x78, 0x35, 0x30, 0x39, 0x2d, 0x72, 0x65, 0x66, 0x75, 0x73, 0x61, 0x6c, 0x2d, 0x66, 0x69,
    0x78, 0x74, 0x75, 0x72, 0x65, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x39, 0x30, 0x36, 0x30,
    0x35, 0x35, 0x39, 0x30, 0x32, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x30, 0x38, 0x31, 0x33,
    0x30, 0x35, 0x35, 0x39, 0x30, 0x32, 0x5a, 0x30, 0x24, 0x31, 0x22, 0x30, 0x20, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x19, 0x6c, 0x70, 0x74, 0x72, 0x2d, 0x78, 0x35, 0x30, 0x39, 0x2d, 0x72, 0x65,
    0x66, 0x75, 0x73, 0x61, 0x6c, 0x2d, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6f, 0xac, 0xb7, 0xea, 0xa7, 0x81, 0x59, 0x2f,
    0xfc, 0x61, 0x10, 0x94, 0xd7, 0xf9, 0xba, 0x99, 0x7e, 0x65, 0xa1, 0x89, 0x81, 0xf9, 0x75, 0x6e,
    0x93, 0x2e, 0xe8, 0x9a, 0xa4, 0x11, 0x41, 0xc7, 0x26, 0x70, 0x13, 0x07, 0x47, 0x31, 0x26, 0x75,
    0xc4, 0xc5, 0xf7, 0xd5, 0x50, 0xad, 0x61, 0x12, 0x0b, 0x9b, 0x1a, 0x65, 0x76, 0xd8, 0xb8, 0x19,
    0x68, 0xa0, 0xb0, 0xa5, 0xa9, 0x29, 0x83, 0x8c, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x64, 0xda, 0xea, 0x8f, 0xc2, 0xd0, 0x60, 0x60, 0x0e,
    0x5b, 0xac, 0xc7, 0xae, 0x0b, 0x11, 0x49, 0x9f, 0x5d, 0x4d, 0x07, 0x30, 0x1f, 0x06, 0x03, 0x55,
    0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x64, 0xda, 0xea, 0x8f, 0xc2, 0xd0, 0x60, 0x60,
    0x0e, 0x5b, 0xac, 0xc7, 0xae, 0x0b, 0x11, 0x49, 0x9f, 0x5d, 0x4d, 0x07, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20,
    0x44, 0xf5, 0x8e, 0x48, 0xcd, 0x2a, 0x26, 0xae, 0x5e, 0x36, 0xdf, 0x5b, 0x80, 0xbd, 0xaa, 0xcc,
    0x22, 0xeb, 0x71, 0x01, 0x4b, 0x47, 0x7d, 0xb8, 0x04, 0x4e, 0x96, 0xa4, 0xa0, 0x5f, 0xac, 0x2b,
    0x02, 0x21, 0x00, 0x8a, 0x4d, 0xfa, 0x29, 0x68, 0xd0, 0xb4, 0x7e, 0x25, 0x87, 0xe0, 0xaf, 0xa8,
    0x9d, 0x43, 0x50, 0xb4, 0x7e, 0xfb, 0x82, 0x7f, 0x0e, 0x6e, 0xb4, 0x85, 0x08, 0xcd, 0x33, 0xd9,
    0xce, 0x3c, 0x50,
];

/// The private key of [`X509_CERT_DER`] in PKCS#8 DER form.
const X509_KEY_PKCS8_DER: [u8; 138] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x5c, 0x80, 0xa6, 0x7f, 0x4f, 0xb8, 0x15, 0x2c, 0xb9, 0xd0, 0xec, 0xd9,
    0x3d, 0x76, 0x0f, 0xf3, 0x9a, 0x4c, 0x03, 0xca, 0x27, 0xa5, 0xb8, 0xc0, 0x6b, 0x14, 0xf7, 0x81,
    0xbe, 0x44, 0x95, 0x6d, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x6f, 0xac, 0xb7, 0xea, 0xa7, 0x81,
    0x59, 0x2f, 0xfc, 0x61, 0x10, 0x94, 0xd7, 0xf9, 0xba, 0x99, 0x7e, 0x65, 0xa1, 0x89, 0x81, 0xf9,
    0x75, 0x6e, 0x93, 0x2e, 0xe8, 0x9a, 0xa4, 0x11, 0x41, 0xc7, 0x26, 0x70, 0x13, 0x07, 0x47, 0x31,
    0x26, 0x75, 0xc4, 0xc5, 0xf7, 0xd5, 0x50, 0xad, 0x61, 0x12, 0x0b, 0x9b, 0x1a, 0x65, 0x76, 0xd8,
    0xb8, 0x19, 0x68, 0xa0, 0xb0, 0xa5, 0xa9, 0x29, 0x83, 0x8c,
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

/// Build both listener configurations of one end.
///
/// The listener admits the keys of `known` on a linked dial. It answers the
/// link gate with `gate_open` on a link dial.
fn listener_configs(party: &Party, known: Vec<Vec<u8>>, gate_open: bool) -> ServerConfigs {
    ServerConfigs::new(
        party.signer(),
        Arc::new(TestTrust { known }),
        Arc::new(TestGate(gate_open)),
    )
    .expect("the listener configurations must build")
}

/// The result of one dialer driver call.
type DialResult = Result<(client::TlsStream<DuplexStream>, HandshakeOutcome), SecureError>;

/// The result of one listener driver call.
type ListenResult = Result<(server::TlsStream<DuplexStream>, HandshakeOutcome), SecureError>;

/// Take the error of a listen result.
///
/// The accepted stream carries no `Debug` bound, so `expect_err` is not
/// available on the result of [`accept`].
fn listen_error_of(result: ListenResult, reason: &str) -> SecureError {
    match result {
        Ok(_) => panic!("{reason}"),
        Err(error) => error,
    }
}

/// Take the error of a dial result.
///
/// The accepted stream carries no `Debug` bound, so `expect_err` is not
/// available on the result of [`connect`].
fn dial_error_of(result: DialResult, reason: &str) -> SecureError {
    match result {
        Ok(_) => panic!("{reason}"),
        Err(error) => error,
    }
}

/// Run one handshake between two parties over a fresh duplex stream.
///
/// The dialer declares `intent` and follows `policy`. The listener uses the
/// configurations of `configs`.
async fn handshake(
    dialer: &Party,
    configs: ServerConfigs,
    policy: ClientPolicy,
    intent: DialKind,
) -> (DialResult, ListenResult) {
    let client_cfg =
        client_config(dialer.signer(), policy).expect("the dialer configuration must build");
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move { accept(server_io, &configs).await });
    let dialed = connect(client_io, client_cfg, intent).await;
    let listened = listen.await.expect("the listen task must finish");
    (dialed, listened)
}

/// Write one frame and drop the result.
///
/// A peer that the listener refuses writes before it knows the decision. The
/// write then fails on the closed connection, and that failure is not the
/// subject of the test.
async fn write_frame_best_effort<S>(stream: &mut S, frame: &[u8])
where
    S: AsyncWrite + Unpin,
{
    let _ = write_frame(stream, frame).await;
}

/// Read one frame and give it to the multiplexer of the session.
///
/// The return value is the number of plaintext bytes that the multiplexer
/// received.
async fn feed_mux<S>(stream: &mut S, session: &mut Session) -> Result<usize, SecureError>
where
    S: AsyncRead + Unpin,
{
    let frame = read_frame(stream).await?;
    session.mux_mut().process_frame(&frame)?;
    Ok(frame.len())
}

/// The first frames of a dialer and their plaintext length.
struct FirstFrames {
    /// The frames in send order.
    frames: Vec<Vec<u8>>,
    /// The plaintext bytes that a listener multiplexer takes from them.
    bytes: usize,
}

/// Build the first two frames of a dialer.
///
/// The dialer opens the first stream and sends one data frame on it. A
/// link-only multiplexer and a linked multiplexer both take these two
/// frames, so one builder serves every intent. The helper multiplexer builds the
/// frames only; it processes none.
fn first_frames() -> FirstFrames {
    let mut helper = Mux::new(true, false);
    let open = helper
        .build_open_stream(1, "link")
        .expect("the open frame must build");
    let data = helper
        .build_data_frame(1, b"application frame")
        .expect("the data frame must build");
    let bytes = open.len() + data.len();
    FirstFrames {
        frames: vec![open, data],
        bytes,
    }
}

/// The listener side of one counted dial.
struct Listened {
    /// The plaintext bytes that the multiplexer of the listener took.
    delivered: usize,
    /// The result of the listener handshake.
    result: Result<(), SecureError>,
}

/// The two ends of one counted dial.
struct Counted {
    /// What the listener made of the connection.
    listened: Listened,
    /// The result of the dial, after the dialer wrote its first frames.
    dial: DialResult,
}

/// Accept one connection and count the plaintext bytes that reach the mux.
///
/// The helper builds the session and the multiplexer on every branch. It
/// counts through the same code in every branch. An admitted dial gives its
/// own peer and mode. A refused dial gives `peer` and `mode`: the session
/// that the listener would have built. A refusal ends before the stream
/// exists, so its multiplexer takes nothing.
///
/// The control case `admitted_dial_delivers_bytes` runs this helper with an
/// admitted dial. A zero count is therefore a fact about the listener, not
/// a property of the helper.
async fn accept_and_count(
    stream: DuplexStream,
    configs: ServerConfigs,
    peer: DeviceId,
    mode: SessionMode,
    frames: usize,
) -> Listened {
    let (stream, peer, mode, result) = match accept(stream, &configs).await {
        Ok((stream, outcome)) => (
            Some(stream),
            outcome.peer_device_id().clone(),
            outcome.mode(),
            Ok(()),
        ),
        Err(error) => (None, peer, mode, Err(error)),
    };

    let mut session = Session::new(peer, mode, false);
    let mut delivered = 0usize;
    if let Some(mut stream) = stream {
        for _ in 0..frames {
            match feed_mux(&mut stream, &mut session).await {
                Ok(count) => delivered += count,
                Err(_) => break,
            }
        }
    }
    Listened { delivered, result }
}

/// Dial with one intent, write the first frames at once, and count.
///
/// The dialer writes its frames as soon as [`connect`] returns, before it
/// waits for the listener. The frames are therefore on the wire while the
/// listener decides. A listener that admits the peer delivers them to its
/// multiplexer; a listener that refuses delivers nothing.
async fn dial_and_count(
    dialer: &Party,
    configs: ServerConfigs,
    policy: ClientPolicy,
    intent: DialKind,
) -> Counted {
    let first = first_frames();
    let client_cfg =
        client_config(dialer.signer(), policy).expect("the dialer configuration must build");
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(accept_and_count(
        server_io,
        configs,
        dialer.device_id(),
        SessionMode::from(intent),
        first.frames.len(),
    ));

    let mut dial = connect(client_io, client_cfg, intent).await;
    if let Ok((stream, _)) = dial.as_mut() {
        for frame in &first.frames {
            write_frame_best_effort(stream, frame).await;
        }
    }
    let listened = listen.await.expect("the listen task must finish");
    Counted { listened, dial }
}

/// Assert that a refused dial delivered no plaintext byte.
///
/// The listener refuses inside the handshake, so it builds no stream and
/// its multiplexer takes nothing. The dialer can finish its own side
/// first. It then reads the alert in place of an answer.
async fn assert_refused(counted: Counted, label: &str) {
    assert_eq!(
        counted.listened.delivered, 0,
        "the listener must deliver no plaintext byte to its multiplexer: {label}"
    );
    match counted.listened.result {
        Ok(()) => panic!("the listener must refuse the dial: {label}"),
        Err(error) => assert!(
            matches!(error, SecureError::HandshakeFailed { .. }),
            "the verifier must refuse inside the handshake: {error:?}"
        ),
    }

    match counted.dial {
        Ok((mut stream, _outcome)) => {
            let error = match read_frame(&mut stream).await {
                Ok(frame) => panic!(
                    "the dialer must read the refusal, it read {} bytes",
                    frame.len()
                ),
                Err(error) => error,
            };
            assert!(
                matches!(error, SecureError::PeerRejected),
                "the alert must map to the peer refusal: {error:?}"
            );
        }
        Err(error) => assert!(
            matches!(error, SecureError::PeerRejected),
            "the alert must map to the peer refusal: {error:?}"
        ),
    }
}

// ---------------------------------------------------------------------------
// The two intents on the loopback stream
// ---------------------------------------------------------------------------

/// A linked dial completes and carries the peer key of each end.
///
/// A linked session needs no verification symbols, so neither end exports the
/// material.
///
/// Falsification: export the material for every intent in `sas_material_of`.
/// The two material assertions then go RED.
#[tokio::test]
async fn loopback_paired() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

    let (dialed, listened) = handshake(
        &dialer,
        configs,
        ClientPolicy::Target(listener.device_id()),
        DialKind::Linked,
    )
    .await;

    let (_dial_stream, dial_outcome) = dialed.expect("the dial must complete");
    let (_listen_stream, listen_outcome) = match listened {
        Ok(streams) => streams,
        Err(error) => panic!("the listen must complete: {error:?}"),
    };

    assert_eq!(
        dial_outcome.peer_spki().as_bytes(),
        listener.spki.as_slice()
    );
    assert_eq!(dial_outcome.peer_device_id(), &listener.device_id());
    assert_eq!(dial_outcome.mode(), SessionMode::Linked);
    assert!(
        dial_outcome.sas_material().is_none(),
        "a linked dial needs no SAS material"
    );

    assert_eq!(
        listen_outcome.peer_spki().as_bytes(),
        dialer.spki.as_slice()
    );
    assert_eq!(listen_outcome.peer_device_id(), &dialer.device_id());
    assert_eq!(listen_outcome.mode(), SessionMode::Linked);
    assert!(
        listen_outcome.sas_material().is_none(),
        "a linked dial needs no SAS material on the listener"
    );
}

/// A link dial completes and carries the material on both ends.
///
/// The gate is open, and the trust store holds no key. The mode of both ends
/// is the intent of the dialer.
///
/// Falsification: select the linked configuration for every intent in
/// `accept`. The dial then meets the refusal and the test goes RED.
#[tokio::test]
async fn loopback_pairing() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let (dialed, listened) = handshake(
        &dialer,
        configs,
        ClientPolicy::Target(listener.device_id()),
        DialKind::Link,
    )
    .await;

    let (_dial_stream, dial_outcome) = dialed.expect("the dial must complete");
    let (_listen_stream, listen_outcome) = match listened {
        Ok(streams) => streams,
        Err(error) => panic!("the listen must complete: {error:?}"),
    };

    assert_eq!(dial_outcome.peer_device_id(), &listener.device_id());
    assert_eq!(listen_outcome.peer_device_id(), &dialer.device_id());
    assert_eq!(dial_outcome.mode(), SessionMode::LinkOnly);
    assert_eq!(listen_outcome.mode(), SessionMode::LinkOnly);
    assert_eq!(
        dial_outcome.sas_material(),
        listen_outcome.sas_material(),
        "both ends of one link dial must hold the same material"
    );
    assert_eq!(
        dial_outcome
            .sas_material()
            .expect("a link dial must carry the material")
            .len(),
        SAS_MATERIAL_LEN
    );
}

// ---------------------------------------------------------------------------
// Refused peers
// ---------------------------------------------------------------------------

/// A TLS 1.2 dialer is refused.
///
/// The listener offers TLS 1.3 only, so the version negotiation fails. The
/// dialer never reaches the certificate message.
///
/// Falsification: add `&TLS12` to the version list of
/// `server_config_with_key` in `src/config.rs`. The listener then answers the
/// version 1.2 hello and both refusal assertions go RED.
#[tokio::test]
async fn tls12_refused() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

    // A dialer of the retired version: TLS 1.2 only. The channel builds no
    // such configuration, so the test builds it here.
    let mut tls12 = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&TLS12])
        .expect("the version list must build")
        .dangerous()
        .with_custom_certificate_verifier(learn_verifier())
        .with_no_client_auth();
    tls12.alpn_protocols = vec![ALPN_V2.to_vec()];

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move { accept(server_io, &configs).await });

    let dial_error = dial_raw(client_io, Arc::new(tls12), DialKind::Linked)
        .await
        .expect_err("a TLS 1.2 dialer must be refused");
    assert_eq!(
        tls_alert(&dial_error),
        Some(AlertDescription::ProtocolVersion),
        "the listener must refuse the version: {dial_error:?}"
    );

    let listen_error = listen_error_of(
        listen.await.expect("the listen task must finish"),
        "the listener must refuse the TLS 1.2 dialer",
    );
    assert_handshake_detail(&listen_error, "Tls12NotOfferedOrEnabled");
}

/// A dialer that presents an X.509 certificate is refused.
///
/// The listener requires the raw public key type in both directions. A
/// dialer with an X.509 client certificate offers the default certificate
/// types, so the type negotiation of the ClientHello fails. The certificate
/// itself never leaves the dialer.
///
/// Falsification: return `false` from `requires_raw_public_keys` on the
/// listener verifier and from `only_raw_public_keys` on `AlpnGatedResolver`.
/// The type negotiation then passes and both refusal assertions go RED.
#[tokio::test]
async fn x509_refused() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

    let certificate = CertificateDer::from(X509_CERT_DER.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(X509_KEY_PKCS8_DER.to_vec()));
    let mut x509 = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&TLS13])
        .expect("the version list must build")
        .dangerous()
        .with_custom_certificate_verifier(learn_verifier())
        .with_client_auth_cert(vec![certificate], key)
        .expect("the fixture certificate and key must match");
    x509.alpn_protocols = vec![ALPN_V2.to_vec()];

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move { accept(server_io, &configs).await });

    let dial_error = dial_raw(client_io, Arc::new(x509), DialKind::Linked)
        .await
        .expect_err("an X.509 dialer must be refused");
    assert_eq!(
        tls_alert(&dial_error),
        Some(AlertDescription::HandshakeFailure),
        "the listener must end the handshake: {dial_error:?}"
    );

    let listen_error = listen_error_of(
        listen.await.expect("the listen task must finish"),
        "the listener must refuse the X.509 dialer",
    );
    assert_handshake_detail(&listen_error, "IncorrectCertificateTypeExtension");
}

/// A link dial against a closed gate delivers no plaintext byte.
///
/// Both ends run the real multiplexer. The dialer writes its first two
/// frames as soon as its own side completes, before it can know the
/// decision of the listener. The listener refuses inside the handshake, so
/// its multiplexer takes nothing. The dialer reads the alert in place of an
/// answer.
///
/// Falsification: admit every key on the link arm of `verify_client_cert`.
/// The listener then completes the handshake, its multiplexer takes the two
/// frames, and the zero-byte assertion goes RED.
#[tokio::test]
async fn unknown_key_gate_closed() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), false);

    let counted = dial_and_count(&dialer, configs, ClientPolicy::Learn, DialKind::Link).await;
    assert_refused(counted, "a link dial against a closed gate").await;
}

/// A linked dial from a key without a record delivers no plaintext byte.
///
/// The gate of the listener is open. Only the intent of the dialer keeps it
/// out. A linked dial needs a record, and the trust store holds none. This
/// is the second intent of the same rule.
///
/// Falsification: admit an `Unknown` key on the linked arm of
/// `verify_client_cert`. The listener then completes the handshake, its
/// multiplexer takes the two frames, and the zero-byte assertion goes RED.
#[tokio::test]
async fn unknown_key_linked_dial() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let counted = dial_and_count(
        &dialer,
        configs,
        ClientPolicy::Target(listener.device_id()),
        DialKind::Linked,
    )
    .await;
    assert_refused(counted, "a linked dial from an unknown key").await;
}

/// An admitted dial delivers every byte of its first frames.
///
/// This case proves the counter of the two refusal cases. It runs the same
/// helper against an open gate. The same counting code then reports the
/// whole plaintext of the two frames.
///
/// Falsification: refuse every key on the link arm of
/// `verify_client_cert`. The listener then refuses the dial, delivers
/// nothing, and the byte assertion goes RED.
#[tokio::test]
async fn admitted_dial_delivers_bytes() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let counted = dial_and_count(&dialer, configs, ClientPolicy::Learn, DialKind::Link).await;

    if let Err(error) = counted.listened.result {
        panic!("the listener must admit the link dial: {error:?}");
    }
    assert_eq!(
        counted.listened.delivered,
        first_frames().bytes,
        "the multiplexer of the listener must take both frames"
    );
    if let Err(error) = counted.dial {
        panic!("the dial must complete: {error:?}");
    }
}

/// A dial to the wrong key stops before any application byte.
///
/// The dialer follows the target policy, so its own verifier refuses the
/// listener key. The listener never reaches its multiplexer.
///
/// Falsification: accept every key in the `Target` arm of
/// `verify_server_cert`. The dial then completes and the error assertion goes
/// RED.
#[tokio::test]
async fn target_mismatch() {
    let dialer = Party::new();
    let listener = Party::new();
    let other = Party::new();
    let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(other.device_id()))
        .expect("the dialer configuration must build");
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(accept_and_count(
        server_io,
        configs,
        dialer.device_id(),
        SessionMode::Linked,
        1,
    ));

    let dial_error = dial_error_of(
        connect(client_io, client_cfg, DialKind::Linked).await,
        "the dial must refuse the listener key",
    );
    assert!(
        matches!(dial_error, SecureError::PeerBindingMismatch),
        "the dialer must name the binding failure: {dial_error:?}"
    );

    let listened = listen.await.expect("the listen task must finish");
    assert_eq!(
        listened.delivered, 0,
        "the listener must receive no application byte"
    );
    assert!(
        listened.result.is_err(),
        "the listener must see the closed connection"
    );
}

/// The learn policy accepts the listener key and derives its Device ID.
///
/// Falsification: refuse every key in the `Learn` arm of
/// `verify_server_cert`. The dial then fails and the test goes RED.
#[tokio::test]
async fn learn_policy() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let (dialed, listened) = handshake(&dialer, configs, ClientPolicy::Learn, DialKind::Link).await;

    let (_dial_stream, dial_outcome) = dialed.expect("the dial must complete");
    if let Err(error) = listened {
        panic!("the listen must complete: {error:?}");
    }
    assert_eq!(
        dial_outcome.peer_device_id(),
        &listener.device_id(),
        "the learn policy must take the Device ID of the listener key"
    );
}

// ---------------------------------------------------------------------------
// Preamble refusals
// ---------------------------------------------------------------------------

/// The listener refuses a version 1 preamble before any TLS byte.
///
/// Falsification: drop the `parse_preamble` check in `accept`. The listener
/// then runs the TLS handshake on the version 1 bytes. The match on the
/// refusal reason goes RED.
#[tokio::test]
async fn preamble_v1_refused() {
    // The version 1 preamble: the magic, the version 1 byte, and the
    // handshake kind byte of the retired channel.
    let v1: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x52, 0x01, 0x01, 0x00, 0x00];
    match refuse_preamble(&v1).await {
        SecureError::PeerRefused { reason } => {
            assert_eq!(reason.as_str(), "protocol_version_required");
        }
        other => panic!("expected the version refusal, got: {other:?}"),
    }
}

/// The listener refuses a version 3 preamble before any TLS byte.
///
/// A device of the earlier release dials with version 3. The layout of its
/// preamble equals the layout of this release, and only the version byte
/// differs. The listener closes the connection before any TLS byte. The
/// refusal carries the word `protocol_version_required`, and the Service
/// writes that word into its log.
///
/// Falsification: set `PROTOCOL_VERSION` back to 3 (lptr-proto). The
/// listener then runs a TLS handshake on the bytes, and the match on the
/// refusal goes RED. Map `UnsupportedVersion` to `BadDialKind` in
/// `preamble_failure`. The assertion on the word then goes RED.
#[tokio::test]
async fn preamble_v3_refused() {
    assert_eq!(PROTOCOL_VERSION, 5, "this release speaks version 5");
    for kind in [DialKind::Link, DialKind::Linked] {
        // The preamble of the earlier release: the magic, the version 3
        // byte, the dial intent, and the reserved zeros.
        let v3: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x52, 0x03, kind.as_u8(), 0x00, 0x00];
        // The helper also asserts that the listener sent no TLS byte.
        match refuse_preamble(&v3).await {
            SecureError::PeerRefused { reason } => {
                assert_eq!(
                    reason.as_str(),
                    "protocol_version_required",
                    "the refusal word of a version 3 dial ({kind:?})"
                );
                assert_eq!(
                    reason.to_string(),
                    "protocol_version_required",
                    "the log form of the word ({kind:?})"
                );
            }
            other => panic!("expected the version refusal for {kind:?}, got: {other:?}"),
        }
    }
}

/// A version 4 preamble is refused in both directions before any TLS byte.
///
/// A device of version 4 dials a listener of this release. The listener
/// refuses the preamble with the released version word. In the other
/// direction, the dialer of this release meets the production listener
/// with the version rule of version 4. That listener refuses the
/// preamble of this release with the same word and sends no TLS byte. It
/// sends the version answer, and the dial ends with the peer version 4,
/// not with a peer refusal. The
/// listener of this release also refuses a version above its own. No
/// fallback for version 4 exists in either direction.
///
/// Falsification: set `PROTOCOL_VERSION` back to 4 (lptr-proto). The
/// listener then runs a TLS handshake on the version 4 bytes. The match
/// on the refusal goes RED, and the byte assertions go RED too. Accept
/// every version from the own one up in `parse_preamble_of`. The
/// version 4 listener then takes the dial, and the case goes RED.
#[tokio::test]
async fn a_version_four_preamble_is_refused() {
    // The current preamble carries version byte 5.
    assert_eq!(PROTOCOL_VERSION, 5, "this release speaks version 5");
    for kind in [DialKind::Link, DialKind::Linked] {
        assert_eq!(build_preamble(kind)[4], 5, "the version byte of {kind:?}");
    }

    // A version 4 dialer meets a listener of this release.
    for kind in [DialKind::Link, DialKind::Linked] {
        let v4: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x52, 0x04, kind.as_u8(), 0x00, 0x00];
        // The helper also asserts that the listener sent no TLS byte.
        match refuse_preamble(&v4).await {
            SecureError::PeerRefused { reason } => assert_eq!(
                reason.as_str(),
                "protocol_version_required",
                "the refusal word of a version 4 dial ({kind:?})"
            ),
            other => panic!("expected the version refusal for {kind:?}, got: {other:?}"),
        }
    }

    // The preamble of this release meets the listener of version 4.
    for kind in [DialKind::Link, DialKind::Linked] {
        // The helper also asserts that the listener sent no TLS byte.
        match refuse_preamble_at(&build_preamble(kind), 4).await {
            SecureError::PeerRefused { reason } => assert_eq!(
                reason.as_str(),
                "protocol_version_required",
                "a version 4 listener refuses this release ({kind:?})"
            ),
            other => panic!("expected the version refusal for {kind:?}, got: {other:?}"),
        }
    }

    // A dialer of this release meets the listener of version 4.
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, vec![dialer.spki.clone()], true);
    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let old_listener = tokio::spawn(async move { accept_as_version(server_io, &configs, 4).await });
    let config = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let dialed = connect(client_io, config, DialKind::Linked).await;
    match listen_error_of(
        old_listener.await.expect("the old listener must finish"),
        "the version 4 listener must refuse the dial",
    ) {
        SecureError::PeerRefused { reason } => assert_eq!(
            reason.as_str(),
            "protocol_version_required",
            "the refusal word of the version 4 listener"
        ),
        other => panic!("expected the version refusal, got: {other:?}"),
    }
    let error = dial_error_of(dialed, "the dial to a version 4 listener must fail");
    assert!(
        matches!(error, SecureError::PeerVersion { theirs: 4 }),
        "the version answer ends the dial, not a peer refusal: {error:?}"
    );

    // The listener of this release keeps the same rule one version up.
    // It refuses a version above its own before any TLS byte.
    for kind in [DialKind::Link, DialKind::Linked] {
        let newer: [u8; PREAMBLE_LEN] = [
            0x4C,
            0x50,
            0x54,
            0x52,
            PROTOCOL_VERSION + 1,
            kind.as_u8(),
            0x00,
            0x00,
        ];
        match refuse_preamble(&newer).await {
            SecureError::PeerRefused { reason } => assert_eq!(
                reason.as_str(),
                "protocol_version_required",
                "a listener refuses a newer version ({kind:?})"
            ),
            other => panic!("expected the version refusal for {kind:?}, got: {other:?}"),
        }
    }
}

/// The listener refuses a kind byte that names no dial intent.
///
/// Falsification: accept every kind byte in `DialKind::from_u8`. The listener
/// then runs a TLS handshake and the match on the refusal reason goes RED.
#[tokio::test]
async fn bad_kind_refused() {
    for kind in [0x00u8, 0x03, 0xFF] {
        let preamble: [u8; PREAMBLE_LEN] =
            [0x4C, 0x50, 0x54, 0x52, PROTOCOL_VERSION, kind, 0x00, 0x00];
        match refuse_preamble(&preamble).await {
            SecureError::PeerRefused { reason } => {
                assert_eq!(reason.as_str(), "bad_dial_kind", "kind {kind}");
            }
            other => panic!("expected the kind refusal, got: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// The link-only session limits
// ---------------------------------------------------------------------------

/// Send the frames of one peer to a link-only listener and expect a close.
///
/// The case runs a real link handshake first. The peer then writes
/// `frames`. The multiplexer of the listener must refuse one of them as a
/// protocol violation. The listener must then close the connection.
///
/// The frames come from a linked multiplexer, because a link-only
/// multiplexer refuses to build them.
async fn assert_pairing_only_close(label: &str, frames: Vec<Vec<u8>>) {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);
    let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let count = frames.len();
    let listen = tokio::spawn(async move {
        let (mut stream, outcome) = match accept(server_io, &configs).await {
            Ok(streams) => streams,
            Err(error) => return Err(error),
        };
        let mut session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        let mut last = Ok(0usize);
        for _ in 0..count {
            last = feed_mux(&mut stream, &mut session).await;
            if last.is_err() {
                break;
            }
        }
        // The session closes on the violation: the listener drops the
        // stream and every state that belongs to it.
        drop(stream);
        drop(session);
        last
    });

    let (mut dial_stream, outcome) = connect(client_io, client_cfg, DialKind::Link)
        .await
        .expect("the dial must complete");
    assert_eq!(outcome.mode(), SessionMode::LinkOnly);
    for frame in &frames {
        write_frame_best_effort(&mut dial_stream, frame).await;
    }

    let last = listen.await.expect("the listen task must finish");
    match last {
        Ok(bytes) => panic!("{label} must close the session, it passed {bytes} bytes"),
        Err(error) => assert!(
            matches!(error, SecureError::ProtocolViolation { .. }),
            "{label} must be a protocol violation: {error:?}"
        ),
    }

    // The listener dropped the connection, so the peer reads no more.
    let mut byte = [0u8; 1];
    let read = dial_stream.read(&mut byte).await;
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "{label} must end the connection"
    );
}

/// A link-only session refuses a second stream.
///
/// The peer opens the link stream and then a second one. The link-only
/// arm of `process_frame` refuses the second OPEN_STREAM.
///
/// The unit tests of `src/mux.rs` cover the multiplexer alone. This case
/// covers the path through the handshake.
///
/// Falsification: build the multiplexer with `link_only = false` in
/// `Session::new`. The second stream then opens and the case goes RED.
#[tokio::test]
async fn pairing_only_second_stream() {
    let helper = Mux::new(true, false);
    let open_first = helper
        .build_open_stream(1, "link")
        .expect("the first open frame must build");
    let open_second = helper
        .build_open_stream(3, "extra")
        .expect("the second open frame must build");
    assert_pairing_only_close("a second stream", vec![open_first, open_second]).await;
}

/// A link-only session refuses a probe.
///
/// The link-only arm of `process_frame` refuses PING and PONG.
///
/// Falsification: build the multiplexer with `link_only = false` in
/// `Session::new`. The probe then answers and the case goes RED.
#[tokio::test]
async fn pairing_only_ping() {
    let mut helper = Mux::new(true, false);
    let probe = helper.build_ping(7).expect("the probe frame must build");
    assert_pairing_only_close("a probe", vec![probe]).await;
}

/// A link-only session refuses a frame for an unopened stream.
///
/// This rule belongs to `handle_data`, not to the link-only arm. A DATA
/// frame for a stream that no OPEN_STREAM created is a violation in every
/// mode. The case holds the rule for the link-only session. A stray frame
/// is the way a peer would try to carry other traffic there.
///
/// Falsification: remove the `streams.contains_key` check from `handle_data`
/// in `src/mux.rs`. The stray frame then reaches the caller and the case goes
/// RED.
#[tokio::test]
async fn pairing_only_unopened_stream() {
    let mut helper = Mux::new(true, false);
    let stray = helper
        .build_data_frame(5, b"stray")
        .expect("the data frame must build");
    assert_pairing_only_close("a frame for an unopened stream", vec![stray]).await;
}

// ---------------------------------------------------------------------------
// The exporter
// ---------------------------------------------------------------------------

/// Both ends of one link handshake export the same material.
///
/// Falsification: give the listener a second exporter label in `export_sas`.
/// The equality assertion then goes RED.
#[tokio::test]
async fn exporter_equal() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let (dialed, listened) = handshake(&dialer, configs, ClientPolicy::Learn, DialKind::Link).await;
    let (_dial_stream, dial_outcome) = dialed.expect("the dial must complete");
    let (_listen_stream, listen_outcome) = match listened {
        Ok(streams) => streams,
        Err(error) => panic!("the listen must complete: {error:?}"),
    };

    let dial_material = dial_outcome
        .sas_material()
        .expect("the dialer must hold the material");
    let listen_material = listen_outcome
        .sas_material()
        .expect("the listener must hold the material");
    assert_eq!(
        dial_material, listen_material,
        "both ends of one handshake must export the same material"
    );
}

/// A relay in the middle gives the two ends two different materials.
///
/// The relay holds its own signer. It runs one link handshake with each
/// end, so each handshake has its own key exchange. The two exporter values
/// therefore differ, and the two users read different symbols.
///
/// Falsification: export the material from a fixed value on both ends, for
/// example `[0u8; 32]` in place of the exporter output. The two materials are
/// then equal and the test goes RED.
#[tokio::test]
async fn mitm_materials_differ() {
    let dialer = Party::new();
    let relay = Party::new();
    let listener = Party::new();

    // The relay stands where the dialer expects the listener.
    let relay_configs = listener_configs(&relay, Vec::new(), true);
    let (client_io, relay_in) = duplex(DUPLEX_SIZE);
    let relay_listen = tokio::spawn(async move { accept(relay_in, &relay_configs).await });

    // The relay then opens its own link dial to the listener.
    let end_configs = listener_configs(&listener, Vec::new(), true);
    let (relay_out, server_io) = duplex(DUPLEX_SIZE);
    let end_listen = tokio::spawn(async move { accept(server_io, &end_configs).await });

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let relay_cfg = client_config(relay.signer(), ClientPolicy::Learn)
        .expect("the relay configuration must build");

    let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Link)
        .await
        .expect("the dial to the relay must complete");
    let (_relay_stream, relay_out_outcome) = connect(relay_out, relay_cfg, DialKind::Link)
        .await
        .expect("the dial of the relay must complete");

    let relay_in_outcome = match relay_listen
        .await
        .expect("the relay listen task must finish")
    {
        Ok((_stream, outcome)) => outcome,
        Err(error) => panic!("the relay must admit the dialer: {error:?}"),
    };
    let end_outcome = match end_listen.await.expect("the listen task must finish") {
        Ok((_stream, outcome)) => outcome,
        Err(error) => panic!("the listener must admit the relay: {error:?}"),
    };

    let front = dial_outcome
        .sas_material()
        .expect("the dialer must hold the material");
    let back = end_outcome
        .sas_material()
        .expect("the listener must hold the material");
    assert_eq!(
        front,
        relay_in_outcome
            .sas_material()
            .expect("the relay must hold the front material"),
        "the front handshake must agree with itself"
    );
    assert_eq!(
        back,
        relay_out_outcome
            .sas_material()
            .expect("the relay must hold the back material"),
        "the back handshake must agree with itself"
    );
    assert_ne!(
        front, back,
        "a relay must give the two ends two different materials"
    );
}

// ---------------------------------------------------------------------------
// Deadline and drop
// ---------------------------------------------------------------------------

/// A peer that stalls after the preamble hits the handshake deadline.
///
/// Both drivers carry the deadline. The dialer counts it from the write of
/// the preamble. The listener counts it from the read. The paused clock runs
/// the case without a real wait.
///
/// The bound is [`EXPECTED_HANDSHAKE_SECS`], the value of the specification.
/// The case does not read the production constant, so a production deadline
/// of another length fails it. The watchdog around each call ends one second
/// later, so a call without a deadline fails the case at once.
///
/// Falsification: remove the `timeout_at` wrapper from the TLS call in
/// `connect` and in `accept`. The watchdog then ends both calls and the two
/// `expect` calls go RED.
#[tokio::test(start_paused = true)]
async fn handshake_deadline() {
    let bound = Duration::from_secs(EXPECTED_HANDSHAKE_SECS);

    // Case 1: the listener reads the preamble of the dialer and then stalls.
    let dialer = Party::new();
    let target = Party::new();
    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(target.device_id()))
        .expect("the dialer configuration must build");
    let (client_io, mut server_io) = duplex(DUPLEX_SIZE);
    let stall = tokio::spawn(async move {
        let mut preamble = [0u8; PREAMBLE_LEN];
        server_io
            .read_exact(&mut preamble)
            .await
            .expect("the preamble must arrive");
        std::future::pending::<()>().await;
    });

    let started = Instant::now();
    let dialed = tokio::time::timeout(
        HANDSHAKE_WATCHDOG,
        connect(client_io, client_cfg, DialKind::Linked),
    )
    .await
    .expect("the dial must end before the watchdog");
    let dial_error = dial_error_of(dialed, "a stalled listener must not complete the dial");
    assert!(
        matches!(
            dial_error,
            SecureError::HandshakeTimeout { secs } if secs == EXPECTED_HANDSHAKE_SECS
        ),
        "the dial must end with the handshake timeout of {EXPECTED_HANDSHAKE_SECS} seconds: \
         {dial_error:?}"
    );
    assert!(
        started.elapsed() >= bound && started.elapsed() < HANDSHAKE_WATCHDOG,
        "the dial must hold the connection until the deadline, it held it for {:?}",
        started.elapsed()
    );
    stall.abort();

    // Case 2: the dialer writes the preamble and then stalls.
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);
    let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
    client_io
        .write_all(&build_preamble(DialKind::Link))
        .await
        .expect("the preamble must go out");
    client_io.flush().await.expect("the flush must pass");

    let started = Instant::now();
    let listened = tokio::time::timeout(HANDSHAKE_WATCHDOG, accept(server_io, &configs))
        .await
        .expect("the listen must end before the watchdog");
    let listen_error = listen_error_of(listened, "a stalled dialer must not complete the listen");
    assert!(
        matches!(
            listen_error,
            SecureError::HandshakeTimeout { secs } if secs == EXPECTED_HANDSHAKE_SECS
        ),
        "the listen must end with the handshake timeout of {EXPECTED_HANDSHAKE_SECS} seconds: \
         {listen_error:?}"
    );
    assert!(
        started.elapsed() >= bound && started.elapsed() < HANDSHAKE_WATCHDOG,
        "the listener must hold the connection until the deadline, it held it for {:?}",
        started.elapsed()
    );
}

/// The dialer refuses a plaintext handshake message behind the ServerHello.
///
/// The keys change after the ServerHello. RFC 8446, section 5.1, forbids a
/// handshake message that follows it in the same record. The case gives the
/// dialer such a record, with complete encrypted extensions in plaintext.
/// Anyone on the path can write that record, because no key protects it.
///
/// The dialer must end the dial at once, and it must send the
/// `unexpected_message` alert. The control case sends the ServerHello alone.
/// The dialer accepts it and waits for the next message until the deadline.
/// The refusal is therefore a fact about the second message.
///
/// Falsification: build with `rustls` 0.23.43. The dialer then takes the
/// plaintext message and waits, and the first case ends with a timeout.
#[tokio::test(start_paused = true)]
async fn plaintext_behind_server_hello_refused() {
    let (error, answer) = dial_plaintext_listener(&plaintext_encrypted_extensions()).await;
    match &error {
        SecureError::HandshakeFailed { detail } => assert!(
            detail.contains("KeyEpochWithPendingFragment"),
            "the dialer must name the message behind the key change: {detail}"
        ),
        other => panic!("the dialer must refuse the plaintext message: {other:?}"),
    }
    assert_eq!(
        answer,
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a],
        "the listener must read one fatal unexpected_message alert"
    );

    let (error, _) = dial_plaintext_listener(&[]).await;
    assert!(
        matches!(error, SecureError::HandshakeTimeout { .. }),
        "the dialer must accept the ServerHello alone: {error:?}"
    );
}

/// A peer that drops during the handshake leaves no session and no task.
///
/// Each side ends at once with an error. Neither side waits for the handshake
/// deadline, so no task stays behind.
///
/// Falsification: hold the connection open on a read failure of the TLS call,
/// for example with a retry loop. The elapsed-time assertion then goes RED.
#[tokio::test]
async fn drop_during_handshake() {
    let bound = Duration::from_secs(EXPECTED_HANDSHAKE_SECS);

    // Case 1: the dialer writes the preamble and drops the connection.
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);
    let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move { accept(server_io, &configs).await });
    client_io
        .write_all(&build_preamble(DialKind::Link))
        .await
        .expect("the preamble must go out");
    client_io.flush().await.expect("the flush must pass");
    drop(client_io);

    let started = std::time::Instant::now();
    let listen_error = listen_error_of(
        listen.await.expect("the listen task must finish"),
        "a dropped dialer must not complete the listen",
    );
    assert!(
        !matches!(listen_error, SecureError::HandshakeTimeout { .. }),
        "the drop must end the listen before the deadline: {listen_error:?}"
    );
    assert!(
        started.elapsed() < bound,
        "the listen task must end at once, not at the deadline"
    );

    // Case 2: the listener reads the preamble and drops the connection.
    let dialer = Party::new();
    let target = Party::new();
    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(target.device_id()))
        .expect("the dialer configuration must build");
    let (client_io, mut server_io) = duplex(DUPLEX_SIZE);
    let dropper = tokio::spawn(async move {
        let mut preamble = [0u8; PREAMBLE_LEN];
        server_io
            .read_exact(&mut preamble)
            .await
            .expect("the preamble must arrive");
        drop(server_io);
    });

    let started = std::time::Instant::now();
    let dial_error = dial_error_of(
        connect(client_io, client_cfg, DialKind::Linked).await,
        "a dropped listener must not complete the dial",
    );
    dropper.await.expect("the drop task must finish");
    assert!(
        !matches!(dial_error, SecureError::HandshakeTimeout { .. }),
        "the drop must end the dial before the deadline: {dial_error:?}"
    );
    assert!(
        started.elapsed() < bound,
        "the dial must end at once, not at the deadline"
    );
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

/// The debug output of a real handshake holds no secret.
///
/// The unit test `handshake::tests::outcome_debug_holds_no_material` checks
/// the same rule on a built value. This case checks it on the values of a
/// real link handshake. The exporter material and the peer key are both
/// live here.
///
/// Falsification: derive the `Debug` of `HandshakeOutcome` in place of the
/// handwritten one. The material assertion then goes RED.
#[tokio::test]
async fn outcome_debug_redacts() {
    let dialer = Party::new();
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let (dialed, listened) = handshake(&dialer, configs, ClientPolicy::Learn, DialKind::Link).await;
    let (_dial_stream, dial_outcome) = dialed.expect("the dial must complete");
    let (_listen_stream, listen_outcome) = match listened {
        Ok(streams) => streams,
        Err(error) => panic!("the listen must complete: {error:?}"),
    };

    let material = *dial_outcome
        .sas_material()
        .expect("the dialer must hold the material");
    let session = Session::new(
        listen_outcome.peer_device_id().clone(),
        listen_outcome.mode(),
        false,
    );
    let text = format!(
        "{dial_outcome:?} {listen_outcome:?} {session:?} {:?}",
        session.mux()
    );

    assert!(
        text.contains("has_sas_material: true"),
        "the outcome must report the presence of the material: {text}"
    );
    assert_no_bytes(&text, &material, "the SAS material");
    assert_no_bytes(&text, &listener.spki, "the listener key");
    assert_no_bytes(&text, &dialer.spki, "the dialer key");
}

// ---------------------------------------------------------------------------
// Shared helpers of the refusal cases
// ---------------------------------------------------------------------------

/// Assert that a text holds the bytes in none of five forms.
///
/// The forms are base64, base32 without padding, hexadecimal, the decimal
/// list of `Debug`, and the raw bytes. The command line suite scans the
/// same five forms in `identity_v2::assert_no_key`.
fn assert_no_bytes(text: &str, bytes: &[u8], label: &str) {
    let lower = text.to_ascii_lowercase();
    let base64 = BASE64.encode(bytes);
    let base32 = BASE32_NOPAD.encode(bytes).to_ascii_lowercase();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal = format!("{bytes:?}");

    assert!(
        !text.contains(&base64),
        "{label} must not print in the base64 form: {text}"
    );
    assert!(
        !lower.contains(&base32),
        "{label} must not print in the base32 form: {text}"
    );
    assert!(
        !lower.contains(&hex),
        "{label} must not print in the hexadecimal form: {text}"
    );
    assert!(
        !text.contains(&decimal),
        "{label} must not print in the decimal form: {text}"
    );
    assert!(
        !holds_bytes(text.as_bytes(), bytes),
        "{label} must not appear as raw bytes: {text}"
    );
}

/// Report whether a byte sequence holds another one.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Send a preamble that the listener refuses and return its error.
///
/// The check also proves that the listener sends no TLS byte back. A
/// preamble with the magic and another version gets the version answer.
async fn refuse_preamble(preamble: &[u8; PREAMBLE_LEN]) -> SecureError {
    refuse_preamble_at(preamble, PROTOCOL_VERSION).await
}

/// Send one preamble to the listener of one protocol version.
///
/// The call expects the refusal of the listener and no TLS byte. A
/// preamble with the magic and another version gets the version answer.
/// Each other preamble gets no byte. The call returns the
/// error of the listener. The version of this release runs the production
/// `accept` itself.
async fn refuse_preamble_at(preamble: &[u8; PREAMBLE_LEN], version: u8) -> SecureError {
    let listener = Party::new();
    let configs = listener_configs(&listener, Vec::new(), true);

    let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
    let listen = tokio::spawn(async move {
        if version == PROTOCOL_VERSION {
            accept(server_io, &configs).await
        } else {
            accept_as_version(server_io, &configs, version).await
        }
    });

    client_io
        .write_all(preamble)
        .await
        .expect("the write must pass");
    client_io.flush().await.expect("the flush must pass");

    // A version answer comes in place of TLS, and the listener then waits
    // for the close of the dialer. Each other refusal closes the stream.
    // The dialer closes its write side and reads to the end, so each
    // later byte shows.
    let answered = preamble[0..4] == MAGIC && preamble[4] != version;
    if answered {
        client_io
            .shutdown()
            .await
            .expect("the write side must close");
        let mut received = Vec::new();
        client_io
            .read_to_end(&mut received)
            .await
            .expect("the read must reach the end of the stream");
        assert_eq!(
            received,
            build_version_answer(version),
            "the listener sends the version answer and no other byte"
        );
    } else {
        let mut received = Vec::new();
        client_io
            .read_to_end(&mut received)
            .await
            .expect("the read must finish");
        assert!(received.is_empty(), "the listener must send no TLS byte");
    }
    // The dialer closes, so the listener ends its read of the stream.
    drop(client_io);

    listen_error_of(
        listen.await.expect("the listen task must finish"),
        "the listener must refuse the preamble",
    )
}

/// Dial with a configuration that the channel does not build itself.
///
/// The call writes the preamble of this release and then runs the TLS handshake
/// with `config`. The refusal cases use it for two dialers that the channel
/// never builds. One offers TLS 1.2, and one offers an X.509 certificate.
async fn dial_raw(
    stream: DuplexStream,
    config: Arc<ClientConfig>,
    intent: DialKind,
) -> std::io::Result<client::TlsStream<DuplexStream>> {
    let mut stream = stream;
    stream.write_all(&build_preamble(intent)).await?;
    stream.flush().await?;
    let name = server_name().expect("the fixed server name must build");
    TlsConnector::from(config).connect(name, stream).await
}

/// Dial a raw listener that holds no key.
///
/// The listener answers the ClientHello with one plaintext record. The record
/// holds a ServerHello and then the bytes of `tail`. The return value is the
/// error of the dial and every byte that the dialer sent after that record.
async fn dial_plaintext_listener(tail: &[u8]) -> (SecureError, Vec<u8>) {
    let dialer = Party::new();
    let config = client_config(dialer.signer(), ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let (client_io, mut server_io) = duplex(DUPLEX_SIZE);
    let tail = tail.to_vec();
    let listen = tokio::spawn(async move {
        let mut opening = [0u8; PREAMBLE_LEN + 5];
        server_io
            .read_exact(&mut opening)
            .await
            .expect("the preamble and the record header must arrive");
        let [.., high, low] = opening;
        let mut hello = vec![0u8; usize::from(u16::from_be_bytes([high, low]))];
        server_io
            .read_exact(&mut hello)
            .await
            .expect("the ClientHello must arrive");

        // The session ID follows the message header, the version, and the
        // random value of the ClientHello.
        let id_len = usize::from(hello[38]);
        let mut messages = server_hello(&hello[39..39 + id_len]);
        messages.extend_from_slice(&tail);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&be16(messages.len()));
        record.extend_from_slice(&messages);
        server_io
            .write_all(&record)
            .await
            .expect("the record must go out");

        let mut answer = Vec::new();
        server_io
            .read_to_end(&mut answer)
            .await
            .expect("the dialer must close the connection");
        answer
    });
    let dialed = connect(client_io, config, DialKind::Link).await;
    let error = dial_error_of(
        dialed,
        "a listener without a key must not complete the dial",
    );
    (error, listen.await.expect("the listen task must finish"))
}

/// Build a TLS 1.3 ServerHello that answers `session_id`.
///
/// It selects TLS_AES_128_GCM_SHA256 and X25519. The key share is the base
/// point of the curve, a valid public key.
fn server_hello(session_id: &[u8]) -> Vec<u8> {
    // supported_versions: TLS 1.3.
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    // key_share: X25519 with a public key of 32 bytes.
    extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    extensions.push(0x09);
    extensions.extend_from_slice(&[0u8; 31]);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.push(u8::try_from(session_id.len()).expect("a session ID holds 32 bytes at most"));
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x13, 0x01, 0x00]);
    body.extend_from_slice(&be16(extensions.len()));
    body.extend_from_slice(&extensions);
    handshake_message(0x02, &body)
}

/// Build the encrypted extensions of a LoopTier listener, in plaintext.
///
/// The extensions select [`ALPN_V2`] and a raw public key on both sides.
fn plaintext_encrypted_extensions() -> Vec<u8> {
    let mut extensions = vec![0x00, 0x10];
    extensions.extend_from_slice(&be16(ALPN_V2.len() + 3));
    extensions.extend_from_slice(&be16(ALPN_V2.len() + 1));
    extensions.push(u8::try_from(ALPN_V2.len()).expect("the protocol name is short"));
    extensions.extend_from_slice(ALPN_V2);
    // client_certificate_type and server_certificate_type: raw public key.
    extensions.extend_from_slice(&[0x00, 0x13, 0x00, 0x01, 0x02]);
    extensions.extend_from_slice(&[0x00, 0x14, 0x00, 0x01, 0x02]);

    let mut body = be16(extensions.len()).to_vec();
    body.extend_from_slice(&extensions);
    handshake_message(0x08, &body)
}

/// Put the header of a TLS handshake message before `body`.
fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, 0x00];
    message.extend_from_slice(&be16(body.len()));
    message.extend_from_slice(body);
    message
}

/// Return a TLS length field of two bytes.
fn be16(len: usize) -> [u8; 2] {
    u16::try_from(len)
        .expect("the test messages are short")
        .to_be_bytes()
}

/// Assert that the listener failed inside the handshake for the named
/// reason.
///
/// The detail comes from the `rustls` error of the listener. It names the
/// rule that the dialer broke.
fn assert_handshake_detail(error: &SecureError, reason: &str) {
    match error {
        SecureError::HandshakeFailed { detail } => assert!(
            detail.contains(reason),
            "the listener must name {reason}: {detail}"
        ),
        other => panic!("the refusal must happen inside the handshake: {other:?}"),
    }
}

/// Return the alert inside an I/O error of the TLS stack.
fn tls_alert(error: &std::io::Error) -> Option<AlertDescription> {
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(alert) => Some(*alert),
        _ => None,
    }
}

/// A server-key verifier that accepts every P-256 raw public key.
///
/// The refusal cases test the listener, so their dialer needs a verifier that
/// never refuses first.
fn learn_verifier() -> Arc<PeerVerifier> {
    PeerVerifier::client(ClientPolicy::Learn)
}
