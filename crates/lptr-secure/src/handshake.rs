//! The handshake drivers of the channel: the dialer and the listener.
//!
//! Every connection starts with the 8-byte plaintext preamble. The TLS 1.3
//! handshake follows it. Both ends present a raw public key, so the Device ID
//! of the peer comes from the certificate message of the handshake.
//!
//! The listener reads the preamble first. A wrong magic or a wrong version
//! closes the connection before any TLS byte.

use std::sync::Arc;

use lptr_identity::{DeviceId, SpkiDer};
use lptr_proto::{PREAMBLE_LEN, build_preamble, parse_preamble};
use rustls::{AlertDescription, CertificateError, ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Duration, Instant, timeout_at};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use crate::config::{require_alpn_v2, server_name};
use crate::verifier::{
    PairingGate, RefusalReason, SessionMode, TrustLookup, admit_session, is_p256_spki,
};
use crate::{HANDSHAKE_TIMEOUT_SECS, SecureError};

/// The exporter label of the pairing symbols.
///
/// RFC 5705 section 4 reserves the `EXPERIMENTAL` prefix for a private label.
/// Both ends of one handshake export the same bytes under it.
pub const SAS_LABEL: &[u8] = b"EXPERIMENTAL-LPTR-SAS-v3";

/// The byte length of the pairing material.
pub const SAS_MATERIAL_LEN: usize = 32;

/// The time the dialer waits for a refusal, in milliseconds.
///
/// In TLS 1.3 the listener checks the dialer key after the dialer finished
/// its own handshake. The refusal reaches the dialer as an alert on its first
/// read. No end sends an application byte first, so this read takes no frame
/// of the inner protocol.
pub const REFUSAL_PROBE_MS: u64 = 200;

/// The result of a completed handshake.
///
/// Both ends hold the raw public key of the peer and its Device ID. A
/// pairing-only session also holds the exporter material of the pairing
/// symbols.
#[derive(Clone)]
pub struct HandshakeOutcome {
    /// The SubjectPublicKeyInfo DER of the peer key.
    peer_spki: SpkiDer,
    /// The Device ID that the peer key derives.
    peer_device_id: DeviceId,
    /// What the session may carry.
    mode: SessionMode,
    /// The 32 exporter bytes of a pairing-only session.
    sas_material: Option<[u8; SAS_MATERIAL_LEN]>,
}

impl HandshakeOutcome {
    /// The SubjectPublicKeyInfo DER of the peer key.
    pub fn peer_spki(&self) -> &SpkiDer {
        &self.peer_spki
    }

    /// The Device ID of the peer.
    pub fn peer_device_id(&self) -> &DeviceId {
        &self.peer_device_id
    }

    /// What the session may carry.
    pub fn mode(&self) -> SessionMode {
        self.mode
    }

    /// The exporter material of the pairing symbols.
    ///
    /// The value is set for a pairing-only session only. A paired session
    /// needs no symbols.
    pub fn sas_material(&self) -> Option<&[u8; SAS_MATERIAL_LEN]> {
        self.sas_material.as_ref()
    }

    /// Build an outcome from raw values. Test use only.
    ///
    /// The caller must give values that a real handshake could produce.
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_parts(
        peer_spki: SpkiDer,
        mode: SessionMode,
        sas_material: Option<[u8; SAS_MATERIAL_LEN]>,
    ) -> Self {
        let peer_device_id = DeviceId::from_spki(peer_spki.as_bytes());
        Self {
            peer_spki,
            peer_device_id,
            mode,
            sas_material,
        }
    }
}

/// The pairing material never reaches the output.
impl std::fmt::Debug for HandshakeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeOutcome")
            .field("peer_device_id", &self.peer_device_id)
            .field("mode", &self.mode)
            .field("has_sas_material", &self.sas_material.is_some())
            .finish_non_exhaustive()
    }
}

/// Dial a peer: send the preamble, then run the TLS handshake.
///
/// `config` carries the policy of this dial: a target Device ID or the learn
/// policy of an overlay pairing. `mode` says what the session may carry. A
/// pairing-only dial exports the pairing material.
///
/// The whole call runs under the handshake deadline, counted from the write
/// of the preamble.
pub async fn connect<S>(
    stream: S,
    config: Arc<ClientConfig>,
    mode: SessionMode,
) -> Result<(client::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let mut stream = stream;

    let preamble = build_preamble();
    timeout_at(deadline, async {
        stream.write_all(&preamble).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| deadline_error())?
    .map_err(|e| SecureError::Io {
        context: "write preamble".to_string(),
        source: e,
    })?;

    let connector = TlsConnector::from(config);
    let tls = timeout_at(deadline, connector.connect(server_name()?, stream))
        .await
        .map_err(|_| deadline_error())?
        .map_err(dial_failure)?;

    let (_, connection) = tls.get_ref();
    // The listener must select the application protocol of version 2.
    require_alpn_v2(connection)?;
    let peer_spki = peer_key(connection.peer_certificates())?;
    let sas_material = match mode {
        SessionMode::PairingOnly => Some(export_sas(connection)?),
        SessionMode::Paired => None,
    };

    let outcome = HandshakeOutcome {
        peer_device_id: DeviceId::from_spki(peer_spki.as_bytes()),
        peer_spki,
        mode,
        sas_material,
    };
    Ok((tls, outcome))
}

/// Wait a short time for a refusal from the listener.
///
/// The listener refuses a dialer key after the dialer finished its own
/// handshake. [`connect`] therefore returns `Ok` for a refused dial. This
/// read carries the alert. A read that gives nothing inside the bound means
/// the listener admitted the dialer.
///
/// Call this before the first frame of a paired session. A pairing session
/// sends its first frame at once and sees the alert on its own read.
pub async fn check_refusal<S>(stream: &mut client::TlsStream<S>) -> Result<(), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut probe = [0u8; 1];
    let bound = Duration::from_millis(REFUSAL_PROBE_MS);
    match tokio::time::timeout(bound, stream.read(&mut probe)).await {
        // No byte and no alert inside the bound: the listener admitted us.
        Err(_) => Ok(()),
        // The listener closed the connection without an alert.
        Ok(Ok(0)) => Err(SecureError::PeerRejected),
        // No end speaks first after the handshake.
        Ok(Ok(_)) => Err(SecureError::ProtocolViolation {
            detail: "the peer sent a byte before the first frame".to_string(),
        }),
        Ok(Err(e)) => Err(read_failure(e)),
    }
}

/// Accept a connection: read the preamble, then run the TLS handshake.
///
/// The listener reads the 8 preamble bytes first. A wrong magic or a wrong
/// version ends the call before any TLS byte. After the handshake one trust
/// lookup decides the session mode. A refusal closes the connection and
/// carries the log reason.
pub async fn accept<S>(
    stream: S,
    config: Arc<ServerConfig>,
    trust: &dyn TrustLookup,
    gate: &dyn PairingGate,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let mut stream = stream;

    let mut buf = [0u8; PREAMBLE_LEN];
    timeout_at(deadline, stream.read_exact(&mut buf))
        .await
        .map_err(|_| deadline_error())?
        .map_err(|e| SecureError::Io {
            context: "read preamble".to_string(),
            source: e,
        })?;
    if let Err(error) = parse_preamble(&buf) {
        // A version 1 dialer meets a version 2 listener. The listener names
        // the reason and sends no TLS byte.
        if matches!(error, lptr_proto::ProtoError::UnsupportedVersion { .. }) {
            return Err(SecureError::PeerRefused {
                reason: RefusalReason::ProtocolV2Required,
            });
        }
        return Err(SecureError::Proto(error));
    }

    let acceptor = TlsAcceptor::from(config);
    let tls = timeout_at(deadline, acceptor.accept(stream))
        .await
        .map_err(|_| deadline_error())?
        .map_err(|e| SecureError::HandshakeFailed {
            detail: e.to_string(),
        })?;

    let (_, connection) = tls.get_ref();
    let peer_spki = peer_key(connection.peer_certificates())?;
    let mode = admit_session(peer_spki.as_bytes(), trust, gate)
        .map_err(|reason| SecureError::PeerRefused { reason })?;
    let sas_material = match mode {
        SessionMode::PairingOnly => Some(export_sas(connection)?),
        SessionMode::Paired => None,
    };

    let outcome = HandshakeOutcome {
        peer_device_id: DeviceId::from_spki(peer_spki.as_bytes()),
        peer_spki,
        mode,
        sas_material,
    };
    Ok((tls, outcome))
}

/// Read the raw public key of the peer from the certificate message.
fn peer_key(
    certificates: Option<&[rustls::pki_types::CertificateDer<'_>]>,
) -> Result<SpkiDer, SecureError> {
    let first = certificates
        .and_then(|list| list.first())
        .ok_or(SecureError::BadPeerKey)?;
    if !is_p256_spki(first.as_ref()) {
        return Err(SecureError::BadPeerKey);
    }
    Ok(SpkiDer::from(first.as_ref().to_vec()))
}

/// Export the 32 bytes of the pairing symbols.
fn export_sas<T>(
    connection: &rustls::ConnectionCommon<T>,
) -> Result<[u8; SAS_MATERIAL_LEN], SecureError> {
    connection
        .export_keying_material([0u8; SAS_MATERIAL_LEN], SAS_LABEL, None)
        .map_err(|_| SecureError::ExporterFailed)
}

/// The error of a handshake that ran past the deadline.
fn deadline_error() -> SecureError {
    SecureError::HandshakeTimeout {
        secs: HANDSHAKE_TIMEOUT_SECS,
    }
}

/// Map a failed dial to the error that the daemon reports.
///
/// The verifier of the dialer refuses a key that does not match the target.
/// The listener refuses a key that it does not admit. The two failures reach
/// the user as two different messages.
fn dial_failure(error: std::io::Error) -> SecureError {
    match tls_error(&error) {
        Some(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        )) => SecureError::PeerBindingMismatch,
        Some(rustls::Error::AlertReceived(AlertDescription::AccessDenied)) => {
            SecureError::PeerRejected
        }
        Some(rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol)) => {
            SecureError::AlpnMismatch
        }
        Some(other) => SecureError::HandshakeFailed {
            detail: other.to_string(),
        },
        None => SecureError::Io {
            context: "TLS handshake".to_string(),
            source: error,
        },
    }
}

/// Map a failed read after the handshake to a channel error.
fn read_failure(error: std::io::Error) -> SecureError {
    match tls_error(&error) {
        Some(rustls::Error::AlertReceived(AlertDescription::AccessDenied)) => {
            SecureError::PeerRejected
        }
        _ => SecureError::Io {
            context: "read after the handshake".to_string(),
            source: error,
        },
    }
}

/// Return the TLS error inside an I/O error.
fn tls_error(error: &std::io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref::<rustls::Error>()
}

#[cfg(test)]
mod tests {
    use std::io;

    use lptr_identity::{DeviceSigner, SoftwareSigner};
    use tokio::io::duplex;

    use super::*;
    use crate::config::{client_config, server_config};
    use crate::verifier::{ClientPolicy, TrustState};

    /// The buffer size of the in-memory connection.
    const DUPLEX_SIZE: usize = 64 * 1024;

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

    /// A signer and its public key.
    struct Party {
        signer: Arc<SoftwareSigner>,
        spki: Vec<u8>,
    }

    impl Party {
        fn new() -> Self {
            let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
            let spki = signer.public_key().into_bytes();
            Self { signer, spki }
        }

        fn signer(&self) -> Arc<dyn DeviceSigner> {
            Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
        }

        fn device_id(&self) -> DeviceId {
            DeviceId::from_spki(&self.spki)
        }
    }

    /// Take the error of a listen result.
    ///
    /// The accepted stream carries no `Debug` bound, so `expect_err` is not
    /// available on the result of [`accept`].
    fn listen_error_of<S>(
        result: Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>,
        reason: &str,
    ) -> SecureError {
        match result {
            Ok(_) => panic!("{reason}"),
            Err(error) => error,
        }
    }

    /// A paired handshake gives both ends the key of the other end.
    ///
    /// The outcome of a paired session holds no pairing material.
    #[tokio::test]
    async fn paired_handshake_carries_both_keys() {
        let dialer = Party::new();
        let listener = Party::new();
        let dialer_spki = dialer.spki.clone();
        let listener_spki = listener.spki.clone();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let server_cfg = server_config(
            listener.signer(),
            Arc::new(TestTrust {
                known: vec![dialer_spki.clone()],
            }),
            Arc::new(TestGate(false)),
        )
        .expect("the listener configuration must build");

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let known = dialer_spki.clone();
        let listen = tokio::spawn(async move {
            let trust = TestTrust { known: vec![known] };
            accept(server_io, server_cfg, &trust, &TestGate(false)).await
        });

        let (dial_stream, dial_outcome) = connect(client_io, client_cfg, SessionMode::Paired)
            .await
            .expect("the dial must complete");
        let (listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        assert_eq!(
            dial_outcome.peer_spki().as_bytes(),
            listener_spki.as_slice()
        );
        assert_eq!(dial_outcome.peer_device_id(), &listener.device_id());
        assert_eq!(dial_outcome.mode(), SessionMode::Paired);
        assert!(
            dial_outcome.sas_material().is_none(),
            "a paired session needs no pairing material"
        );

        assert_eq!(
            listen_outcome.peer_spki().as_bytes(),
            dialer_spki.as_slice()
        );
        assert_eq!(listen_outcome.peer_device_id(), &dialer.device_id());
        assert_eq!(listen_outcome.mode(), SessionMode::Paired);

        // The listener holds the connection, so the dialer sees no refusal.
        let mut dial_stream = dial_stream;
        check_refusal(&mut dial_stream)
            .await
            .expect("an admitted dial must pass the refusal check");
        drop(listen_stream);
    }

    /// A pairing-only handshake exports the same material on both ends.
    #[tokio::test]
    async fn pairing_handshake_exports_the_material() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
            .expect("the dialer configuration must build");
        let server_cfg = server_config(
            listener.signer(),
            Arc::new(TestTrust { known: Vec::new() }),
            Arc::new(TestGate(true)),
        )
        .expect("the listener configuration must build");

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            let trust = TestTrust { known: Vec::new() };
            accept(server_io, server_cfg, &trust, &TestGate(true)).await
        });

        let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, SessionMode::PairingOnly)
            .await
            .expect("the dial must complete");
        let (_listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        assert_eq!(listen_outcome.mode(), SessionMode::PairingOnly);
        assert_eq!(
            dial_outcome.sas_material(),
            listen_outcome.sas_material(),
            "both ends must export the same pairing material"
        );
        assert!(dial_outcome.sas_material().is_some());
    }

    /// An unknown key with a closed gate closes the session.
    #[tokio::test]
    async fn unknown_key_with_a_closed_gate_is_refused() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
            .expect("the dialer configuration must build");
        let server_cfg = server_config(
            listener.signer(),
            Arc::new(TestTrust { known: Vec::new() }),
            Arc::new(TestGate(false)),
        )
        .expect("the listener configuration must build");

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            let trust = TestTrust { known: Vec::new() };
            accept(server_io, server_cfg, &trust, &TestGate(false)).await
        });

        // The dialer finishes its own side, then reads the alert.
        let dial = connect(client_io, client_cfg, SessionMode::Paired).await;
        let listen_error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the key",
        );
        assert!(
            matches!(listen_error, SecureError::HandshakeFailed { .. }),
            "the verifier refuses inside the handshake: {listen_error:?}"
        );

        match dial {
            Ok((mut stream, _)) => {
                let error = check_refusal(&mut stream)
                    .await
                    .expect_err("the dialer must see the refusal");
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

    /// The listener refuses a version 1 preamble before any TLS byte.
    ///
    /// Falsification: drop the `parse_preamble` check in `accept`. The
    /// listener then runs the TLS handshake on the version 1 bytes, and the
    /// match on the refusal reason goes RED.
    #[tokio::test]
    async fn version_one_preamble_is_refused_before_tls() {
        let listener = Party::new();
        let server_cfg = server_config(
            listener.signer(),
            Arc::new(TestTrust { known: Vec::new() }),
            Arc::new(TestGate(false)),
        )
        .expect("the listener configuration must build");

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            accept(
                server_io,
                server_cfg,
                &TestTrust { known: Vec::new() },
                &TestGate(false),
            )
            .await
        });

        // The version 1 preamble: the magic, the version 1 byte, and the
        // handshake kind byte of the retired channel.
        let v1: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x52, 0x01, 0x01, 0x00, 0x00];
        client_io.write_all(&v1).await.expect("the write must pass");
        client_io.flush().await.expect("the flush must pass");

        let error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the version 1 preamble",
        );
        match error {
            SecureError::PeerRefused { reason } => {
                assert_eq!(reason, RefusalReason::ProtocolV2Required);
            }
            other => panic!("expected the version refusal, got: {other:?}"),
        }

        // The listener sent no byte, so the dialer reads the closed stream.
        let mut answer = [0u8; 1];
        let read = client_io
            .read(&mut answer)
            .await
            .expect("the read must finish");
        assert_eq!(read, 0, "the listener must send no TLS byte");
    }

    /// A wrong magic gives the protocol error of the preamble.
    #[tokio::test]
    async fn bad_magic_is_refused_before_tls() {
        let listener = Party::new();
        let server_cfg = server_config(
            listener.signer(),
            Arc::new(TestTrust { known: Vec::new() }),
            Arc::new(TestGate(false)),
        )
        .expect("the listener configuration must build");

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            accept(
                server_io,
                server_cfg,
                &TestTrust { known: Vec::new() },
                &TestGate(false),
            )
            .await
        });

        client_io
            .write_all(&[0xFF; PREAMBLE_LEN])
            .await
            .expect("the write must pass");
        let error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the bad magic",
        );
        assert!(
            matches!(error, SecureError::Proto(lptr_proto::ProtoError::BadMagic)),
            "the error must name the magic: {error:?}"
        );
    }

    /// The outcome prints no pairing material.
    #[test]
    fn outcome_debug_holds_no_material() {
        let spki = SpkiDer::from(vec![0x30, 0x59]);
        let material = [0xABu8; SAS_MATERIAL_LEN];
        let outcome = HandshakeOutcome::from_parts(spki, SessionMode::PairingOnly, Some(material));
        let text = format!("{outcome:?}");
        assert!(text.contains("has_sas_material: true"));
        // The base32 Device ID holds no digit below 2, so the decimal form
        // of the material byte cannot come from the identifier.
        assert!(
            !text.contains("171"),
            "the material must not print in the decimal form: {text}"
        );
        assert!(
            !text.contains("abab"),
            "the material must not print in the hex form: {text}"
        );
    }

    /// The error inside an I/O error reaches the mapping.
    #[test]
    fn alert_maps_to_the_peer_refusal() {
        let error = io::Error::other(rustls::Error::AlertReceived(AlertDescription::AccessDenied));
        assert!(matches!(dial_failure(error), SecureError::PeerRejected));

        let error = io::Error::other(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ));
        assert!(matches!(
            dial_failure(error),
            SecureError::PeerBindingMismatch
        ));
    }
}
