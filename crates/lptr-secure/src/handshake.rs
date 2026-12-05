//! The handshake drivers of the channel: the dialer and the listener.
//!
//! Every connection starts with the 8-byte plaintext preamble. The TLS 1.3
//! handshake follows it. Both ends present a raw public key, so the Device ID
//! of the peer comes from the certificate message of the handshake.
//!
//! The listener reads the preamble first. A wrong magic, a wrong version, or
//! a kind byte that names no dial intent closes the connection before any TLS
//! byte. The kind byte carries the intent of the dialer, and the listener
//! selects the peer policy of that intent.
//!
//! A preamble with the magic and another version gets the version answer:
//! eight bytes with the version of the listener, in place of TLS. The dialer
//! finds the answer in the first byte that it reads after its preamble.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use lptr_identity::{DeviceId, SpkiDer};
use lptr_proto::{
    DialKind, MAGIC, PREAMBLE_LEN, PROTOCOL_VERSION, ProtoError, VERSION_ANSWER_LEN,
    build_preamble, build_version_answer, parse_preamble_of, parse_version_answer,
};
use rustls::{AlertDescription, CertificateError, ClientConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Duration, Instant, timeout_at};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use crate::config::{ServerConfigs, require_alpn_v2, server_name};
use crate::verifier::{RefusalReason, SessionMode, is_p256_spki};
use crate::{HANDSHAKE_TIMEOUT_SECS, SecureError};

/// The exporter label of the verification symbols.
///
/// RFC 5705 section 4 reserves the `EXPERIMENTAL` prefix for a private label.
/// Both ends of one handshake export the same bytes under it.
pub const SAS_LABEL: &[u8] = b"EXPERIMENTAL-LPTR-SAS-v3";

/// The byte length of the SAS material.
pub const SAS_MATERIAL_LEN: usize = 32;

/// The result of a completed handshake.
///
/// Both ends hold the raw public key of the peer and its Device ID. A
/// link-only session also holds the exporter material of the verification
/// symbols.
#[derive(Clone)]
pub struct HandshakeOutcome {
    /// The SubjectPublicKeyInfo DER of the peer key.
    peer_spki: SpkiDer,
    /// The Device ID that the peer key derives.
    peer_device_id: DeviceId,
    /// What the session may carry.
    mode: SessionMode,
    /// The 32 exporter bytes of a link-only session.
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

    /// The exporter material of the verification symbols.
    ///
    /// The value is set for a link-only session only. A linked session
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

/// The SAS material never reaches the output.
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
/// policy of an overlay link. `intent` says what the dialer asks for. The
/// preamble carries it to the listener, and it sets the mode of the session.
/// A link dial exports the SAS material.
///
/// The whole call runs under the handshake deadline, counted from the write
/// of the preamble.
///
/// A listener of another wire version answers with its version in place of
/// TLS. The dial then fails with [`SecureError::PeerVersion`]. A malformed
/// answer fails as a failed handshake. The answer changes no state.
pub async fn connect<S>(
    stream: S,
    config: Arc<ClientConfig>,
    intent: DialKind,
) -> Result<(client::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let deadline = started + Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let mut stream = stream;

    let preamble = build_preamble(intent);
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

    // The TLS client reads through the watch, so a version answer of the
    // listener never reaches the TLS parser.
    let connector = TlsConnector::from(config);
    let watched = AnswerWatch::new(stream, preamble[4]);
    let handshake = timeout_at(deadline, connector.connect(server_name()?, watched))
        .await
        .map_err(|_| deadline_error())?
        .map_err(dial_failure)?;

    // The handshake is complete, so the watch passes each byte through and
    // holds none. The finished connection moves to a stream over the
    // plain transport. That future runs no handshake and only flushes.
    let (watched, finished) = handshake.into_inner();
    let tls = timeout_at(
        deadline,
        connector.connect_with(server_name()?, watched.into_inner(), move |fresh| {
            *fresh = finished
        }),
    )
    .await
    .map_err(|_| deadline_error())?
    .map_err(dial_failure)?;

    let (_, connection) = tls.get_ref();
    // The listener must select the one application protocol name.
    require_alpn_v2(connection)?;
    let peer_spki = peer_key(connection.peer_certificates())?;
    let sas_material = sas_material_of(intent, connection)?;
    log_handshake("dial", connection, started.elapsed());

    let outcome = HandshakeOutcome {
        peer_device_id: DeviceId::from_spki(peer_spki.as_bytes()),
        peer_spki,
        mode: SessionMode::from(intent),
        sas_material,
    };
    Ok((tls, outcome))
}

/// Accept a connection: read the preamble, then run the TLS handshake.
///
/// The listener reads the 8 preamble bytes first. A wrong magic, a wrong
/// version, or a kind byte that names no dial intent ends the call before any
/// TLS byte. The kind byte selects the listener configuration of that intent,
/// and its verifier decides. The mode of the session is the intent, so no
/// lookup follows the handshake. A refusal closes the connection and carries
/// the log reason.
///
/// A preamble with the magic and another version gets the version answer
/// first. The log line of that answer names the address as `unknown`;
/// [`accept_from`] and [`accept_from_ip`] name it.
pub async fn accept<S>(
    stream: S,
    configs: &ServerConfigs,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_of(stream, configs, PROTOCOL_VERSION, None).await
}

/// Accept a connection from a known address.
///
/// The call runs [`accept`]. The log line of a version answer names
/// `address`, the address of the dialer.
pub async fn accept_from<S>(
    stream: S,
    configs: &ServerConfigs,
    address: SocketAddr,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_of(
        stream,
        configs,
        PROTOCOL_VERSION,
        Some(DialerAddress::Socket(address)),
    )
    .await
}

/// Accept a connection from a known address with no port.
///
/// The call runs [`accept`]. The log line of a version answer names
/// `address`, the address of the dialer. An overlay accept knows such an
/// address.
pub async fn accept_from_ip<S>(
    stream: S,
    configs: &ServerConfigs,
    address: IpAddr,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_of(
        stream,
        configs,
        PROTOCOL_VERSION,
        Some(DialerAddress::Ip(address)),
    )
    .await
}

/// The address of a dialer, as the listener knows it.
#[derive(Clone, Copy, Debug)]
enum DialerAddress {
    /// An address with a port, from a Local accept.
    Socket(SocketAddr),
    /// An address with no port, from an overlay accept.
    Ip(IpAddr),
}

impl std::fmt::Display for DialerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(address) => std::fmt::Display::fmt(address, f),
            Self::Ip(address) => std::fmt::Display::fmt(address, f),
        }
    }
}

/// Accept a connection as a listener of another protocol version. Test use only.
///
/// The call runs [`accept`] with the version rule of `version`. A case
/// thus meets the listener of an earlier release with the code of this
/// release.
#[cfg(any(test, feature = "test-util"))]
pub async fn accept_as_version<S>(
    stream: S,
    configs: &ServerConfigs,
    version: u8,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_of(stream, configs, version, None).await
}

/// Accept a connection with the version rule of one protocol version.
///
/// `address` is the address of the dialer, when the caller knows it. Only
/// the log line of a version answer uses it.
async fn accept_of<S>(
    stream: S,
    configs: &ServerConfigs,
    version: u8,
    address: Option<DialerAddress>,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let deadline = started + Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let mut stream = stream;

    let mut buf = [0u8; PREAMBLE_LEN];
    timeout_at(deadline, stream.read_exact(&mut buf))
        .await
        .map_err(|_| deadline_error())?
        .map_err(|e| SecureError::Io {
            context: "read preamble".to_string(),
            source: e,
        })?;
    let intent = match parse_preamble_of(&buf, version) {
        Ok(intent) => intent,
        // The parse checks the magic first, so this dialer speaks LoopTier.
        Err(ProtoError::UnsupportedVersion { found }) => {
            answer_version(&mut stream, deadline, version, found, address).await;
            return Err(preamble_failure(ProtoError::UnsupportedVersion { found }));
        }
        Err(other) => return Err(preamble_failure(other)),
    };

    let acceptor = TlsAcceptor::from(configs.of(intent));
    let tls = timeout_at(deadline, acceptor.accept(stream))
        .await
        .map_err(|_| deadline_error())?
        .map_err(|e| SecureError::HandshakeFailed {
            detail: e.to_string(),
        })?;

    let (_, connection) = tls.get_ref();
    let peer_spki = peer_key(connection.peer_certificates())?;
    let sas_material = sas_material_of(intent, connection)?;
    log_handshake("listen", connection, started.elapsed());

    let outcome = HandshakeOutcome {
        peer_device_id: DeviceId::from_spki(peer_spki.as_bytes()),
        peer_spki,
        mode: SessionMode::from(intent),
        sas_material,
    };
    Ok((tls, outcome))
}

/// How long a listener waits for the dialer to close after a version answer.
const ANSWER_LINGER: Duration = Duration::from_secs(2);

/// Send the version answer to a dialer of another wire version.
///
/// The listener logs the answer, writes it, and flushes it. The dialer
/// wrote its TLS bytes before it reads. So the listener then reads to the
/// end of the stream, for [`ANSWER_LINGER`] at most, before it closes.
/// A close with unread bytes could send a reset that passes the answer.
/// The listener keeps its write side open: an overlay stream closes both
/// sides when one side ends. Each failure of this step ends it: the
/// answer is advice only. A read that is always ready never yields to
/// the time bound. So the read loop also checks the end time itself.
async fn answer_version<S>(
    stream: &mut S,
    deadline: Instant,
    ours: u8,
    theirs: u8,
    address: Option<DialerAddress>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let address = address.map_or_else(|| "unknown".to_string(), |address| address.to_string());
    lptr_log::emit!(
        lptr_log::catalog::INBOUND_OTHER_WIRE_VERSION,
        ours = ours,
        theirs = theirs,
        address = address
    );
    let answer = build_version_answer(ours);
    let sent = timeout_at(deadline, async {
        stream.write_all(&answer).await?;
        stream.flush().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return;
    }
    let end = Instant::now() + ANSWER_LINGER;
    let _ = timeout_at(end, async {
        let mut sink = [0u8; 512];
        while Instant::now() < end && matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {
        }
    })
    .await;
}

/// The first byte of a version answer: the first byte of the magic.
///
/// No TLS record starts with it. The record types of TLS are 20 to 24.
const ANSWER_FIRST_BYTE: u8 = MAGIC[0];

/// The transport of a dial, as the TLS client reads it.
///
/// The watch reads the first byte that the listener sends. The byte `L`
/// starts a version answer: the watch reads the eight bytes and fails the
/// read with an [`AnswerError`]. Each other first byte goes to the TLS
/// client unchanged. After it, each read and each write passes through,
/// with no copy and no buffer.
struct AnswerWatch<S> {
    /// The transport of the dial.
    inner: S,
    /// The wire version of the preamble of this dial.
    ours: u8,
    /// What the watch saw so far.
    state: WatchState,
}

/// The state of an [`AnswerWatch`].
enum WatchState {
    /// No byte of the listener arrived yet.
    First,
    /// The first byte was `L`: the watch collects the eight bytes.
    Answer {
        /// The bytes of the answer so far.
        bytes: [u8; VERSION_ANSWER_LEN],
        /// The count of bytes in `bytes`.
        len: usize,
    },
    /// The first byte started TLS.
    Tls,
}

impl<S> AnswerWatch<S> {
    /// Watch the transport of a dial with the wire version `ours`.
    fn new(inner: S, ours: u8) -> Self {
        Self {
            inner,
            ours,
            state: WatchState::First,
        }
    }

    /// Give back the transport.
    fn into_inner(self) -> S {
        self.inner
    }
}

/// What the dialer found in place of the TLS handshake.
#[derive(Debug, thiserror::Error)]
enum AnswerError {
    /// A version answer of another wire version.
    #[error("the peer speaks wire version {0}")]
    Version(u8),
    /// The bytes start like an answer but are no valid answer.
    #[error("malformed version answer: {0}")]
    Malformed(String),
}

/// Judge the eight bytes of a version answer.
///
/// An answer that names the own version of the dialer is no version
/// answer. A listener of that version runs TLS.
fn answer_error(bytes: &[u8; VERSION_ANSWER_LEN], ours: u8) -> io::Error {
    let error = match parse_version_answer(bytes) {
        Ok(theirs) if theirs != ours => AnswerError::Version(theirs),
        Ok(_) => AnswerError::Malformed("the answer names the own wire version".to_string()),
        Err(error) => AnswerError::Malformed(error.to_string()),
    };
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl<S: AsyncRead + Unpin> AsyncRead for AnswerWatch<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                WatchState::Tls => return Pin::new(&mut this.inner).poll_read(cx, buf),
                WatchState::First => {
                    let start = buf.filled().len();
                    ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
                    let read = &buf.filled()[start..];
                    match read.first() {
                        // The end of the stream reaches the TLS client.
                        None => return Poll::Ready(Ok(())),
                        Some(&ANSWER_FIRST_BYTE) => {
                            let mut bytes = [0u8; VERSION_ANSWER_LEN];
                            let len = read.len().min(VERSION_ANSWER_LEN);
                            bytes[..len].copy_from_slice(&read[..len]);
                            // The TLS client sees none of these bytes.
                            buf.set_filled(start);
                            this.state = WatchState::Answer { bytes, len };
                        }
                        Some(_) => {
                            this.state = WatchState::Tls;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                WatchState::Answer { bytes, len } => {
                    if *len == VERSION_ANSWER_LEN {
                        return Poll::Ready(Err(answer_error(bytes, this.ours)));
                    }
                    let mut rest = ReadBuf::new(&mut bytes[*len..]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rest))?;
                    let read = rest.filled().len();
                    if read == 0 {
                        let error = AnswerError::Malformed(format!(
                            "the stream ended after {len} of {VERSION_ANSWER_LEN} bytes"
                        ));
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                    }
                    *len += read;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AnswerWatch<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The certificate type of both directions of the channel.
///
/// The listener resolver and both verifiers accept the raw public key only.
/// A completed handshake therefore carried this type in both directions.
const CERTIFICATE_TYPE: &str = "raw-public-key";

/// The IANA name of the one signature scheme of the channel.
///
/// Both verifiers offer this scheme alone, so a completed handshake used it.
const SIGNATURE_SCHEME_NAME: &str = "ecdsa_secp256r1_sha256";

/// Write the debug record of one completed handshake.
///
/// The line names the negotiated parameters and the time that the handshake
/// took. `role` is `dial` or `listen`. The duration starts at the preamble:
/// the dialer counts from the write, and the listener counts from the read.
///
/// The line holds no key material and no SAS material. The parameters
/// come from the connection, so an operator can read what the two ends
/// agreed on. A provider without X25519MLKEM768 falls back to X25519, and the
/// group field then names that group.
fn log_handshake(role: &str, state: &rustls::CommonState, elapsed: Duration) {
    tracing::debug!(
        "handshake complete: role={role} version={version} alpn={alpn} \
         client_certificate_type={CERTIFICATE_TYPE} \
         server_certificate_type={CERTIFICATE_TYPE} \
         signature_scheme={SIGNATURE_SCHEME_NAME} key_exchange_group={group} \
         duration_ms={duration}",
        version = version_word(state.protocol_version()),
        alpn = alpn_word(state.alpn_protocol()),
        group = group_word(state),
        duration = elapsed.as_millis(),
    );
}

/// Return the readable word of a protocol version.
fn version_word(version: Option<rustls::ProtocolVersion>) -> &'static str {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "unknown",
    }
}

/// Return the selected application protocol as text.
fn alpn_word(protocol: Option<&[u8]>) -> String {
    match protocol {
        Some(name) => String::from_utf8_lossy(name).into_owned(),
        None => "none".to_string(),
    }
}

/// Return the name of the negotiated key exchange group.
fn group_word(state: &rustls::CommonState) -> String {
    match state.negotiated_key_exchange_group() {
        Some(group) => format!("{:?}", group.name()),
        None => "none".to_string(),
    }
}

/// Map a preamble that the listener refuses.
///
/// A dialer of another protocol version and a kind byte that names no intent
/// each get their own log reason. Both close the connection before any TLS
/// byte. Every other fault keeps the protocol error.
fn preamble_failure(error: lptr_proto::ProtoError) -> SecureError {
    match error {
        lptr_proto::ProtoError::UnsupportedVersion { .. } => SecureError::PeerRefused {
            reason: RefusalReason::ProtocolVersionRequired,
        },
        lptr_proto::ProtoError::UnknownDialKind { .. } => SecureError::PeerRefused {
            reason: RefusalReason::BadDialKind,
        },
        other => SecureError::Proto(other),
    }
}

/// Export the SAS material of a link dial.
///
/// A linked dial needs no symbols, so it exports nothing. Both ends run this
/// rule on the same intent, so both hold the same value.
fn sas_material_of<T>(
    intent: DialKind,
    connection: &rustls::ConnectionCommon<T>,
) -> Result<Option<[u8; SAS_MATERIAL_LEN]>, SecureError> {
    match intent {
        DialKind::Link => Ok(Some(export_sas(connection)?)),
        DialKind::Linked => Ok(None),
    }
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

/// Export the 32 bytes of the verification symbols.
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
///
/// A version answer of another wire version ends the dial with
/// [`SecureError::PeerVersion`]. A malformed answer is a failed handshake.
fn dial_failure(error: std::io::Error) -> SecureError {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<AnswerError>())
    {
        Some(AnswerError::Version(theirs)) => {
            return SecureError::PeerVersion { theirs: *theirs };
        }
        Some(malformed @ AnswerError::Malformed(_)) => {
            return SecureError::HandshakeFailed {
                detail: malformed.to_string(),
            };
        }
        None => {}
    }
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

/// Map an I/O failure of a read or a write after the handshake.
///
/// The listener checks the dialer key after the dialer finished its own
/// handshake. A refusal therefore reaches the dialer on the open stream, as
/// the `access_denied` alert. This function is the one place that maps that
/// alert to [`SecureError::PeerRejected`]. Every other failure keeps its I/O
/// form under the given context.
///
/// The caller decides what the refusal means. Before the first frame of the
/// peer it ends the dial. After that frame it closes a live session.
pub fn stream_failure(context: &str, error: std::io::Error) -> SecureError {
    match tls_error(&error) {
        Some(rustls::Error::AlertReceived(AlertDescription::AccessDenied)) => {
            SecureError::PeerRejected
        }
        _ => SecureError::Io {
            context: context.to_string(),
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

    use std::sync::Mutex;

    use data_encoding::{BASE32_NOPAD, BASE64};
    use lptr_identity::{DeviceSigner, KeyResidency, SignError, SoftwareSigner};
    use rustls::NamedGroup;
    use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
    use rustls::version::TLS13;
    use tokio::io::duplex;
    use tokio::time::timeout;

    use super::*;
    use crate::config::{client_config, server_config};
    use crate::session::Session;
    use crate::test_log::{CaptureSubscriber, captured, lines};
    use crate::verifier::{ClientPolicy, LinkGate, PeerVerifier, TrustLookup, TrustState};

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

    /// A link gate with a fixed answer.
    struct TestGate(bool);

    impl LinkGate for TestGate {
        fn may_link_now(&self) -> bool {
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

    /// Build both listener configurations of one end.
    ///
    /// The listener admits the keys of `known` on a linked dial. It answers
    /// the link gate with `gate_open` on a link dial.
    fn listener_configs(party: &Party, known: Vec<Vec<u8>>, gate_open: bool) -> ServerConfigs {
        ServerConfigs::new(
            party.signer(),
            Arc::new(TestTrust { known }),
            Arc::new(TestGate(gate_open)),
        )
        .expect("the listener configurations must build")
    }

    /// Build a dialer configuration that offers X25519 only.
    ///
    /// The test provider starts from the production provider. Only its key
    /// exchange list changes. The channel rules stay equal to `client_config`.
    fn x25519_client_config(party: &Party, target: DeviceId) -> Arc<ClientConfig> {
        let mut provider = (*crate::crypto_provider()).clone();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];

        let key = crate::signer_key::certified_key(party.signer());
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .expect("the TLS 1.3 version list must build")
            .dangerous()
            .with_custom_certificate_verifier(PeerVerifier::client(ClientPolicy::Target(target)))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key)));
        config.alpn_protocols = vec![crate::ALPN_V2.to_vec()];
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.enable_sni = false;
        Arc::new(config)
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

    /// A linked handshake gives both ends the key of the other end.
    ///
    /// The outcome of a linked session holds no SAS material.
    #[tokio::test]
    async fn linked_handshake_carries_both_keys() {
        let dialer = Party::new();
        let listener = Party::new();
        let dialer_spki = dialer.spki.clone();
        let listener_spki = listener.spki.clone();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, vec![dialer_spki.clone()], false);

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let (dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Linked)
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
        assert_eq!(
            listen_outcome.peer_spki().as_bytes(),
            dialer_spki.as_slice()
        );
        assert_eq!(listen_outcome.peer_device_id(), &dialer.device_id());

        drop(dial_stream);
        drop(listen_stream);
    }

    /// An X25519-only peer completes through the classical fallback.
    ///
    /// Both connection states and both production completion records name
    /// X25519. The completed channel also carries application data.
    #[tokio::test]
    async fn x25519_fallback_reports_negotiated_group() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dialer = Party::new();
            let listener = Party::new();
            let client_cfg = x25519_client_config(&dialer, listener.device_id());
            let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

            let lines = lines();
            let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

            let (client_io, server_io) = duplex(DUPLEX_SIZE);
            let listen = tokio::spawn(async move { accept(server_io, &configs).await });
            let (mut dial_stream, _) = connect(client_io, client_cfg, DialKind::Linked)
                .await
                .expect("the X25519 dial must complete");
            let (mut listen_stream, _) = listen
                .await
                .expect("the listen task must finish")
                .expect("the X25519 listen must complete");

            let dial_group = dial_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            let listen_group = listen_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            assert_eq!(dial_group, Some(NamedGroup::X25519));
            assert_eq!(listen_group, Some(NamedGroup::X25519));

            let application_data = b"classical fallback channel";
            dial_stream
                .write_all(application_data)
                .await
                .expect("the application write must pass");
            dial_stream
                .flush()
                .await
                .expect("the application flush must pass");
            let mut received = vec![0u8; application_data.len()];
            listen_stream
                .read_exact(&mut received)
                .await
                .expect("the application read must pass");
            assert_eq!(received, application_data);

            drop(guard);
            let log = captured(&lines);
            for role in ["dial", "listen"] {
                let role_field = format!("role={role}");
                let records: Vec<_> = log
                    .lines()
                    .filter(|line| {
                        line.contains("handshake complete:")
                            && line
                                .split_ascii_whitespace()
                                .any(|field| field == role_field.as_str())
                    })
                    .collect();
                assert_eq!(
                    records.len(),
                    1,
                    "the log must hold one {role} completion record: {log}"
                );
                let group_fields: Vec<_> = records[0]
                    .split_ascii_whitespace()
                    .filter(|field| field.starts_with("key_exchange_group="))
                    .collect();
                assert_eq!(
                    group_fields,
                    vec!["key_exchange_group=X25519"],
                    "the {role} completion record must report X25519 exactly: {}",
                    records[0]
                );
            }
        })
        .await
        .expect("the X25519 fallback case must finish within five seconds");
    }

    /// Each end writes one debug record of the completed handshake.
    ///
    /// The record names the protocol version and the application protocol. It
    /// also names both certificate types, the signature scheme, the key
    /// exchange group, and the time in milliseconds. It holds no key material.
    ///
    /// Falsification: remove the `log_handshake` call from `connect` and from
    /// `accept`. Every assertion on the two records then goes RED.
    #[tokio::test]
    async fn a_completed_handshake_logs_its_parameters() {
        let dialer = Party::new();
        let listener = Party::new();
        let key_hex: String = listener
            .spki
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });
        let (_dial_stream, _) = connect(client_io, client_cfg, DialKind::Linked)
            .await
            .expect("the dial must complete");
        let (_listen_stream, _) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        drop(guard);
        let captured = captured(&lines);
        for field in [
            "role=dial",
            "role=listen",
            "version=TLS 1.3",
            "alpn=lptr/2",
            "client_certificate_type=raw-public-key",
            "server_certificate_type=raw-public-key",
            "signature_scheme=ecdsa_secp256r1_sha256",
            "key_exchange_group=",
            "duration_ms=",
        ] {
            assert!(
                captured.contains(field),
                "the record must hold {field}: {captured}"
            );
        }
        assert!(
            !captured.contains("key_exchange_group=none"),
            "the record must name the negotiated group: {captured}"
        );
        assert!(
            !captured.to_ascii_lowercase().contains(&key_hex[..32]),
            "the record must hold no key bytes: {captured}"
        );
    }

    /// A device signer that keeps every signature it made.
    ///
    /// The channel gives no interface for the signature bytes of a
    /// handshake. The leak scan needs them, so the test wraps the software
    /// signer and keeps each DER signature.
    struct RecordingSigner {
        /// The signer that holds the key and makes the signature.
        inner: SoftwareSigner,
        /// Every DER signature, in the order of production.
        signatures: Mutex<Vec<Vec<u8>>>,
    }

    impl RecordingSigner {
        /// Build a recording signer over a fresh software key.
        fn generate() -> Self {
            Self {
                inner: SoftwareSigner::generate().expect("generate must succeed"),
                signatures: Mutex::new(Vec::new()),
            }
        }

        /// Return every signature that this signer made.
        fn signatures(&self) -> Vec<Vec<u8>> {
            self.signatures
                .lock()
                .unwrap_or_else(|held| held.into_inner())
                .clone()
        }
    }

    impl DeviceSigner for RecordingSigner {
        fn public_key(&self) -> SpkiDer {
            self.inner.public_key()
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
            let signature = self.inner.sign(message)?;
            if let Ok(mut kept) = self.signatures.lock() {
                kept.push(signature.clone());
            }
            Ok(signature)
        }

        fn residency(&self) -> KeyResidency {
            self.inner.residency()
        }
    }

    /// Assert that a text holds the bytes in none of five forms.
    ///
    /// The forms are base64, base32 without padding, hexadecimal, the
    /// decimal list of `Debug`, and the raw bytes.
    fn assert_no_bytes(text: &str, bytes: &[u8], label: &str) {
        let lower = text.to_ascii_lowercase();
        let base64 = BASE64.encode(bytes);
        let base32 = BASE32_NOPAD.encode(bytes).to_ascii_lowercase();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let decimal = format!("{bytes:?}");
        let raw = holds_bytes(text.as_bytes(), bytes);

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
        assert!(!raw, "{label} must not appear as raw bytes: {text}");
    }

    /// Report whether a byte sequence holds another one.
    ///
    /// An empty needle answers false. `windows` panics on a length of
    /// zero, so the guard keeps a failed assertion out of a panic.
    fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack.len() >= needle.len()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    /// The raw scan answers an empty secret instead of a panic.
    ///
    /// A secret of zero length reaches the scan when a source of key
    /// material returns nothing. The scan must then report a named
    /// failure, not a panic of the window iterator.
    ///
    /// Falsification: drop the `!needle.is_empty()` guard of
    /// `holds_bytes`. The call then panics on the empty secret.
    #[test]
    fn scan_survives_an_empty_secret() {
        assert!(!holds_bytes(b"any log line", b""));
        assert!(!holds_bytes(b"", b""));
    }

    /// A real handshake writes no secret to the log or the debug output.
    ///
    /// Both ends sign with a recording signer, so the case holds every DER
    /// signature of the handshake. It also holds the exporter material of
    /// both ends. The scan reads two texts. One is the log of the
    /// handshake. The other is the debug text of the two outcomes, the
    /// session, and the multiplexer. Neither may hold a secret, in none of
    /// five forms.
    ///
    /// The two public keys stay out of this scan. Both ends send them in
    /// the clear in the certificate message of the handshake.
    ///
    /// Falsification: log the signature with `tracing::debug!` in
    /// `EcdsaP256Signer::sign`, or log the material with `tracing::debug!`
    /// in `export_sas`. The scan of the log then goes RED.
    #[tokio::test]
    async fn no_material_in_output() {
        let dialer = Arc::new(RecordingSigner::generate());
        let listener = Arc::new(RecordingSigner::generate());
        let listener_signer = Arc::clone(&listener) as Arc<dyn DeviceSigner>;
        let dialer_signer = Arc::clone(&dialer) as Arc<dyn DeviceSigner>;

        let configs = ServerConfigs::new(
            listener_signer,
            Arc::new(TestTrust { known: Vec::new() }),
            Arc::new(TestGate(true)),
        )
        .expect("the listener configurations must build");
        let client_cfg = client_config(dialer_signer, ClientPolicy::Learn)
            .expect("the dialer configuration must build");

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });
        let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Link)
            .await
            .expect("the dial must complete");
        let (_listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        drop(guard);
        let log = captured(&lines);

        // The scan says nothing about an empty log. Both ends write one
        // record of the completed handshake, so both roles must appear.
        for role in ["role=dial", "role=listen"] {
            assert!(log.contains(role), "the log must hold {role}: {log}");
        }

        let session = Session::new(
            listen_outcome.peer_device_id().clone(),
            listen_outcome.mode(),
            false,
        );
        let debug_text = format!(
            "{dial_outcome:?} {listen_outcome:?} {session:?} {:?}",
            session.mux()
        );

        // Both ends of a link handshake sign, so both recorders must
        // hold at least one signature. An empty recorder would make the
        // scan below say nothing.
        let mut secrets: Vec<Vec<u8>> = Vec::new();
        for (signer, role) in [(&dialer, "dialer"), (&listener, "listener")] {
            let signatures = signer.signatures();
            assert!(!signatures.is_empty(), "the {role} must sign the handshake");
            secrets.extend(signatures);
        }
        for outcome in [&dial_outcome, &listen_outcome] {
            let material = outcome
                .sas_material()
                .expect("a link handshake must export the material");
            secrets.push(material.to_vec());
        }

        for secret in &secrets {
            assert_no_bytes(&log, secret, "the handshake log");
            assert_no_bytes(&debug_text, secret, "the debug output");
        }
    }

    /// A linked dial from a known key gives a linked session.
    ///
    /// Neither end exports the SAS material: a linked session needs no
    /// symbols.
    ///
    /// Falsification: export the material for every intent in
    /// `sas_material_of`. The two material assertions then go RED.
    #[tokio::test]
    async fn known_key_linked_dial_is_linked() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Linked)
            .await
            .expect("the dial must complete");
        let (_listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        assert_eq!(dial_outcome.mode(), SessionMode::Linked);
        assert_eq!(listen_outcome.mode(), SessionMode::Linked);
        assert!(
            dial_outcome.sas_material().is_none(),
            "a linked dial needs no SAS material"
        );
        assert!(
            listen_outcome.sas_material().is_none(),
            "a linked dial needs no SAS material on the listener"
        );
    }

    /// A link dial from a known key gives a link-only session.
    ///
    /// The gate admits the key. The link layer then answers that the peer
    /// is already linked, on the link stream.
    #[tokio::test]
    async fn known_key_link_dial_is_link_only() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, vec![dialer.spki.clone()], true);

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Link)
            .await
            .expect("the dial must complete");
        let (_listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        assert_eq!(dial_outcome.mode(), SessionMode::LinkOnly);
        assert_eq!(listen_outcome.mode(), SessionMode::LinkOnly);
        assert!(
            listen_outcome.sas_material().is_some(),
            "a link dial must carry the material"
        );
    }

    /// A link dial from an unknown key passes an open gate.
    ///
    /// Both ends export the same SAS material.
    ///
    /// Falsification: select the linked configuration for every intent in
    /// `accept`. The dial then meets the refusal and the test goes RED.
    #[tokio::test]
    async fn unknown_key_gate_open_is_link_only() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, Vec::new(), true);

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let (_dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Link)
            .await
            .expect("the dial must complete");
        let (_listen_stream, listen_outcome) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");

        assert_eq!(dial_outcome.mode(), SessionMode::LinkOnly);
        assert_eq!(listen_outcome.mode(), SessionMode::LinkOnly);
        assert_eq!(
            dial_outcome.sas_material(),
            listen_outcome.sas_material(),
            "both ends must export the same SAS material"
        );
        assert!(dial_outcome.sas_material().is_some());
    }

    /// A linked dial from a key without a record is refused.
    ///
    /// The peer removed the dialer, so its key left the trust store. The open
    /// gate must not admit the dial: the dialer asked for a linked session.
    /// The listener delivers no plaintext, and it names the reason in its
    /// log.
    ///
    /// Falsification: admit an `Unknown` key on the linked arm of
    /// `verify_client_cert`. The dial then completes and the test goes RED.
    #[tokio::test]
    async fn unknown_key_linked_dial() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        // The gate is open. Only the intent keeps the dialer out.
        let configs = listener_configs(&listener, Vec::new(), true);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let dial = connect(client_io, client_cfg, DialKind::Linked).await;
        let listen_error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the linked dial",
        );
        assert!(
            matches!(listen_error, SecureError::HandshakeFailed { .. }),
            "the verifier refuses inside the handshake: {listen_error:?}"
        );
        assert_refused_dial(dial).await;

        drop(guard);
        let captured = captured(&lines);
        assert!(
            captured.contains(RefusalReason::PeerUnknown.as_str()),
            "the listener must log the unknown peer: {captured}"
        );
    }

    /// A link dial meets a closed gate.
    ///
    /// The listener delivers no plaintext, and it names the gate in its log.
    ///
    /// Falsification: admit every key on the link arm of
    /// `verify_client_cert`. The dial then completes and the test goes RED.
    #[tokio::test]
    async fn unknown_key_gate_closed() {
        let dialer = Party::new();
        let listener = Party::new();

        let client_cfg = client_config(dialer.signer(), ClientPolicy::Learn)
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, Vec::new(), false);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        let dial = connect(client_io, client_cfg, DialKind::Link).await;
        let listen_error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the link dial",
        );
        assert!(
            matches!(listen_error, SecureError::HandshakeFailed { .. }),
            "the verifier refuses inside the handshake: {listen_error:?}"
        );
        assert_refused_dial(dial).await;

        drop(guard);
        let captured = captured(&lines);
        assert!(
            captured.contains(RefusalReason::GateClosed.as_str()),
            "the listener must log the closed gate: {captured}"
        );
    }

    /// Assert that the dialer reads the refusal and no frame.
    ///
    /// The dialer finishes its own handshake first, so [`connect`] can return
    /// `Ok`. The alert then reaches the dialer on its first frame read.
    async fn assert_refused_dial<S>(
        dial: Result<(client::TlsStream<S>, HandshakeOutcome), SecureError>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match dial {
            Ok((mut stream, _)) => {
                // The dialer sends its first frame at once. The listener
                // discards it and delivers nothing to its multiplexer.
                let _ = stream.write_all(&[0u8; 4]).await;
                let error = crate::session::read_frame(&mut stream)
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

    /// A kind byte that names no dial intent closes the connection.
    ///
    /// The listener sends no TLS byte, and it names the kind in its log.
    ///
    /// Falsification: accept every kind byte in `DialKind::from_u8`. The
    /// listener then runs a TLS handshake, and the match on the refusal
    /// reason goes RED.
    #[tokio::test]
    async fn bad_kind_closed_before_tls() {
        for kind in [0x00u8, 0x03] {
            let listener = Party::new();
            let configs = listener_configs(&listener, Vec::new(), true);

            let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
            let listen = tokio::spawn(async move { accept(server_io, &configs).await });

            let preamble: [u8; PREAMBLE_LEN] = [
                0x4C,
                0x50,
                0x54,
                0x52,
                lptr_proto::PROTOCOL_VERSION,
                kind,
                0x00,
                0x00,
            ];
            client_io
                .write_all(&preamble)
                .await
                .expect("the write must pass");
            client_io.flush().await.expect("the flush must pass");

            let error = listen_error_of(
                listen.await.expect("the listen task must finish"),
                "the listener must refuse the kind byte",
            );
            match error {
                SecureError::PeerRefused { reason } => {
                    assert_eq!(reason, RefusalReason::BadDialKind, "kind {kind}");
                }
                other => panic!("expected the kind refusal, got: {other:?}"),
            }

            // The listener sent no byte, so the dialer reads the closed
            // stream.
            let mut answer = [0u8; 1];
            let read = client_io
                .read(&mut answer)
                .await
                .expect("the read must finish");
            assert_eq!(read, 0, "the listener must send no TLS byte");
        }
    }

    /// The listener refuses a version 1 preamble before any TLS byte.
    ///
    /// The preamble has the magic, so the listener sends the version answer
    /// in place of TLS.
    ///
    /// Falsification: drop the `parse_preamble` check in `accept`. The
    /// listener then runs the TLS handshake on the version 1 bytes, and the
    /// match on the refusal reason goes RED.
    #[tokio::test]
    async fn version_one_preamble_is_refused_before_tls() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), false);

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

        // The version 1 preamble: the magic, the version 1 byte, and the
        // handshake kind byte of the retired channel.
        let v1: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x52, 0x01, 0x01, 0x00, 0x00];
        client_io.write_all(&v1).await.expect("the write must pass");
        client_io.flush().await.expect("the flush must pass");

        // The listener sends the answer and no TLS byte. It then waits
        // for the close of the dialer. The dialer closes its write side
        // and reads to the end, so each later byte shows.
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
            build_version_answer(PROTOCOL_VERSION),
            "the eight bytes of the answer are all that the listener sends"
        );
        drop(client_io);

        let error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the version 1 preamble",
        );
        match error {
            SecureError::PeerRefused { reason } => {
                assert_eq!(reason, RefusalReason::ProtocolVersionRequired);
            }
            other => panic!("expected the version refusal, got: {other:?}"),
        }
    }

    // -- The version answer --

    /// The bytes that stand for the first TLS message of a real dialer.
    const CLIENT_HELLO_STAND_IN: [u8; 400] = [0x16; 400];

    /// The address of the dialer in the version answer cases.
    fn dialer_address() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 7], 40123))
    }

    /// Return the captured lines that name a wire version.
    fn wire_version_lines(log: &str) -> Vec<String> {
        log.lines()
            .filter(|line| line.contains("wire version"))
            .map(str::to_string)
            .collect()
    }

    /// A listener of another version answers with eight bytes.
    ///
    /// The dialer writes its preamble of version 5 and its first TLS bytes,
    /// as a real dialer does. The listener of version 4 writes `"LPTR"`,
    /// the byte 4, and three zero bytes, and keeps its write side open. It
    /// keeps reading, so the unread bytes of the dialer cause no reset, and
    /// it closes when the dialer closes. It writes one `warn` line with the
    /// address and both versions, and no key.
    ///
    /// Falsification: return the refusal in `accept_of` before the call of
    /// `answer_version`. The byte assertion goes RED. Drop the stream in
    /// place of the read in `answer_version`. The later write of the dialer
    /// then fails, and that assertion goes RED.
    #[tokio::test]
    async fn another_version_gets_the_answer() {
        let listener = Party::new();
        let key_hex: String = listener
            .spki
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let configs = listener_configs(&listener, Vec::new(), true);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            accept_of(
                server_io,
                &configs,
                4,
                Some(DialerAddress::Socket(dialer_address())),
            )
            .await
        });

        client_io
            .write_all(&build_preamble(DialKind::Linked))
            .await
            .expect("the preamble write must pass");
        client_io
            .write_all(&CLIENT_HELLO_STAND_IN)
            .await
            .expect("the TLS bytes must go out");
        let mut received = [0u8; VERSION_ANSWER_LEN];
        client_io
            .read_exact(&mut received)
            .await
            .expect("the read must get the eight bytes of the answer");
        assert_eq!(
            received,
            [0x4C, 0x50, 0x54, 0x52, 0x04, 0x00, 0x00, 0x00],
            "the listener writes the answer of version 4"
        );

        // The listener still reads, so a later byte of the dialer lands.
        client_io
            .write_all(&CLIENT_HELLO_STAND_IN)
            .await
            .expect("the listener must still read after its answer");
        client_io.flush().await.expect("the flush must pass");
        assert!(
            !listen.is_finished(),
            "the listener must wait for the close of the dialer"
        );

        // The dialer closes its write side and reads to the end. The
        // eight bytes of the answer are all that the listener sends.
        client_io
            .shutdown()
            .await
            .expect("the write side must close");
        let mut rest = Vec::new();
        timeout(Duration::from_secs(1), client_io.read_to_end(&mut rest))
            .await
            .expect("the listener must close when the dialer closes")
            .expect("the read must reach the end of the stream");
        assert!(
            rest.is_empty(),
            "the listener sends no byte after the answer: {rest:?}"
        );
        drop(client_io);

        let error = listen_error_of(
            tokio::time::timeout(Duration::from_secs(1), listen)
                .await
                .expect("the listener must close when the dialer closes")
                .expect("the listen task must finish"),
            "the listener must refuse the other version",
        );
        assert!(
            matches!(
                error,
                SecureError::PeerRefused {
                    reason: RefusalReason::ProtocolVersionRequired
                }
            ),
            "the listener keeps the version refusal: {error:?}"
        );

        drop(guard);
        let log = captured(&lines);
        let answer_lines = wire_version_lines(&log);
        assert_eq!(answer_lines.len(), 1, "one line names the answer: {log}");
        let line = &answer_lines[0];
        assert!(line.starts_with("WARN "), "the line is a warn line: {line}");
        assert!(
            line.contains("ours 4, theirs 5 (address 192.0.2.7:40123)"),
            "the line names both versions and the address: {line}"
        );
        assert!(
            !log.to_ascii_lowercase().contains(&key_hex[..32]),
            "the log must hold no key bytes: {log}"
        );
    }

    /// A stream that closes both sides on `shutdown`, as an overlay
    /// stream does.
    ///
    /// The close drops the transport. The far end then reads the bytes
    /// that were already written, and each later write of the far end
    /// fails.
    struct BothSidesClose(Option<tokio::io::DuplexStream>);

    impl AsyncRead for BothSidesClose {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut().0.as_mut() {
                Some(inner) => Pin::new(inner).poll_read(cx, buf),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for BothSidesClose {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut().0.as_mut() {
                Some(inner) => Pin::new(inner).poll_write(cx, buf),
                None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut().0.as_mut() {
                Some(inner) => Pin::new(inner).poll_flush(cx),
                None => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().0 = None;
            Poll::Ready(Ok(()))
        }
    }

    /// A stream that closes both sides on `shutdown` keeps the answer and
    /// the read.
    ///
    /// The listener of version 4 answers through a stream that closes both
    /// sides on `shutdown`, as the overlay streams do. The dialer gets the
    /// eight bytes. The listener still reads the later bytes of the dialer,
    /// more than the buffer holds. It closes when the dialer closes.
    ///
    /// Falsification: call `shutdown` after the answer in
    /// `answer_version`. The stream then closes both sides. The later write
    /// of the dialer fails, and the case goes RED.
    #[tokio::test]
    async fn a_stream_that_closes_both_sides_keeps_the_answer_and_the_read() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);
        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            accept_of(BothSidesClose(Some(server_io)), &configs, 4, None).await
        });

        client_io
            .write_all(&build_preamble(DialKind::Linked))
            .await
            .expect("the preamble write must pass");
        let mut received = [0u8; VERSION_ANSWER_LEN];
        client_io
            .read_exact(&mut received)
            .await
            .expect("the dialer must get the eight bytes of the answer");
        assert_eq!(received, build_version_answer(4), "the answer of version 4");

        // The bytes pass the buffer only when the listener reads them.
        let later = vec![0x16u8; 3 * DUPLEX_SIZE];
        timeout(Duration::from_secs(1), client_io.write_all(&later))
            .await
            .expect("the listener must read the later bytes")
            .expect("the later write must pass");
        assert!(
            !listen.is_finished(),
            "the listener must wait for the close of the dialer"
        );
        drop(client_io);

        let error = listen_error_of(
            timeout(Duration::from_secs(1), listen)
                .await
                .expect("the listener must close when the dialer closes")
                .expect("the listen task must finish"),
            "the listener must refuse the other version",
        );
        assert!(
            matches!(
                error,
                SecureError::PeerRefused {
                    reason: RefusalReason::ProtocolVersionRequired
                }
            ),
            "the listener keeps the version refusal: {error:?}"
        );
    }

    /// A listener holds a silent dialer for two seconds at most.
    ///
    /// The case compares the wait with its own value of 2 s, not with the
    /// constant of the listener.
    ///
    /// Falsification: remove the time bound of the read in
    /// `answer_version`. The listener then waits for the handshake bound,
    /// and the elapsed time goes RED. Set `ANSWER_LINGER` to 3 s. The
    /// elapsed time goes RED too.
    #[tokio::test(start_paused = true)]
    async fn the_answer_read_ends_after_two_seconds() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);
        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let started = Instant::now();
        let listen = tokio::spawn(async move { accept_of(server_io, &configs, 4, None).await });
        client_io
            .write_all(&build_preamble(DialKind::Link))
            .await
            .expect("the preamble write must pass");

        let result = listen.await.expect("the listen task must finish");
        let elapsed = started.elapsed();
        let two_seconds = Duration::from_secs(2);
        assert!(
            elapsed >= two_seconds && elapsed < two_seconds + Duration::from_millis(100),
            "the listener closes after two seconds: {elapsed:?}"
        );
        listen_error_of(result, "the listener must refuse the other version");

        let mut received = Vec::new();
        client_io
            .read_to_end(&mut received)
            .await
            .expect("the read must reach the end of the stream");
        assert_eq!(received, build_version_answer(4));
    }

    /// A stream whose reads are always ready.
    ///
    /// The first reads give the preamble. Each later read gives bytes at
    /// once and never returns `Pending`. Each write passes at once.
    struct AlwaysReady {
        /// The preamble of the dialer.
        preamble: [u8; PREAMBLE_LEN],
        /// The count of preamble bytes that the reads gave.
        given: usize,
    }

    impl AsyncRead for AlwaysReady {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.given < PREAMBLE_LEN {
                let count = (PREAMBLE_LEN - this.given).min(buf.remaining());
                buf.put_slice(&this.preamble[this.given..this.given + count]);
                this.given += count;
            } else {
                let count = buf.remaining().min(CLIENT_HELLO_STAND_IN.len());
                buf.put_slice(&CLIENT_HELLO_STAND_IN[..count]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for AlwaysReady {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Reads that are always ready end after two seconds too.
    ///
    /// The dialer of version 5 sends bytes with no pause after its
    /// preamble. The read loop of the listener of version 4 then never
    /// yields to its time bound. The listener must still end after two
    /// seconds. The case uses its own limit of 2.5 s, not the constant
    /// of the listener. The listener runs on a thread of its own. A loop
    /// with no end thus fails the case at that limit.
    ///
    /// Falsification: remove the check of the end time in the read loop
    /// of `answer_version`. The loop then never ends, and the case goes
    /// RED at its limit.
    #[test]
    fn reads_that_are_always_ready_end_after_two_seconds() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);
        let stream = AlwaysReady {
            preamble: build_preamble(DialKind::Linked),
            given: 0,
        };
        let (done, ended) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("the runtime must build");
            let result = runtime.block_on(accept_of(stream, &configs, 4, None));
            let refused = matches!(
                result,
                Err(SecureError::PeerRefused {
                    reason: RefusalReason::ProtocolVersionRequired
                })
            );
            let _ = done.send(refused);
        });

        let two_seconds = Duration::from_secs(2);
        let refused = ended
            .recv_timeout(two_seconds + Duration::from_millis(500))
            .expect("the listener must end inside 2.5 s");
        let elapsed = started.elapsed();
        assert!(refused, "the listener refuses the other version");
        assert!(
            elapsed >= two_seconds,
            "the listener reads until the end time: {elapsed:?}"
        );
    }

    /// A stream that sends the written bytes only at a flush, as a
    /// buffered writer does.
    struct SendsAtFlush {
        /// The transport.
        inner: tokio::io::DuplexStream,
        /// The written bytes that wait for a flush.
        held: Vec<u8>,
    }

    impl AsyncRead for SendsAtFlush {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SendsAtFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().held.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            while !this.held.is_empty() {
                let sent = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.held))?;
                if sent == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                this.held.drain(..sent);
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// The listener flushes its answer.
    ///
    /// The listener of version 4 answers through a stream that sends the
    /// written bytes only at a flush. The dialer must get the eight bytes
    /// of the answer inside one second, while the listener still reads.
    ///
    /// Falsification: remove the flush after the write of the answer in
    /// `answer_version`. The answer then stays in the stream, and the
    /// read of the dialer goes RED at its bound.
    #[tokio::test]
    async fn a_stream_that_sends_at_a_flush_gets_the_answer() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);
        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let stream = SendsAtFlush {
            inner: server_io,
            held: Vec::new(),
        };
        let listen = tokio::spawn(async move { accept_of(stream, &configs, 4, None).await });

        client_io
            .write_all(&build_preamble(DialKind::Linked))
            .await
            .expect("the preamble write must pass");
        client_io
            .write_all(&CLIENT_HELLO_STAND_IN)
            .await
            .expect("the TLS bytes must go out");
        let mut received = [0u8; VERSION_ANSWER_LEN];
        timeout(Duration::from_secs(1), client_io.read_exact(&mut received))
            .await
            .expect("the dialer must get the answer inside one second")
            .expect("the read must get the eight bytes of the answer");
        assert_eq!(received, build_version_answer(4), "the answer of version 4");
        assert!(
            !listen.is_finished(),
            "the listener must wait for the close of the dialer"
        );
        drop(client_io);

        let error = listen_error_of(
            timeout(Duration::from_secs(1), listen)
                .await
                .expect("the listener must close when the dialer closes")
                .expect("the listen task must finish"),
            "the listener must refuse the other version",
        );
        assert!(
            matches!(
                error,
                SecureError::PeerRefused {
                    reason: RefusalReason::ProtocolVersionRequired
                }
            ),
            "the listener keeps the version refusal: {error:?}"
        );
    }

    /// A stream whose reads fail after the answer.
    ///
    /// The first reads give the preamble. Each write passes at once, and
    /// the stream keeps the written bytes. After the eight bytes of the
    /// answer, each read fails at once with a reset. A read after the
    /// preamble and before the answer gives the end of the stream.
    struct FailsAfterAnswer {
        /// The preamble of the dialer.
        preamble: [u8; PREAMBLE_LEN],
        /// The count of preamble bytes that the reads gave.
        given: usize,
        /// The bytes that the listener wrote.
        written: Arc<Mutex<Vec<u8>>>,
        /// The count of reads that failed.
        failed_reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for FailsAfterAnswer {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.given < PREAMBLE_LEN {
                let count = (PREAMBLE_LEN - this.given).min(buf.remaining());
                buf.put_slice(&this.preamble[this.given..this.given + count]);
                this.given += count;
                return Poll::Ready(Ok(()));
            }
            let answered = this
                .written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                >= VERSION_ANSWER_LEN;
            if answered {
                this.failed_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for FailsAfterAnswer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A read error after the answer ends the read at once.
    ///
    /// The listener of version 4 answers. Each later read of its stream
    /// fails at once, as the read of a closed overlay stream does. The
    /// accept must return inside 100 ms, not at the bound of 2 s, after
    /// one failed read.
    ///
    /// Falsification: let the read loop of `answer_version` end only at
    /// the end of the stream. The loop then reads the error again until
    /// its end time, and the elapsed time goes RED.
    #[tokio::test]
    async fn a_read_error_after_the_answer_ends_the_read() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);
        let written = Arc::new(Mutex::new(Vec::new()));
        let failed_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stream = FailsAfterAnswer {
            preamble: build_preamble(DialKind::Linked),
            given: 0,
            written: Arc::clone(&written),
            failed_reads: Arc::clone(&failed_reads),
        };

        let started = std::time::Instant::now();
        let result = accept_of(stream, &configs, 4, None).await;
        let elapsed = started.elapsed();

        let error = listen_error_of(result, "the listener must refuse the other version");
        assert!(
            matches!(
                error,
                SecureError::PeerRefused {
                    reason: RefusalReason::ProtocolVersionRequired
                }
            ),
            "the listener keeps the version refusal: {error:?}"
        );
        assert_eq!(
            *written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            build_version_answer(4),
            "the listener writes the answer of version 4"
        );
        assert_eq!(
            failed_reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the read ends at the first error"
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "the accept must return inside 100 ms: {elapsed:?}"
        );
    }

    /// A wrong magic gets no answer.
    ///
    /// The eight bytes carry another version, but not the magic. The
    /// listener sends nothing and writes no line about a version.
    ///
    /// Falsification: send the answer for `BadMagic` in `accept_of` too.
    /// The read then returns the eight bytes, and the case goes RED.
    #[tokio::test]
    async fn a_wrong_magic_gets_no_answer() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), true);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move {
            accept_of(
                server_io,
                &configs,
                4,
                Some(DialerAddress::Socket(dialer_address())),
            )
            .await
        });
        let wrong: [u8; PREAMBLE_LEN] = [0x4C, 0x50, 0x54, 0x51, 0x05, 0x02, 0x00, 0x00];
        client_io
            .write_all(&wrong)
            .await
            .expect("the write must pass");
        client_io.flush().await.expect("the flush must pass");

        let mut received = Vec::new();
        client_io
            .read_to_end(&mut received)
            .await
            .expect("the read must reach the end of the stream");
        assert!(
            received.is_empty(),
            "the listener writes nothing: {received:?}"
        );
        let error = listen_error_of(
            listen.await.expect("the listen task must finish"),
            "the listener must refuse the wrong magic",
        );
        assert!(
            matches!(error, SecureError::Proto(ProtoError::BadMagic)),
            "the error names the magic: {error:?}"
        );

        drop(guard);
        let log = captured(&lines);
        assert!(
            wire_version_lines(&log).is_empty(),
            "no line names a wire version: {log}"
        );
    }

    /// A dial to a listener of another version ends with the peer version.
    ///
    /// The production dialer of version 5 meets the listener of version 4.
    /// The dialer reads the answer in place of TLS and ends with the peer
    /// version 4.
    ///
    /// Falsification: pass every first byte to the TLS client in
    /// `AnswerWatch`. The TLS client then fails on the answer, and the
    /// match goes RED.
    #[tokio::test]
    async fn the_dialer_reads_the_answer() {
        let dialer = Party::new();
        let listener = Party::new();
        let config = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");

        for intent in [DialKind::Link, DialKind::Linked] {
            let configs = listener_configs(&listener, vec![dialer.spki.clone()], true);
            let (client_io, server_io) = duplex(DUPLEX_SIZE);
            let listen =
                tokio::spawn(async move { accept_as_version(server_io, &configs, 4).await });
            let error = dial_error_of(
                connect(client_io, Arc::clone(&config), intent).await,
                "the dial to a listener of version 4 must fail",
            );
            assert!(
                matches!(error, SecureError::PeerVersion { theirs: 4 }),
                "the dialer ends with the peer version 4 ({intent:?}): {error:?}"
            );
            let refused = listen_error_of(
                listen.await.expect("the listen task must finish"),
                "the listener must refuse the dial",
            );
            assert!(
                matches!(
                    refused,
                    SecureError::PeerRefused {
                        reason: RefusalReason::ProtocolVersionRequired
                    }
                ),
                "the listener keeps the version refusal: {refused:?}"
            );
        }
    }

    /// A listener that closes with no answer keeps the old dial error.
    ///
    /// A build before the version answer reads the preamble and closes. The
    /// dial fails as it did before: the TLS client reads the end of the
    /// stream. The reference is a plain TLS client with no watch.
    ///
    /// Falsification: map the end of the stream to a malformed answer in
    /// `AnswerWatch`. The dial error then differs from the reference, and
    /// the case goes RED.
    #[tokio::test]
    async fn a_close_with_no_answer_keeps_the_old_error() {
        let dialer = Party::new();
        let listener = Party::new();
        let config = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let old_listener = tokio::spawn(closing_listener(server_io));
        let error = dial_error_of(
            connect(client_io, Arc::clone(&config), DialKind::Linked).await,
            "the dial to a closing listener must fail",
        );
        old_listener.await.expect("the listener must finish");

        // The same close, read by a plain TLS client.
        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let old_listener = tokio::spawn(closing_listener(server_io));
        client_io
            .write_all(&build_preamble(DialKind::Linked))
            .await
            .expect("the preamble write must pass");
        let plain = TlsConnector::from(config)
            .connect(server_name().expect("the server name"), client_io)
            .await;
        let reference = match plain {
            Ok(_) => panic!("the plain dial must fail"),
            Err(error) => dial_failure(error),
        };
        old_listener.await.expect("the listener must finish");

        match (&error, &reference) {
            (
                SecureError::Io { context, source },
                SecureError::Io {
                    context: reference_context,
                    source: reference_source,
                },
            ) => {
                assert_eq!(context, reference_context);
                assert_eq!(source.kind(), reference_source.kind());
                assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
            }
            _ => panic!("the dial keeps the old error: {error:?}, reference: {reference:?}"),
        }
    }

    /// A listener of the same version starts TLS, and nobody names a version.
    ///
    /// The first byte of the listener is a TLS byte. The watch passes it to
    /// the TLS client, and the handshake completes. The completed channel
    /// carries data in both directions. No log line names a wire version.
    ///
    /// Falsification: take every first byte as the start of an answer in
    /// `AnswerWatch`. The dial then fails, and the case goes RED.
    #[tokio::test]
    async fn a_tls_first_byte_starts_the_handshake() {
        let dialer = Party::new();
        let listener = Party::new();
        let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let configs = listener_configs(&listener, vec![dialer.spki.clone()], false);

        let lines = lines();
        let guard = tracing::subscriber::set_default(CaptureSubscriber::new(&lines));

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen =
            tokio::spawn(async move { accept_from(server_io, &configs, dialer_address()).await });
        let (mut dial_stream, dial_outcome) = connect(client_io, client_cfg, DialKind::Linked)
            .await
            .expect("the dial must complete");
        let (mut listen_stream, _) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must complete");
        assert_eq!(dial_outcome.peer_device_id(), &listener.device_id());

        dial_stream
            .write_all(b"to the listener")
            .await
            .expect("the dialer write must pass");
        dial_stream.flush().await.expect("the flush must pass");
        let mut inbound = [0u8; 15];
        listen_stream
            .read_exact(&mut inbound)
            .await
            .expect("the listener read must pass");
        assert_eq!(&inbound, b"to the listener");
        listen_stream
            .write_all(b"to the dialer")
            .await
            .expect("the listener write must pass");
        listen_stream.flush().await.expect("the flush must pass");
        let mut outbound = [0u8; 13];
        dial_stream
            .read_exact(&mut outbound)
            .await
            .expect("the dialer read must pass");
        assert_eq!(&outbound, b"to the dialer");

        drop(guard);
        let log = captured(&lines);
        assert!(
            wire_version_lines(&log).is_empty(),
            "no line names a wire version: {log}"
        );
        assert!(
            !log.lines().any(|line| line.starts_with("WARN ")),
            "a dial of one version writes no warn line: {log}"
        );
    }

    /// A short answer fails as a failed handshake, not as a peer version.
    ///
    /// The listener sends one to seven bytes of an answer and ends the
    /// stream.
    ///
    /// Falsification: judge the answer at seven bytes in `AnswerWatch`.
    /// The case of seven bytes then gives the peer version and goes RED.
    #[tokio::test]
    async fn a_short_answer_fails_the_handshake() {
        let answer = build_version_answer(4);
        for len in 1..VERSION_ANSWER_LEN {
            let error = dial_fake_listener(answer[..len].to_vec(), true).await;
            assert!(
                matches!(&error, SecureError::HandshakeFailed { detail } if detail.contains("version answer")),
                "{len} bytes are no answer: {error:?}"
            );
        }
    }

    /// A malformed answer fails as a failed handshake.
    ///
    /// The bytes start with `L`, but the magic is wrong, or a byte of the
    /// last three is not zero.
    ///
    /// Falsification: skip the check of the last three bytes in
    /// `parse_version_answer` (lptr-proto). The case with a byte that is not
    /// zero then gives the peer version and goes RED.
    #[tokio::test]
    async fn a_malformed_answer_fails_the_handshake() {
        let mut forms = vec![
            b"LPTX\x04\x00\x00\x00".to_vec(),
            b"LXTR\x04\x00\x00\x00".to_vec(),
        ];
        for index in 5..VERSION_ANSWER_LEN {
            let mut answer = build_version_answer(4);
            answer[index] = 1;
            forms.push(answer.to_vec());
        }
        for form in forms {
            let error = dial_fake_listener(form.clone(), true).await;
            assert!(
                matches!(&error, SecureError::HandshakeFailed { detail } if detail.contains("version answer")),
                "{form:?} is no answer: {error:?}"
            );
        }
    }

    /// An answer that names the own version of the dialer is no answer.
    ///
    /// Falsification: accept each parsed version in `answer_error`. The
    /// case then gives the peer version 5 and goes RED.
    #[tokio::test]
    async fn an_answer_of_the_own_version_fails_the_handshake() {
        let error = dial_fake_listener(build_version_answer(PROTOCOL_VERSION).to_vec(), true).await;
        assert!(
            matches!(&error, SecureError::HandshakeFailed { detail } if detail.contains("own wire version")),
            "the own version is no answer: {error:?}"
        );
    }

    /// The answer can arrive in pieces. Bytes after the answer change
    /// nothing.
    #[tokio::test]
    async fn an_answer_in_pieces_gives_the_peer_version() {
        let dialer = Party::new();
        let listener = Party::new();
        let config = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let (client_io, mut server_io) = duplex(DUPLEX_SIZE);
        let fake = tokio::spawn(async move {
            let mut preamble = [0u8; PREAMBLE_LEN];
            server_io.read_exact(&mut preamble).await?;
            let answer = build_version_answer(6);
            for piece in [&answer[..1], &answer[1..5], &answer[5..]] {
                server_io.write_all(piece).await?;
                server_io.flush().await?;
                tokio::task::yield_now().await;
            }
            // The dialer can close after the answer, so these bytes may
            // meet a closed stream.
            let _ = server_io.write_all(&[0x16; 32]).await;
            let _ = server_io.shutdown().await;
            let mut rest = Vec::new();
            let _ = server_io.read_to_end(&mut rest).await;
            Ok::<(), io::Error>(())
        });
        let error = dial_error_of(
            connect(client_io, config, DialKind::Linked).await,
            "the dial must end at the answer",
        );
        assert!(
            matches!(error, SecureError::PeerVersion { theirs: 6 }),
            "the dialer ends with the peer version 6: {error:?}"
        );
        fake.await
            .expect("the fake listener must finish")
            .expect("the fake listener I/O must pass");
    }

    /// The read of the answer has the time bound of the handshake.
    ///
    /// The listener sends three bytes of an answer and then holds the
    /// stream open.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_answer_meets_the_handshake_bound() {
        let started = Instant::now();
        let error = dial_fake_listener(b"LPT".to_vec(), false).await;
        assert!(
            matches!(
                error,
                SecureError::HandshakeTimeout {
                    secs: HANDSHAKE_TIMEOUT_SECS
                }
            ),
            "the stalled answer meets the bound: {error:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)
                && elapsed < Duration::from_secs(HANDSHAKE_TIMEOUT_SECS + 1),
            "the bound is the handshake bound: {elapsed:?}"
        );
    }

    /// A listener of a build before the version answer: it reads the
    /// preamble and closes with no byte.
    async fn closing_listener(mut stream: tokio::io::DuplexStream) {
        let mut preamble = [0u8; PREAMBLE_LEN];
        let _ = stream.read_exact(&mut preamble).await;
        drop(stream);
    }

    /// Dial a fake listener that sends `bytes` after the preamble.
    ///
    /// With `end`, the listener then ends its write side and reads to the
    /// end of the stream. Without it, the listener holds the stream open.
    /// The call returns the error of the dial.
    async fn dial_fake_listener(bytes: Vec<u8>, end: bool) -> SecureError {
        let dialer = Party::new();
        let listener = Party::new();
        let config = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
            .expect("the dialer configuration must build");
        let (client_io, mut server_io) = duplex(DUPLEX_SIZE);
        let fake = tokio::spawn(async move {
            let mut preamble = [0u8; PREAMBLE_LEN];
            server_io.read_exact(&mut preamble).await?;
            server_io.write_all(&bytes).await?;
            server_io.flush().await?;
            if end {
                server_io.shutdown().await?;
            }
            let mut rest = Vec::new();
            server_io.read_to_end(&mut rest).await.map(|_| ())
        });
        let error = dial_error_of(
            connect(client_io, config, DialKind::Linked).await,
            "the dial to the fake listener must fail",
        );
        fake.await
            .expect("the fake listener must finish")
            .expect("the fake listener I/O must pass");
        error
    }

    /// Take the error of a dial result.
    fn dial_error_of<S>(
        result: Result<(client::TlsStream<S>, HandshakeOutcome), SecureError>,
        reason: &str,
    ) -> SecureError {
        match result {
            Ok(_) => panic!("{reason}"),
            Err(error) => error,
        }
    }

    /// A wrong magic gives the protocol error of the preamble.
    #[tokio::test]
    async fn bad_magic_is_refused_before_tls() {
        let listener = Party::new();
        let configs = listener_configs(&listener, Vec::new(), false);

        let (mut client_io, server_io) = duplex(DUPLEX_SIZE);
        let listen = tokio::spawn(async move { accept(server_io, &configs).await });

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

    /// The listener configuration of an intent carries its own policy.
    #[test]
    fn one_configuration_serves_one_intent() {
        let listener = Party::new();
        let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known: Vec::new() });
        let gate: Arc<dyn LinkGate> = Arc::new(TestGate(true));
        let single = server_config(
            listener.signer(),
            Arc::clone(&trust),
            Arc::clone(&gate),
            DialKind::Link,
        )
        .expect("the listener configuration must build");
        assert_eq!(single.alpn_protocols, vec![crate::ALPN_V2.to_vec()]);
    }

    /// The outcome prints no SAS material.
    #[test]
    fn outcome_debug_holds_no_material() {
        let spki = SpkiDer::from(vec![0x30, 0x59]);
        let material = [0xABu8; SAS_MATERIAL_LEN];
        let outcome = HandshakeOutcome::from_parts(spki, SessionMode::LinkOnly, Some(material));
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

    /// The stream mapping names the refusal and keeps every other failure.
    #[test]
    fn stream_failure_maps_the_alert_only() {
        let error = io::Error::other(rustls::Error::AlertReceived(AlertDescription::AccessDenied));
        assert!(matches!(
            stream_failure("read frame", error),
            SecureError::PeerRejected
        ));

        let error = io::Error::from(io::ErrorKind::UnexpectedEof);
        match stream_failure("read frame", error) {
            SecureError::Io { context, source } => {
                assert_eq!(context, "read frame");
                assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
            }
            other => panic!("a closed connection must stay an I/O error: {other:?}"),
        }
    }
}
