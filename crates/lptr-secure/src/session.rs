//! Session lifecycle: the session record, the session table, the
//! simultaneous-connect tie-break, and the frame codec of the inner protocol.
//!
//! A session pairs a peer identity with a multiplexer. The TLS stream carries
//! the bytes; the session holds no key material of its own. One session
//! exists per peer at a time.

use crate::SecureError;
use crate::mux::Mux;
use crate::verifier::SessionMode;
use lptr_identity::DeviceId;
use lptr_proto::{FRAME_LEN_SIZE, MAX_PLAINTEXT, decode_frame_len, encode_frame_len};
use std::collections::HashMap;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A live session with a remote peer.
///
/// The session holds the peer identity, the session mode, and the
/// multiplexer. The TLS stream that carries the frames stays with the task
/// that reads it.
pub struct Session {
    /// The remote peer's Device ID.
    peer: DeviceId,
    /// What this session may carry.
    mode: SessionMode,
    /// Whether this end was the handshake initiator.
    is_initiator: bool,
    /// When this session was established.
    established_at: Instant,
    /// The multiplexer state.
    mux: Mux,
    /// The network profile ID used to connect (e.g. a Tailscale profile
    /// ID). `None` for Local connections or inbound sessions.
    connected_profile: Option<String>,
    /// The overlay address and port used to connect.
    connected_addr: Option<(String, u16)>,
}

impl Session {
    /// Create a session for a completed handshake.
    ///
    /// A pairing-only session carries at most the pairing stream. The
    /// multiplexer enforces that limit.
    pub fn new(peer: DeviceId, mode: SessionMode, is_initiator: bool) -> Self {
        Self {
            peer,
            mode,
            mux: Mux::new(is_initiator, mode == SessionMode::PairingOnly),
            is_initiator,
            established_at: Instant::now(),
            connected_profile: None,
            connected_addr: None,
        }
    }

    /// Record the network profile and address used to connect.
    pub fn set_connected_via(&mut self, profile_id: String, address: String, port: u16) {
        self.connected_profile = Some(profile_id);
        self.connected_addr = Some((address, port));
    }

    /// The network profile ID used to connect, if any.
    pub fn connected_profile(&self) -> Option<&str> {
        self.connected_profile.as_deref()
    }

    /// The overlay address and port used to connect, if any.
    pub fn connected_addr(&self) -> Option<(&str, u16)> {
        self.connected_addr.as_ref().map(|(a, p)| (a.as_str(), *p))
    }

    /// The remote peer's Device ID.
    pub fn peer(&self) -> &DeviceId {
        &self.peer
    }

    /// What this session may carry.
    pub fn mode(&self) -> SessionMode {
        self.mode
    }

    /// Whether this end was the handshake initiator.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// When this session was established.
    pub fn established_at(&self) -> Instant {
        self.established_at
    }

    /// Return a mutable reference to the multiplexer.
    pub fn mux_mut(&mut self) -> &mut Mux {
        &mut self.mux
    }

    /// Return a reference to the multiplexer.
    pub fn mux(&self) -> &Mux {
        &self.mux
    }
}

/// The session holds no key material, and the output names no address.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .field("mode", &self.mode)
            .field("is_initiator", &self.is_initiator)
            .field("established_at", &self.established_at)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Frame codec on the TLS byte stream
// ---------------------------------------------------------------------------

/// Write one frame to the stream and flush it.
///
/// The frame is the inner header and the body. The prefix is the length of
/// that frame as a big-endian `u16`.
///
/// Every stream of protocol version 2 uses this codec: the control stream,
/// a data stream, and the pairing stream. One frame format serves them all.
///
/// The call returns the bytes that it put on the stream. The number holds
/// the prefix and the frame. Both travel inside the TLS records, so both
/// are application data. A caller that counts the volume of application
/// data takes this number.
pub async fn write_frame<S>(stream: &mut S, frame: &[u8]) -> Result<usize, SecureError>
where
    S: AsyncWrite + Unpin,
{
    if frame.len() > MAX_PLAINTEXT {
        return Err(SecureError::PayloadTooLarge {
            len: frame.len(),
            max: MAX_PLAINTEXT,
        });
    }
    let prefix = encode_frame_len(frame.len() as u16);
    stream.write_all(&prefix).await.map_err(write_error)?;
    stream.write_all(frame).await.map_err(write_error)?;
    stream.flush().await.map_err(write_error)?;
    Ok(prefix.len() + frame.len())
}

/// A reader of the frame codec that survives a dropped future.
///
/// The reader keeps the bytes of the frame in progress. Every wait inside
/// [`FrameReader::read_frame`] is one `read` call, which tokio documents
/// as cancel safe. A caller can therefore drop that future at any wait,
/// and the next call continues at the same byte.
///
/// A `select!` arm needs this reader. The free [`read_frame`] holds the
/// bytes of a partial frame inside its own future. A `select!` that drops
/// that future loses those bytes. The codec then takes a body byte for a
/// length prefix. The fault stays for the life of the connection.
///
/// One reader belongs to one stream. A failure leaves the reader on the
/// frame in progress, and the caller ends the session.
pub struct FrameReader {
    /// The bytes of the length prefix that arrived.
    prefix: [u8; FRAME_LEN_SIZE],
    /// How many bytes of the length prefix arrived.
    prefix_len: usize,
    /// The body of the frame in progress.
    body: Vec<u8>,
    /// How many bytes of the body arrived.
    body_len: usize,
    /// Whether the reader waits for the body of a frame.
    in_body: bool,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    /// Create a reader with no frame in progress.
    pub fn new() -> Self {
        Self {
            prefix: [0u8; FRAME_LEN_SIZE],
            prefix_len: 0,
            body: Vec::new(),
            body_len: 0,
            in_body: false,
        }
    }

    /// Read one frame from the stream.
    ///
    /// The call is cancel safe. An empty frame carries no inner header, so
    /// it is a protocol violation. A stream that ends inside a frame gives
    /// an unexpected end of file.
    pub async fn read_frame<S>(&mut self, stream: &mut S) -> Result<Vec<u8>, SecureError>
    where
        S: AsyncRead + Unpin,
    {
        if !self.in_body {
            while self.prefix_len < FRAME_LEN_SIZE {
                let count = stream
                    .read(&mut self.prefix[self.prefix_len..])
                    .await
                    .map_err(read_error)?;
                if count == 0 {
                    return Err(read_error(early_end()));
                }
                self.prefix_len += count;
            }
            let len = decode_frame_len(&self.prefix) as usize;
            if len == 0 {
                return Err(SecureError::ProtocolViolation {
                    detail: "the frame carries no inner header".to_string(),
                });
            }
            self.body = vec![0u8; len];
            self.body_len = 0;
            self.in_body = true;
        }
        while self.body_len < self.body.len() {
            let count = stream
                .read(&mut self.body[self.body_len..])
                .await
                .map_err(read_error)?;
            if count == 0 {
                return Err(read_error(early_end()));
            }
            self.body_len += count;
        }
        self.prefix_len = 0;
        self.body_len = 0;
        self.in_body = false;
        Ok(std::mem::take(&mut self.body))
    }
}

/// The failure of a stream that ends inside a frame.
fn early_end() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::UnexpectedEof)
}

/// Read one frame from the stream.
///
/// An empty frame carries no inner header, so it is a protocol violation.
///
/// The call is not cancel safe. It holds the bytes of the frame in
/// progress inside its own future, so a caller that drops the future
/// loses them. A `select!` arm uses [`FrameReader`] instead.
pub async fn read_frame<S>(stream: &mut S) -> Result<Vec<u8>, SecureError>
where
    S: AsyncRead + Unpin,
{
    FrameReader::new().read_frame(stream).await
}

/// Wrap a write failure.
///
/// A listener refusal reaches the dialer on the open stream, so the write
/// runs through the one mapping of that alert.
fn write_error(source: std::io::Error) -> SecureError {
    crate::handshake::stream_failure("write frame", source)
}

/// Wrap a read failure.
///
/// A listener refusal reaches the dialer on the open stream, so the read
/// runs through the one mapping of that alert.
fn read_error(source: std::io::Error) -> SecureError {
    crate::handshake::stream_failure("read frame", source)
}

/// The bound on the one read that looks for a refusal alert.
///
/// A failed write leaves the connection dead, so that read answers at
/// once. The bound protects the task from a transport that fails a write
/// and holds the read open.
pub const REFUSAL_READ_TIMEOUT_MS: u64 = 1000;

/// Classify a write failure that happened before the first peer frame.
///
/// The listener checks the dialer key after the dialer finished its own
/// handshake. A refusal reaches the dialer as the `access_denied` alert.
/// The alert can still wait in the stream when the write fails first.
/// This function reads once, so the alert comes out.
///
/// It returns [`SecureError::PeerRejected`] for the alert. For every other
/// result it returns the write failure of the caller. A plain close, a
/// reset, and a peer crash are therefore dial failures, never refusals.
///
/// The read is bounded by [`REFUSAL_READ_TIMEOUT_MS`]. It can drop one
/// byte of a frame, so the caller ends the connection after this call.
pub async fn refusal_after_write_failure<S>(stream: &mut S, failure: SecureError) -> SecureError
where
    S: AsyncRead + Unpin,
{
    if matches!(failure, SecureError::PeerRejected) {
        return failure;
    }
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(
        std::time::Duration::from_millis(REFUSAL_READ_TIMEOUT_MS),
        stream.read(&mut byte),
    )
    .await;
    match read {
        Ok(Err(source)) => match read_error(source) {
            SecureError::PeerRejected => SecureError::PeerRejected,
            _ => failure,
        },
        _ => failure,
    }
}

// ---------------------------------------------------------------------------
// Simultaneous-connect tie-break
// ---------------------------------------------------------------------------

/// Given two Device IDs that simultaneously connected to each other, return
/// which end should keep the session.
///
/// The rule: keep the session whose initiator has the smaller Device ID
/// (byte order). Both ends compute the same result.
pub fn tiebreak_keep_initiator(local: &DeviceId, remote: &DeviceId) -> bool {
    // "Keep the session whose initiator has the smaller Device ID."
    // If we are the initiator: keep iff our ID < remote ID.
    // If we are the responder: keep iff remote ID < our ID.
    // The caller decides based on this function's return.
    local.as_bytes() < remote.as_bytes()
}

// ---------------------------------------------------------------------------
// Session table: one session per peer
// ---------------------------------------------------------------------------

/// A table that holds at most one session per remote peer.
///
/// When a simultaneous connect produces two sessions for the same peer,
/// [`insert`](SessionTable::insert) resolves the tie: it keeps the session
/// whose initiator has the smaller Device ID and drops the other. Both ends
/// compute the same winner, so exactly one session survives across the pair.
pub struct SessionTable {
    /// Active sessions indexed by remote peer.
    sessions: HashMap<DeviceId, Session>,
    /// This device's own Device ID, used for tie-break comparisons.
    local_id: DeviceId,
}

impl SessionTable {
    /// Create an empty session table for the given local identity.
    pub fn new(local_id: DeviceId) -> Self {
        Self {
            sessions: HashMap::new(),
            local_id,
        }
    }

    /// Insert a session into the table.
    ///
    /// When no session exists for this peer, the session is stored and
    /// `None` is returned. When a session already exists, the tie-break
    /// rule is applied: the session whose initiator has the smaller Device
    /// ID is kept, and the other is returned to the caller for cleanup.
    pub fn insert(&mut self, session: Session) -> Option<Session> {
        use std::collections::hash_map::Entry;
        let peer = session.peer().clone();
        match self.sessions.entry(peer) {
            Entry::Vacant(e) => {
                e.insert(session);
                None
            }
            Entry::Occupied(mut e) => {
                let existing = e.get();
                if session.is_initiator() == existing.is_initiator() {
                    // Same direction (a reconnect): the newer session wins.
                    Some(e.insert(session))
                } else {
                    // Opposite directions (a simultaneous connect). Apply the
                    // tie-break: keep the session whose initiator has the
                    // smaller Device ID.
                    let keep_local_initiated =
                        tiebreak_keep_initiator(&self.local_id, existing.peer());

                    if session.is_initiator() == keep_local_initiated {
                        // The new session is the one to keep.
                        Some(e.insert(session))
                    } else {
                        // The existing session is the one to keep.
                        Some(session)
                    }
                }
            }
        }
    }

    /// Remove the session for a peer, if one exists.
    pub fn remove(&mut self, peer: &DeviceId) -> Option<Session> {
        self.sessions.remove(peer)
    }

    /// Remove the session for a peer only when its `established_at`
    /// matches the given timestamp. A reconnect may have replaced the
    /// old session with a newer one; the stale cleanup task must not
    /// evict the live replacement.
    ///
    /// `Instant` equality is sound here: two handshakes for one peer
    /// cannot complete on the same monotonic tick because each
    /// handshake takes multiple network round trips.
    ///
    /// Returns `true` when the entry was removed, `false` when the
    /// entry was absent or had a different timestamp.
    pub fn remove_if_established_at(
        &mut self,
        peer: &DeviceId,
        established: std::time::Instant,
    ) -> bool {
        match self.sessions.get(peer) {
            Some(s) if s.established_at() == established => {
                self.sessions.remove(peer);
                true
            }
            _ => false,
        }
    }

    /// Return a reference to the session for a peer, if one exists.
    pub fn get(&self, peer: &DeviceId) -> Option<&Session> {
        self.sessions.get(peer)
    }

    /// Return a mutable reference to the session for a peer, if one exists.
    pub fn get_mut(&mut self, peer: &DeviceId) -> Option<&mut Session> {
        self.sessions.get_mut(peer)
    }

    /// The number of active sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Return `true` when the table holds no sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

impl std::fmt::Debug for SessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTable")
            .field("local_id", &self.local_id)
            .field("session_count", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Build a Device ID from a seed byte.
    fn test_id(seed: u8) -> DeviceId {
        DeviceId::from_spki(&[seed; 91])
    }

    /// How the fake stream answers every read.
    enum ReadAnswer {
        /// The read fails with the refusal alert of the listener.
        Alert,
        /// The read fails with a plain reset of the connection.
        Reset,
        /// The read gives one application byte.
        Data,
        /// The read never completes.
        Never,
    }

    /// A stream that answers every read in one fixed way.
    ///
    /// The refusal check reads once after a failed write. The fake gives
    /// that read a known answer, so the check runs without a peer.
    struct FakeRead(ReadAnswer);

    impl AsyncRead for FakeRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut().0 {
                // The shape that tokio-rustls builds for a received alert.
                ReadAnswer::Alert => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied),
                ))),
                ReadAnswer::Reset => std::task::Poll::Ready(Err(std::io::Error::from(
                    std::io::ErrorKind::ConnectionReset,
                ))),
                ReadAnswer::Data => {
                    buf.put_slice(&[0x01]);
                    std::task::Poll::Ready(Ok(()))
                }
                ReadAnswer::Never => std::task::Poll::Pending,
            }
        }
    }

    /// The failure that the write of a frame reports.
    fn write_failure() -> SecureError {
        SecureError::Io {
            context: "write frame".to_string(),
            source: std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        }
    }

    /// Check that the call gave back the failure of the write.
    fn assert_write_failure(result: SecureError) {
        match result {
            SecureError::Io { context, source } => {
                assert_eq!(context, "write frame", "the write failure must come back");
                assert_eq!(source.kind(), std::io::ErrorKind::BrokenPipe);
            }
            other => panic!("the write failure must come back: {other:?}"),
        }
    }

    /// The alert on the read after a failed write is a refusal.
    ///
    /// The listener checks the dialer key after the dialer finished its
    /// own handshake. The alert can wait in the stream when the write
    /// fails first. One read brings it out.
    ///
    /// Falsification: remove the read from
    /// `refusal_after_write_failure`. The call then gives the write
    /// failure back and the match goes RED.
    #[tokio::test]
    async fn an_alert_after_a_failed_write_is_a_refusal() {
        let mut stream = FakeRead(ReadAnswer::Alert);
        let result = refusal_after_write_failure(&mut stream, write_failure()).await;
        assert!(
            matches!(result, SecureError::PeerRejected),
            "the alert must name the refusal: {result:?}"
        );
    }

    /// A reset on that read is no refusal.
    ///
    /// Falsification: map every read failure to
    /// [`SecureError::PeerRejected`] in `refusal_after_write_failure`.
    /// The call then names a refusal and the match goes RED.
    #[tokio::test]
    async fn a_reset_after_a_failed_write_is_no_refusal() {
        let mut stream = FakeRead(ReadAnswer::Reset);
        let result = refusal_after_write_failure(&mut stream, write_failure()).await;
        assert_write_failure(result);
    }

    /// Application bytes on that read are no refusal.
    ///
    /// The peer sent data before the write failed. The read consumes one
    /// byte of it, and the caller ends the connection.
    ///
    /// Falsification: treat a successful read as a refusal in
    /// `refusal_after_write_failure`. The match then goes RED.
    #[tokio::test]
    async fn application_bytes_after_a_failed_write_are_no_refusal() {
        let mut stream = FakeRead(ReadAnswer::Data);
        let result = refusal_after_write_failure(&mut stream, write_failure()).await;
        assert_write_failure(result);
    }

    /// A read that never answers ends at the bound.
    ///
    /// The paused clock proves the bound: the call returns after
    /// [`REFUSAL_READ_TIMEOUT_MS`] of virtual time, not before.
    ///
    /// Falsification: remove the timeout from
    /// `refusal_after_write_failure`. The call then never returns and the
    /// test times out.
    #[tokio::test(start_paused = true)]
    async fn a_read_without_an_answer_ends_at_the_bound() {
        let mut stream = FakeRead(ReadAnswer::Never);
        let start = tokio::time::Instant::now();
        let result = refusal_after_write_failure(&mut stream, write_failure()).await;
        let waited = start.elapsed();
        assert_write_failure(result);
        assert!(
            waited >= std::time::Duration::from_millis(REFUSAL_READ_TIMEOUT_MS),
            "the call must hold the read until the bound: {waited:?}"
        );
    }

    /// The tie-break is deterministic: the smaller ID wins.
    #[test]
    fn tiebreak_deterministic() {
        let id_small = DeviceId::from_spki(&[0u8; 91]);
        let id_big = DeviceId::from_spki(&[0xFFu8; 91]);
        let (small, big) = if id_small.as_bytes() < id_big.as_bytes() {
            (id_small, id_big)
        } else {
            (id_big, id_small)
        };

        // The end with the smaller ID keeps its initiator role.
        assert!(tiebreak_keep_initiator(&small, &big));
        assert!(!tiebreak_keep_initiator(&big, &small));
    }

    /// The session and the table print no address and no key.
    #[test]
    fn debug_impls_exist() {
        let session = Session::new(test_id(1), SessionMode::Paired, true);
        let text = format!("{session:?}");
        assert!(text.contains("Paired"), "the mode must show: {text}");

        let table = SessionTable::new(test_id(2));
        assert!(format!("{table:?}").contains("session_count"));
    }

    /// A pairing-only session drives the pairing-only multiplexer.
    #[test]
    fn pairing_only_session_limits_the_mux() {
        let mut session = Session::new(test_id(3), SessionMode::PairingOnly, true);
        assert!(session.mux().is_pairing_only());
        session
            .mux_mut()
            .open_stream()
            .expect("the pairing stream must open");
        assert!(
            session.mux_mut().open_stream().is_err(),
            "a pairing-only session carries one stream"
        );

        let mut paired = Session::new(test_id(4), SessionMode::Paired, true);
        assert!(!paired.mux().is_pairing_only());
        paired.mux_mut().open_stream().expect("the first stream");
        paired.mux_mut().open_stream().expect("the second stream");
    }

    /// A frame round-trips through the codec with its bytes intact.
    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut client, mut server) = duplex(4096);
        let frame = vec![0x42u8; 100];
        write_frame(&mut client, &frame)
            .await
            .expect("the write must pass");
        let read = read_frame(&mut server).await.expect("the read must pass");
        assert_eq!(read, frame, "the frame must arrive byte-identical");
    }

    /// Deliver bytes to the reader, drop the read future, and continue.
    ///
    /// The helper writes the first `split` bytes of one frame. It then
    /// polls the read once and drops that future, exactly as a `select!`
    /// arm does when another arm wins. It writes the rest and reads the
    /// frame with a second call.
    async fn read_across_a_dropped_future(split: usize) -> Vec<u8> {
        let (mut peer, mut ours) = duplex(4096);
        let frame = vec![0x37u8; 40];
        let prefix = encode_frame_len(frame.len() as u16);
        let mut wire = prefix.to_vec();
        wire.extend_from_slice(&frame);

        let mut reader = FrameReader::new();
        peer.write_all(&wire[..split])
            .await
            .expect("the first part must go out");
        // The zero bound polls the read once and then drops its future.
        let interrupted =
            tokio::time::timeout(std::time::Duration::ZERO, reader.read_frame(&mut ours)).await;
        assert!(interrupted.is_err(), "the read must not finish yet");

        peer.write_all(&wire[split..])
            .await
            .expect("the rest must go out");
        // The bound turns a reader that lost its bytes into a failure.
        // It waits for a frame that the stream cannot deliver.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_frame(&mut ours),
        )
        .await
        .expect("the reader must continue the frame after the dropped future")
        .expect("the frame must arrive whole")
    }

    /// The reader keeps a half prefix across a dropped future.
    ///
    /// Falsification: clear the reader state at the start of
    /// `FrameReader::read_frame`, which is what two `read_exact` calls
    /// do. The reader then takes a body byte for a length prefix, and the
    /// case goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_read_keeps_the_half_prefix() {
        let frame = read_across_a_dropped_future(1).await;
        assert_eq!(frame, vec![0x37u8; 40], "the frame must stay intact");
    }

    /// The reader keeps a partial body across a dropped future.
    ///
    /// Falsification: clear the reader state at the start of
    /// `FrameReader::read_frame`. The reader then reads the rest of the
    /// body as a new frame, and the case goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_read_keeps_the_partial_body() {
        let frame = read_across_a_dropped_future(FRAME_LEN_SIZE + 10).await;
        assert_eq!(frame, vec![0x37u8; 40], "the frame must stay intact");
    }

    /// The codec refuses a frame that the length prefix cannot carry.
    #[tokio::test]
    async fn oversize_frame_is_refused() {
        let (mut client, _server) = duplex(4096);
        let frame = vec![0u8; MAX_PLAINTEXT + 1];
        let error = write_frame(&mut client, &frame)
            .await
            .expect_err("an oversize frame must fail");
        assert!(
            matches!(error, SecureError::PayloadTooLarge { max, .. } if max == MAX_PLAINTEXT),
            "the error must name the limit: {error:?}"
        );
    }

    /// An empty frame is a protocol violation.
    #[tokio::test]
    async fn empty_frame_is_a_violation() {
        let (mut client, mut server) = duplex(4096);
        client
            .write_all(&encode_frame_len(0))
            .await
            .expect("the write must pass");
        let error = read_frame(&mut server)
            .await
            .expect_err("an empty frame must fail");
        assert!(
            matches!(error, SecureError::ProtocolViolation { .. }),
            "the error must name the violation: {error:?}"
        );
    }

    /// A same-direction reconnect replaces the older session with the
    /// newer one. The older session is returned for cleanup.
    #[test]
    fn same_direction_reconnect_replaces_session() {
        let local_id = test_id(10);
        let remote_id = test_id(11);

        let s1 = Session::new(remote_id.clone(), SessionMode::Paired, true);
        let t1_time = s1.established_at();
        let s2 = Session::new(remote_id.clone(), SessionMode::Paired, true);

        let mut table = SessionTable::new(local_id.clone());
        assert!(table.insert(s1).is_none(), "first insert must succeed");

        let evicted = table
            .insert(s2)
            .expect("same-direction reconnect must return the older session");
        assert_eq!(
            evicted.established_at(),
            t1_time,
            "the returned session must be the older one"
        );
        assert!(
            evicted.is_initiator(),
            "the returned session must be an initiator"
        );
        let surviving = table.get(&remote_id).expect("the table must hold one");
        assert!(surviving.is_initiator());
        assert_eq!(table.len(), 1);

        // The same rule holds for two responder sessions.
        let r1 = Session::new(remote_id.clone(), SessionMode::Paired, false);
        let r1_time = r1.established_at();
        let r2 = Session::new(remote_id.clone(), SessionMode::Paired, false);
        let mut table2 = SessionTable::new(local_id);
        assert!(table2.insert(r1).is_none());
        let evicted2 = table2
            .insert(r2)
            .expect("the older responder session must come back");
        assert_eq!(evicted2.established_at(), r1_time);
        assert!(!evicted2.is_initiator());
        assert_eq!(table2.len(), 1);
    }

    /// A stale cleanup task must not evict a newer session that a
    /// reconnect placed into the table. `remove_if_established_at`
    /// only removes when the timestamp matches.
    ///
    /// Falsification: use unconditional `remove` instead of the
    /// guarded variant -> the newer session is evicted and the test
    /// fails (RED).
    #[test]
    fn stale_cleanup_does_not_evict_newer_session() {
        let local_id = test_id(20);
        let remote_id = test_id(21);

        let s1 = Session::new(remote_id.clone(), SessionMode::Paired, true);
        let old_ts = s1.established_at();

        let mut table = SessionTable::new(local_id);
        assert!(table.insert(s1).is_none());

        // Simulate a reconnect: a newer session displaces the old one.
        let s2 = Session::new(remote_id.clone(), SessionMode::Paired, true);
        let new_ts = s2.established_at();
        let _evicted = table.insert(s2);

        // The stale cleanup task holds the OLD timestamp. It must
        // NOT evict the new session.
        let removed = table.remove_if_established_at(&remote_id, old_ts);
        assert!(!removed, "stale cleanup must not evict the newer session");
        assert_eq!(
            table.len(),
            1,
            "the table must still hold the newer session"
        );

        // The newer timestamp DOES match and removes it.
        let removed2 = table.remove_if_established_at(&remote_id, new_ts);
        assert!(removed2, "matching timestamp must remove the session");
        assert!(table.is_empty(), "the table must be empty");
    }
}
