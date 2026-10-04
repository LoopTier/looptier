//! Session lifecycle: the session record, the session table, the
//! simultaneous-connect tie-break, and the frame codec of the inner protocol.
//!
//! A session pairs a peer identity with a multiplexer. The TLS stream carries
//! the bytes; the session holds no key material of its own. One active
//! session exists per peer at a time. One draining session can stand next
//! to it: the loser of a simultaneous dial that still carries streams.

use crate::SecureError;
use crate::mux::Mux;
use crate::verifier::SessionMode;
use lptr_identity::DeviceId;
use lptr_proto::{FRAME_LEN_SIZE, MAX_PLAINTEXT, decode_frame_len, encode_frame_len};
use std::collections::HashMap;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A process-local session identifier, independent of its establishment timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(u64);

impl SessionId {
    /// Return the non-secret allocation number for logs and local correlation.
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The next process-local allocation number. It does not identify a wire frame.
static NEXT_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Why a session no longer belongs to its table.
///
/// Invalidation requests task cleanup. It does not prove that the task released its TLS stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionInvalidation {
    /// The table removed this session.
    Removed,
    /// The table kept another session for this peer.
    Replaced,
}

/// A live session with a remote peer.
///
/// The session holds the peer identity, the session mode, and the
/// multiplexer. The TLS stream that carries the frames stays with the task
/// that reads it.
pub struct Session {
    /// The identity of this particular session, not its peer or timestamp.
    id: SessionId,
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
    /// The table signals invalidation even when a caller retains the old metadata.
    invalidation: tokio::sync::watch::Sender<Option<SessionInvalidation>>,
}

impl Session {
    /// Create a session for a completed handshake.
    ///
    /// A link-only session carries at most the link stream. The
    /// multiplexer enforces that limit.
    pub fn new(peer: DeviceId, mode: SessionMode, is_initiator: bool) -> Self {
        Self {
            id: SessionId(NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)),
            peer,
            mode,
            mux: Mux::new(is_initiator, mode == SessionMode::LinkOnly),
            is_initiator,
            established_at: Instant::now(),
            connected_profile: None,
            connected_addr: None,
            invalidation: tokio::sync::watch::channel(None).0,
        }
    }

    /// Return the identity of this session allocation.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Set the timing metadata without changing the session identity. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_established_at_for_test(&mut self, established: Instant) {
        self.established_at = established;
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

    /// Subscribe to removal or replacement of this session in its table.
    ///
    /// The task must cancel its pending I/O and release its stream when this value changes.
    /// The signal itself reports no transport closure.
    pub fn invalidation_receiver(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<SessionInvalidation>> {
        self.invalidation.subscribe()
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
            .field("id", &self.id)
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
/// Every stream of the protocol uses this codec: the control stream, a data
/// stream, and the link stream. One frame format serves them all.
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
// Session table: one active session per peer
// ---------------------------------------------------------------------------

/// A table that holds at most one active session per remote peer.
///
/// When a simultaneous connect produces two sessions for the same peer,
/// [`insert`](SessionTable::insert) resolves the tie: it keeps the session
/// whose initiator has the smaller Device ID and drops the other. Both ends
/// compute the same winner, so exactly one session is active on both ends.
///
/// A loser that still carries streams can drain instead of closing. The
/// table then holds it in the draining slot of the peer, next to the
/// active session. The slot holds one session per peer at most. A
/// draining session takes no new stream and never becomes active again.
pub struct SessionTable {
    /// Active sessions indexed by remote peer.
    sessions: HashMap<DeviceId, Session>,
    /// Draining sessions indexed by remote peer, one per peer at most.
    draining: HashMap<DeviceId, Session>,
    /// This device's own Device ID, used for tie-break comparisons.
    local_id: DeviceId,
}

impl SessionTable {
    /// Create an empty session table for the given local identity.
    pub fn new(local_id: DeviceId) -> Self {
        Self {
            sessions: HashMap::new(),
            draining: HashMap::new(),
            local_id,
        }
    }

    /// Move the active session with this identifier to the draining slot.
    ///
    /// The session keeps its task, its streams, and its invalidation
    /// signal. Its mux takes no new stream from now on. The call sends no
    /// invalidation, so the task of the session keeps running.
    ///
    /// The call returns `false` and changes nothing in two cases. The
    /// active session of the peer has another identifier, or the
    /// draining slot of the peer is full.
    pub fn start_drain(&mut self, peer: &DeviceId, id: SessionId) -> bool {
        if self.draining.contains_key(peer)
            || !self
                .sessions
                .get(peer)
                .is_some_and(|session| session.id() == id)
        {
            return false;
        }
        let Some(mut session) = self.sessions.remove(peer) else {
            return false;
        };
        session.mux.set_draining();
        self.draining.insert(peer.clone(), session);
        true
    }

    /// Put a session that never became active into the draining slot.
    ///
    /// A candidate that loses the tie-break with open streams drains this
    /// way. A full slot refuses the session and gives it back to the
    /// caller, which then closes it. `None` means the slot took it.
    pub fn insert_draining(&mut self, mut session: Session) -> Option<Session> {
        if self.draining.contains_key(session.peer()) {
            return Some(session);
        }
        session.mux.set_draining();
        self.draining.insert(session.peer().clone(), session);
        None
    }

    /// Return the draining session of a peer, if one exists.
    pub fn draining(&self, peer: &DeviceId) -> Option<&Session> {
        self.draining.get(peer)
    }

    /// Return every draining session of the table in no fixed order.
    pub fn iter_draining(&self) -> impl Iterator<Item = &Session> {
        self.draining.values()
    }

    /// Remove the draining session of a peer and signal its task.
    ///
    /// The caller retires a loser this way when a newer session needs
    /// the slot. The task reads the replacement signal and ends.
    pub fn retire_draining(&mut self, peer: &DeviceId) -> Option<Session> {
        let session = self.draining.remove(peer)?;
        session
            .invalidation
            .send_replace(Some(SessionInvalidation::Replaced));
        Some(session)
    }

    /// Return the session with this identifier, active or draining.
    pub fn get_by_id(&self, peer: &DeviceId, id: SessionId) -> Option<&Session> {
        self.sessions
            .get(peer)
            .filter(|session| session.id() == id)
            .or_else(|| self.draining.get(peer).filter(|session| session.id() == id))
    }

    /// Return the session with this identifier mutably, active or
    /// draining.
    ///
    /// The task of a session reaches its mux through this call. A move
    /// to the draining slot therefore does not cut the task off.
    pub fn get_by_id_mut(&mut self, peer: &DeviceId, id: SessionId) -> Option<&mut Session> {
        if self
            .sessions
            .get(peer)
            .is_some_and(|session| session.id() == id)
        {
            return self.sessions.get_mut(peer);
        }
        self.draining
            .get_mut(peer)
            .filter(|session| session.id() == id)
    }

    /// Return whether the session with this identifier drains.
    pub fn is_draining(&self, peer: &DeviceId, id: SessionId) -> bool {
        self.draining
            .get(peer)
            .is_some_and(|session| session.id() == id)
    }

    /// Apply the existing selection rule without changing either session.
    ///
    /// A link-only candidate cannot replace a linked session.
    pub fn permits_replacement(&self, candidate: &Session) -> bool {
        let Some(existing) = self.sessions.get(candidate.peer()) else {
            return true;
        };
        if candidate.mode() != existing.mode() {
            return candidate.mode() == SessionMode::Linked;
        }
        candidate.is_initiator() == existing.is_initiator()
            || candidate.is_initiator() == tiebreak_keep_initiator(&self.local_id, existing.peer())
    }

    /// Insert a session into the table.
    ///
    /// When no session exists for this peer, the session is stored and
    /// `None` is returned. When a session already exists, the tie-break
    /// rule is applied: the session whose initiator has the smaller Device
    /// ID is kept, and the other is returned to the caller for cleanup.
    pub fn insert(&mut self, session: Session) -> Option<Session> {
        use std::collections::hash_map::Entry;
        let replace = self.permits_replacement(&session);
        let peer = session.peer().clone();
        let evicted = match self.sessions.entry(peer) {
            Entry::Vacant(e) => {
                e.insert(session);
                None
            }
            Entry::Occupied(mut e) => {
                if replace {
                    Some(e.insert(session))
                } else {
                    Some(session)
                }
            }
        };
        if let Some(session) = &evicted {
            session
                .invalidation
                .send_replace(Some(SessionInvalidation::Replaced));
        }
        evicted
    }

    /// Remove the active session for a peer, if one exists, and signal its task.
    ///
    /// The draining session of the peer stays in the table.
    /// The caller can retain the returned metadata without delaying invalidation.
    pub fn remove(&mut self, peer: &DeviceId) -> Option<Session> {
        let session = self.sessions.remove(peer)?;
        session
            .invalidation
            .send_replace(Some(SessionInvalidation::Removed));
        Some(session)
    }

    /// Invalidate only the session that owns the operation.
    ///
    /// The session can be active or draining. The signal requests
    /// cleanup. The caller must separately observe task completion.
    pub fn invalidate_if_id(
        &mut self,
        peer: &DeviceId,
        id: SessionId,
        reason: SessionInvalidation,
    ) -> bool {
        let slot = if self
            .sessions
            .get(peer)
            .is_some_and(|session| session.id() == id)
        {
            &mut self.sessions
        } else if self.is_draining(peer, id) {
            &mut self.draining
        } else {
            return false;
        };
        if let Some(session) = slot.remove(peer) {
            session.invalidation.send_replace(Some(reason));
        }
        true
    }

    /// Remove only the session with this allocation identifier.
    ///
    /// # Migration
    ///
    /// Capture the identifier from the caller's own [`Session`] before table insertion can replace that allocation.
    /// Pass that identifier to stale cleanup callbacks. Timestamps do not identify overlapping allocations.
    ///
    /// The former timestamp-only cleanup method is unavailable.
    ///
    /// ```compile_fail
    /// use lptr_secure::session::SessionTable;
    ///
    /// fn timestamp_cleanup(
    ///     table: &mut SessionTable,
    ///     peer: &lptr_identity::DeviceId,
    ///     established: std::time::Instant,
    /// ) {
    ///     table.remove_if_established_at(peer, established);
    /// }
    /// ```
    pub fn remove_if_id(&mut self, peer: &DeviceId, id: SessionId) -> bool {
        self.invalidate_if_id(peer, id, SessionInvalidation::Removed)
    }

    /// Return a reference to the active session for a peer, if one exists.
    ///
    /// A draining session is not returned. [`draining`](Self::draining) reads it.
    pub fn get(&self, peer: &DeviceId) -> Option<&Session> {
        self.sessions.get(peer)
    }

    /// Return a mutable reference to the active session for a peer, if one exists.
    ///
    /// A draining session is not returned.
    pub fn get_mut(&mut self, peer: &DeviceId) -> Option<&mut Session> {
        self.sessions.get_mut(peer)
    }

    /// Return every active session of the table in no fixed order.
    ///
    /// A draining session is not returned. [`iter_draining`](Self::iter_draining) reads those.
    ///
    /// A caller that holds an address, and not a peer, reads the table
    /// this way. The path of a session names the profile and the
    /// address that it connected through.
    pub fn iter(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values()
    }

    /// The number of active sessions. Draining sessions do not count.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Return `true` when the table holds no active sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

impl std::fmt::Debug for SessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTable")
            .field("local_id", &self.local_id)
            .field("session_count", &self.sessions.len())
            .field("draining_count", &self.draining.len())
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

    /// Retained metadata cannot delay removal or replacement notifications.
    #[test]
    fn table_invalidation_reaches_retained_metadata() {
        let local = test_id(30);
        let peer = test_id(31);
        let old = Session::new(peer.clone(), SessionMode::Linked, false);
        let old_id = old.id();
        let old_at = old.established_at();
        let old_signal = old.invalidation_receiver();
        let mut table = SessionTable::new(local);
        table.insert(old);
        let mut new = Session::new(peer.clone(), SessionMode::Linked, false);
        new.set_established_at_for_test(old_at + std::time::Duration::from_secs(1));
        let new_id = new.id();
        let new_at = new.established_at();
        assert_ne!(old_at, new_at);
        let new_signal = new.invalidation_receiver();
        let evicted = table.insert(new).unwrap();
        assert_eq!(evicted.id(), old_id);
        assert_eq!(evicted.established_at(), old_at);
        assert_eq!(*old_signal.borrow(), Some(SessionInvalidation::Replaced));
        assert_eq!(*new_signal.borrow(), None);
        assert!(!table.remove_if_id(&peer, old_id));
        assert_eq!(table.get(&peer).map(Session::id), Some(new_id));
        assert_eq!(
            *new_signal.borrow(),
            None,
            "stale cleanup must not invalidate the replacement"
        );
        let removed = table.remove(&peer).unwrap();
        assert_eq!(removed.id(), new_id);
        assert_eq!(removed.established_at(), new_at);
        assert_eq!(*new_signal.borrow(), Some(SessionInvalidation::Removed));
        assert_eq!(*old_signal.borrow(), Some(SessionInvalidation::Replaced));
        assert!(table.is_empty());
    }

    /// The tie-break invalidates only its loser, in either insertion order.
    #[test]
    fn table_invalidation_preserves_the_tiebreak_winner() {
        let local = test_id(32);
        let peer = test_id(33);
        let keep_initiator = tiebreak_keep_initiator(&local, &peer);
        for winner_first in [true, false] {
            let winner = Session::new(peer.clone(), SessionMode::Linked, keep_initiator);
            let loser = Session::new(peer.clone(), SessionMode::Linked, !keep_initiator);
            let winner_id = winner.id();
            let loser_id = loser.id();
            let winner_at = winner.established_at();
            let loser_at = loser.established_at();
            let winner_signal = winner.invalidation_receiver();
            let loser_signal = loser.invalidation_receiver();
            let mut table = SessionTable::new(local.clone());
            let (first, second) = if winner_first {
                (winner, loser)
            } else {
                (loser, winner)
            };
            assert!(table.insert(first).is_none());
            let evicted = table.insert(second).unwrap();
            assert_eq!(evicted.id(), loser_id);
            assert_eq!(evicted.established_at(), loser_at);
            assert_eq!(table.get(&peer).unwrap().id(), winner_id);
            assert_eq!(table.get(&peer).unwrap().established_at(), winner_at);
            assert_eq!(*winner_signal.borrow(), None);
            assert_eq!(*loser_signal.borrow(), Some(SessionInvalidation::Replaced));
            assert!(table.remove_if_id(&peer, winner_id));
            assert_eq!(*winner_signal.borrow(), Some(SessionInvalidation::Removed));
        }
    }

    /// The session and the table print no address and no key.
    #[test]
    fn debug_impls_exist() {
        let session = Session::new(test_id(1), SessionMode::Linked, true);
        let text = format!("{session:?}");
        assert!(text.contains("Linked"), "the mode must show: {text}");

        let table = SessionTable::new(test_id(2));
        assert!(format!("{table:?}").contains("session_count"));
    }

    /// A link-only session drives the link-only multiplexer.
    #[test]
    fn link_only_session_limits_the_mux() {
        let mut session = Session::new(test_id(3), SessionMode::LinkOnly, true);
        assert!(session.mux().is_link_only());
        session
            .mux_mut()
            .open_stream("link")
            .expect("the link stream must open");
        assert!(
            session.mux_mut().open_stream("link").is_err(),
            "a link-only session carries one stream"
        );

        let mut linked = Session::new(test_id(4), SessionMode::Linked, true);
        assert!(!linked.mux().is_link_only());
        linked
            .mux_mut()
            .open_stream("terminal")
            .expect("the first stream");
        linked
            .mux_mut()
            .open_stream("terminal")
            .expect("the second stream");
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

        let s1 = Session::new(remote_id.clone(), SessionMode::Linked, true);
        let t1_time = s1.established_at();
        let s2 = Session::new(remote_id.clone(), SessionMode::Linked, true);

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
        let r1 = Session::new(remote_id.clone(), SessionMode::Linked, false);
        let r1_time = r1.established_at();
        let r2 = Session::new(remote_id.clone(), SessionMode::Linked, false);
        let mut table2 = SessionTable::new(local_id);
        assert!(table2.insert(r1).is_none());
        let evicted2 = table2
            .insert(r2)
            .expect("the older responder session must come back");
        assert_eq!(evicted2.established_at(), r1_time);
        assert!(!evicted2.is_initiator());
        assert_eq!(table2.len(), 1);
    }

    /// Cleanup with an old identifier must not evict a newer session.
    ///
    /// Falsification: remove the identifier guard from `invalidate_if_id`.
    /// The preservation assertion then fails because cleanup removes the newer session.
    #[test]
    fn stale_cleanup_does_not_evict_newer_session() {
        let local_id = test_id(20);
        let remote_id = test_id(21);

        let old = Session::new(remote_id.clone(), SessionMode::Linked, true);
        let old_id = old.id();
        let old_ts = old.established_at();

        let mut table = SessionTable::new(local_id);
        assert!(table.insert(old).is_none());

        // A reconnect displaces the old allocation.
        let mut current = Session::new(remote_id.clone(), SessionMode::Linked, true);
        current.set_established_at_for_test(old_ts + std::time::Duration::from_secs(1));
        let current_id = current.id();
        let current_ts = current.established_at();
        assert_ne!(old_ts, current_ts, "this case requires distinct timestamps");
        let _old_metadata = table.insert(current);

        let removed = table.remove_if_id(&remote_id, old_id);
        assert!(!removed, "stale cleanup must not evict the newer session");
        assert_eq!(
            table.get(&remote_id).map(Session::id),
            Some(current_id),
            "the table must still hold the newer session"
        );
        assert_eq!(
            table.get(&remote_id).map(Session::established_at),
            Some(current_ts),
            "cleanup must preserve the newer timing metadata"
        );

        let removed2 = table.remove_if_id(&remote_id, current_id);
        assert!(removed2, "current cleanup must remove the session");
        assert!(table.is_empty(), "the table must be empty");
    }

    /// Stale cleanup must preserve a replacement with the same timestamp.
    ///
    /// The allocation identifier selects the owner. The timestamp records timing only.
    #[test]
    fn stale_cleanup_does_not_evict_equal_timestamp_session() {
        let local_id = test_id(34);
        let remote_id = test_id(35);
        let shared_at = Instant::now();

        let mut old = Session::new(remote_id.clone(), SessionMode::Linked, true);
        old.set_established_at_for_test(shared_at);
        let old_id = old.id();
        let old_signal = old.invalidation_receiver();

        let mut table = SessionTable::new(local_id);
        assert!(table.insert(old).is_none(), "the first insert must succeed");

        let mut replacement = Session::new(remote_id.clone(), SessionMode::Linked, true);
        replacement.set_established_at_for_test(shared_at);
        let replacement_id = replacement.id();
        let mut replacement_signal = replacement.invalidation_receiver();
        assert_ne!(
            old_id, replacement_id,
            "distinct allocations must have distinct identifiers"
        );

        let old_metadata = table
            .insert(replacement)
            .expect("the replacement must return the old metadata");
        assert_eq!(old_metadata.id(), old_id);
        assert_eq!(old_metadata.established_at(), shared_at);
        assert_eq!(
            table.get(&remote_id).map(Session::id),
            Some(replacement_id),
            "the table must hold the replacement identifier"
        );
        assert_eq!(
            *old_signal.borrow(),
            Some(SessionInvalidation::Replaced),
            "replacement must invalidate the old allocation"
        );
        assert_eq!(*replacement_signal.borrow(), None);

        let stale_removed = table.remove_if_id(&remote_id, old_id);
        assert_eq!(
            table.get(&remote_id).map(Session::id),
            Some(replacement_id),
            "stale cleanup must preserve the equal-timestamp replacement"
        );
        assert!(!stale_removed, "stale cleanup must report no removal");
        assert_eq!(
            *replacement_signal.borrow_and_update(),
            None,
            "stale cleanup must not change the replacement signal"
        );
        assert!(
            matches!(replacement_signal.has_changed(), Ok(false)),
            "the replacement signal must stay open and unchanged"
        );
        assert_eq!(
            *old_signal.borrow(),
            Some(SessionInvalidation::Replaced),
            "stale cleanup must preserve the old replacement reason"
        );

        assert!(
            table.remove_if_id(&remote_id, replacement_id),
            "current cleanup must remove the replacement"
        );
        assert!(table.is_empty(), "current cleanup must empty the table");
        assert_eq!(
            *replacement_signal.borrow(),
            Some(SessionInvalidation::Removed),
            "current cleanup must signal removal"
        );
        assert_eq!(
            *old_signal.borrow(),
            Some(SessionInvalidation::Replaced),
            "current cleanup must not overwrite the old reason"
        );
        assert_eq!(old_metadata.id(), old_id);
        assert_eq!(old_metadata.established_at(), shared_at);
    }

    /// A loser with streams moves to the draining slot and keeps its task.
    ///
    /// The winner then takes the active slot with no eviction. The move
    /// sends no invalidation, and the task reaches the loser by its ID.
    /// The tie-break rule stays as it was.
    ///
    /// Falsification: send the replacement signal in `start_drain`. The
    /// assertion on the loser signal then goes RED.
    #[test]
    fn a_streamed_loser_moves_to_the_draining_slot() {
        let local = test_id(40);
        let peer = test_id(41);
        let keep_initiator = tiebreak_keep_initiator(&local, &peer);
        let mut table = SessionTable::new(local);
        let mut loser = Session::new(peer.clone(), SessionMode::Linked, !keep_initiator);
        loser.mux_mut().open_stream("terminal").unwrap();
        let loser_id = loser.id();
        let loser_signal = loser.invalidation_receiver();
        assert!(table.insert(loser).is_none());

        let winner = Session::new(peer.clone(), SessionMode::Linked, keep_initiator);
        let winner_id = winner.id();
        assert!(
            table.permits_replacement(&winner),
            "the tie-break names the winner"
        );

        assert!(table.start_drain(&peer, loser_id));
        assert!(table.get(&peer).is_none(), "the active slot is free");
        assert!(table.is_draining(&peer, loser_id));
        let draining = table.draining(&peer).expect("the loser drains");
        assert_eq!(draining.id(), loser_id);
        assert!(draining.mux().is_draining());
        assert_eq!(draining.mux().data_stream_count(), 1);
        assert_eq!(*loser_signal.borrow(), None, "the drain sends no signal");
        assert!(table.get_by_id_mut(&peer, loser_id).is_some());

        assert!(table.insert(winner).is_none(), "the winner evicts nothing");
        assert_eq!(table.get(&peer).map(Session::id), Some(winner_id));
        assert_eq!(
            table.get_by_id(&peer, winner_id).map(Session::id),
            Some(winner_id)
        );
        assert_eq!(
            table.get_by_id(&peer, loser_id).map(Session::id),
            Some(loser_id)
        );
        assert!(!table.is_draining(&peer, winner_id));
        assert_eq!(table.len(), 1, "the count names active sessions");
        assert_eq!(table.iter_draining().count(), 1);

        // The task of the loser removes it by its ID at its end.
        assert!(table.remove_if_id(&peer, loser_id));
        assert_eq!(*loser_signal.borrow(), Some(SessionInvalidation::Removed));
        assert!(table.draining(&peer).is_none());
        assert_eq!(table.get(&peer).map(Session::id), Some(winner_id));
    }

    /// A peer has one draining session at most.
    ///
    /// A second drain and a second draining insert both fail and change
    /// nothing. A retired loser frees the slot. The removal of the peer
    /// leaves the draining session to its own end.
    ///
    /// Falsification: drop the full-slot check from `start_drain`. The
    /// second drain then succeeds, and the first assertion on it goes RED.
    #[test]
    fn a_peer_has_one_draining_session_at_most() {
        let local = test_id(42);
        let peer = test_id(43);
        let mut table = SessionTable::new(local);
        let older = Session::new(peer.clone(), SessionMode::Linked, true);
        let older_id = older.id();
        let older_signal = older.invalidation_receiver();
        table.insert(older);
        assert!(table.start_drain(&peer, older_id));

        let newer = Session::new(peer.clone(), SessionMode::Linked, true);
        let newer_id = newer.id();
        table.insert(newer);
        assert!(
            !table.start_drain(&peer, newer_id),
            "the slot holds the older loser"
        );
        assert_eq!(table.get(&peer).map(Session::id), Some(newer_id));
        assert_eq!(table.draining(&peer).map(Session::id), Some(older_id));
        assert!(
            !table.start_drain(&peer, older_id),
            "no active session has that ID"
        );

        let third = Session::new(peer.clone(), SessionMode::Linked, false);
        let third_id = third.id();
        let refused = table
            .insert_draining(third)
            .expect("the full slot gives the session back");
        assert_eq!(refused.id(), third_id);
        assert_eq!(table.draining(&peer).map(Session::id), Some(older_id));

        let retired = table.retire_draining(&peer).expect("the loser retires");
        assert_eq!(retired.id(), older_id);
        assert_eq!(*older_signal.borrow(), Some(SessionInvalidation::Replaced));
        assert!(
            table.insert_draining(refused).is_none(),
            "the free slot takes the session"
        );
        assert!(table.is_draining(&peer, third_id));
        assert!(table.draining(&peer).unwrap().mux().is_draining());

        // The removal of the peer takes the active session only.
        assert_eq!(table.remove(&peer).map(|s| s.id()), Some(newer_id));
        assert!(table.is_draining(&peer, third_id));
        assert!(table.invalidate_if_id(&peer, third_id, SessionInvalidation::Removed));
        assert!(table.draining(&peer).is_none());
    }
}
