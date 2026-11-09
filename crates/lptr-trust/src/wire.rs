//! Link stream wire protocol: CBOR message exchange over the link-only
//! session.
//!
//! The link stream carries CBOR messages between two ends during a
//! link flow. Each message is a DATA frame on the link stream. The
//! stream is opened by the initiator (requester) with purpose `"link"`.
//! The TLS stream under the frames carries the encryption.
//!
//! The frames use the one codec of the protocol
//! ([`lptr_secure::session::write_frame`]): a big-endian `u16` length, the
//! inner header, and the body.

use crate::TrustError;
use crate::link::{Direction, LinkKind, LinkManager, RequestState, VERIFICATION_WINDOW_SECS};
use crate::verify;
use lptr_identity::DeviceId;
use lptr_secure::HandshakeOutcome;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::Session;
use lptr_secure::verifier::SessionMode;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// CBOR recursion limit for link messages.
const CBOR_RECURSION_LIMIT: usize = 4;

// ---------------------------------------------------------------------------
// Cancel-safe frame reader
// ---------------------------------------------------------------------------

/// A cancel-safe frame reader.
///
/// `read_exact` inside a `tokio::select!` arm is NOT cancel-safe: when
/// another arm wins, the partially filled buffer is dropped and the
/// bytes already read are lost. This struct hoists the read buffer and
/// progress cursor outside the select so a cancelled read resumes from
/// where it left off on the next poll.
///
/// Usage: create once, call `read_event` inside the select arm. When
/// the select cancels the future mid-read, the partial state survives
/// in `self` and the next `read_event` call picks up from the same
/// byte offset.
struct FrameReader {
    /// The 2-byte length prefix being read. `len_pos` tracks how many
    /// bytes have been filled.
    len_buf: [u8; lptr_proto::FRAME_LEN_SIZE],
    len_pos: usize,
    /// The frame body being read. `None` when the length prefix has not
    /// been fully read yet. `body_pos` tracks progress.
    body_buf: Option<Vec<u8>>,
    body_pos: usize,
}

impl FrameReader {
    /// Create a new reader with an empty buffer.
    fn new() -> Self {
        Self {
            len_buf: [0u8; lptr_proto::FRAME_LEN_SIZE],
            len_pos: 0,
            body_buf: None,
            body_pos: 0,
        }
    }

    /// Read one frame from the stream and process it through the mux.
    ///
    /// Cancel-safe: partial progress is retained across cancellations.
    async fn read_event<S>(
        &mut self,
        stream: &mut S,
        session: &mut Session,
    ) -> Result<Option<MuxEvent>, TrustError>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        // Phase 1: read the length prefix.
        while self.len_pos < self.len_buf.len() {
            let n = stream
                .read(&mut self.len_buf[self.len_pos..])
                .await
                .map_err(io_err("read frame len"))?;
            if n == 0 {
                return Err(TrustError::Io {
                    context: "read frame len: EOF".to_string(),
                    source: peer_closed("unexpected eof"),
                });
            }
            self.len_pos += n;
        }

        // Phase 2: allocate the body buffer once.
        if self.body_buf.is_none() {
            let len = lptr_proto::decode_frame_len(&self.len_buf) as usize;
            if len == 0 || len > lptr_proto::MAX_PLAINTEXT {
                return Err(TrustError::Io {
                    context: "frame length out of range".to_string(),
                    source: std::io::Error::other("bad frame length"),
                });
            }
            self.body_buf = Some(vec![0u8; len]);
            self.body_pos = 0;
        }

        // Phase 3: read the frame body.
        let body = self.body_buf.as_mut().expect("phase 2 filled the buffer");
        while self.body_pos < body.len() {
            let n = stream
                .read(&mut body[self.body_pos..])
                .await
                .map_err(io_err("read frame body"))?;
            if n == 0 {
                return Err(TrustError::Io {
                    context: "read frame body: EOF".to_string(),
                    source: peer_closed("unexpected eof"),
                });
            }
            self.body_pos += n;
        }

        // Phase 4: process the frame. Reset the state for the next one.
        let frame = self.body_buf.take().expect("phase 2 filled the buffer");
        self.len_pos = 0;
        self.body_pos = 0;

        session
            .mux_mut()
            .process_frame(&frame)
            .map_err(|e| TrustError::Io {
                context: format!("mux: {e}"),
                source: std::io::Error::other(e.to_string()),
            })
    }
}

// ---------------------------------------------------------------------------
// Link message types
// ---------------------------------------------------------------------------

/// Envelope for link messages on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum LinkMsg {
    /// Display name and flow kind exchange (both directions).
    #[serde(rename = "link_info")]
    LinkInfo {
        /// The sender's display name.
        display_name: String,
        /// The kind of the flow: `control` or `grant`.
        ///
        /// The field is absent in the retired form of the message. A
        /// message without the field, or with another value, ends the
        /// stream. Use [`LinkMsg::link_info`] to build the message, so
        /// the value is always a name of [`LinkKind`].
        #[serde(default)]
        kind: Option<String>,
    },
    /// The target starts the verification step.
    #[serde(rename = "verify_start")]
    VerifyStart {},
    /// The verification result (target to requester).
    #[serde(rename = "verify_result")]
    VerifyResult {
        /// Whether the verification passed.
        ok: bool,
        /// Why the verification failed.
        ///
        /// The field holds [`REASON_TIMEOUT`] when the verification
        /// window of the target ran out before a pick. A wrong pick
        /// carries no reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// The fresh value that the answer of the peer must carry.
        ///
        /// The dialer of a grant flow puts a new random value here
        /// when it admits the link. The peer returns the value in
        /// `link_ack`, so that message can only follow this one. The
        /// field stays empty in every other message, and the control
        /// kind never carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<LinkNonce>,
    },
    /// The target denied the request.
    #[serde(rename = "link_deny")]
    LinkDeny {
        /// Why the target denied the request.
        ///
        /// The field holds [`DENY_REASON_LINK_EXISTS`] when the record of
        /// the target already holds the marker that the flow writes. It
        /// holds [`REASON_TIMEOUT`] when the pending window ran out. A
        /// deny by the person carries no reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Either end cancelled the request.
    #[serde(rename = "link_cancel")]
    LinkCancel {},
    /// The requester acknowledges a successful verification and has
    /// written its own trust record.
    ///
    /// The end that writes the grant writes last. A lost message then
    /// never leaves a grant without the record of the other end. In a
    /// control flow the target writes the grant. It writes after this
    /// message. In a grant flow the requester writes the grant. The
    /// target then writes its control-link marker before
    /// `verify_result`. This message reports the write of the
    /// requester.
    #[serde(rename = "link_ack")]
    LinkAck {
        /// The value of the `verify_result` that this message answers.
        ///
        /// The responder of a grant flow returns the value of the
        /// dialer here. The dialer compares it with the value it sent.
        /// A message with another value, or with no value, never
        /// follows that `verify_result`. The control kind never
        /// carries the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<LinkNonce>,
    },
}

/// The length of the value that ties a `link_ack` to its
/// `verify_result`.
pub const LINK_NONCE_LEN: usize = 16;

/// The value that ties a `link_ack` to its `verify_result`.
///
/// The value holds [`LINK_NONCE_LEN`] bytes. The wire form is a CBOR
/// array of that many numbers, one per byte. The decode takes that form
/// and that length alone. A shorter value, a longer value, and a byte
/// string are protocol violations, and the flow writes nothing.
#[derive(Debug, Clone, Copy)]
pub struct LinkNonce([u8; LINK_NONCE_LEN]);

impl LinkNonce {
    /// Build the value from its bytes.
    pub fn from_bytes(bytes: [u8; LINK_NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Return the bytes of the value.
    pub fn as_bytes(&self) -> &[u8; LINK_NONCE_LEN] {
        &self.0
    }

    /// Build the value from a slice of the exact length.
    ///
    /// Every other length gives `None`.
    fn of_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; LINK_NONCE_LEN]>::try_from(bytes).ok().map(Self)
    }
}

impl Serialize for LinkNonce {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // The array keeps the wire form of the earlier build. Both
        // ends of the current protocol version read the same bytes.
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LinkNonce {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_seq(LinkNonceVisitor)
    }
}

/// Read one link nonce and count its bytes.
///
/// The count runs in this crate and not in the codec. A codec that
/// takes the first bytes of a longer value therefore admits nothing.
///
/// The visitor reads a sequence alone. A link message carries the nonce
/// inside a tagged map. A byte string there therefore never reaches
/// this visitor. Its decode fails with a type error first.
struct LinkNonceVisitor;

impl<'de> serde::de::Visitor<'de> for LinkNonceVisitor {
    type Value = LinkNonce;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a value of {LINK_NONCE_LEN} bytes")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut bytes = Vec::with_capacity(LINK_NONCE_LEN);
        while let Some(byte) = seq.next_element::<u8>()? {
            // The bound stops a long value before it fills memory.
            if bytes.len() == LINK_NONCE_LEN {
                return Err(serde::de::Error::invalid_length(bytes.len() + 1, &self));
            }
            bytes.push(byte);
        }
        LinkNonce::of_slice(&bytes)
            .ok_or_else(|| serde::de::Error::invalid_length(bytes.len(), &self))
    }
}

/// The deny reason of a record that already holds the marker.
///
/// The responder sends it instead of a request. It sends it when its
/// own record for the dialer holds the marker that the flow writes.
pub const DENY_REASON_LINK_EXISTS: &str = "link_exists";

/// The reason of a flow that ended at a window expiry.
///
/// The responder sends it on `link_deny` when the pending window ran
/// out. It sends it on `verify_result` when the verification window
/// ran out before a pick. The dialer of a grant flow maps it to
/// [`TrustError::VerificationTimeout`]. The person then reads the
/// expiry and not a deny.
pub const REASON_TIMEOUT: &str = "timeout";

impl LinkMsg {
    /// Build the `link_info` message of one flow kind.
    pub fn link_info(display_name: &str, kind: LinkKind) -> Self {
        Self::LinkInfo {
            display_name: display_name.to_string(),
            kind: Some(kind.as_wire().to_string()),
        }
    }
}

/// Report whether a message reason names a window expiry.
fn is_timeout(reason: Option<&str>) -> bool {
    reason == Some(REASON_TIMEOUT)
}

/// Report whether an error is a read bound of the link stream.
///
/// The read bound of one phase and the window of that phase run out at
/// the same second. Either one can end the wait, so both count as the
/// end of the window.
fn is_read_timeout(error: &TrustError) -> bool {
    match error {
        TrustError::Io { source, .. } => source.kind() == std::io::ErrorKind::TimedOut,
        _ => false,
    }
}

/// Return the error of a window expiry for a grant flow.
///
/// `grant add` has no status command and no cancel command. Its client
/// reads the end of the flow from the one reply. An expiry must
/// therefore reach it as the verification-timeout error. A control flow
/// keeps the result of the earlier feature. Its request ends without a
/// link, and the status command names the end.
fn grant_expiry(kind: LinkKind) -> Option<TrustError> {
    match kind {
        LinkKind::Grant => Some(TrustError::VerificationTimeout),
        LinkKind::Control => None,
    }
}

/// Build a fresh value for the answer of the peer.
///
/// The value comes from the random source of the system. Each grant
/// flow takes a new one, so a message of an earlier moment never
/// answers this one.
fn fresh_link_nonce() -> Result<LinkNonce, TrustError> {
    let mut nonce = [0u8; LINK_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| TrustError::Io {
        context: "read the random source for the link nonce".to_string(),
        source: std::io::Error::other(e),
    })?;
    Ok(LinkNonce::from_bytes(nonce))
}

/// Report whether the answer of the peer carries the expected value.
///
/// The compare reads every byte of both values and takes no branch on
/// their content. Its time therefore tells a peer nothing. A missing
/// value never matches. The wire form holds a fixed length. A short
/// value and a long value therefore fail the decode of the message.
fn nonce_matches(expected: &LinkNonce, answer: Option<&LinkNonce>) -> bool {
    let Some(answer) = answer else {
        return false;
    };
    let mut diff = 0u8;
    for (left, right) in expected.as_bytes().iter().zip(answer.as_bytes().iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Read the flow kind of a `link_info` message.
///
/// A message without the field, or with another value, gives an error.
/// The caller then ends the stream and creates no request.
fn kind_of_link_info(kind: Option<&str>) -> Result<LinkKind, TrustError> {
    kind.and_then(LinkKind::from_wire)
        .ok_or_else(|| TrustError::Io {
            context: "link_info without a known kind".to_string(),
            source: std::io::Error::other("protocol error"),
        })
}

// ---------------------------------------------------------------------------
// Encode / decode helpers
// ---------------------------------------------------------------------------

/// Encode a link message to CBOR bytes.
pub fn encode_msg(msg: &LinkMsg) -> Result<Vec<u8>, TrustError> {
    let mut buf = Vec::new();
    ciborium::into_writer(msg, &mut buf).map_err(|e| TrustError::Io {
        context: format!("encode link message: {e}"),
        source: std::io::Error::other(e.to_string()),
    })?;
    Ok(buf)
}

/// Decode a link message from CBOR bytes.
pub fn decode_msg(data: &[u8]) -> Result<LinkMsg, TrustError> {
    ciborium::de::from_reader_with_recursion_limit(data, CBOR_RECURSION_LIMIT).map_err(|e| {
        TrustError::Io {
            context: format!("decode link message: {e}"),
            source: std::io::Error::other(e.to_string()),
        }
    })
}

// ---------------------------------------------------------------------------
// Frame helpers on the TLS stream
// ---------------------------------------------------------------------------

/// Map a channel error of the link stream.
///
/// The listener checks the dialer key after the dialer finished its own
/// handshake. Its refusal reaches the initiator on the first read or write
/// of the link stream. The refusal keeps its own variant, so the reply
/// names the peer and not an internal fault.
fn stream_error(context: &str) -> impl FnOnce(lptr_secure::SecureError) -> TrustError + '_ {
    move |error| match error {
        lptr_secure::SecureError::PeerRejected => TrustError::PeerRejected,
        // Keep the I/O error itself, so the caller can read its kind.
        lptr_secure::SecureError::Io {
            context: inner,
            source,
        } => TrustError::Io {
            context: format!("{context}: {inner}"),
            source,
        },
        other => TrustError::Io {
            context: format!("{context}: {other}"),
            source: std::io::Error::other(other.to_string()),
        },
    }
}

/// Map a stream failure before the first frame of the target.
///
/// The refusal and the binding mismatch name the peer, so they keep their
/// own variants. Every other failure ended the connection before the
/// link flow began. It becomes a dial failure, so the user reads a
/// failed dial and not an internal fault.
fn dial_failure_before_first_frame(error: TrustError) -> TrustError {
    match error {
        TrustError::Io { context, source } => TrustError::DialFailed {
            detail: format!("{context}: {source}"),
        },
        other => other,
    }
}

/// Write one mux frame before the first frame of the peer.
///
/// The listener refuses the dialer key after the dialer finished its own
/// handshake. The refusal reaches the initiator as the `access_denied`
/// alert. That alert can wait in the stream when the write fails first,
/// so one read brings it out. Only the alert is a refusal. A plain close,
/// a reset, and a peer crash are dial failures, and the dial reports a
/// failed connection.
async fn send_first_frame<S>(stream: &mut S, frame: &[u8]) -> Result<(), TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Err(failure) = lptr_secure::session::write_frame(stream, frame).await else {
        return Ok(());
    };
    let failure = lptr_secure::session::refusal_after_write_failure(stream, failure).await;
    Err(dial_failure_before_first_frame(
        stream_error("write frame")(failure),
    ))
}

/// Write one mux frame to the stream.
async fn send_frame<S>(stream: &mut S, frame: &[u8]) -> Result<(), TrustError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    lptr_secure::session::write_frame(stream, frame)
        .await
        .map(|_sent| ())
        .map_err(stream_error("write frame"))
}

/// Read one frame from the stream and process it through the mux.
async fn recv_event<S>(
    stream: &mut S,
    session: &mut Session,
) -> Result<Option<MuxEvent>, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let frame = lptr_secure::session::read_frame(stream)
        .await
        .map_err(stream_error("read frame"))?;
    session
        .mux_mut()
        .process_frame(&frame)
        .map_err(|e| TrustError::Io {
            context: format!("mux: {e}"),
            source: std::io::Error::other(e.to_string()),
        })
}

/// Build a DATA frame that carries a link message.
fn build_link_frame(
    session: &mut Session,
    stream_id: u32,
    msg: &LinkMsg,
) -> Result<Vec<u8>, TrustError> {
    let body = encode_msg(msg)?;
    session
        .mux_mut()
        .build_data_frame(stream_id, &body)
        .map_err(|e| TrustError::Io {
            context: format!("build data frame: {e}"),
            source: std::io::Error::other(e.to_string()),
        })
}

/// Build a DATA frame with a link message and send it.
async fn send_link_msg<S>(
    stream: &mut S,
    session: &mut Session,
    stream_id: u32,
    msg: &LinkMsg,
) -> Result<(), TrustError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let frame = build_link_frame(session, stream_id, msg)?;
    send_frame(stream, &frame).await
}

/// Per-read timeout for individual reads inside the link stream.
/// Prevents a silent peer from holding the slot indefinitely.
///
/// The initiator applies this bound to the first read of the flow: the
/// `link_info` message from the target. The client uses the value to
/// derive its own first-read deadline.
pub const READ_TIMEOUT_SECS: u64 = 30;

/// Wait for one DATA event on the link stream and decode it.
///
/// Each underlying read has a per-read timeout so a silent peer cannot
/// hold the connection open forever. The first StreamOpened event sets the
/// link stream ID (stored in `link_sid`); subsequent DATA frames on
/// any other stream are rejected.
async fn recv_link_msg<S>(
    stream: &mut S,
    session: &mut Session,
    link_sid: &mut Option<u32>,
) -> Result<LinkMsg, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    recv_link_msg_timed(
        stream,
        session,
        link_sid,
        std::time::Duration::from_secs(READ_TIMEOUT_SECS),
    )
    .await
}

/// Wait for one DATA event with a caller-specified read timeout.
///
/// The initiator uses [`PENDING_WINDOW_SECS`](crate::link::PENDING_WINDOW_SECS)
/// for the "waiting for target decision" read so the human has the
/// full pending window to run `grant allow`.
async fn recv_link_msg_timed<S>(
    stream: &mut S,
    session: &mut Session,
    link_sid: &mut Option<u32>,
    timeout: std::time::Duration,
) -> Result<LinkMsg, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    loop {
        let event = tokio::time::timeout(timeout, recv_event(stream, session))
            .await
            .map_err(|_| TrustError::Io {
                context: "per-read timeout waiting for link message".to_string(),
                // The kind names the timeout, so the caller reads it
                // without the text of the error.
                source: std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"),
            })??;
        match event {
            Some(MuxEvent::Data { stream_id, data }) => {
                // Reject DATA on any stream other than the link stream.
                if let Some(sid) = link_sid
                    && stream_id != *sid
                {
                    return Err(TrustError::Io {
                        context: format!("data on stream {stream_id}, expected link stream {sid}"),
                        source: std::io::Error::other("protocol error"),
                    });
                }
                return decode_msg(&data);
            }
            Some(MuxEvent::StreamOpened { stream_id, purpose }) => {
                if purpose != "link" {
                    return Err(TrustError::Io {
                        context: format!(
                            "expected purpose \"link\", got \"{}\"",
                            crate::sanitize::visible_for_log(&purpose, PURPOSE_LOG_LIMIT)
                        ),
                        source: std::io::Error::other("protocol error"),
                    });
                }
                *link_sid = Some(stream_id);
                continue;
            }
            Some(MuxEvent::StreamClosed { .. }) => {
                return Err(TrustError::Io {
                    context: "link stream closed by peer".to_string(),
                    source: peer_closed("stream closed"),
                });
            }
            None => continue,
            Some(_) => continue,
        }
    }
}

fn io_err(ctx: &str) -> impl FnOnce(std::io::Error) -> TrustError + '_ {
    move |e| TrustError::Io {
        context: ctx.to_string(),
        source: e,
    }
}

/// Build the error of a link stream that the peer closed.
///
/// The kind names the end of the stream. The flow reads it to tell a
/// close of the peer from a failure.
fn peer_closed(detail: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, detail.to_string())
}

// ---------------------------------------------------------------------------
// The end of a flow
// ---------------------------------------------------------------------------

/// How a link flow ended at this end.
///
/// The value names the true end of the flow. The log line of the end
/// names it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowEnd {
    /// The flow wrote the marker of this end.
    Linked,
    /// The target refused the request.
    Denied,
    /// The requester ended the flow with `link_cancel`.
    CancelledByRequester,
    /// The peer closed the stream without `link_cancel`.
    ClosedByPeer,
    /// A window of the flow ran out.
    Expired,
    /// The flow failed: a wrong pick, a protocol violation, or a local
    /// failure.
    Failed,
}

impl FlowEnd {
    /// The name of the end in the log line.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Linked => "linked",
            Self::Denied => "denied",
            Self::CancelledByRequester => "cancelled_by_requester",
            Self::ClosedByPeer => "closed_by_peer",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }
}

impl std::fmt::Display for FlowEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error of a link flow and the way that the flow ended.
///
/// A plain [`TrustError`] converts to the failed end. The `?` operator
/// therefore names every local failure of the flow.
struct FlowError {
    /// How the flow ended.
    end: FlowEnd,
    /// The error that the caller of the flow reads.
    error: TrustError,
}

impl FlowError {
    /// Build the error of a flow with its end.
    fn new(end: FlowEnd, error: TrustError) -> Self {
        Self { end, error }
    }
}

impl From<TrustError> for FlowError {
    fn from(error: TrustError) -> Self {
        Self::new(FlowEnd::Failed, error)
    }
}

/// Report whether an error names a stream that the peer closed.
///
/// A read of such a stream ends early. A write to it fails with a
/// broken pipe or a reset.
fn is_peer_close(error: &TrustError) -> bool {
    use std::io::ErrorKind;
    match error {
        TrustError::Io { source, .. } => matches!(
            source.kind(),
            ErrorKind::UnexpectedEof
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

/// Return the end of a flow whose read of the peer failed.
///
/// A closed stream is the close of the peer. A read bound is the end of
/// a window. Every other error is a failure of the flow.
fn read_failure_end(error: &TrustError) -> FlowEnd {
    if is_peer_close(error) {
        FlowEnd::ClosedByPeer
    } else if is_read_timeout(error) {
        FlowEnd::Expired
    } else {
        FlowEnd::Failed
    }
}

/// Build the flow error of a failed read of the peer.
fn read_failed(error: TrustError) -> FlowError {
    FlowError::new(read_failure_end(&error), error)
}

/// Build the flow error of a failed write that moves the flow on.
///
/// A peer that closed the stream fails the write, so the flow ends as
/// closed by the peer. Every other error is a failure of the flow.
fn write_failed(error: TrustError) -> FlowError {
    let end = if is_peer_close(&error) {
        FlowEnd::ClosedByPeer
    } else {
        FlowEnd::Failed
    };
    FlowError::new(end, error)
}

/// Build the flow error of a failed write that reports a reached end.
///
/// The flow reached `end` before the write, for example at a wrong pick
/// or at a deny. The write only tells the peer. Its failure therefore
/// keeps that end, also when the peer closed the stream.
fn report_failed(end: FlowEnd) -> impl FnOnce(TrustError) -> FlowError {
    move |error| FlowError::new(end, error)
}

/// Write the log line of the end of one link flow.
///
/// The line names the role of this end, the request, and the end.
fn log_flow_end(role: &str, request_id: Option<&str>, end: FlowEnd) {
    lptr_log::emit!(
        lptr_log::catalog::LINK_FLOW_ENDED,
        role = role,
        request = request_id.unwrap_or("none"),
        end = end
    );
}

/// The log line of the end of one link flow.
///
/// The runner writes the line when the flow reaches its end. A caller
/// can drop the flow before that end, for example on a revocation or
/// at a safety bound. The drop then writes the line with the failed
/// end: the flow stopped before any end of its own.
struct FlowLog {
    /// The role of this end in the flow.
    role: &'static str,
    /// The ID of the request, once the flow created one.
    request_id: Option<String>,
    /// Whether the line is written.
    written: bool,
}

impl FlowLog {
    /// Start the log of one flow of the given role.
    fn new(role: &'static str) -> Self {
        Self {
            role,
            request_id: None,
            written: false,
        }
    }

    /// Write the line of the end of the flow.
    fn write(&mut self, end: FlowEnd) {
        log_flow_end(self.role, self.request_id.as_deref(), end);
        self.written = true;
    }
}

impl Drop for FlowLog {
    fn drop(&mut self) {
        if !self.written {
            self.write(FlowEnd::Failed);
        }
    }
}

/// The owner of one link request inside a flow.
///
/// The flow arms the guard right after the manager creates the request.
/// A drop of an armed guard ends the request. Every early return of the
/// flow therefore frees the slot of its direction at once. A drop of the
/// whole flow does the same. A terminal transition disarms the guard.
struct RequestGuard<'a> {
    /// The manager that holds the request.
    manager: &'a Mutex<LinkManager>,
    /// The ID of the request.
    id: String,
    /// Whether a drop ends the request.
    armed: bool,
}

impl<'a> RequestGuard<'a> {
    /// Arm the guard for one request that the manager just created.
    fn arm(manager: &'a Mutex<LinkManager>, id: &str) -> Self {
        Self {
            manager,
            id: id.to_string(),
            armed: true,
        }
    }

    /// Record that a terminal transition ended the request.
    fn disarm(&mut self) {
        self.armed = false;
    }

    /// Run one terminal transition of the request in the manager.
    ///
    /// The guard disarms only when the manager confirms the transition.
    /// A failed transition leaves the guard armed, so its drop still
    /// ends the request. The call reports whether the transition passed.
    fn settle<T>(
        &mut self,
        transition: impl FnOnce(&mut LinkManager, &str) -> Result<T, TrustError>,
    ) -> bool {
        // A panic under the lock leaves the state readable. A terminal
        // transition only ends the request, so the call takes that
        // state.
        let mut manager = match self.manager.lock() {
            Ok(manager) => manager,
            Err(poisoned) => poisoned.into_inner(),
        };
        let passed = transition(&mut manager, &self.id).is_ok();
        if passed {
            self.armed = false;
        }
        passed
    }

    /// End the request now, and disarm the guard.
    fn cancel(&mut self) {
        self.end_request();
        self.armed = false;
    }

    /// Cancel the request in the manager.
    ///
    /// A request that already left its slot needs no cancel, so the
    /// call ignores the answer of the manager.
    fn end_request(&self) {
        // A panic under the lock leaves the state readable. The end of
        // a request frees a slot alone, so the call takes that state.
        let mut manager = match self.manager.lock() {
            Ok(manager) => manager,
            Err(poisoned) => poisoned.into_inner(),
        };
        let _ = manager.cancel(&self.id);
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.end_request();
        }
    }
}

// ---------------------------------------------------------------------------
// Responder (target) side
// ---------------------------------------------------------------------------

/// The external decision for an inbound link request.
///
/// The wire responder awaits a future that resolves to this value. The
/// daemon delivers `Allow` when the human runs `grant allow` and `Deny`
/// when the human runs `grant deny`. A pending-window timeout in the
/// responder ends the request too, and its `link_deny` carries the
/// timeout reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderDecision {
    /// Proceed to the verification step.
    Allow,
    /// Deny the request and send `LinkDeny`.
    Deny,
}

/// How the pending window of the responder ended.
///
/// The responder keeps the two ends apart. The deny of a person and
/// the end of the window carry different reasons on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingEnd {
    /// The person answered inside the window.
    Answered(ResponderDecision),
    /// The window ran out without an answer.
    Expired,
}

/// Result of the responder link flow.
pub struct ResponderResult {
    /// The request ID in the link manager.
    pub request_id: String,
    /// Whether the link succeeded.
    pub linked: bool,
    /// How the flow ended.
    ///
    /// [`FlowEnd::CancelledByRequester`] follows a `link_cancel` of the
    /// requester alone. A closed stream gives [`FlowEnd::ClosedByPeer`].
    pub end: FlowEnd,
}

impl ResponderResult {
    /// Build the result of a flow that ended in the given way.
    fn ended(request_id: String, end: FlowEnd) -> Self {
        Self {
            request_id,
            linked: end == FlowEnd::Linked,
            end,
        }
    }
}

/// Run the responder (target) side of the link flow.
///
/// This function runs after the handshake completes on the inbound side.
/// It:
/// 1. Creates a link-only session for the peer of the handshake.
/// 2. Waits for the initiator to open the link stream and send link_info.
/// 3. Sends its own link_info.
/// 4. Creates the inbound pending request in the LinkManager.
/// 5. Calls `on_request_created` with the request ID so the caller can
///    register the rendezvous channels in the decision registry. The
///    call runs under the lock of the link manager that created the
///    request. A failed registration cancels the request under that
///    lock, and the flow ends with the error.
/// 6. Awaits the `decision` future for the allow/deny signal, bounded by
///    the remaining pending window. No decision within the window sends
///    `LinkDeny` and cleans the slot.
///
/// The `decision` future resolves to [`ResponderDecision::Allow`] or
/// [`ResponderDecision::Deny`]. The daemon builds this future from a
/// `tokio::sync::oneshot::Receiver` that the IPC handler resolves.
///
/// The `decide` callback runs only after `Allow`. It receives the request
/// ID, the three verification cards, and the true card index. It returns
/// `Some(pick)` with the user's choice (0, 1, or 2), or `None` to abort.
/// The callback is async so the daemon can wait for a human pick over a
/// cross-process channel without blocking a tokio worker.
///
/// The `on_request_created` callback fires once, with the request ID as
/// the argument. It runs inside the lock of the link manager that ran
/// `create_inbound`. The daemon uses it to register the decision and card/pick
/// channels in the per-request rendezvous registry. A list of the
/// requests of the manager therefore never shows a request before its
/// entry exists. The callback must not lock the link manager. A panic
/// of the callback cancels the request under the lock. The flow then
/// gives the lock back unpoisoned and goes on with the panic. This form
/// takes a callback that cannot fail. A caller whose registration can
/// fail uses [`run_responder_with_verify_hook`].
///
/// This form runs no action at the verified pick, and it shows no
/// symbols. A flow of the grant kind shows the three symbols at this
/// end, so its caller uses [`run_responder_with_verify_hook`].
#[allow(clippy::too_many_arguments)]
pub async fn run_responder<S, Dec, Fut>(
    stream: &mut S,
    outcome: HandshakeOutcome,
    local_display_name: &str,
    manager: &Arc<Mutex<LinkManager>>,
    decision: Dec,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
    on_request_created: impl FnOnce(&str),
) -> Result<ResponderResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Dec: std::future::Future<Output = ResponderDecision>,
    Fut: std::future::Future<Output = Option<usize>>,
{
    run_responder_with_verify_hook(
        stream,
        outcome,
        local_display_name,
        manager,
        decision,
        decide,
        |request_id: &str| {
            on_request_created(request_id);
            Ok(())
        },
        |_id, _triple| {},
        || async {},
        || async { Ok(()) },
    )
    .await
}

/// Run the responder side of the link flow with two more hooks.
///
/// The flow is the one of [`run_responder`]. The differences are
/// `on_symbols` and `on_verified`.
///
/// `on_symbols` runs one time, in a flow of the grant kind alone. It
/// runs after the person at this end allows the offer. It carries the
/// three symbols of the handshake. The person at the dialer reads them
/// from the screen of this Point and picks the matching card.
///
/// `on_verified` runs one time. It runs after the pick of the person
/// proves the identity of the peer. It runs before the marker of this
/// end commits.
///
/// `on_answer` runs one time, after the marker of the peer exists and
/// before the last write of the flow. In a flow of the grant kind it
/// runs on the committed marker of this end, before the
/// acknowledgement leaves. In a flow of the control kind it runs on
/// the acknowledgement of the peer. It runs there before the grant of
/// this end. A failed hook ends the flow at that point, so no work of
/// the hook stands alone.
///
/// A denied, an expired, and a failed ceremony all end before that
/// point. The hooks of such a flow never run. A lost success of a
/// control flow ends it there too.
///
/// Both hooks are async. The caller can therefore write a file or take
/// a lock with no block of a tokio worker.
///
/// `on_request_created` answers whether the caller registered the
/// decision entry of the request. It runs under the lock of the link
/// manager. A failed registration leaves a request that no
/// `grant allow` can reach. The flow then cancels the request under the
/// same lock of the link manager. No list shows it, and the flow ends
/// with the error of the callback. A panic of the callback cancels the
/// request in the same way. The flow then gives the lock back
/// unpoisoned and goes on with the panic.
///
/// Every end of the flow writes one log line that names the end. A
/// caller that drops the flow before its end gets the line with the
/// failed end. Every early return ends the request at once and frees
/// the inbound slot.
#[allow(clippy::too_many_arguments)]
pub async fn run_responder_with_verify_hook<S, Dec, Fut, Hook, HookFut, Answer, AnswerFut>(
    stream: &mut S,
    outcome: HandshakeOutcome,
    local_display_name: &str,
    manager: &Arc<Mutex<LinkManager>>,
    decision: Dec,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
    on_request_created: impl FnOnce(&str) -> Result<(), TrustError>,
    on_symbols: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
    on_verified: Hook,
    on_answer: Answer,
) -> Result<ResponderResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Dec: std::future::Future<Output = ResponderDecision>,
    Fut: std::future::Future<Output = Option<usize>>,
    Hook: FnOnce() -> HookFut,
    HookFut: std::future::Future<Output = ()>,
    Answer: FnOnce() -> AnswerFut,
    AnswerFut: std::future::Future<Output = Result<(), TrustError>>,
{
    // A drop of this future before the end still writes the end line.
    let mut log = FlowLog::new("responder");
    let flow = respond(
        stream,
        outcome,
        local_display_name,
        manager,
        decision,
        decide,
        |request_id: &str| {
            log.request_id = Some(request_id.to_string());
            on_request_created(request_id)
        },
        on_symbols,
        on_verified,
        on_answer,
    )
    .await;
    match flow {
        Ok(result) => {
            log.write(result.end);
            Ok(result)
        }
        Err(FlowError { end, error }) => {
            log.write(end);
            Err(error)
        }
    }
}

/// Take the lock of the link manager, also after a panic under it.
///
/// A panic under the lock poisons it. The state of the manager stays
/// readable: every transition writes whole values. The responder flow
/// therefore takes the state as it is. An armed request guard thus
/// attempts to end its request after a panic under the lock.
///
/// The flow arms the guard only after `create_inbound` returns. That
/// call stores the request before it calls the sink of the manager. A
/// panic of the sink thus leaves a stored request without a guard. No
/// step of the flow ends that request.
///
/// The recovery is one-sided. The steps of [`respond`] and the request
/// guard recover. Every other holder of the lock refuses a poisoned
/// lock. The gate of the Service refuses it, and so do the initiator
/// flows. The grant steps of the responder and the list and cancel
/// commands of the Service refuse it too. After a poison the gate thus
/// admits no new link. A grant flow that passed the gate ends with an
/// error at its first lock. A control flow goes on, but
/// `grant requests` cannot list its request, so it usually expires. No
/// code checks every rule of the manager after an unknown panic, so
/// these holders stay closed. A panic of the decision callback does
/// not poison the lock (see [`respond`]).
fn lock_manager(manager: &Mutex<LinkManager>) -> std::sync::MutexGuard<'_, LinkManager> {
    manager
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Run the responder flow and name its end.
///
/// The flow is the one of [`run_responder_with_verify_hook`]. An error
/// carries the end of the flow for the log line. Every lock of the
/// link manager in the flow recovers from a poison (see
/// [`lock_manager`]).
#[allow(clippy::too_many_arguments)]
async fn respond<S, Dec, Fut, Hook, HookFut, Answer, AnswerFut>(
    stream: &mut S,
    outcome: HandshakeOutcome,
    local_display_name: &str,
    manager: &Arc<Mutex<LinkManager>>,
    decision: Dec,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
    on_request_created: impl FnOnce(&str) -> Result<(), TrustError>,
    on_symbols: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
    on_verified: Hook,
    on_answer: Answer,
) -> Result<ResponderResult, FlowError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Dec: std::future::Future<Output = ResponderDecision>,
    Fut: std::future::Future<Output = Option<usize>>,
    Hook: FnOnce() -> HookFut,
    HookFut: std::future::Future<Output = ()>,
    Answer: FnOnce() -> AnswerFut,
    AnswerFut: std::future::Future<Output = Result<(), TrustError>>,
{
    let peer_id = outcome.peer_device_id().clone();

    // The session carries at most the link stream.
    let mut session = Session::new(peer_id.clone(), SessionMode::LinkOnly, false);

    // The link stream ID is set by the first StreamOpened event.
    let mut link_sid: Option<u32> = None;

    // Wait for the initiator to open the link stream and send link_info.
    // A link_info without a known kind ends the stream here, before any
    // request exists.
    let (peer_name, kind) = {
        let msg = recv_link_msg(stream, &mut session, &mut link_sid)
            .await
            .map_err(read_failed)?;
        match msg {
            LinkMsg::LinkInfo { display_name, kind } => {
                (display_name, kind_of_link_info(kind.as_deref())?)
            }
            _ => {
                return Err(TrustError::Io {
                    context: "expected link_info from initiator".to_string(),
                    source: std::io::Error::other("protocol error"),
                }
                .into());
            }
        }
    };

    let link_stream_id = link_sid.ok_or_else(|| TrustError::Io {
        context: "no link stream opened by initiator".to_string(),
        source: std::io::Error::other("protocol error"),
    })?;
    send_link_msg(
        stream,
        &mut session,
        link_stream_id,
        &LinkMsg::link_info(local_display_name, kind),
    )
    .await
    .map_err(write_failed)?;

    // Create the inbound pending request. A record that already holds
    // the marker of this flow denies the request with that reason. The
    // deny writes nothing and creates no request.
    //
    // The caller registers its decision entry under the same lock. A
    // list of the requests of the manager therefore never shows a
    // request before its entry exists. An allow that follows the list
    // at once finds the entry. A request whose entry failed leaves the
    // manager under the same lock, so no list shows it.
    //
    // A panic of the callback also cancels the request under the lock.
    // The flow then gives the lock back unpoisoned and goes on with the
    // panic. No request thus stays listed, and the gate stays open.
    let created = {
        let mut mgr = lock_manager(manager);
        match mgr.create_inbound(&peer_id, outcome.clone(), &peer_name, kind) {
            Ok(request_id) => {
                let registered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    on_request_created(request_id.as_str())
                }));
                match registered {
                    Ok(Ok(())) => Ok(request_id),
                    Ok(Err(error)) => {
                        // The request stands in the manager alone. The
                        // cancel archives it; its failure means that the
                        // request left already.
                        let _ = mgr.cancel(&request_id);
                        Err(error)
                    }
                    Err(panic) => {
                        // No panic runs at the drop of the guard, so the
                        // lock is not poisoned.
                        let _ = mgr.cancel(&request_id);
                        drop(mgr);
                        std::panic::resume_unwind(panic);
                    }
                }
            }
            Err(error) => Err(error),
        }
    };
    let request_id = match created {
        Ok(id) => id,
        Err(TrustError::LinkExists) => {
            send_link_msg(
                stream,
                &mut session,
                link_stream_id,
                &LinkMsg::LinkDeny {
                    reason: Some(DENY_REASON_LINK_EXISTS.to_string()),
                },
            )
            .await
            .map_err(report_failed(FlowEnd::Denied))?;
            return Ok(ResponderResult::ended(String::new(), FlowEnd::Denied));
        }
        Err(other) => return Err(other.into()),
    };

    // The guard ends the request on every early return below.
    let mut guard = RequestGuard::arm(manager, &request_id);

    // Compute the remaining pending window. The request deadline was set
    // by create_inbound; use whatever time is left.
    let remaining = {
        let mgr = lock_manager(manager);
        match mgr.find(&request_id) {
            Some(req) => req.remaining(),
            None => std::time::Duration::from_secs(0),
        }
    };

    // A single FrameReader spans the pending-window select, the
    // verification select, and the pre-complete drain. A partial read
    // dropped in one select survives in the reader and resumes on the
    // next poll, so no bytes are lost across phases.
    let mut frame_reader = FrameReader::new();

    // Await the external decision, bounded by the pending window.
    // Race against a read on the link stream so the responder
    // detects a requester disconnect (EOF or unexpected frame) and
    // aborts the request instead of parking for the full window.
    let resolved = {
        let decision_or_timeout = async {
            match tokio::time::timeout(remaining, decision).await {
                Ok(d) => PendingEnd::Answered(d),
                Err(_) => PendingEnd::Expired,
            }
        };
        tokio::pin!(decision_or_timeout);
        loop {
            let peer_read = frame_reader.read_event(stream, &mut session);
            tokio::pin!(peer_read);
            tokio::select! {
                d = &mut decision_or_timeout => break d,
                read_result = &mut peer_read => {
                    // The peer sent data, a cancel, or disconnected.
                    // The only legitimate in-window message from the
                    // initiator is LinkCancel. EOF and StreamClosed
                    // mean the requester dropped the connection.
                    match read_result {
                        Err(error) => {
                            guard.cancel();
                            let end = read_failure_end(&error);
                            return Ok(ResponderResult::ended(request_id, end));
                        }
                        Ok(None) => {
                            guard.cancel();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::Failed));
                        }
                        Ok(Some(MuxEvent::StreamClosed { .. })) => {
                            guard.cancel();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::ClosedByPeer));
                        }
                        Ok(Some(MuxEvent::Data { data, .. })) => {
                            // LinkCancel is the one legitimate message
                            // during the pending window.
                            if let Ok(LinkMsg::LinkCancel {}) = decode_msg(&data) {
                                guard.cancel();
                                return Ok(ResponderResult::ended(
                                    request_id,
                                    FlowEnd::CancelledByRequester,
                                ));
                            }
                            // The guard ends the request.
                            return Err(TrustError::Io {
                                context: "unexpected data from requester during pending window"
                                    .to_string(),
                                source: std::io::Error::other("protocol error"),
                            }
                            .into());
                        }
                        Ok(Some(_)) => {
                            // Non-data frame (e.g. StreamOpened): ignore
                            // and loop back to read the next frame.
                            continue;
                        }
                    }
                }
            }
        }
    };

    if resolved != PendingEnd::Answered(ResponderDecision::Allow) {
        // The end of the pending window archives the request as expired.
        // A deny of the owner archives it as denied. The IPC handler may
        // have already transitioned the state. A failed transition then
        // leaves the request to the guard.
        //
        // A deny by the person carries no reason. The end of the
        // pending window carries the timeout reason, so the dialer
        // reports an expiry and not a deny.
        let (reason, end) = match resolved {
            PendingEnd::Expired => {
                guard.settle(|m, id| m.expire(id));
                (Some(REASON_TIMEOUT.to_string()), FlowEnd::Expired)
            }
            PendingEnd::Answered(_) => {
                guard.settle(|m, id| m.deny(id));
                (None, FlowEnd::Denied)
            }
        };
        send_link_msg(
            stream,
            &mut session,
            link_stream_id,
            &LinkMsg::LinkDeny { reason },
        )
        .await
        .map_err(report_failed(end))?;
        return Ok(ResponderResult::ended(request_id, end));
    }

    // The allow of the person is the consent of this end. The rest of
    // the flow follows the kind, because the end that writes the grant
    // validates the pick.
    //
    // In a grant flow the dialer writes the grant. This end shows the
    // three symbols and takes no pick.
    if kind == LinkKind::Grant {
        return run_grant_responder(
            stream,
            &mut session,
            &mut frame_reader,
            link_stream_id,
            manager,
            guard,
            request_id,
            on_symbols,
            on_verified,
            on_answer,
        )
        .await;
    }

    // Allow: start verification.
    let (_triple, cards, true_index) = {
        let mut mgr = lock_manager(manager);
        mgr.allow(&request_id)?
    };

    // Send verify_start BEFORE the pick so the requester can show the
    // emoji triple while the target human chooses the card.
    send_link_msg(
        stream,
        &mut session,
        link_stream_id,
        &LinkMsg::VerifyStart {},
    )
    .await
    .map_err(write_failed)?;

    // Call the async decision callback (the human pick over IPC) while
    // also polling the link stream for a LinkCancel from the
    // requester. The same FrameReader from the pending-window select
    // carries any partial read state into this phase. The only
    // legitimate in-window message from the requester during
    // verification is LinkCancel.
    let decision = {
        let decide_fut = decide(request_id.clone(), cards, true_index);
        tokio::pin!(decide_fut);
        loop {
            let read_event = frame_reader.read_event(stream, &mut session);
            tokio::pin!(read_event);
            tokio::select! {
                d = &mut decide_fut => break d,
                read_result = &mut read_event => {
                    match read_result {
                        Ok(Some(MuxEvent::Data { data, .. })) => {
                            if let Ok(LinkMsg::LinkCancel {}) = decode_msg(&data) {
                                // The requester cancelled. Abort the
                                // verification: no trust record.
                                guard.cancel();
                                return Ok(ResponderResult::ended(
                                    request_id,
                                    FlowEnd::CancelledByRequester,
                                ));
                            }
                            // Any other message is a protocol error.
                            // The guard ends the request.
                            return Err(TrustError::Io {
                                context: "unexpected data during verification".to_string(),
                                source: std::io::Error::other("protocol error"),
                            }
                            .into());
                        }
                        Ok(Some(MuxEvent::StreamClosed { .. })) => {
                            // The requester disconnected. Abort.
                            guard.cancel();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::ClosedByPeer));
                        }
                        Err(error) => {
                            guard.cancel();
                            let end = read_failure_end(&error);
                            return Ok(ResponderResult::ended(request_id, end));
                        }
                        Ok(None) => {
                            guard.cancel();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::Failed));
                        }
                        Ok(Some(_)) => {
                            // Non-data frame (e.g. StreamOpened): ignore.
                            continue;
                        }
                    }
                }
            }
        }
    };

    match decision {
        Some(pick) => {
            // Validate the pick.
            let correct = {
                let mut mgr = lock_manager(manager);
                mgr.validate_pick(&request_id, pick, Direction::Inbound)?
            };

            if correct {
                // Guard: verify the request is still in Verifying state
                // before sending the result. A concurrent cancel could
                // have moved it to Cancelled.
                {
                    let mgr = lock_manager(manager);
                    match mgr.find(&request_id) {
                        Some(req) if req.state.to_string() == "verifying" => {}
                        _ => {
                            // The cancel ended the request already.
                            guard.disarm();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::Failed));
                        }
                    }
                }

                // Non-blocking drain: the pick can win the same poll as
                // a frame of the requester. The drain reads that frame
                // before the result leaves, and every frame has an end.
                {
                    use tokio::time::Duration;
                    let drain = tokio::time::timeout(
                        Duration::from_millis(0),
                        frame_reader.read_event(stream, &mut session),
                    )
                    .await;
                    match drain {
                        // No frame waits in the stream.
                        Err(_) => {}
                        Ok(Ok(Some(MuxEvent::Data { data, .. }))) => {
                            // A link_cancel is the one message of the
                            // requester here.
                            if let Ok(LinkMsg::LinkCancel {}) = decode_msg(&data) {
                                guard.cancel();
                                return Ok(ResponderResult::ended(
                                    request_id,
                                    FlowEnd::CancelledByRequester,
                                ));
                            }
                            // Every other body is a protocol error, an
                            // early link_ack too. The guard ends the
                            // request, so no later link_ack completes it.
                            return Err(TrustError::Io {
                                context: "unexpected data with the pick".to_string(),
                                source: std::io::Error::other("protocol error"),
                            }
                            .into());
                        }
                        Ok(Ok(Some(MuxEvent::StreamClosed { .. }))) => {
                            guard.cancel();
                            return Ok(ResponderResult::ended(request_id, FlowEnd::ClosedByPeer));
                        }
                        Ok(Err(error)) => {
                            guard.cancel();
                            let end = read_failure_end(&error);
                            return Ok(ResponderResult::ended(request_id, end));
                        }
                        // A link-only session carries no other frame.
                        // The guard ends the request.
                        Ok(Ok(_)) => {
                            return Err(TrustError::Io {
                                context: "unexpected frame with the pick".to_string(),
                                source: std::io::Error::other("protocol error"),
                            }
                            .into());
                        }
                    }
                }

                // The pick of the person proved the identity of the
                // peer. The first hook of the caller runs here, before
                // the answer of this end leaves.
                //
                // This end writes the grant of a control flow, and the
                // write rule of the design puts that write last. The
                // marker of this end therefore stands after the
                // acknowledgement of the peer, and not here. The second
                // hook stands there too.
                on_verified().await;

                // The side that gains the grant writes last. A lost
                // message therefore never leaves a grant without the
                // record of the peer. This end gains the grant of a
                // control flow. It waits for the LinkAck of the
                // requester and writes after it.
                send_link_msg(
                    stream,
                    &mut session,
                    link_stream_id,
                    &LinkMsg::VerifyResult {
                        ok: true,
                        reason: None,
                        // The control kind keeps the message of the
                        // earlier feature. Its dialer answers with no
                        // value, and this end reads none.
                        nonce: None,
                    },
                )
                .await
                .map_err(write_failed)?;

                // Wait for LinkAck, LinkCancel, or EOF/timeout.
                let remaining = {
                    let mgr = lock_manager(manager);
                    match mgr.find(&request_id) {
                        Some(req) => req.remaining(),
                        None => std::time::Duration::from_secs(0),
                    }
                };

                let ack_timeout = remaining.max(std::time::Duration::from_secs(5));
                let ack_read = tokio::time::timeout(
                    ack_timeout,
                    frame_reader.read_event(stream, &mut session),
                )
                .await;

                match ack_read {
                    Ok(Ok(Some(MuxEvent::Data { data, .. }))) => {
                        match decode_msg(&data) {
                            Ok(LinkMsg::LinkAck { .. }) => {
                                // The requester wrote its marker and
                                // acknowledged it. The second hook of
                                // the caller runs on that marker, and
                                // the grant of this end follows it.
                                //
                                // A failed hook ends the flow before
                                // that grant. No record of the hook
                                // therefore stands without the marker
                                // of the peer. The answer of the
                                // command names that end.
                                //
                                // The request ends with the flow and
                                // frees its slot. The next inbound
                                // flow of that peer therefore starts
                                // at once, and waits for no expiry.
                                if let Err(failure) = on_answer().await {
                                    guard.cancel();
                                    return Err(failure.into());
                                }
                                let mut mgr = lock_manager(manager);
                                mgr.complete_link(&request_id, Direction::Inbound)?;
                                guard.disarm();
                                Ok(ResponderResult::ended(request_id, FlowEnd::Linked))
                            }
                            Ok(LinkMsg::LinkCancel {}) => {
                                guard.cancel();
                                Ok(ResponderResult::ended(
                                    request_id,
                                    FlowEnd::CancelledByRequester,
                                ))
                            }
                            _ => {
                                guard.cancel();
                                Ok(ResponderResult::ended(request_id, FlowEnd::Failed))
                            }
                        }
                    }
                    Ok(Ok(Some(MuxEvent::StreamClosed { .. }))) => {
                        guard.cancel();
                        Ok(ResponderResult::ended(request_id, FlowEnd::ClosedByPeer))
                    }
                    Ok(Err(error)) => {
                        guard.cancel();
                        let end = read_failure_end(&error);
                        Ok(ResponderResult::ended(request_id, end))
                    }
                    // The window ran out with no answer of the peer.
                    Err(_) => {
                        guard.cancel();
                        Ok(ResponderResult::ended(request_id, FlowEnd::Expired))
                    }
                    // Another frame is no answer of this flow.
                    Ok(Ok(_)) => {
                        guard.cancel();
                        Ok(ResponderResult::ended(request_id, FlowEnd::Failed))
                    }
                }
            } else {
                // The check of the pick counted the failure and ended
                // the request. A second record would count it twice.
                guard.disarm();

                // Send verify_result ok=false. The pick was wrong, so
                // the message carries no reason.
                send_link_msg(
                    stream,
                    &mut session,
                    link_stream_id,
                    &LinkMsg::VerifyResult {
                        ok: false,
                        reason: None,
                        nonce: None,
                    },
                )
                .await
                .map_err(report_failed(FlowEnd::Failed))?;

                Ok(ResponderResult::ended(request_id, FlowEnd::Failed))
            }
        }
        None => {
            // No pick arrived. Either the verification window ran out,
            // or the client of this end gave the open pick up. This end
            // validates the pick, so both count one failure.
            //
            // A window that ran out gives the timeout reason, so the
            // dialer reports an expiry. A pick that the client gave up
            // is a failure, so the message carries no reason.
            let window_over = {
                let mgr = lock_manager(manager);
                match mgr.find(&request_id) {
                    Some(req) if req.state.is_open() => req.is_expired(),
                    Some(req) => req.state == RequestState::Expired,
                    None => true,
                }
            };
            guard.settle(|m, id| m.record_failure(id, Direction::Inbound));
            let (reason, end) = if window_over {
                (Some(REASON_TIMEOUT.to_string()), FlowEnd::Expired)
            } else {
                (None, FlowEnd::Failed)
            };

            send_link_msg(
                stream,
                &mut session,
                link_stream_id,
                &LinkMsg::VerifyResult {
                    ok: false,
                    reason,
                    nonce: None,
                },
            )
            .await
            .map_err(report_failed(end))?;

            Ok(ResponderResult::ended(request_id, end))
        }
    }
}

/// Run the verification of an inbound offer of the grant kind.
///
/// The dialer of a grant flow writes the grant, so the dialer
/// validates the pick. This end shows the three symbols of the
/// handshake and waits for the result of that pick. An impostor cannot
/// show these symbols on the screen that the person reads, so the
/// ceremony holds.
///
/// The order of the end of the flow follows the write rule of the
/// design. This end writes its control-link marker on
/// `verify_result { ok: true }`. It then runs the hook of the caller
/// and sends `link_ack` with the value of that result. The dialer
/// writes its grant on that message, so a lost message leaves a record
/// at this end alone. A result that admits the link and carries no
/// value ends the flow as a protocol violation.
///
/// A wrong pick, an expiry, a cancel, and a closed stream all end the
/// flow with no write. The failure counter of a grant flow lives at
/// the dialer. That end validates the pick, so this end counts
/// nothing.
///
/// `guard` owns the request of this end. Every early return ends it.
#[allow(clippy::too_many_arguments)]
async fn run_grant_responder<S, Hook, HookFut, Answer, AnswerFut>(
    stream: &mut S,
    session: &mut Session,
    frame_reader: &mut FrameReader,
    link_stream_id: u32,
    manager: &Arc<Mutex<LinkManager>>,
    mut guard: RequestGuard<'_>,
    request_id: String,
    on_symbols: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
    on_verified: Hook,
    on_answer: Answer,
) -> Result<ResponderResult, FlowError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Hook: FnOnce() -> HookFut,
    HookFut: std::future::Future<Output = ()>,
    Answer: FnOnce() -> AnswerFut,
    AnswerFut: std::future::Future<Output = Result<(), TrustError>>,
{
    // The allow starts the verification window of this end. The call
    // builds no cards here, so the true card never exists at this end.
    let triple = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.allow_grant_offer(&request_id)?
    };

    // The person at this end reads the symbols now. The person at the
    // dialer compares them with the three cards of that screen.
    on_symbols(&request_id, &triple);

    // The message tells the dialer to show its cards.
    send_link_msg(stream, session, link_stream_id, &LinkMsg::VerifyStart {})
        .await
        .map_err(write_failed)?;

    let remaining = {
        let mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        match mgr.find(&request_id) {
            Some(req) => req.remaining(),
            None => std::time::Duration::from_secs(0),
        }
    };

    // Wait for the result of the pick of the dialer. The window of
    // this end bounds the wait. The loop returns the value that the
    // acknowledgement of this end must carry.
    let nonce = loop {
        let event =
            match tokio::time::timeout(remaining, frame_reader.read_event(stream, session)).await {
                // The window ran out. No person at the dialer picked a
                // card inside it. The message tells that end, so its
                // person reads the expiry and not a closed stream.
                Err(_) => {
                    // The request ends as a failed verification. This
                    // end validates no pick, so the counter stays.
                    guard.settle(|m, id| m.record_failure(id, Direction::Inbound));
                    let _ = send_link_msg(
                        stream,
                        session,
                        link_stream_id,
                        &LinkMsg::VerifyResult {
                            ok: false,
                            reason: Some(REASON_TIMEOUT.to_string()),
                            nonce: None,
                        },
                    )
                    .await;
                    return Ok(ResponderResult::ended(request_id, FlowEnd::Expired));
                }
                Ok(read) => read,
            };

        match event {
            // A body that decodes as no message ends the flow. The
            // guard ends the request.
            Ok(Some(MuxEvent::Data { data, .. })) => match decode_msg(&data)? {
                // The result of the dialer carries the value of this
                // flow. The acknowledgement of this end returns it.
                LinkMsg::VerifyResult {
                    ok: true,
                    nonce: Some(nonce),
                    ..
                } => break nonce,
                // A result that admits the link and carries no value
                // comes from no dialer of this protocol.
                LinkMsg::VerifyResult {
                    ok: true,
                    nonce: None,
                    ..
                } => {
                    guard.cancel();
                    return Err(TrustError::Io {
                        context: "the result of the dialer carries no nonce".to_string(),
                        source: std::io::Error::other("protocol error"),
                    }
                    .into());
                }
                LinkMsg::VerifyResult {
                    ok: false, reason, ..
                } => {
                    // The pick of the person at the dialer was wrong,
                    // or the window of that end ran out.
                    guard.settle(|m, id| m.record_failure(id, Direction::Inbound));
                    let end = if is_timeout(reason.as_deref()) {
                        FlowEnd::Expired
                    } else {
                        FlowEnd::Failed
                    };
                    return Ok(ResponderResult::ended(request_id, end));
                }
                LinkMsg::LinkCancel {} => {
                    guard.cancel();
                    return Ok(ResponderResult::ended(
                        request_id,
                        FlowEnd::CancelledByRequester,
                    ));
                }
                // Every other message is a protocol error.
                _ => {
                    guard.cancel();
                    return Err(TrustError::Io {
                        context: "unexpected message during the grant verification".to_string(),
                        source: std::io::Error::other("protocol error"),
                    }
                    .into());
                }
            },
            // The dialer went away.
            Ok(Some(MuxEvent::StreamClosed { .. })) => {
                guard.cancel();
                return Ok(ResponderResult::ended(request_id, FlowEnd::ClosedByPeer));
            }
            Err(error) => {
                guard.cancel();
                let end = read_failure_end(&error);
                return Ok(ResponderResult::ended(request_id, end));
            }
            Ok(None) => {
                guard.cancel();
                return Ok(ResponderResult::ended(request_id, FlowEnd::Failed));
            }
            // Another frame carries no work of this flow.
            Ok(Some(_)) => continue,
        }
    };

    // The pick of the person at the dialer proved the identity behind
    // the key. The first hook runs before the write of this end.
    on_verified().await;

    // This end writes its control-link marker first. A failed write
    // leaves the request to the guard.
    {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.complete_link(&request_id, Direction::Inbound)?;
    }
    guard.disarm();

    // The second hook runs on the committed marker, before the answer
    // of this end leaves. The command at the dialer therefore finds
    // its work when it ends. A failed hook ends the flow here: the
    // marker of this end stands alone, and the dialer writes no grant.
    on_answer().await?;

    // The message tells the dialer to write its grant. It returns the
    // value of the result, so it answers that result alone.
    send_link_msg(
        stream,
        session,
        link_stream_id,
        &LinkMsg::LinkAck { nonce: Some(nonce) },
    )
    .await
    .map_err(write_failed)?;

    // The flow is committed at this end. The read below holds the
    // stream open until the dialer ends it, and no answer can undo the
    // record. A revocation of this Point can therefore close the flow
    // and count it. A lost message leaves this record alone, and the
    // next run of the command keeps it.
    let end_bound = {
        let mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        let remaining = match mgr.find(&request_id) {
            Some(req) => req.remaining(),
            None => std::time::Duration::from_secs(0),
        };
        remaining.max(std::time::Duration::from_secs(ACK_WAIT_FLOOR_SECS))
    };
    let _ = tokio::time::timeout(end_bound, frame_reader.read_event(stream, session)).await;

    Ok(ResponderResult::ended(request_id, FlowEnd::Linked))
}

// ---------------------------------------------------------------------------
// Initiator (requester) side
// ---------------------------------------------------------------------------

/// Result of the initiator link flow.
pub struct InitiatorResult {
    /// The request ID in the link manager.
    pub request_id: String,
    /// Whether the link succeeded.
    pub linked: bool,
    /// How the flow ended.
    ///
    /// [`FlowEnd::CancelledByRequester`] follows a cancel of the user at
    /// this end alone. This end then sends `link_cancel`.
    pub end: FlowEnd,
    /// The derived verification triple (set when verification starts).
    pub triple: Option<[u8; verify::TRIPLE_LEN]>,
    /// The reason of a deny by the target, when the target sent one.
    ///
    /// The value is [`DENY_REASON_LINK_EXISTS`] when the record of the
    /// target already holds the marker that the flow writes.
    pub deny_reason: Option<String>,
    /// Whether the pick of the person at this end matched the cards.
    ///
    /// Only the dialer of a grant flow takes a pick, so every other
    /// flow holds `None` here. A flow that ends before the pick holds
    /// `None` as well.
    pub pick_correct: Option<bool>,
}

impl InitiatorResult {
    /// Build the result of a flow that ended in the given way.
    fn ended(request_id: String, end: FlowEnd) -> Self {
        Self {
            request_id,
            linked: end == FlowEnd::Linked,
            end,
            triple: None,
            deny_reason: None,
            pick_correct: None,
        }
    }

    /// Add the triple of the verification.
    fn with_triple(mut self, triple: [u8; verify::TRIPLE_LEN]) -> Self {
        self.triple = Some(triple);
        self
    }

    /// Add the reason of a deny by the target.
    fn with_deny_reason(mut self, reason: Option<String>) -> Self {
        self.deny_reason = reason;
        self
    }

    /// Add the check of the pick at this end.
    fn with_pick(mut self, correct: bool) -> Self {
        self.pick_correct = Some(correct);
        self
    }
}

/// Run the initiator (requester) side of the link flow.
///
/// This function runs after the handshake completes on the outbound side.
/// It:
/// 1. Creates a link-only session for the peer of the handshake.
/// 2. Opens the link stream and sends link_info.
/// 3. Receives the target's link_info.
/// 4. Creates the outbound pending request in the LinkManager.
/// 5. Calls `on_request_created` with the request ID so the daemon
///    can capture the outbound slot for disconnect cancellation.
/// 6. Waits for verify_start, then derives the triple and calls
///    `on_verify` so the caller can display the emoji BEFORE the
///    verification result arrives.
/// 7. Waits for verify_result.
///
/// The `cancel_rx` channel lets the daemon signal a user-initiated
/// cancel (`control cancel`). When the signal arrives during the pending
/// window, the initiator sends `LinkCancel` on the wire and returns
/// with `linked = false`.
///
/// The refusal of the listener has one window. It arrives before the
/// first frame of the target. An alert after that frame closes a live
/// link session, so the flow reports an ordinary failure.
///
/// This form takes no pick. A flow of the grant kind validates the
/// pick at this end, so its caller uses [`run_initiator_with_pick`].
/// A grant flow through this form answers no pick, and it therefore
/// ends with no grant.
#[allow(clippy::too_many_arguments)]
pub async fn run_initiator<S>(
    stream: &mut S,
    outcome: HandshakeOutcome,
    target: &DeviceId,
    local_display_name: &str,
    kind: LinkKind,
    manager: &Arc<Mutex<LinkManager>>,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
    on_request_created: impl FnOnce(&str),
    on_verify: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
) -> Result<InitiatorResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    run_initiator_with_pick(
        stream,
        outcome,
        target,
        local_display_name,
        kind,
        manager,
        cancel_rx,
        on_request_created,
        on_verify,
        |_id, _cards, _true_index| async { None },
    )
    .await
}

/// Run the initiator side of the link flow with a pick at this end.
///
/// The flow is the one of [`run_initiator`]. The difference is
/// `decide`. The callback runs in a flow of the grant kind alone. It
/// receives the request ID, the three cards of this end, and the true
/// index. It returns `Some(pick)` with the choice of the person, or
/// `None` when no pick arrives.
///
/// The dialer of a grant flow writes the grant, so it validates the
/// pick itself. The person at this end reads the three symbols from
/// the screen of the peer. That person picks the card of those
/// symbols. No message of the peer stands for that pick: a
/// `verify_result` or a `link_ack` before the pick ends the flow. That
/// end is a protocol violation, and it writes nothing.
///
/// The callback is async. The caller can therefore wait for a person
/// over a cross-process channel, with no block of a tokio worker.
///
/// A signal on `cancel_rx` while the pick is open ends a flow of the
/// grant kind. The caller sends it when the client of the pick goes
/// away. This end validates the pick, so the flow counts one failure.
/// It then sends `link_cancel` and ends the request.
///
/// Every end of the flow writes one log line that names the end. A
/// caller that drops the flow before its end gets the line with the
/// failed end. Every early return ends the request at once and frees
/// the outbound slot.
#[allow(clippy::too_many_arguments)]
pub async fn run_initiator_with_pick<S, Fut>(
    stream: &mut S,
    outcome: HandshakeOutcome,
    target: &DeviceId,
    local_display_name: &str,
    kind: LinkKind,
    manager: &Arc<Mutex<LinkManager>>,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
    on_request_created: impl FnOnce(&str),
    on_verify: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
) -> Result<InitiatorResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Fut: std::future::Future<Output = Option<usize>>,
{
    // Whether a frame of the target arrived on the link stream.
    let mut peer_frame_seen = false;
    // A drop of this future before the end still writes the end line.
    let mut log = FlowLog::new("initiator");
    let flow = run_initiator_flow(
        &mut peer_frame_seen,
        stream,
        outcome,
        target,
        local_display_name,
        kind,
        manager,
        cancel_rx,
        |request_id: &str| {
            log.request_id = Some(request_id.to_string());
            on_request_created(request_id);
        },
        on_verify,
        decide,
    )
    .await;
    let result = match flow {
        Ok(result) => {
            log.write(result.end);
            Ok(result)
        }
        Err(FlowError { end, error }) => {
            log.write(end);
            Err(error)
        }
    };
    match result {
        // The target answered first, so this alert is a session close.
        Err(TrustError::PeerRejected) if peer_frame_seen => Err(TrustError::Io {
            context: "the target closed the link session".to_string(),
            source: std::io::Error::other("the link session closed"),
        }),
        other => other,
    }
}

/// The longest purpose of a stream that an error line holds.
///
/// The peer names the purpose. A purpose of the protocol is a short
/// word, so this bound holds every one of them. The line of the
/// operator then stays one line.
const PURPOSE_LOG_LIMIT: usize = 32;

/// The lowest bound for the wait on the `link_ack` of the peer.
///
/// The window of the verification can be nearly over when the pick
/// arrives. The answer of the peer still needs a moment to travel.
const ACK_WAIT_FLOOR_SECS: u64 = 5;

/// Count a failed ceremony of the peer at the dialer of a grant flow.
///
/// The peer sent `verify_result { ok: false }`. This end validates the
/// pick, so its counter rises, and the request ends. The result can
/// arrive before the pick or with it. Both give the same end.
///
/// A result with the timeout reason gives the expired end, as the
/// verification-timeout error. The client then reads the expiry. Every
/// other result gives `Ok`, and the caller ends the flow as failed.
fn count_peer_failure(guard: &mut RequestGuard<'_>, reason: Option<&str>) -> Result<(), FlowError> {
    guard.settle(|m, id| m.record_failure(id, Direction::Outbound));
    if is_timeout(reason) {
        return Err(FlowError::new(
            FlowEnd::Expired,
            TrustError::VerificationTimeout,
        ));
    }
    Ok(())
}

/// Run the verification of an outbound offer of the grant kind.
///
/// This end writes the grant, so this end validates the pick. The call
/// builds the three cards from the exporter material of this
/// handshake. The person reads the three symbols from the screen of
/// the peer and picks the card that carries them.
///
/// A correct pick sends `verify_result { ok: true }` with a fresh
/// value. The peer writes its control-link marker and returns that
/// value in `link_ack`. This end writes its grant on that message, and
/// on nothing else. A wrong pick sends `verify_result { ok: false }`,
/// and no end writes.
///
/// The peer cannot move the check away from this end. A `verify_result`
/// or a `link_ack` before the pick of this end ends the flow. That end
/// is a protocol violation, and it writes nothing. The value of the
/// result holds that rule at the boundary of the check. An
/// acknowledgement of an earlier moment carries no value of this flow.
/// It therefore never admits the grant.
///
/// The failure counter of this end counts a wrong pick and an expiry,
/// because this end validates the pick. It also counts a pick that the
/// client of this end gave up. A signal on `cancel_rx` while the pick
/// is open marks that end. The flow then drops the pick and sends
/// `link_cancel`, so the peer ends its request at once.
///
/// `guard` owns the request of this end. Every early return ends it.
#[allow(clippy::too_many_arguments)]
async fn run_grant_initiator<S, Fut>(
    stream: &mut S,
    session: &mut Session,
    link_stream_id: u32,
    manager: &Arc<Mutex<LinkManager>>,
    mut guard: RequestGuard<'_>,
    request_id: String,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
) -> Result<InitiatorResult, FlowError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Fut: std::future::Future<Output = Option<usize>>,
{
    // The cards come from the exporter material of this handshake. The
    // true card carries the symbols that the peer shows.
    let (triple, cards, true_index) = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.start_grant_verification(&request_id)?
    };

    // A cancel-safe reader carries this phase and the wait for the
    // answer of the peer. A read that a select drops keeps its bytes.
    let mut frame_reader = FrameReader::new();

    /// How the wait for the pick of the person ended.
    enum PickEnd {
        /// The person answered, or the window of the caller ran out.
        Answer(Option<usize>),
        /// The client of this end went away while the pick was open.
        Abandoned,
        /// The peer sent a message that no honest peer sends now.
        Violation,
        /// The peer ended the ceremony without a link.
        ///
        /// The window of that end ran out, or its person left the
        /// flow. The value holds the reason of the message.
        PeerFailed(Option<String>),
        /// The peer cancelled the flow.
        Cancelled,
        /// The stream of the peer ended. The value names the end.
        Closed(FlowEnd),
    }

    let window = std::time::Duration::from_secs(VERIFICATION_WINDOW_SECS);
    let wait = async {
        let decide_fut = decide(request_id.clone(), cards, true_index);
        tokio::pin!(decide_fut);
        // A cancel channel without a sender carries no cancel.
        let mut cancel_open = true;
        loop {
            let read = frame_reader.read_event(stream, session);
            tokio::pin!(read);
            tokio::select! {
                // The signal comes first. A caller that sends it keeps
                // the pick open, so no empty pick wins the same poll.
                biased;
                cancel = &mut cancel_rx, if cancel_open => match cancel {
                    Ok(()) => break PickEnd::Abandoned,
                    Err(_) => cancel_open = false,
                },
                pick = &mut decide_fut => break PickEnd::Answer(pick),
                event = &mut read => match event {
                    Ok(Some(MuxEvent::Data { data, .. })) => match decode_msg(&data) {
                        Ok(LinkMsg::LinkCancel {}) => break PickEnd::Cancelled,
                        // The window of the peer ran out first, or
                        // that end gave the flow up. No end writes.
                        Ok(LinkMsg::VerifyResult {
                            ok: false, reason, ..
                        }) => {
                            break PickEnd::PeerFailed(reason);
                        }
                        // A result that admits the link never stands
                        // for the pick of this end.
                        _ => break PickEnd::Violation,
                    },
                    Ok(Some(MuxEvent::StreamClosed { .. })) => {
                        break PickEnd::Closed(FlowEnd::ClosedByPeer);
                    }
                    Err(error) => break PickEnd::Closed(read_failure_end(&error)),
                    Ok(None) => break PickEnd::Closed(FlowEnd::Failed),
                    // Another frame carries no work of this flow.
                    Ok(Some(_)) => continue,
                },
            }
        }
    };
    // The window of this end bounds the wait, so a silent caller ends
    // the flow.
    let end = tokio::time::timeout(window, wait)
        .await
        .unwrap_or(PickEnd::Answer(None));

    let pick = match end {
        PickEnd::Violation => {
            guard.cancel();
            return Err(TrustError::Io {
                context: "the peer answered before the pick of this end".to_string(),
                source: std::io::Error::other("protocol error"),
            }
            .into());
        }
        // The ceremony ended at the peer.
        PickEnd::PeerFailed(reason) => {
            count_peer_failure(&mut guard, reason.as_deref())?;
            return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed).with_triple(triple));
        }
        // The protocol gives the peer no cancel here, so the cancel
        // ends the flow as a failure.
        PickEnd::Cancelled => {
            guard.cancel();
            return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed).with_triple(triple));
        }
        // The peer went away before the pick. No person cancelled it.
        PickEnd::Closed(end) => {
            guard.cancel();
            return Ok(InitiatorResult::ended(request_id, end).with_triple(triple));
        }
        // The client of this end went away with the pick open. The
        // flow drops the pick and counts one failure, so a client that
        // quits reads the cards for no attempt. The cancel then ends
        // the request of the peer.
        PickEnd::Abandoned => {
            guard.settle(|m, id| m.record_failure(id, Direction::Outbound));
            let _ = send_link_msg(stream, session, link_stream_id, &LinkMsg::LinkCancel {}).await;
            return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed).with_triple(triple));
        }
        PickEnd::Answer(None) => {
            // No pick inside the window. The counter of this end rises,
            // because this end validates the pick.
            guard.settle(|m, id| m.record_failure(id, Direction::Outbound));
            let _ = send_link_msg(
                stream,
                session,
                link_stream_id,
                &LinkMsg::VerifyResult {
                    ok: false,
                    reason: Some(REASON_TIMEOUT.to_string()),
                    nonce: None,
                },
            )
            .await;
            return Err(FlowError::new(
                FlowEnd::Expired,
                TrustError::VerificationTimeout,
            ));
        }
        PickEnd::Answer(Some(pick)) => pick,
    };

    // The check of the pick runs here, at the end that writes the
    // grant. A wrong pick counts a failure and clears the slot.
    let correct = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.validate_pick(&request_id, pick, Direction::Outbound)?
    };
    if !correct {
        guard.disarm();
        send_link_msg(
            stream,
            session,
            link_stream_id,
            &LinkMsg::VerifyResult {
                ok: false,
                reason: None,
                nonce: None,
            },
        )
        .await
        .map_err(report_failed(FlowEnd::Failed))?;
        return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed)
            .with_triple(triple)
            .with_pick(false));
    }

    // The pick was correct. The peer writes its marker on this
    // message, and it answers with the acknowledgement.
    //
    // The message carries a fresh value, and the acknowledgement must
    // return it. An acknowledgement that the peer sent before this
    // moment therefore stands for nothing: it carries no value of this
    // message. The pick of the person and an early message of the peer
    // can arrive in one poll. The write order of the ceremony holds
    // there too.
    let nonce = fresh_link_nonce()?;
    send_link_msg(
        stream,
        session,
        link_stream_id,
        &LinkMsg::VerifyResult {
            ok: true,
            reason: None,
            nonce: Some(nonce),
        },
    )
    .await
    .map_err(write_failed)?;

    let ack_bound = {
        let mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        let remaining = match mgr.find(&request_id) {
            Some(req) => req.remaining(),
            None => std::time::Duration::from_secs(0),
        };
        remaining.max(std::time::Duration::from_secs(ACK_WAIT_FLOOR_SECS))
    };

    loop {
        let event =
            match tokio::time::timeout(ack_bound, frame_reader.read_event(stream, session)).await {
                // No answer of the peer. This end writes no grant, and the
                // marker of the peer stands alone. The next run of the
                // command completes the offer.
                Err(_) => {
                    guard.cancel();
                    return Ok(InitiatorResult::ended(request_id, FlowEnd::Expired)
                        .with_triple(triple)
                        .with_pick(true));
                }
                Ok(read) => read,
            };
        match event {
            // A message that no decode reads is a protocol error. A
            // value of another length fails the decode here.
            Ok(Some(MuxEvent::Data { data, .. })) => match decode_msg(&data) {
                Ok(LinkMsg::LinkAck { nonce: answer }) => {
                    if !nonce_matches(&nonce, answer.as_ref()) {
                        guard.cancel();
                        return Err(TrustError::Io {
                            context:
                                "the acknowledgement of the peer answers no result of this end"
                                    .to_string(),
                            source: std::io::Error::other("protocol error"),
                        }
                        .into());
                    }
                    break;
                }
                // The protocol gives the peer no cancel here, so the
                // cancel ends the flow as a failure.
                Ok(LinkMsg::LinkCancel {}) => {
                    guard.cancel();
                    return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed)
                        .with_triple(triple)
                        .with_pick(true));
                }
                // The window of the peer ran out as the person here
                // picked. The pick won the poll, so the result of the
                // peer comes now. The flow ends as before the pick.
                Ok(LinkMsg::VerifyResult {
                    ok: false, reason, ..
                }) => {
                    count_peer_failure(&mut guard, reason.as_deref())?;
                    return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed)
                        .with_triple(triple)
                        .with_pick(true));
                }
                _ => {
                    guard.cancel();
                    return Err(TrustError::Io {
                        context: "unexpected message after the pick".to_string(),
                        source: std::io::Error::other("protocol error"),
                    }
                    .into());
                }
            },
            // The peer went away before its answer.
            Ok(Some(MuxEvent::StreamClosed { .. })) => {
                guard.cancel();
                return Ok(InitiatorResult::ended(request_id, FlowEnd::ClosedByPeer)
                    .with_triple(triple)
                    .with_pick(true));
            }
            Err(error) => {
                guard.cancel();
                let end = read_failure_end(&error);
                return Ok(InitiatorResult::ended(request_id, end)
                    .with_triple(triple)
                    .with_pick(true));
            }
            Ok(None) => {
                guard.cancel();
                return Ok(InitiatorResult::ended(request_id, FlowEnd::Failed)
                    .with_triple(triple)
                    .with_pick(true));
            }
            Ok(Some(_)) => continue,
        }
    }

    // The peer holds its marker now. The grant of this end follows. A
    // failed write leaves the request to the guard.
    {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.complete_link(&request_id, Direction::Outbound)?;
    }
    guard.disarm();

    // The flow is complete at this end. The peer holds its stream until
    // this end closes it. The close alert of the secure channel tells the
    // peer on every transport. A transport that sends no FIN on a drop
    // still carries the alert.
    // A failed or slow close changes no record, so its result goes.
    let close = tokio::io::AsyncWriteExt::shutdown(stream);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(CLOSE_WAIT_SECS), close).await;

    Ok(InitiatorResult::ended(request_id, FlowEnd::Linked)
        .with_triple(triple)
        .with_pick(true))
}

/// The bound of the close of the stream after a linked grant.
///
/// The close writes one short alert. A peer that reads nothing can hold
/// that write, so the wait ends here and the flow still reports linked.
const CLOSE_WAIT_SECS: u64 = 5;

/// Run the initiator flow and record the first frame of the target.
///
/// The caller owns the `peer_frame_seen` flag. It reads the flag after
/// the flow, so it can tell a handshake refusal from a session close.
/// An error carries the end of the flow for the log line.
#[allow(clippy::too_many_arguments)]
async fn run_initiator_flow<S, Fut>(
    peer_frame_seen: &mut bool,
    stream: &mut S,
    outcome: HandshakeOutcome,
    target: &DeviceId,
    local_display_name: &str,
    kind: LinkKind,
    manager: &Arc<Mutex<LinkManager>>,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    on_request_created: impl FnOnce(&str),
    on_verify: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
) -> Result<InitiatorResult, FlowError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Fut: std::future::Future<Output = Option<usize>>,
{
    let peer_id = outcome.peer_device_id().clone();

    // The session carries at most the link stream.
    let mut session = Session::new(peer_id.clone(), SessionMode::LinkOnly, true);

    // Open the link stream.
    let link_stream_id = session
        .mux_mut()
        .open_stream("link")
        .map_err(|e| TrustError::Io {
            context: format!("open link stream: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
    let open_frame = session
        .mux()
        .build_open_stream(link_stream_id, "link")
        .map_err(|e| TrustError::Io {
            context: format!("build open stream: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
    // The three calls below run before any frame of the peer arrives. A
    // refusal of the listener ends the dial here.
    send_first_frame(stream, &open_frame).await?;

    // Send link_info with the kind of this flow.
    let info_frame = build_link_frame(
        &mut session,
        link_stream_id,
        &LinkMsg::link_info(local_display_name, kind),
    )?;
    send_first_frame(stream, &info_frame).await?;

    // The initiator opened the stream; set the link stream ID.
    let mut link_sid: Option<u32> = Some(link_stream_id);

    // Receive the target's link_info. The connection can still end here
    // before the target answers. That failure is a dial failure.
    let peer_name = {
        let msg = recv_link_msg(stream, &mut session, &mut link_sid)
            .await
            .map_err(dial_failure_before_first_frame)?;
        // The target answered. The refusal window closes here.
        *peer_frame_seen = true;
        match msg {
            LinkMsg::LinkInfo {
                display_name,
                kind: peer_kind,
            } => {
                // The answer of the target carries the kind too. A
                // message without a known kind ends the stream.
                kind_of_link_info(peer_kind.as_deref())?;
                display_name
            }
            LinkMsg::LinkDeny { reason } => {
                return Ok(
                    InitiatorResult::ended(String::new(), FlowEnd::Denied).with_deny_reason(reason)
                );
            }
            _ => {
                return Err(TrustError::Io {
                    context: "expected link_info from target".to_string(),
                    source: std::io::Error::other("protocol error"),
                }
                .into());
            }
        }
    };

    // Create the outbound pending request.
    let request_id = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock link manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        let id = mgr.create_outbound(target, outcome.clone(), kind)?;
        mgr.set_outbound_name(&peer_name);
        id
    };

    // The guard ends the request on every early return below.
    let mut guard = RequestGuard::arm(manager, &request_id);

    // Notify the caller so it can capture the outbound request ID
    // for disconnect cancellation.
    on_request_created(&request_id);

    // Wait for verify_start, deny, cancel-from-peer, or cancel-from-user.
    // Two time bounds apply: a per-read timeout catches a silent peer, and
    // an outer timeout caps the total wait to the pending window. The
    // cancel_rx channel lets the daemon signal a user-initiated cancel.
    //
    // The select result is captured as an enum so the pinned future is
    // dropped before the rest of the function borrows stream and session.
    // The cancel receiver threads through both the pending wait and
    // the verification wait so a user cancel can fire at any phase.
    enum PendingOutcome {
        /// The peer sent a message. The cancel receiver survives for
        /// the verification phase.
        Msg(LinkMsg, tokio::sync::oneshot::Receiver<()>),
        UserCancel,
        ReadError(TrustError),
        Timeout,
    }
    let pending_dur = std::time::Duration::from_secs(crate::link::PENDING_WINDOW_SECS);
    let outcome = {
        let read_fut = tokio::time::timeout(
            pending_dur,
            recv_link_msg_timed(stream, &mut session, &mut link_sid, pending_dur),
        );
        tokio::pin!(read_fut);
        tokio::select! {
            r = &mut read_fut => match r {
                Ok(Ok(m)) => PendingOutcome::Msg(m, cancel_rx),
                Ok(Err(e)) => PendingOutcome::ReadError(e),
                Err(_) => PendingOutcome::Timeout,
            },
            _ = &mut cancel_rx => PendingOutcome::UserCancel,
        }
    };

    let (msg, mut cancel_rx) = match outcome {
        PendingOutcome::Msg(m, crx) => (m, crx),
        PendingOutcome::UserCancel => {
            guard.cancel();
            let _ = send_link_msg(
                stream,
                &mut session,
                link_stream_id,
                &LinkMsg::LinkCancel {},
            )
            .await;
            return Ok(InitiatorResult::ended(
                request_id,
                FlowEnd::CancelledByRequester,
            ));
        }
        PendingOutcome::ReadError(e) => {
            guard.cancel();
            let end = read_failure_end(&e);
            // An alert keeps its kind. The caller owns the refusal
            // window, and it decides whether a late alert is a refusal.
            if matches!(e, TrustError::PeerRejected) || e.to_string().contains("read frame len") {
                return Err(FlowError::new(end, e));
            }
            // The read bound of the pending phase ran out. The grant
            // flow reports that expiry to its client.
            if is_read_timeout(&e)
                && let Some(expiry) = grant_expiry(kind)
            {
                return Err(FlowError::new(FlowEnd::Expired, expiry));
            }
            return Err(FlowError::new(
                end,
                TrustError::Io {
                    context: format!("waiting for target decision: {e}"),
                    source: std::io::Error::other("timeout"),
                },
            ));
        }
        PendingOutcome::Timeout => {
            guard.cancel();
            return Err(FlowError::new(
                FlowEnd::Expired,
                grant_expiry(kind).unwrap_or(TrustError::Io {
                    context: "pending window expired waiting for target decision".to_string(),
                    source: std::io::Error::other("timeout"),
                }),
            ));
        }
    };

    match msg {
        LinkMsg::VerifyStart {} => {
            // The person at the peer allowed the flow. The end that
            // writes the grant now validates the pick.
            //
            // In a grant flow this end writes the grant. It shows the
            // three cards and takes the pick of its own person.
            if kind == LinkKind::Grant {
                return run_grant_initiator(
                    stream,
                    &mut session,
                    link_stream_id,
                    manager,
                    guard,
                    request_id,
                    cancel_rx,
                    decide,
                )
                .await;
            }

            // Start verification on the requester side.
            let triple = {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock link manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                mgr.start_verification(&request_id)?
            };

            // Show the emoji to the human BEFORE waiting for the result.
            on_verify(&request_id, &triple);

            // Wait for verify_result OR a user cancel. The cancel_rx
            // survives from the pending-window select so a user cancel
            // during verification sends LinkCancel and aborts.
            //
            // The cancel_rx must also survive into the ack phase: a
            // cancel between verify_result and link_ack sends LinkCancel
            // instead of LinkAck (no trust write on either side).
            enum VerifyOutcome {
                Msg(LinkMsg, tokio::sync::oneshot::Receiver<()>),
                UserCancel,
                Timeout,
                ReadError(TrustError),
            }
            let verify_outcome = {
                let read_fut = tokio::time::timeout(
                    std::time::Duration::from_secs(VERIFICATION_WINDOW_SECS),
                    recv_link_msg(stream, &mut session, &mut link_sid),
                );
                tokio::pin!(read_fut);
                tokio::select! {
                    r = &mut read_fut => match r {
                        Ok(Ok(m)) => VerifyOutcome::Msg(m, cancel_rx),
                        Ok(Err(e)) => VerifyOutcome::ReadError(e),
                        Err(_) => VerifyOutcome::Timeout,
                    },
                    _ = &mut cancel_rx => VerifyOutcome::UserCancel,
                }
            };

            // Handle cancel and error outcomes before the message match.
            let (result_msg, mut cancel_rx) = match verify_outcome {
                VerifyOutcome::Msg(m, crx) => (m, crx),
                VerifyOutcome::UserCancel => {
                    guard.cancel();
                    let _ = send_link_msg(
                        stream,
                        &mut session,
                        link_stream_id,
                        &LinkMsg::LinkCancel {},
                    )
                    .await;
                    return Ok(
                        InitiatorResult::ended(request_id, FlowEnd::CancelledByRequester)
                            .with_triple(triple),
                    );
                }
                // A flow that ends without an answer frees its slot,
                // like a flow that ends in the pending window. The next
                // run of the command then starts a request of its own.
                VerifyOutcome::Timeout => {
                    guard.cancel();
                    return Err(FlowError::new(
                        FlowEnd::Expired,
                        grant_expiry(kind).unwrap_or(TrustError::Io {
                            context: "verification window expired".to_string(),
                            source: std::io::Error::other("timeout"),
                        }),
                    ));
                }
                VerifyOutcome::ReadError(e) => {
                    guard.cancel();
                    // The read bound of the verification phase ran out.
                    // The grant flow reports that expiry to its client.
                    if is_read_timeout(&e)
                        && let Some(expiry) = grant_expiry(kind)
                    {
                        return Err(FlowError::new(FlowEnd::Expired, expiry));
                    }
                    return Err(read_failed(e));
                }
            };

            match result_msg {
                LinkMsg::VerifyResult { ok: true, .. } => {
                    // Check if a cancel arrived between the read and
                    // now. A non-blocking poll on cancel_rx: if it
                    // fires, send LinkCancel instead of LinkAck.
                    if cancel_rx.try_recv().is_ok() {
                        guard.cancel();
                        let _ = send_link_msg(
                            stream,
                            &mut session,
                            link_stream_id,
                            &LinkMsg::LinkCancel {},
                        )
                        .await;
                        return Ok(InitiatorResult::ended(
                            request_id,
                            FlowEnd::CancelledByRequester,
                        )
                        .with_triple(triple));
                    }

                    // Write trust on the requester side FIRST. A failed
                    // write leaves the request to the guard.
                    {
                        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                            context: "lock link manager".to_string(),
                            source: std::io::Error::other("poisoned"),
                        })?;
                        mgr.complete_link(&request_id, Direction::Outbound)?;
                    }
                    guard.disarm();

                    // Send LinkAck so the target can write trust.
                    // Once the ack is sent, a later cancel is not a
                    // cancel: the local state is linked and the user
                    // path is `point remove`.
                    // The dialer of a control flow writes no grant,
                    // and its message carries no value.
                    send_link_msg(
                        stream,
                        &mut session,
                        link_stream_id,
                        &LinkMsg::LinkAck { nonce: None },
                    )
                    .await
                    .map_err(write_failed)?;

                    Ok(InitiatorResult::ended(request_id, FlowEnd::Linked).with_triple(triple))
                }
                LinkMsg::VerifyResult {
                    ok: false, reason, ..
                } => {
                    guard.settle(|m, id| m.record_failure(id, Direction::Outbound));
                    // The window of the peer ran out before a pick. The
                    // grant flow reports that expiry to its client.
                    let expired = is_timeout(reason.as_deref());
                    if expired && let Some(expiry) = grant_expiry(kind) {
                        return Err(FlowError::new(FlowEnd::Expired, expiry));
                    }
                    let end = if expired {
                        FlowEnd::Expired
                    } else {
                        FlowEnd::Failed
                    };
                    Ok(InitiatorResult::ended(request_id, end).with_triple(triple))
                }
                // The guard ends the request.
                _ => Err(TrustError::Io {
                    context: "unexpected message during verification".to_string(),
                    source: std::io::Error::other("protocol error"),
                }
                .into()),
            }
        }
        LinkMsg::LinkDeny { reason } => {
            // A deny is not a verification failure. Set the state to
            // Denied without bumping the cooldown counter. The reason
            // reaches the caller, so it can name the existing link.
            //
            // A deny with the timeout reason names the end of the
            // pending window of the peer. No person denied the offer, so
            // the request is archived as expired. The grant flow reports
            // the expiry to its client.
            let expired = is_timeout(reason.as_deref());
            if expired {
                guard.settle(|m, id| m.expire(id));
            } else {
                guard.settle(|m, id| m.deny_outbound(id));
            }
            if expired && let Some(expiry) = grant_expiry(kind) {
                return Err(FlowError::new(FlowEnd::Expired, expiry));
            }
            let end = if expired {
                FlowEnd::Expired
            } else {
                FlowEnd::Denied
            };
            Ok(InitiatorResult::ended(request_id, end).with_deny_reason(reason))
        }
        // The protocol gives the target no cancel, so the cancel ends
        // the flow as a failure.
        LinkMsg::LinkCancel {} => {
            guard.cancel();
            Ok(InitiatorResult::ended(request_id, FlowEnd::Failed))
        }
        // The guard ends the request.
        _ => Err(TrustError::Io {
            context: "unexpected message while pending".to_string(),
            source: std::io::Error::other("protocol error"),
        }
        .into()),
    }
}
