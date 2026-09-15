//! Multiplexer: stream table, interleaving, per-stream buffers, control
//! message handling, PING/PONG, and the link-only mode.
//!
//! The mux sits above the TLS stream. It reads the frames of the inner
//! protocol and dispatches them by stream ID and message type.

use crate::SecureError;
use lptr_proto::{
    CONTROL_STREAM, INNER_HEADER_LEN, MAX_FRAME_PAYLOAD, MessageType, decode_inner_header,
    encode_inner_header, first_data_stream, next_stream_id,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Instant;

// ---------------------------------------------------------------------------
// CBOR control message structures (non-recursive, typed)
// ---------------------------------------------------------------------------

/// CBOR body of an OPEN_STREAM message.
#[derive(Debug, Serialize, Deserialize)]
pub struct OpenStreamMsg {
    /// The purpose label for the stream.
    pub purpose: String,
}

/// CBOR body of a CLOSE_STREAM message.
#[derive(Debug, Serialize, Deserialize)]
pub struct CloseStreamMsg {}

/// CBOR body of a PING message.
#[derive(Debug, Serialize, Deserialize)]
pub struct PingMsg {
    /// An opaque token echoed back in the PONG.
    pub token: u64,
}

/// CBOR body of a PONG message.
#[derive(Debug, Serialize, Deserialize)]
pub struct PongMsg {
    /// The token from the corresponding PING.
    pub token: u64,
}

/// CBOR recursion limit for control messages.
const CBOR_RECURSION_LIMIT: usize = 16;

/// Decode a CBOR control message from a byte slice.
fn decode_cbor<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, SecureError> {
    ciborium::de::from_reader_with_recursion_limit(data, CBOR_RECURSION_LIMIT).map_err(|e| {
        SecureError::ProtocolViolation {
            detail: format!("CBOR decode: {e}"),
        }
    })
}

/// Encode a CBOR control message to a byte vector.
fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, SecureError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| SecureError::ProtocolViolation {
        detail: format!("CBOR encode: {e}"),
    })?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Stream state
// ---------------------------------------------------------------------------

/// The state of one multiplexed stream.
///
/// A stream exists in the table only while it is open. Closing a stream
/// removes its entry. The peer high-water mark prevents reuse of closed
/// stream IDs.
#[derive(Debug)]
pub struct Stream {
    id: u32,
}

impl Stream {
    fn new(id: u32) -> Self {
        Self { id }
    }

    /// The stream ID.
    pub fn id(&self) -> u32 {
        self.id
    }
}

// ---------------------------------------------------------------------------
// Mux
// ---------------------------------------------------------------------------

/// Maximum number of concurrently open data streams (per mux).
///
/// Each open stream holds state in the stream table and may carry data
/// frames. This cap prevents a linked peer from exhausting memory by
/// opening unbounded streams. The link-only mode has its own stricter
/// limit (one stream total). 256 is generous for the current protocol;
/// the value aligns with other per-session bounds.
pub const MAX_CONCURRENT_STREAMS: usize = 256;

/// How long an unanswered probe stays in the pending table.
///
/// The caller of a probe gives up after a few seconds. An entry older
/// than this bound can no longer complete, so the next probe drops it.
pub const PENDING_PING_TTL_SECS: u64 = 60;

/// The multiplexer state for one session.
pub struct Mux {
    /// The stream table. Stream 0 (control) is always present.
    streams: HashMap<u32, Stream>,
    /// The next stream ID this end will allocate.
    next_id: u32,
    /// Whether this end is the initiator (odd stream IDs).
    is_initiator: bool,
    /// Whether this is a link-only session. In link-only mode, at most
    /// one data stream is allowed, and PING/PONG is forbidden.
    link_only: bool,
    /// The highest stream ID opened by the peer. Used to reject reuse of
    /// closed stream IDs without keeping their entries in the table.
    peer_high_water: u32,
    /// Outstanding PING probes keyed by token, with the send timestamp.
    pending_pings: HashMap<u64, Instant>,
    /// Completed ping round-trip times.
    completed_pings: Vec<PingResult>,
    /// The last measured latency.
    last_latency: Option<std::time::Duration>,
}

/// The result of one completed PING/PONG round-trip.
#[derive(Debug, Clone)]
pub struct PingResult {
    /// The probe token.
    pub token: u64,
    /// The round-trip time.
    pub rtt: std::time::Duration,
}

/// An event produced by processing an inbound frame.
#[derive(Debug)]
pub enum MuxEvent {
    /// Data arrived on a stream.
    Data {
        /// The stream ID.
        stream_id: u32,
        /// The data bytes.
        data: Vec<u8>,
    },
    /// A new stream was opened by the peer.
    StreamOpened {
        /// The stream ID.
        stream_id: u32,
        /// The purpose label.
        purpose: String,
    },
    /// A stream was closed by the peer.
    StreamClosed {
        /// The stream ID.
        stream_id: u32,
    },
    /// A PING was received. The caller must reply with a PONG carrying this
    /// token.
    Ping {
        /// The probe token from the PING.
        token: u64,
    },
    /// A PONG was received.
    Pong(PingResult),
}

impl Mux {
    /// Create a new multiplexer.
    pub fn new(is_initiator: bool, link_only: bool) -> Self {
        let mut streams = HashMap::new();
        streams.insert(CONTROL_STREAM, Stream::new(CONTROL_STREAM));
        Self {
            streams,
            next_id: first_data_stream(is_initiator),
            is_initiator,
            link_only,
            peer_high_water: 0,
            pending_pings: HashMap::new(),
            completed_pings: Vec::new(),
            last_latency: None,
        }
    }

    /// Whether this is a link-only session.
    pub fn is_link_only(&self) -> bool {
        self.link_only
    }

    /// Allocate and open the next data stream for this end.
    ///
    /// Returns the stream ID. The caller sends an OPEN_STREAM message.
    /// In link-only mode, only the first data stream is allowed (the
    /// link stream). Returns an error when the cap is reached or the
    /// stream ID space is exhausted.
    pub fn open_stream(&mut self) -> Result<u32, SecureError> {
        if self.link_only && self.data_stream_count() > 0 {
            return Err(SecureError::ProtocolViolation {
                detail: "only one stream is allowed on a link-only session".to_string(),
            });
        }
        if self.data_stream_count() >= MAX_CONCURRENT_STREAMS {
            return Err(SecureError::ProtocolViolation {
                detail: format!(
                    "too many open streams ({} open, limit {MAX_CONCURRENT_STREAMS})",
                    self.data_stream_count(),
                ),
            });
        }
        let id = self.next_id;
        self.next_id = next_stream_id(id).ok_or_else(|| SecureError::ProtocolViolation {
            detail: "stream ID space exhausted".to_string(),
        })?;
        self.streams.insert(id, Stream::new(id));
        Ok(id)
    }

    /// The number of open data streams (excludes the control stream).
    ///
    /// Every entry in the stream table is open. Closed streams are removed
    /// from the table, so the count equals `streams.len() - 1` (minus the
    /// control stream).
    pub fn data_stream_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|(id, _)| **id != CONTROL_STREAM)
            .count()
    }

    /// The last measured latency.
    pub fn last_latency(&self) -> Option<std::time::Duration> {
        self.last_latency
    }

    /// All completed ping results.
    pub fn completed_pings(&self) -> &[PingResult] {
        &self.completed_pings
    }

    /// Build a PING frame (inner header + CBOR body) for sending.
    ///
    /// Each probe of a session carries its own token, so a probe without
    /// an answer leaves one entry behind. The call drops the entries that
    /// no answer can complete, and the table stays small.
    pub fn build_ping(&mut self, token: u64) -> Result<Vec<u8>, SecureError> {
        if self.link_only {
            return Err(SecureError::ProtocolViolation {
                detail: "PING is not allowed on a link-only session".to_string(),
            });
        }
        let now = Instant::now();
        let ttl = std::time::Duration::from_secs(PENDING_PING_TTL_SECS);
        self.pending_pings
            .retain(|_, sent| now.duration_since(*sent) < ttl);
        self.pending_pings.insert(token, now);
        let body = encode_cbor(&PingMsg { token })?;
        let header = encode_inner_header(MessageType::Ping, CONTROL_STREAM);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Build a PONG frame in response to a received PING token.
    pub fn build_pong(&self, token: u64) -> Result<Vec<u8>, SecureError> {
        let body = encode_cbor(&PongMsg { token })?;
        let header = encode_inner_header(MessageType::Pong, CONTROL_STREAM);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Build an OPEN_STREAM frame for the given stream ID and purpose.
    pub fn build_open_stream(&self, stream_id: u32, purpose: &str) -> Result<Vec<u8>, SecureError> {
        let body = encode_cbor(&OpenStreamMsg {
            purpose: purpose.to_string(),
        })?;
        let header = encode_inner_header(MessageType::OpenStream, stream_id);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Build a CLOSE_STREAM frame for the given stream ID.
    pub fn build_close_stream(&self, stream_id: u32) -> Result<Vec<u8>, SecureError> {
        let body = encode_cbor(&CloseStreamMsg {})?;
        let header = encode_inner_header(MessageType::CloseStream, stream_id);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Close one stream of this end and drop its table entry.
    ///
    /// The caller sends the frame of [`Mux::build_close_stream`] and
    /// then calls this. The entry goes, so the slot returns to the
    /// stream cap. No later frame of that stream reaches the
    /// application. The peer high-water mark stays, so the peer cannot
    /// open the same ID again. Returns `true` when the stream was open.
    ///
    /// The control stream never closes: the call ignores it.
    pub fn close_stream(&mut self, stream_id: u32) -> bool {
        if stream_id == CONTROL_STREAM {
            return false;
        }
        self.streams.remove(&stream_id).is_some()
    }

    /// Build a DATA frame for the given stream ID.
    ///
    /// Returns [`SecureError::PayloadTooLarge`] when the data exceeds the
    /// maximum frame payload.
    pub fn build_data_frame(&self, stream_id: u32, data: &[u8]) -> Result<Vec<u8>, SecureError> {
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::PayloadTooLarge {
                len: data.len(),
                max: MAX_FRAME_PAYLOAD,
            });
        }
        let header = encode_inner_header(MessageType::Data, stream_id);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + data.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(data);
        Ok(frame)
    }

    /// Return `true` when the stream ID belongs to the peer (not to this end).
    fn is_peer_stream(&self, stream_id: u32) -> bool {
        if stream_id == CONTROL_STREAM {
            return false;
        }
        let peer_is_initiator = !self.is_initiator;
        if peer_is_initiator {
            stream_id % 2 == 1 // initiator uses odd IDs
        } else {
            stream_id.is_multiple_of(2) // responder uses even IDs
        }
    }

    /// Process one inbound frame and return a mux event.
    ///
    /// This is the main inbound dispatch. The caller reads the frame from the
    /// TLS stream and passes it here. A protocol violation closes the session.
    pub fn process_frame(&mut self, plaintext: &[u8]) -> Result<Option<MuxEvent>, SecureError> {
        // An unknown type byte, the reserved 0x06 included, fails here. The
        // session loop closes the session on every error.
        let (msg_type, stream_id, payload) = decode_inner_header(plaintext)?;

        // Link-only mode restrictions: PING/PONG forbidden; at most one
        // data stream ever (checked via the peer high-water mark and the
        // current open count, so that close-and-reopen cannot bypass the
        // limit).
        if self.link_only {
            match msg_type {
                MessageType::Ping | MessageType::Pong => {
                    return Err(SecureError::ProtocolViolation {
                        detail: "PING/PONG is not allowed on a link-only session".to_string(),
                    });
                }
                MessageType::OpenStream
                    if self.peer_high_water > 0 || self.data_stream_count() > 0 =>
                {
                    return Err(SecureError::ProtocolViolation {
                        detail: "only one stream is allowed on a link-only session".to_string(),
                    });
                }
                _ => {}
            }
        }

        match msg_type {
            MessageType::OpenStream => self.handle_open_stream(stream_id, payload),
            MessageType::Data => self.handle_data(stream_id, payload),
            MessageType::CloseStream => self.handle_close_stream(stream_id, payload),
            MessageType::Ping => self.handle_ping(stream_id, payload),
            MessageType::Pong => self.handle_pong(stream_id, payload),
        }
    }

    fn handle_open_stream(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        // Control messages must fit in one frame.
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::ProtocolViolation {
                detail: "OPEN_STREAM control message exceeds one frame".to_string(),
            });
        }

        // Reject OPEN_STREAM on the control stream.
        if stream_id == CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "OPEN_STREAM on the control stream".to_string(),
            });
        }

        // The stream ID must belong to the peer's parity (initiator odd,
        // responder even).
        if !self.is_peer_stream(stream_id) {
            return Err(SecureError::ProtocolViolation {
                detail: format!("OPEN_STREAM with wrong parity: stream {stream_id}"),
            });
        }

        // Reject reuse of a stream ID that the peer has used before. The
        // high-water mark survives entry removal on close.
        if stream_id <= self.peer_high_water {
            return Err(SecureError::ProtocolViolation {
                detail: format!("OPEN_STREAM for reused stream {stream_id}"),
            });
        }

        // Enforce the concurrent open-stream cap.
        if self.data_stream_count() >= MAX_CONCURRENT_STREAMS {
            return Err(SecureError::ProtocolViolation {
                detail: format!(
                    "too many open streams ({} open, limit {MAX_CONCURRENT_STREAMS})",
                    self.data_stream_count(),
                ),
            });
        }

        let msg: OpenStreamMsg = decode_cbor(payload)?;
        self.peer_high_water = stream_id;
        self.streams.insert(stream_id, Stream::new(stream_id));
        Ok(Some(MuxEvent::StreamOpened {
            stream_id,
            purpose: msg.purpose,
        }))
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        // DATA on the control stream is a protocol violation.
        if stream_id == CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "DATA on the control stream".to_string(),
            });
        }

        if !self.streams.contains_key(&stream_id) {
            return Err(SecureError::ProtocolViolation {
                detail: format!("data on unopened stream {stream_id}"),
            });
        }

        // Deliver through the event. The inbound data bound is
        // MAX_FRAME_PAYLOAD per frame, enforced by the frame codec. The
        // concurrent open-stream cap (MAX_CONCURRENT_STREAMS) limits the
        // number of parallel receivers.
        Ok(Some(MuxEvent::Data {
            stream_id,
            data: payload.to_vec(),
        }))
    }

    fn handle_close_stream(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        // Reject CLOSE_STREAM on the control stream.
        if stream_id == CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "CLOSE_STREAM on the control stream".to_string(),
            });
        }

        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::ProtocolViolation {
                detail: "CLOSE_STREAM control message exceeds one frame".to_string(),
            });
        }

        let _msg: CloseStreamMsg = decode_cbor(payload)?;

        if self.streams.remove(&stream_id).is_some() {
            Ok(Some(MuxEvent::StreamClosed { stream_id }))
        } else if self.link_only {
            // In link-only mode, any frame for an unopened stream is a
            // protocol violation.
            Err(SecureError::ProtocolViolation {
                detail: format!("CLOSE_STREAM for unopened stream {stream_id}"),
            })
        } else {
            // In normal mode, closing a never-opened stream is harmless.
            Ok(Some(MuxEvent::StreamClosed { stream_id }))
        }
    }

    fn handle_ping(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        if stream_id != CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "PING must be on the control stream".to_string(),
            });
        }
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::ProtocolViolation {
                detail: "PING control message exceeds one frame".to_string(),
            });
        }

        let msg: PingMsg = decode_cbor(payload)?;
        Ok(Some(MuxEvent::Ping { token: msg.token }))
    }

    fn handle_pong(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        if stream_id != CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "PONG must be on the control stream".to_string(),
            });
        }
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::ProtocolViolation {
                detail: "PONG control message exceeds one frame".to_string(),
            });
        }

        let msg: PongMsg = decode_cbor(payload)?;
        if let Some(sent_at) = self.pending_pings.remove(&msg.token) {
            let rtt = sent_at.elapsed();
            self.last_latency = Some(rtt);
            let result = PingResult {
                token: msg.token,
                rtt,
            };
            self.completed_pings.push(result.clone());
            Ok(Some(MuxEvent::Pong(result)))
        } else {
            // Unsolicited PONG: ignore (not a protocol violation).
            Ok(None)
        }
    }
}

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux")
            .field("is_initiator", &self.is_initiator)
            .field("link_only", &self.link_only)
            .field("stream_count", &self.streams.len())
            .field("next_id", &self.next_id)
            .field("peer_high_water", &self.peer_high_water)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PING/PONG round-trip on a linked mux.
    #[test]
    fn ping_pong_roundtrip() {
        let mut mux_a = Mux::new(true, false);
        let mut mux_b = Mux::new(false, false);

        // A sends PING.
        let ping_frame = mux_a.build_ping(42).unwrap();

        // B processes the PING, gets a Ping event with the token.
        let event = mux_b.process_frame(&ping_frame).unwrap().unwrap();
        match &event {
            MuxEvent::Ping { token } => {
                assert_eq!(*token, 42);

                // B builds PONG.
                let pong_frame = mux_b.build_pong(*token).unwrap();

                // A processes PONG.
                let pong_event = mux_a.process_frame(&pong_frame).unwrap().unwrap();
                match pong_event {
                    MuxEvent::Pong(result) => {
                        assert_eq!(result.token, 42);
                    }
                    other => panic!("expected Pong, got {other:?}"),
                }
            }
            other => panic!("expected Ping event, got {other:?}"),
        }
    }

    /// PING on a link-only session is a protocol violation.
    #[test]
    fn ping_denied_on_link_only() {
        let mut mux = Mux::new(true, true);
        let result = mux.build_ping(1);
        assert!(matches!(result, Err(SecureError::ProtocolViolation { .. })));
    }

    /// A second OPEN_STREAM on a link-only session is a violation.
    #[test]
    fn second_stream_denied_on_link_only() {
        let mut mux = Mux::new(false, true);

        // First OPEN_STREAM: allowed (stream 1 from initiator peer).
        let helper = Mux::new(true, true);
        let frame1 = helper.build_open_stream(1, "link").unwrap();
        let event1 = mux.process_frame(&frame1).unwrap().unwrap();
        assert!(matches!(
            event1,
            MuxEvent::StreamOpened { stream_id: 1, .. }
        ));

        // Second OPEN_STREAM: violation (peer_high_water > 0 from stream 1).
        let frame2 = helper.build_open_stream(3, "extra").unwrap();
        let result = mux.process_frame(&frame2);
        assert!(matches!(result, Err(SecureError::ProtocolViolation { .. })));
    }

    /// Close-and-reopen does not bypass the link-only one-stream limit.
    #[test]
    fn close_reopen_denied_on_link_only() {
        let mut mux = Mux::new(false, true);
        let helper = Mux::new(true, true);

        // Open stream 1.
        let open = helper.build_open_stream(1, "link").unwrap();
        mux.process_frame(&open).unwrap();

        // Close stream 1.
        let close = helper.build_close_stream(1).unwrap();
        mux.process_frame(&close).unwrap();

        // Try to open stream 3: must fail. The peer high-water mark
        // survives the close, so the reopen is rejected.
        let open2 = helper.build_open_stream(3, "bypass").unwrap();
        let result = mux.process_frame(&open2);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "close-then-reopen must be denied: {result:?}"
        );
    }

    /// A received PING frame on a link-only session is a protocol
    /// violation. This covers the receive-side guard in process_frame,
    /// while ping_denied_on_link_only covers the send side
    /// (build_ping).
    #[test]
    fn link_only_ping_violation() {
        let mut mux = Mux::new(false, true);
        // build_ping needs a helper that is not link-only, because build_ping
        // itself rejects link-only sessions.
        let mut helper = Mux::new(true, false);
        let ping_frame = helper.build_ping(1).unwrap();
        let result = mux.process_frame(&ping_frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "received PING on link-only must be a violation: {result:?}"
        );
    }

    /// PING/PONG frame on a link-only session is a violation.
    #[test]
    fn pong_denied_on_link_only() {
        let mut mux = Mux::new(false, true);
        let helper = Mux::new(true, false);
        let pong_frame = helper.build_pong(1).unwrap();
        let result = mux.process_frame(&pong_frame);
        assert!(matches!(result, Err(SecureError::ProtocolViolation { .. })));
    }

    /// Data on an unopened stream is a violation.
    #[test]
    fn data_on_unopened_stream_violation() {
        let mut mux = Mux::new(true, false);
        let helper = Mux::new(false, false);
        let data_frame = helper.build_data_frame(99, b"hello").unwrap();
        let result = mux.process_frame(&data_frame);
        assert!(matches!(result, Err(SecureError::ProtocolViolation { .. })));
    }

    /// DATA on the control stream is a violation.
    #[test]
    fn data_on_control_stream_violation() {
        let mut mux = Mux::new(true, false);
        let header = encode_inner_header(MessageType::Data, CONTROL_STREAM);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(b"payload");
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "DATA on control stream must be a violation: {result:?}"
        );
    }

    /// OPEN_STREAM on the control stream is a violation.
    #[test]
    fn open_stream_on_control_violation() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);
        let frame = helper.build_open_stream(CONTROL_STREAM, "bad").unwrap();
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "OPEN_STREAM on control must be a violation: {result:?}"
        );
    }

    /// OPEN_STREAM with wrong parity (responder ID from initiator side) is a
    /// violation.
    #[test]
    fn open_stream_wrong_parity_violation() {
        // mux is the responder (is_initiator=false). Peer is initiator.
        // Peer should use odd IDs. Sending an even ID is a parity violation.
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);
        // Stream 2 is even (responder parity), but peer is initiator.
        let frame = helper.build_open_stream(2, "wrong").unwrap();
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "wrong parity must be a violation: {result:?}"
        );
    }

    /// Re-opening an existing stream is a violation.
    #[test]
    fn reopen_existing_stream_violation() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        let frame = helper.build_open_stream(1, "first").unwrap();
        mux.process_frame(&frame).unwrap();

        // Same stream ID again.
        let frame2 = helper.build_open_stream(1, "again").unwrap();
        let result = mux.process_frame(&frame2);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "re-opening an existing stream must be a violation: {result:?}"
        );
    }

    /// CLOSE_STREAM on the control stream is a violation.
    #[test]
    fn close_stream_on_control_violation() {
        let mut mux = Mux::new(true, false);
        let helper = Mux::new(false, false);
        let frame = helper.build_close_stream(CONTROL_STREAM).unwrap();
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "CLOSE_STREAM on control must be a violation: {result:?}"
        );
    }

    /// The first open_stream on a link-only session succeeds; the
    /// second is denied.
    #[test]
    fn link_only_allows_first_stream() {
        let mut mux = Mux::new(true, true);
        let id = mux.open_stream();
        assert!(id.is_ok(), "first open_stream on link-only must succeed");

        let second = mux.open_stream();
        assert!(
            matches!(second, Err(SecureError::ProtocolViolation { .. })),
            "second open_stream on link-only must be a violation: {second:?}"
        );
    }

    /// Close removes the stream entry. A new open/close cycle with
    /// a fresh ID does not grow the table.
    #[test]
    fn close_removes_entry() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        let open1 = helper.build_open_stream(1, "a").unwrap();
        mux.process_frame(&open1).unwrap();
        assert_eq!(mux.data_stream_count(), 1);
        // Table: control + stream 1 = 2 entries.
        assert_eq!(mux.streams.len(), 2);

        let close1 = helper.build_close_stream(1).unwrap();
        mux.process_frame(&close1).unwrap();
        assert_eq!(mux.data_stream_count(), 0);
        // Table: control only = 1 entry.
        assert_eq!(mux.streams.len(), 1);

        // Open stream 3 (next valid odd ID).
        let open3 = helper.build_open_stream(3, "b").unwrap();
        mux.process_frame(&open3).unwrap();
        assert_eq!(mux.data_stream_count(), 1);
        assert_eq!(mux.streams.len(), 2);
    }

    /// Concurrent stream cap is enforced.
    #[test]
    fn concurrent_stream_cap() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        // Open MAX_CONCURRENT_STREAMS streams.
        for i in 0..MAX_CONCURRENT_STREAMS {
            let id = (i as u32) * 2 + 1; // odd IDs: 1, 3, 5, ...
            let open = helper.build_open_stream(id, "fill").unwrap();
            mux.process_frame(&open).unwrap();
        }
        assert_eq!(mux.data_stream_count(), MAX_CONCURRENT_STREAMS);

        // The next open must be rejected.
        let over_id = (MAX_CONCURRENT_STREAMS as u32) * 2 + 1;
        let open_over = helper.build_open_stream(over_id, "over").unwrap();
        let result = mux.process_frame(&open_over);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "over-cap open must be rejected: {result:?}"
        );
    }

    /// Unknown message type is a protocol violation.
    #[test]
    fn unknown_message_type_violation() {
        let mut mux = Mux::new(true, false);
        // Hand-craft a frame with an unknown type byte.
        let mut frame = vec![0u8; INNER_HEADER_LEN + 1];
        frame[0] = 0xFF; // unknown type
        // stream_id = 0
        frame[1..5].copy_from_slice(&0u32.to_be_bytes());
        frame[5] = 0;
        let result = mux.process_frame(&frame);
        assert!(result.is_err());
    }

    /// The reserved type byte 0x06 is rejected.
    ///
    /// The REKEY type is gone. The mux refuses the byte as an unknown type,
    /// and the session loop closes the session on that error.
    #[test]
    fn rekey_message_rejected() {
        let mut mux = Mux::new(true, false);
        // Hand-craft the header: type byte 0x06 on the control stream.
        let mut header = [0u8; INNER_HEADER_LEN];
        header[0] = 0x06;
        header[1..5].copy_from_slice(&CONTROL_STREAM.to_be_bytes());
        let result = mux.process_frame(&header);
        assert!(matches!(
            result,
            Err(SecureError::Proto(
                lptr_proto::ProtoError::UnknownMessageType { code: 0x06 }
            ))
        ));
    }

    /// Open and close a data stream.
    #[test]
    fn open_close_stream() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        let open = helper.build_open_stream(1, "test-stream").unwrap();
        let event = mux.process_frame(&open).unwrap().unwrap();
        assert!(matches!(event, MuxEvent::StreamOpened { stream_id: 1, .. }));
        assert_eq!(mux.data_stream_count(), 1);

        let close = helper.build_close_stream(1).unwrap();
        let event = mux.process_frame(&close).unwrap().unwrap();
        assert!(matches!(event, MuxEvent::StreamClosed { stream_id: 1 }));
        assert_eq!(mux.data_stream_count(), 0);
    }

    /// CLOSE_STREAM for an unopened stream in link-only mode is a violation.
    #[test]
    fn close_unopened_violation_link_only() {
        let mut mux = Mux::new(false, true);
        let helper = Mux::new(true, true);
        let frame = helper.build_close_stream(1).unwrap();
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "CLOSE_STREAM for unopened stream must be a violation in link-only: {result:?}"
        );
    }

    /// The CBOR recursion limit rejects deeply nested input and accepts
    /// input within the limit. Uses a nestable target type so the
    /// deserializer actually descends into the nesting.
    #[test]
    fn cbor_recursion_limit_enforced() {
        #[derive(Debug, serde::Deserialize)]
        struct Nested {
            #[allow(dead_code)]
            inner: Option<Box<Nested>>,
        }

        // Build CBOR for a Nested struct at a given depth.
        // Each level is: A1 (map of 1) + 65 696E6E6572 (text "inner").
        // The innermost value is F6 (null).
        fn make_nested_cbor(depth: usize) -> Vec<u8> {
            let key_bytes: &[u8] = b"inner";
            let mut buf = Vec::new();
            for _ in 0..depth {
                buf.push(0xA1); // map(1)
                buf.push(0x65); // text(5)
                buf.extend_from_slice(key_bytes);
            }
            buf.push(0xF6); // null
            buf
        }

        // Depth 16 is exactly at the limit (CBOR_RECURSION_LIMIT = 16).
        let shallow = make_nested_cbor(16);
        let result: Result<Nested, _> = decode_cbor(&shallow);
        assert!(
            result.is_ok(),
            "depth 16 must succeed at the exact recursion limit: {result:?}"
        );

        // Depth 17 exceeds the limit.
        let deep = make_nested_cbor(17);
        let result: Result<Nested, _> = decode_cbor(&deep);
        assert!(
            result.is_err(),
            "depth 17 must fail against the recursion limit"
        );
        // Verify the error is a recursion limit error, not a different
        // parse failure.
        if let Err(SecureError::ProtocolViolation { detail }) = &result {
            assert!(
                detail.contains("RecursionLimit"),
                "error must mention the recursion limit: {detail}"
            );
        } else {
            panic!("expected ProtocolViolation, got {result:?}");
        }
    }

    /// A local close drops the entry and blocks every later frame.
    ///
    /// The stream gate of the Service refuses a stream and closes it.
    /// Data that arrives after the close must not reach the
    /// application. The peer also cannot open the same ID again.
    #[test]
    fn close_stream_blocks_later_data() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        let open = helper.build_open_stream(1, "terminal").unwrap();
        mux.process_frame(&open).unwrap();
        assert_eq!(mux.data_stream_count(), 1);

        assert!(mux.close_stream(1), "the open stream must close");
        assert_eq!(mux.data_stream_count(), 0, "the entry must go");
        assert!(!mux.close_stream(1), "a second close changes nothing");

        let data = helper.build_data_frame(1, b"payload").unwrap();
        let result = mux.process_frame(&data);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "data on a closed stream must be a violation: {result:?}"
        );

        let reopen = helper.build_open_stream(1, "terminal").unwrap();
        let result = mux.process_frame(&reopen);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "the peer must not open the closed ID again: {result:?}"
        );
    }

    /// The control stream never closes.
    #[test]
    fn close_stream_keeps_the_control_stream() {
        let mut mux = Mux::new(true, false);
        assert!(
            !mux.close_stream(CONTROL_STREAM),
            "the control stream must stay"
        );
        assert!(
            mux.streams.contains_key(&CONTROL_STREAM),
            "the control entry must stay"
        );
    }

    /// build_data_frame rejects oversize payloads.
    #[test]
    fn data_frame_payload_limit() {
        let mux = Mux::new(true, false);
        let data = vec![0u8; MAX_FRAME_PAYLOAD + 1];
        let result = mux.build_data_frame(1, &data);
        assert!(
            matches!(result, Err(SecureError::PayloadTooLarge { .. })),
            "oversize payload must be rejected: {result:?}"
        );
    }
}
