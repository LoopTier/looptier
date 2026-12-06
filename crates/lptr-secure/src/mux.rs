//! Multiplexer: stream table, interleaving, per-stream buffers, control
//! message handling, PING/PONG, and the link-only mode.
//!
//! The mux sits above the TLS stream. It reads the frames of the inner
//! protocol and dispatches them by stream ID and message type.

use crate::SecureError;
use lptr_proto::{
    CONTROL_STREAM, CreditMsg, INITIAL_STREAM_CREDIT, INNER_HEADER_LEN, MAX_FRAME_PAYLOAD,
    MessageType, decode_inner_header, encode_inner_header, first_data_stream, next_stream_id,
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

/// The purposes that carry no credit.
///
/// The link stream runs the link ceremony, and the grant stream carries
/// one answer. The path stream carries one message in each direction.
/// Each is short and bounded by its own flow. Every other purpose runs
/// under the credit rule.
pub const CREDIT_EXEMPT_PURPOSES: [&str; 3] = ["link", "grant", lptr_proto::PATH_STREAM_PURPOSE];

/// The credit that one DATA frame of a gated stream takes.
///
/// The protocol crate holds the rule. Every end of a stream counts in
/// this one unit.
pub use lptr_proto::data_charge;

/// One direction of the credit of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditDirection {
    /// The bytes that this end may still send on the stream.
    Send,
    /// The bytes that the peer may still send on the stream.
    Receive,
}

/// The credit of one stream in both directions.
///
/// Each side starts at [`INITIAL_STREAM_CREDIT`]. A DATA frame lowers
/// the credit of its direction. A CREDIT message raises it again, never
/// over the initial value.
#[derive(Debug, Clone, Copy)]
struct StreamCredit {
    /// The bytes that this end may still send.
    send: u32,
    /// The bytes that the peer may still send.
    receive: u32,
}

impl StreamCredit {
    /// The credit of a stream that the gate just opened.
    fn new() -> Self {
        Self {
            send: INITIAL_STREAM_CREDIT,
            receive: INITIAL_STREAM_CREDIT,
        }
    }
}

/// The state of one multiplexed stream.
///
/// A stream exists in the table only while it is open. Closing a stream
/// removes its entry. The peer high-water mark prevents reuse of closed
/// stream IDs.
#[derive(Debug)]
pub struct Stream {
    id: u32,
    /// The credit of the stream, or nothing on an exempt stream.
    credit: Option<StreamCredit>,
}

impl Stream {
    /// Build a stream that runs under the credit rule.
    fn new(id: u32) -> Self {
        Self {
            id,
            credit: Some(StreamCredit::new()),
        }
    }

    /// Build a stream that carries no credit.
    fn exempt(id: u32) -> Self {
        Self { id, credit: None }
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
    /// The last measured latency. The mux keeps no history of the
    /// round-trip times: each PONG event carries its own result.
    last_latency: Option<std::time::Duration>,
    /// Whether the Session drains. A draining mux takes no new stream.
    draining: bool,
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
    /// The peer opened a stream on a draining Session.
    ///
    /// The mux keeps no entry for the stream. The caller answers the
    /// refusal and closes the stream. Nothing starts for it.
    OpenRefused {
        /// The stream ID.
        stream_id: u32,
        /// The purpose label.
        purpose: String,
    },
    /// The peer raised the send credit of one stream.
    Credit {
        /// The stream that gained the credit.
        stream_id: u32,
        /// The bytes that the credit added.
        bytes: u32,
    },
}

impl Mux {
    /// Create a new multiplexer.
    pub fn new(is_initiator: bool, link_only: bool) -> Self {
        let mut streams = HashMap::new();
        // The control stream carries PING, PONG, and CREDIT. It never
        // carries DATA, so it holds no credit.
        streams.insert(CONTROL_STREAM, Stream::exempt(CONTROL_STREAM));
        Self {
            streams,
            next_id: first_data_stream(is_initiator),
            is_initiator,
            link_only,
            peer_high_water: 0,
            pending_pings: HashMap::new(),
            last_latency: None,
            draining: false,
        }
    }

    /// Mark the Session of this mux as draining.
    ///
    /// The mark is final. A draining mux refuses every new stream of
    /// both ends. Its open streams, PING, PONG, and CREDIT stay.
    pub fn set_draining(&mut self) {
        self.draining = true;
    }

    /// Whether the Session of this mux drains.
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// Whether a draining mux carries no data stream any more.
    ///
    /// This is the signal of the last data stream: the Session then
    /// closes. A mux that does not drain never reports it.
    pub fn is_drained(&self) -> bool {
        self.draining && self.data_stream_count() == 0
    }

    /// Whether this is a link-only session.
    pub fn is_link_only(&self) -> bool {
        self.link_only
    }

    /// Allocate and open the next data stream for this end.
    ///
    /// Returns the stream ID. The caller sends an OPEN_STREAM message
    /// with the same purpose. The purpose decides the credit: the
    /// purposes of [`CREDIT_EXEMPT_PURPOSES`] and every stream of a
    /// link-only session carry none.
    ///
    /// In link-only mode, only the first data stream is allowed (the
    /// link stream). Returns an error when the cap is reached or the
    /// stream ID space is exhausted. A draining Session gives
    /// [`SecureError::SessionDraining`].
    pub fn open_stream(&mut self, purpose: &str) -> Result<u32, SecureError> {
        // A draining Session takes no new stream of this end.
        if self.draining {
            return Err(SecureError::SessionDraining);
        }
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
        self.streams.insert(id, self.new_stream(id, purpose));
        Ok(id)
    }

    /// Build the table entry of one stream from its purpose.
    ///
    /// A link-only session runs the ceremony and nothing else, so no
    /// stream of it carries credit.
    fn new_stream(&self, id: u32, purpose: &str) -> Stream {
        if self.link_only || CREDIT_EXEMPT_PURPOSES.contains(&purpose) {
            Stream::exempt(id)
        } else {
            Stream::new(id)
        }
    }

    /// The credit of one open stream in one direction.
    ///
    /// Returns nothing when the stream is not open, or when its purpose
    /// stays outside the credit rule.
    pub fn credit_for(&self, stream_id: u32, direction: CreditDirection) -> Option<u32> {
        let credit = self.streams.get(&stream_id)?.credit?;
        match direction {
            CreditDirection::Send => Some(credit.send),
            CreditDirection::Receive => Some(credit.receive),
        }
    }

    /// Build a CREDIT frame that gives bytes back to the peer.
    ///
    /// The caller passes the bytes that it handed to its consumer. The
    /// call raises the receive credit of that stream by the same
    /// number. The credit never grows over [`INITIAL_STREAM_CREDIT`].
    /// The call returns the frame that carries the number.
    ///
    /// The call returns nothing in three cases. The stream is closed,
    /// its purpose carries no credit, or the window is already full.
    /// The caller then sends no frame.
    pub fn build_credit(
        &mut self,
        stream_id: u32,
        bytes: u32,
    ) -> Result<Option<Vec<u8>>, SecureError> {
        let Some(credit) = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.credit.as_mut())
        else {
            return Ok(None);
        };
        // The window never grows over its initial size. The granted
        // number and the counter therefore hold the same value at both
        // ends.
        let room = INITIAL_STREAM_CREDIT.saturating_sub(credit.receive);
        let granted = bytes.min(room);
        if granted == 0 {
            return Ok(None);
        }
        credit.receive = credit.receive.saturating_add(granted);
        let body = CreditMsg {
            stream_id,
            bytes: granted,
        }
        .encode();
        let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(Some(frame))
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

    /// The number of probes that wait for their PONG, for a test.
    #[cfg(test)]
    fn pending_ping_count(&self) -> usize {
        self.pending_pings.len()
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
    /// The call takes the bytes from the send credit of the stream, so
    /// the two ends count the same bytes. A stream outside the credit
    /// rule pays nothing.
    ///
    /// Returns [`SecureError::PayloadTooLarge`] when the data exceeds
    /// the maximum frame payload. Returns [`SecureError::NoSendCredit`]
    /// when the credit is too small. The caller then waits for the
    /// CREDIT of the peer and builds the frame again.
    pub fn build_data_frame(
        &mut self,
        stream_id: u32,
        data: &[u8],
    ) -> Result<Vec<u8>, SecureError> {
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(SecureError::PayloadTooLarge {
                len: data.len(),
                max: MAX_FRAME_PAYLOAD,
            });
        }
        if let Some(credit) = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.credit.as_mut())
        {
            // A length that no u32 holds falls back to the largest
            // value. The check below then refuses the frame.
            let charge = data_charge(data.len());
            if charge > credit.send {
                return Err(SecureError::NoSendCredit {
                    stream_id,
                    len: data.len(),
                    credit: credit.send,
                });
            }
            credit.send -= charge;
        }
        let header = encode_inner_header(MessageType::Data, stream_id);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + data.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(data);
        Ok(frame)
    }

    /// The IDs of the open data streams, in ascending order.
    ///
    /// The control stream is not in the list.
    pub fn data_stream_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .streams
            .keys()
            .copied()
            .filter(|id| *id != CONTROL_STREAM)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Return `true` when the stream ID belongs to the peer (not to this end).
    ///
    /// The ID parity names the end that opened a stream. The control
    /// stream belongs to neither end.
    pub fn is_peer_stream(&self, stream_id: u32) -> bool {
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
        // An unknown type byte fails here. The session loop closes the
        // session on every error.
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
                MessageType::Credit => {
                    return Err(SecureError::ProtocolViolation {
                        detail: "CREDIT is not allowed on a link-only session".to_string(),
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
            MessageType::Credit => self.handle_credit(stream_id, payload),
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
        // A draining Session takes no new stream of the peer. The ID is
        // spent, so a later frame of it drops as a closed stream.
        if self.draining {
            return Ok(Some(MuxEvent::OpenRefused {
                stream_id,
                purpose: msg.purpose,
            }));
        }
        let entry = self.new_stream(stream_id, &msg.purpose);
        self.streams.insert(stream_id, entry);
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

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            // The peer can send DATA before the close of this end reaches
            // it. On a linked session such a frame drops: no event and
            // no credit. A peer ID at or below the peer high-water mark
            // is closed: opened or skipped. HTTP/2 has the same rule (RFC
            // 9113 § 5.1.1). DATA for it drops too. DATA for a stream
            // that never opened stays a violation. A link-only session
            // keeps its strict rule.
            if !self.link_only && self.is_closed_stream(stream_id) {
                return Ok(None);
            }
            return Err(SecureError::ProtocolViolation {
                detail: format!("data on unopened stream {stream_id}"),
            });
        };

        // The credit bounds the bytes that the peer can hold in flight
        // on one stream. A frame over that credit closes the session.
        // Every frame takes at least the frame charge, so the window
        // also bounds the number of frames in flight.
        if let Some(credit) = stream.credit.as_mut() {
            let charge = data_charge(payload.len());
            if charge > credit.receive {
                return Err(SecureError::ProtocolViolation {
                    detail: format!(
                        "stream {stream_id}: a charge of {charge} over a receive credit of {}",
                        credit.receive
                    ),
                });
            }
            credit.receive -= charge;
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

    /// Report whether a data stream ID with no table entry is closed.
    ///
    /// Stream IDs are never reused. An ID of this end below its next ID
    /// was opened by this end once. A peer ID at or below the peer
    /// high-water mark is closed: opened or skipped. The peer opened it,
    /// or the peer opened a higher ID first. HTTP/2 closes a skipped ID
    /// the same way (RFC 9113 § 5.1.1). The peer cannot open such an ID
    /// later (see the reuse check of OPEN_STREAM). Every other ID never
    /// opened.
    fn is_closed_stream(&self, stream_id: u32) -> bool {
        if self.is_peer_stream(stream_id) {
            stream_id <= self.peer_high_water
        } else {
            stream_id < self.next_id
        }
    }

    /// Take one CREDIT message of the peer.
    ///
    /// The message rides the control stream, and its body names the
    /// stream that gains the credit. The credit never grows over
    /// [`INITIAL_STREAM_CREDIT`].
    ///
    /// A message for a stream that this end closed changes nothing. A
    /// message for a stream outside the credit rule changes nothing
    /// either. Neither one creates an entry. The peer can send the
    /// message before the close reaches it, so the race is not a
    /// violation. A flood of such messages therefore grows no table.
    fn handle_credit(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<Option<MuxEvent>, SecureError> {
        if stream_id != CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "CREDIT must be on the control stream".to_string(),
            });
        }
        // The body has one fixed length. Every other length fails here.
        let msg = CreditMsg::decode(payload)?;
        if msg.stream_id == CONTROL_STREAM {
            return Err(SecureError::ProtocolViolation {
                detail: "CREDIT for the control stream".to_string(),
            });
        }
        let Some(credit) = self
            .streams
            .get_mut(&msg.stream_id)
            .and_then(|stream| stream.credit.as_mut())
        else {
            return Ok(None);
        };
        let raised = INITIAL_STREAM_CREDIT.min(credit.send.saturating_add(msg.bytes));
        let added = raised - credit.send;
        credit.send = raised;
        if added == 0 {
            // A zero credit, and a credit at the full window, add
            // nothing. The sender waits for the next message.
            return Ok(None);
        }
        Ok(Some(MuxEvent::Credit {
            stream_id: msg.stream_id,
            bytes: added,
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
            Ok(Some(MuxEvent::Pong(PingResult {
                token: msg.token,
                rtt,
            })))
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
            .field("draining", &self.draining)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_proto::MIN_DATA_CHARGE;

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

    /// Many PING rounds leave the PING state of a mux at a fixed size.
    ///
    /// Mux A sends 10 000 PINGs, and mux B answers each one. Each PONG
    /// gives its event with its token and sets the last latency. After
    /// each round no probe of A waits. The `ping_memory` test observes
    /// that no other state of the mux grows with the rounds.
    ///
    /// Falsification: let `handle_pong` keep the entry of an answered
    /// probe. The count of waiting probes then grows with each round, and
    /// the count assertion goes RED.
    #[test]
    fn many_ping_rounds_keep_a_fixed_state() {
        let mut mux_a = Mux::new(true, false);
        let mut mux_b = Mux::new(false, false);
        for token in 0..10_000u64 {
            let ping = mux_a.build_ping(token).expect("the PING must build");
            let asked = match mux_b.process_frame(&ping) {
                Ok(Some(MuxEvent::Ping { token })) => token,
                other => panic!("B must read the PING: {other:?}"),
            };
            let pong = mux_b.build_pong(asked).expect("the PONG must build");
            match mux_a.process_frame(&pong) {
                Ok(Some(MuxEvent::Pong(result))) => assert_eq!(result.token, token),
                other => panic!("A must read the PONG: {other:?}"),
            }
            assert_eq!(
                mux_a.pending_ping_count(),
                0,
                "no probe waits after round {token}"
            );
        }
        assert!(mux_a.last_latency().is_some(), "A keeps the last latency");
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
        let mut helper = Mux::new(false, false);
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
        let id = mux.open_stream("terminal");
        assert!(id.is_ok(), "first open_stream on link-only must succeed");

        let second = mux.open_stream("terminal");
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

    /// A credit body of the wrong length closes the session.
    ///
    /// The type byte 0x06 now carries CREDIT. The body has one fixed
    /// length. A body of any other length is a protocol error, and the
    /// session loop closes the session on it.
    ///
    /// Falsification: pad a short body in `CreditMsg::decode`. The
    /// match on the error then goes RED.
    #[test]
    fn credit_body_length_is_fixed() {
        let mut mux = Mux::new(true, false);
        // Hand-craft the header: type byte 0x06 on the control stream.
        let mut frame = [0u8; INNER_HEADER_LEN];
        frame[0] = MessageType::Credit.as_u8();
        frame[1..5].copy_from_slice(&CONTROL_STREAM.to_be_bytes());
        let result = mux.process_frame(&frame);
        assert!(
            matches!(
                result,
                Err(SecureError::Proto(lptr_proto::ProtoError::BadCreditBody {
                    len: 0
                }))
            ),
            "an empty credit body must fail: {result:?}"
        );
    }

    /// Open one credited stream on two ends.
    ///
    /// The initiator opens the stream and the responder takes the open
    /// frame. Both ends then hold the same stream ID.
    fn credited_pair(purpose: &str) -> (Mux, Mux, u32) {
        let mut sender = Mux::new(true, false);
        let mut receiver = Mux::new(false, false);
        let stream_id = sender.open_stream(purpose).expect("the stream must open");
        let open = sender
            .build_open_stream(stream_id, purpose)
            .expect("the open frame must build");
        receiver
            .process_frame(&open)
            .expect("the open frame must reach the receiver");
        (sender, receiver, stream_id)
    }

    /// The credit counters follow the data of each direction.
    ///
    /// Both ends start at the full window. A DATA frame lowers the send
    /// credit of the sender. It lowers the receive credit of the
    /// receiver by the same number. A CREDIT message raises the send
    /// credit again.
    ///
    /// One frame takes at least the frame charge. A small frame
    /// therefore pays more than its bytes. The window bounds the frames
    /// and the bytes.
    ///
    /// Falsification: let `credit_for` answer the send credit for both
    /// directions. The receive assertions then go RED. Let
    /// `data_charge` return the length alone: the charge assertions go
    /// RED.
    #[test]
    fn credit_counters() {
        let (mut sender, mut receiver, stream_id) = credited_pair("terminal");
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Send),
            Some(INITIAL_STREAM_CREDIT),
            "a new stream starts with the full send credit"
        );
        assert_eq!(
            receiver.credit_for(stream_id, CreditDirection::Receive),
            Some(INITIAL_STREAM_CREDIT),
            "a new stream starts with the full receive credit"
        );

        let payload = vec![0x5au8; 1000];
        let charge = data_charge(payload.len());
        assert_eq!(
            charge, MIN_DATA_CHARGE,
            "a frame under the charge pays the charge"
        );
        let data = sender
            .build_data_frame(stream_id, &payload)
            .expect("the data frame must build");
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Send),
            Some(INITIAL_STREAM_CREDIT - charge),
            "the frame takes its charge from the send credit"
        );
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Receive),
            Some(INITIAL_STREAM_CREDIT),
            "the other direction keeps its credit"
        );

        let event = receiver
            .process_frame(&data)
            .expect("the data frame must arrive");
        assert!(matches!(event, Some(MuxEvent::Data { .. })));
        assert_eq!(
            receiver.credit_for(stream_id, CreditDirection::Receive),
            Some(INITIAL_STREAM_CREDIT - charge),
            "the receiver counts the same charge"
        );
        assert_eq!(
            receiver.credit_for(stream_id, CreditDirection::Send),
            Some(INITIAL_STREAM_CREDIT),
            "the receiver keeps its own send credit"
        );

        // The receiver hands the bytes to its consumer and gives the
        // credit back.
        let credit = receiver
            .build_credit(stream_id, charge)
            .expect("the credit frame must build")
            .expect("the credit frame must carry bytes");
        assert_eq!(
            receiver.credit_for(stream_id, CreditDirection::Receive),
            Some(INITIAL_STREAM_CREDIT),
            "the window is full again"
        );
        let event = sender
            .process_frame(&credit)
            .expect("the credit frame must arrive");
        match event {
            Some(MuxEvent::Credit {
                stream_id: id,
                bytes,
            }) => {
                assert_eq!(id, stream_id);
                assert_eq!(bytes, charge);
            }
            other => panic!("expected a credit event, got {other:?}"),
        }
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Send),
            Some(INITIAL_STREAM_CREDIT),
            "the sender may send the window again"
        );
    }

    /// Data over the receive credit closes the session.
    ///
    /// The receiver keeps a counter per stream. A frame that carries
    /// more bytes than the counter is a protocol violation. The session
    /// loop closes the session on it.
    ///
    /// Falsification: remove the credit check in `handle_data`. The
    /// last match then goes RED.
    #[test]
    fn data_over_the_credit_is_a_violation() {
        let (mut sender, mut receiver, stream_id) = credited_pair("terminal");

        // Fill the window of the receiver with frames that fit. Each
        // frame carries more than the charge of one frame, so the
        // window empties on the byte count.
        const CHUNK: usize = 4096;
        let chunk = vec![0u8; CHUNK];
        let mut sent = 0usize;
        while sent + CHUNK <= INITIAL_STREAM_CREDIT as usize {
            let frame = sender
                .build_data_frame(stream_id, &chunk)
                .expect("the frame must build inside the credit");
            receiver
                .process_frame(&frame)
                .expect("a frame inside the credit must arrive");
            sent += CHUNK;
        }
        assert_eq!(
            sent, INITIAL_STREAM_CREDIT as usize,
            "the frames must fill the window exactly"
        );
        assert_eq!(
            receiver.credit_for(stream_id, CreditDirection::Receive),
            Some(0),
            "the window is empty"
        );
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Send),
            Some(0),
            "the sender holds no credit either"
        );

        // The sender refuses to build one more byte.
        let result = sender.build_data_frame(stream_id, b"x");
        assert!(
            matches!(result, Err(SecureError::NoSendCredit { .. })),
            "the sender must wait for credit: {result:?}"
        );

        // A peer that ignores the rule reaches the receiver. One byte
        // over the credit is a violation.
        let mut hostile = Mux::new(true, false);
        hostile
            .open_stream("link")
            .expect("the exempt stream must open");
        let over = hostile
            .build_data_frame(stream_id, b"x")
            .expect("the hostile frame must build outside the credit");
        let result = receiver.process_frame(&over);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "one byte over the credit must close the session: {result:?}"
        );
    }

    /// A credit for a stream that is gone changes nothing.
    ///
    /// The peer can send the message before the close reaches it. The
    /// mux therefore ignores it. A flood of such messages creates no
    /// entry and grows no table.
    ///
    /// Falsification: insert a stream entry in `handle_credit` for an
    /// unknown ID. The table assertion then goes RED.
    #[test]
    fn credit_for_an_unknown_stream_grows_nothing() {
        let mut mux = Mux::new(true, false);
        let before = mux.streams.len();
        let mut helper = Mux::new(false, false);
        helper
            .open_stream("terminal")
            .expect("the helper stream must open");

        for id in [1u32, 3, 5, 99, u32::MAX] {
            let body = CreditMsg {
                stream_id: id,
                bytes: 4096,
            }
            .encode();
            let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
            let mut frame = Vec::from(header);
            frame.extend_from_slice(&body);
            let event = mux
                .process_frame(&frame)
                .expect("a credit for an unknown stream is not a violation");
            assert!(event.is_none(), "an unknown stream gives no event");
        }
        assert_eq!(
            mux.streams.len(),
            before,
            "a credit flood must create no stream entry"
        );
    }

    /// A credit outside the control stream closes the session.
    ///
    /// The message rides the control stream. Its body names the stream
    /// that gains the credit.
    #[test]
    fn credit_off_the_control_stream_is_a_violation() {
        let (_sender, mut receiver, stream_id) = credited_pair("terminal");
        let body = CreditMsg {
            stream_id,
            bytes: 16,
        }
        .encode();
        let header = encode_inner_header(MessageType::Credit, stream_id);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(&body);
        let result = receiver.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "a credit off the control stream must be a violation: {result:?}"
        );
    }

    /// A credit for the control stream closes the session.
    #[test]
    fn credit_for_the_control_stream_is_a_violation() {
        let mut mux = Mux::new(true, false);
        let body = CreditMsg {
            stream_id: CONTROL_STREAM,
            bytes: 16,
        }
        .encode();
        let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(&body);
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "the control stream carries no credit: {result:?}"
        );
    }

    /// The credit never grows over the window.
    ///
    /// A peer that grants more than the window cannot make the counter
    /// overflow. The sender keeps the bound of one window.
    #[test]
    fn credit_stays_inside_the_window() {
        let (mut sender, mut receiver, stream_id) = credited_pair("terminal");
        // The receiver gives back more than it ever took.
        assert!(
            receiver
                .build_credit(stream_id, 4096)
                .expect("the call must succeed")
                .is_none(),
            "a full window grants nothing"
        );

        // A hostile peer sends the credit anyway.
        let body = CreditMsg {
            stream_id,
            bytes: u32::MAX,
        }
        .encode();
        let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(&body);
        let event = sender
            .process_frame(&frame)
            .expect("the credit must not close the session");
        assert!(event.is_none(), "a full window adds nothing");
        assert_eq!(
            sender.credit_for(stream_id, CreditDirection::Send),
            Some(INITIAL_STREAM_CREDIT),
            "the credit stays at the window"
        );
    }

    /// The link and grant purposes carry no credit.
    ///
    /// Both flows are short and bounded by their own rules. The mux
    /// counts no byte of them, and it gives no credit back.
    ///
    /// Falsification: drop the `CREDIT_EXEMPT_PURPOSES` check in
    /// `new_stream`. The first assertion then goes RED.
    #[test]
    fn exempt_purposes_carry_no_credit() {
        for purpose in CREDIT_EXEMPT_PURPOSES {
            let (mut sender, mut receiver, stream_id) = credited_pair(purpose);
            assert_eq!(
                sender.credit_for(stream_id, CreditDirection::Send),
                None,
                "the {purpose} stream stays outside the credit"
            );
            assert_eq!(
                receiver.credit_for(stream_id, CreditDirection::Receive),
                None,
                "the {purpose} stream stays outside the credit"
            );

            // More than one window of data crosses the stream.
            let chunk = vec![0u8; MAX_FRAME_PAYLOAD];
            for _ in 0..20 {
                let frame = sender
                    .build_data_frame(stream_id, &chunk)
                    .expect("an exempt stream needs no credit");
                receiver
                    .process_frame(&frame)
                    .expect("an exempt stream takes every frame");
            }
            assert!(
                receiver
                    .build_credit(stream_id, 4096)
                    .expect("the call must succeed")
                    .is_none(),
                "an exempt stream sends no credit"
            );
        }
    }

    /// A link-only session refuses a credit frame.
    ///
    /// The link ceremony carries its own bounds. The session holds no
    /// flow control, so the message has no meaning there.
    #[test]
    fn link_only_refuses_a_credit() {
        let mut mux = Mux::new(false, true);
        let body = CreditMsg {
            stream_id: 1,
            bytes: 16,
        }
        .encode();
        let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(&body);
        let result = mux.process_frame(&frame);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "a link-only session carries no credit: {result:?}"
        );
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
    /// application: the frame drops. The peer also cannot open the same
    /// ID again.
    #[test]
    fn close_stream_blocks_later_data() {
        let mut mux = Mux::new(false, false);
        let mut helper = Mux::new(true, false);

        let open = helper.build_open_stream(1, "terminal").unwrap();
        mux.process_frame(&open).unwrap();
        assert_eq!(mux.data_stream_count(), 1);

        assert!(mux.close_stream(1), "the open stream must close");
        assert_eq!(mux.data_stream_count(), 0, "the entry must go");
        assert!(!mux.close_stream(1), "a second close changes nothing");

        let data = helper.build_data_frame(1, b"payload").unwrap();
        let result = mux.process_frame(&data);
        assert!(
            matches!(result, Ok(None)),
            "data on a closed stream must drop: {result:?}"
        );

        let reopen = helper.build_open_stream(1, "terminal").unwrap();
        let result = mux.process_frame(&reopen);
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "the peer must not open the closed ID again: {result:?}"
        );
    }

    /// A raw DATA frame of the peer on one stream.
    ///
    /// A hostile peer writes its own bytes, so the frame skips the mux
    /// and the credit of the sender.
    fn raw_data(stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = encode_inner_header(MessageType::Data, stream_id).to_vec();
        frame.extend_from_slice(payload);
        frame
    }

    /// DATA for a stream that this end closed drops on a linked session.
    ///
    /// The peer can send DATA before the close of this end reaches it.
    /// Both parities count: a stream that the peer opened, and a stream
    /// that this end opened. Each frame gives no event, the table stays
    /// empty, and the session goes on. A frame over the whole window
    /// drops too, so the dropped frame takes no credit.
    ///
    /// Falsification: let `handle_data` drop no frame. Both assertions of
    /// the drop go RED.
    #[test]
    fn data_after_a_local_close_drops_on_both_parities() {
        let mut mux = Mux::new(false, false);
        let mut helper = Mux::new(true, false);

        // The peer opens stream 1, and this end closes it.
        let open = helper.build_open_stream(1, "terminal").unwrap();
        mux.process_frame(&open).unwrap();
        assert!(mux.close_stream(1));
        // This end opens stream 2, and then closes it.
        let own = mux.open_stream("terminal").unwrap();
        assert_eq!(own, 2);
        helper
            .process_frame(&mux.build_open_stream(own, "terminal").unwrap())
            .unwrap();
        assert!(mux.close_stream(own));

        for stream_id in [1, own] {
            let data = helper.build_data_frame(stream_id, b"late").unwrap();
            let result = mux.process_frame(&data);
            assert!(
                matches!(result, Ok(None)),
                "late data on closed stream {stream_id} must drop: {result:?}"
            );
            let over = raw_data(stream_id, &vec![0u8; MAX_FRAME_PAYLOAD]);
            for _ in 0..(INITIAL_STREAM_CREDIT as usize / MAX_FRAME_PAYLOAD + 2) {
                let result = mux.process_frame(&over);
                assert!(
                    matches!(result, Ok(None)),
                    "a dropped frame takes no credit on stream {stream_id}: {result:?}"
                );
            }
        }
        assert_eq!(mux.data_stream_count(), 0, "no entry comes back");

        let ping = helper.build_ping(9).unwrap();
        assert!(
            matches!(
                mux.process_frame(&ping),
                Ok(Some(MuxEvent::Ping { token: 9 }))
            ),
            "the session goes on"
        );
    }

    /// DATA for a stream that never opened stays a violation, on both
    /// parities.
    ///
    /// A peer ID above the high-water mark of the peer never opened. An
    /// ID of this end at or above its next ID never opened either.
    ///
    /// Falsification: let `is_closed_stream` answer true for every ID.
    /// Each assertion then goes RED.
    #[test]
    fn data_on_a_never_opened_stream_fails_on_both_parities() {
        let mut mux = Mux::new(false, false);
        let helper = Mux::new(true, false);

        // No stream is open yet: peer ID 1 and own ID 2 never opened.
        for stream_id in [1, 2] {
            let result = mux.process_frame(&raw_data(stream_id, b"x"));
            assert!(
                matches!(result, Err(SecureError::ProtocolViolation { .. })),
                "data on never-opened stream {stream_id}: {result:?}"
            );
        }

        // Peer stream 1 and own stream 2 open and close.
        let open = helper.build_open_stream(1, "terminal").unwrap();
        mux.process_frame(&open).unwrap();
        assert!(mux.close_stream(1));
        let own = mux.open_stream("terminal").unwrap();
        assert!(mux.close_stream(own));

        // Peer ID 3 is above the high-water mark, own ID 4 is the next ID.
        for stream_id in [3, 4, 101, 102] {
            let result = mux.process_frame(&raw_data(stream_id, b"x"));
            assert!(
                matches!(result, Err(SecureError::ProtocolViolation { .. })),
                "data on never-opened stream {stream_id}: {result:?}"
            );
        }
    }

    /// A peer ID that the peer skipped is closed, in both roles.
    ///
    /// A hostile peer opens a high ID first and skips the lower IDs of its
    /// parity. HTTP/2 closes each skipped ID at that open (RFC 9113 §
    /// 5.1.1). DATA for a skipped ID then drops: no event, no entry, and
    /// no change of the high-water mark. A flood of such frames grows no
    /// state. A later OPEN_STREAM for a skipped ID stays a violation.
    ///
    /// Falsification: let `is_closed_stream` take only the high-water ID
    /// of the peer as closed. The drop assertion goes RED. Let the reuse
    /// check of `handle_open_stream` refuse only the high-water ID. The
    /// open assertion goes RED.
    #[test]
    fn a_skipped_peer_id_is_closed_in_both_roles() {
        // The initiator opens odd IDs, and the responder opens even IDs.
        for (initiator, first, skipped) in [(false, 101, [1, 3, 99]), (true, 102, [2, 4, 100])] {
            let mut mux = Mux::new(initiator, false);
            let helper = Mux::new(!initiator, false);
            let open = helper.build_open_stream(first, "terminal").unwrap();
            assert!(
                matches!(
                    mux.process_frame(&open),
                    Ok(Some(MuxEvent::StreamOpened { stream_id, .. })) if stream_id == first
                ),
                "the peer opens {first} first"
            );
            let entries = mux.streams.len();
            for stream_id in skipped {
                for _ in 0..64 {
                    let result = mux.process_frame(&raw_data(stream_id, b"skip"));
                    assert!(
                        matches!(result, Ok(None)),
                        "data on skipped stream {stream_id} must drop: {result:?}"
                    );
                }
            }
            assert_eq!(mux.streams.len(), entries, "no entry grows");
            assert_eq!(mux.peer_high_water, first, "the mark stays");
            for stream_id in skipped {
                let reopen = helper.build_open_stream(stream_id, "terminal").unwrap();
                let result = mux.process_frame(&reopen);
                assert!(
                    matches!(result, Err(SecureError::ProtocolViolation { .. })),
                    "the peer must not open skipped stream {stream_id}: {result:?}"
                );
            }
        }
    }

    /// A link-only session keeps its strict rule: DATA for a closed
    /// stream is a violation on both parities.
    ///
    /// Falsification: drop the link-only check of the drop in
    /// `handle_data`. Both assertions go RED.
    #[test]
    fn link_only_data_after_a_close_stays_a_violation() {
        // The peer opens the one stream of the session.
        let mut mux = Mux::new(false, true);
        let helper = Mux::new(true, true);
        let open = helper.build_open_stream(1, "link").unwrap();
        mux.process_frame(&open).unwrap();
        assert!(mux.close_stream(1));
        let result = mux.process_frame(&raw_data(1, b"late"));
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "late data on a closed peer stream of a link-only session: {result:?}"
        );

        // This end opens the one stream of the session.
        let mut mux = Mux::new(true, true);
        let own = mux.open_stream("link").unwrap();
        assert!(mux.close_stream(own));
        let result = mux.process_frame(&raw_data(own, b"late"));
        assert!(
            matches!(result, Err(SecureError::ProtocolViolation { .. })),
            "late data on a closed own stream of a link-only session: {result:?}"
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
        let mut mux = Mux::new(true, false);
        let data = vec![0u8; MAX_FRAME_PAYLOAD + 1];
        let result = mux.build_data_frame(1, &data);
        assert!(
            matches!(result, Err(SecureError::PayloadTooLarge { .. })),
            "oversize payload must be rejected: {result:?}"
        );
    }

    /// A draining mux refuses a new stream of both ends and keeps the
    /// open stream.
    ///
    /// The local open fails with the drain error. The open of the peer
    /// gives the refusal event and adds no table entry. A later frame of
    /// the refused stream drops. The open stream still carries data,
    /// credit, and the liveness probe.
    ///
    /// Falsification: remove the drain check from `handle_open_stream`.
    /// The open of the peer then gives a normal open event, and the
    /// match goes RED.
    #[test]
    fn a_draining_mux_refuses_a_new_stream_of_both_ends() {
        let (mut opener, mut drainer, stream_id) = credited_pair("terminal");
        drainer.set_draining();
        assert!(drainer.is_draining());
        assert!(!opener.is_draining(), "the mark belongs to one mux");

        // A local open never picks a draining Session.
        let local = drainer.open_stream("terminal");
        assert!(
            matches!(local, Err(SecureError::SessionDraining)),
            "a local open must meet the drain: {local:?}"
        );
        assert_eq!(drainer.data_stream_count(), 1);

        // The peer opens a stream on the draining Session.
        let late = opener.open_stream("terminal").expect("the peer opens");
        let open = opener.build_open_stream(late, "terminal").unwrap();
        match drainer.process_frame(&open) {
            Ok(Some(MuxEvent::OpenRefused {
                stream_id: refused,
                purpose,
            })) => {
                assert_eq!(refused, late);
                assert_eq!(purpose, "terminal");
            }
            other => panic!("the open of the peer must be refused: {other:?}"),
        }
        assert_eq!(
            drainer.data_stream_count(),
            1,
            "a refused stream adds no entry"
        );
        // The ID is spent. A data frame of it drops, and a reopen fails.
        let result = drainer.process_frame(&raw_data(late, b"late"));
        assert!(matches!(result, Ok(None)), "late data drops: {result:?}");
        let reopen = drainer.process_frame(&open);
        assert!(
            matches!(reopen, Err(SecureError::ProtocolViolation { .. })),
            "the peer must not reuse the refused ID: {reopen:?}"
        );

        // The open stream still carries data both ways.
        let data = opener.build_data_frame(stream_id, b"ping").unwrap();
        match drainer.process_frame(&data) {
            Ok(Some(MuxEvent::Data {
                stream_id: id,
                data,
            })) => {
                assert_eq!(id, stream_id);
                assert_eq!(data, b"ping");
            }
            other => panic!("the open stream must carry data: {other:?}"),
        }
        let back = drainer.build_data_frame(stream_id, b"pong").unwrap();
        assert!(matches!(
            opener.process_frame(&back),
            Ok(Some(MuxEvent::Data { .. }))
        ));
        let credit = drainer.build_credit(stream_id, 4).unwrap();
        assert!(credit.is_some(), "the drain keeps the credit");
        assert!(drainer.build_ping(7).is_ok(), "the drain keeps the probe");
    }

    /// The last data stream of a draining mux gives the drained signal.
    ///
    /// The signal waits while one stream lives. It comes after the close
    /// of the last stream, by this end or by the peer. A mux that does
    /// not drain never gives it.
    ///
    /// Falsification: drop the drain mark from `is_drained`. An idle mux
    /// then reports the signal, and the first assertion goes RED.
    #[test]
    fn the_last_data_stream_gives_the_drained_signal() {
        let idle = Mux::new(true, false);
        assert!(!idle.is_drained(), "an idle mux that does not drain");

        let (mut opener, mut drainer, first) = credited_pair("terminal");
        let second = opener.open_stream("terminal").unwrap();
        let open = opener.build_open_stream(second, "terminal").unwrap();
        drainer.process_frame(&open).unwrap();
        drainer.set_draining();
        assert!(!drainer.is_drained(), "two streams live");

        // This end closes the first stream.
        assert!(drainer.close_stream(first));
        assert!(!drainer.is_drained(), "one stream still lives");

        // The peer closes the second stream.
        let close = opener.build_close_stream(second).unwrap();
        drainer.process_frame(&close).unwrap();
        assert!(drainer.is_drained(), "the last stream ended");
    }
}
