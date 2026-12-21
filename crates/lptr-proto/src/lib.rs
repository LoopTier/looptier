//! Wire protocol types for LoopTier: preamble, frame codec, inner header,
//! message type registry, and stream ID allocation.
//!
//! This crate owns the on-the-wire shapes. It does not encrypt or decrypt;
//! that belongs to `lptr-secure`. The types here describe the inner frames
//! that run on the TLS byte stream, and the plaintext preamble before it.

pub mod path;

pub use path::{
    PATH_BODY_MAX_BYTES, PATH_CLIENT_KEY_BYTES, PATH_NETWORK_MAX_BYTES, PATH_NETWORK_TAILCAT,
    PATH_STREAM_PURPOSE, PATH_TOKEN_MAX_BYTES, PathMsg, PathMsgError, decode_path_msg,
    encode_path_msg,
};

// ---------------------------------------------------------------------------
// Preamble
// ---------------------------------------------------------------------------

/// The 4-byte magic prefix of every LoopTier connection.
pub const MAGIC: [u8; 4] = [0x4C, 0x50, 0x54, 0x52]; // "LPTR"

/// The current protocol version.
///
/// Version 5 is the version of this release. The layout of the preamble
/// and the two dial-intent bytes are those of version 2. The Session
/// behavior changed: the loser of a simultaneous dial drains its streams.
/// A stream open on such a Session gets the refusal `session_draining`.
/// A device of version 4 therefore meets the refusal of the preamble.
/// No fallback for version 4 exists.
pub const PROTOCOL_VERSION: u8 = 5;

/// Total preamble length in bytes.
pub const PREAMBLE_LEN: usize = 8;

/// What the dialer asks the listener for.
///
/// The kind byte of the preamble carries this value. The listener reads it
/// before any TLS byte and selects the peer policy of that intent. The two
/// values keep the numbers of version 1.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialKind {
    /// The dialer asks for a link. The link gate decides.
    Link = 1,
    /// The dialer asks for a session with a linked peer. The trust store
    /// decides.
    Linked = 2,
}

impl DialKind {
    /// The wire byte of this dial intent.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a wire byte into a dial intent.
    ///
    /// Every other byte gives [`ProtoError::UnknownDialKind`]. The listener
    /// then closes the connection before any TLS byte.
    pub fn from_u8(b: u8) -> Result<Self, ProtoError> {
        match b {
            1 => Ok(Self::Link),
            2 => Ok(Self::Linked),
            _ => Err(ProtoError::UnknownDialKind { found: b }),
        }
    }
}

/// Build the 8-byte preamble of the current protocol version.
///
/// Layout: `"LPTR" (4 bytes) | version (1) | dial intent (1) | reserved (2,
/// zeroed)`. The TLS handshake that follows uses the fixed application
/// protocol name `lptr/2`. That name does not carry the preamble version.
pub fn build_preamble(kind: DialKind) -> [u8; PREAMBLE_LEN] {
    [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        PROTOCOL_VERSION,
        kind.as_u8(),
        0x00,
        0x00,
    ]
}

/// Parse and validate an 8-byte preamble.
///
/// Returns the dial intent of the connection. Returns an error when the
/// magic, the version, the kind byte, or the reserved bytes are wrong. The
/// listener closes the connection before any TLS byte on an error.
pub fn parse_preamble(buf: &[u8; PREAMBLE_LEN]) -> Result<DialKind, ProtoError> {
    parse_preamble_of(buf, PROTOCOL_VERSION)
}

/// Parse an 8-byte preamble for a listener of one protocol version.
///
/// A listener refuses every version other than its own.
/// [`parse_preamble`] runs this rule with [`PROTOCOL_VERSION`]. A test
/// runs it with the version of an earlier release. The listener of this
/// code then speaks for that release.
pub fn parse_preamble_of(buf: &[u8; PREAMBLE_LEN], version: u8) -> Result<DialKind, ProtoError> {
    if buf[0..4] != MAGIC {
        return Err(ProtoError::BadMagic);
    }
    if buf[4] != version {
        return Err(ProtoError::UnsupportedVersion { found: buf[4] });
    }
    let kind = DialKind::from_u8(buf[5])?;
    if buf[6] != 0 || buf[7] != 0 {
        return Err(ProtoError::NonZeroReserved);
    }
    Ok(kind)
}

// ---------------------------------------------------------------------------
// Version answer
// ---------------------------------------------------------------------------

/// Total version answer length in bytes.
pub const VERSION_ANSWER_LEN: usize = 8;

/// Build the 8-byte version answer of a listener.
///
/// Layout: `"LPTR" (4 bytes) | version (1) | zero (3)`. A listener sends it
/// in place of the TLS handshake. It does so when the preamble has the
/// magic and another version. `version` is the version of the listener. The answer carries no other data of the device.
pub fn build_version_answer(version: u8) -> [u8; VERSION_ANSWER_LEN] {
    [
        MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], version, 0x00, 0x00, 0x00,
    ]
}

/// Parse an 8-byte version answer and return the version of the listener.
///
/// The parse refuses every input that is not the magic, one version byte,
/// and three zero bytes. No key signs the answer, so the dialer takes the
/// version as advice only. The parse does not compare the version with
/// the version of the dialer; the dialer does that.
pub fn parse_version_answer(buf: &[u8; VERSION_ANSWER_LEN]) -> Result<u8, ProtoError> {
    if buf[0..4] != MAGIC {
        return Err(ProtoError::BadMagic);
    }
    if buf[5..8] != [0x00, 0x00, 0x00] {
        return Err(ProtoError::NonZeroReserved);
    }
    Ok(buf[4])
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

/// Maximum plaintext bytes in one frame.
///
/// The frame length prefix is a `u16`, so one frame carries at most 65535
/// bytes. The inner header takes the first 5 of them.
pub const MAX_PLAINTEXT: usize = 65535;

/// Size of the frame length prefix in bytes (u16 big-endian).
pub const FRAME_LEN_SIZE: usize = 2;

/// Encode a frame length prefix.
///
/// The length covers the inner header and the body of one frame.
pub fn encode_frame_len(len: u16) -> [u8; FRAME_LEN_SIZE] {
    len.to_be_bytes()
}

/// Decode a frame length prefix from a 2-byte big-endian buffer.
pub fn decode_frame_len(buf: &[u8; FRAME_LEN_SIZE]) -> u16 {
    u16::from_be_bytes(*buf)
}

/// Split a plaintext payload into chunks that each fit in one frame.
///
/// Each chunk is at most `max_payload` bytes. The caller prepends the inner
/// header to each chunk.
pub fn chunk_payload(data: &[u8], max_payload: usize) -> Vec<&[u8]> {
    if data.is_empty() {
        return vec![data];
    }
    data.chunks(max_payload).collect()
}

// ---------------------------------------------------------------------------
// Inner header
// ---------------------------------------------------------------------------

/// Size of the inner header: message type (1 byte) + stream ID (4 bytes).
pub const INNER_HEADER_LEN: usize = 5;

/// Maximum payload bytes per frame after the inner header is subtracted.
pub const MAX_FRAME_PAYLOAD: usize = MAX_PLAINTEXT - INNER_HEADER_LEN;

/// Encode an inner header: message type (u8) + stream ID (u32 big-endian).
pub fn encode_inner_header(msg_type: MessageType, stream_id: u32) -> [u8; INNER_HEADER_LEN] {
    let mut buf = [0u8; INNER_HEADER_LEN];
    buf[0] = msg_type.as_u8();
    buf[1..5].copy_from_slice(&stream_id.to_be_bytes());
    buf
}

/// Decode an inner header from the start of a plaintext buffer.
///
/// Returns the message type, stream ID, and a slice of the remaining payload.
pub fn decode_inner_header(buf: &[u8]) -> Result<(MessageType, u32, &[u8]), ProtoError> {
    if buf.len() < INNER_HEADER_LEN {
        return Err(ProtoError::TruncatedHeader {
            len: buf.len(),
            expected: INNER_HEADER_LEN,
        });
    }
    let msg_type = MessageType::from_u8(buf[0])?;
    let stream_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    Ok((msg_type, stream_id, &buf[INNER_HEADER_LEN..]))
}

// ---------------------------------------------------------------------------
// Message type registry
// ---------------------------------------------------------------------------

/// The message types carried inside a frame.
///
/// The code `0x06` carries CREDIT. It held the removed REKEY type in an
/// earlier draft. No release put REKEY on the wire, and this release
/// raises the protocol version, so the code is free. TLS 1.3 refreshes
/// the traffic keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Open a new stream.
    OpenStream,
    /// Data payload on a stream.
    Data,
    /// Close a stream.
    CloseStream,
    /// Ping probe on the control stream.
    Ping,
    /// Pong reply on the control stream.
    Pong,
    /// Flow control credit for one stream, on the control stream.
    Credit,
}

impl MessageType {
    /// The wire byte for this message type.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::OpenStream => 0x01,
            Self::Data => 0x02,
            Self::CloseStream => 0x03,
            Self::Ping => 0x04,
            Self::Pong => 0x05,
            Self::Credit => 0x06,
        }
    }

    /// Parse a wire byte into a message type.
    ///
    /// Every byte outside the registry gives
    /// [`ProtoError::UnknownMessageType`].
    pub fn from_u8(b: u8) -> Result<Self, ProtoError> {
        match b {
            0x01 => Ok(Self::OpenStream),
            0x02 => Ok(Self::Data),
            0x03 => Ok(Self::CloseStream),
            0x04 => Ok(Self::Ping),
            0x05 => Ok(Self::Pong),
            0x06 => Ok(Self::Credit),
            _ => Err(ProtoError::UnknownMessageType { code: b }),
        }
    }

    /// Return true when this type carries a control message.
    ///
    /// A control message rides the control stream or carries a body
    /// that the mux reads. DATA is the one type that belongs to the
    /// application.
    pub fn is_control(self) -> bool {
        !matches!(self, Self::Data)
    }
}

// ---------------------------------------------------------------------------
// Credit
// ---------------------------------------------------------------------------

/// The credit that one gated stream starts with, in each direction.
///
/// A sender may hold at most this many bytes in flight on one stream.
/// The receiver gives the bytes back as it hands them to its consumer.
/// The value bounds the memory of one stream at each end.
pub const INITIAL_STREAM_CREDIT: u32 = 1_048_576;

/// The smallest credit that one DATA frame of a gated stream takes.
///
/// The credit bounds the bytes of a stream. This charge also bounds the
/// number of frames: one window holds at most
/// `INITIAL_STREAM_CREDIT / MIN_DATA_CHARGE` frames. The receiver can
/// therefore size its queue. A peer that sends many small frames fills
/// its window, not that queue.
///
/// The receiver gives the same charge back for each frame of its
/// consumer. The two ends therefore hold the same number.
pub const MIN_DATA_CHARGE: u32 = 1024;

/// The credit that one DATA frame of a gated stream takes.
///
/// A frame takes its own length, and never less than
/// [`MIN_DATA_CHARGE`]. The window therefore bounds the bytes and the
/// number of frames of one stream. A receiver sizes its queue with
/// [`MAX_FRAMES_IN_WINDOW`].
///
/// Both ends of a stream count in this unit. The sender charges the
/// frame that it builds, and the receiver returns the same number.
///
/// A length that no `u32` holds falls back to the largest value. The
/// caller then refuses the frame, because no window holds it.
pub fn data_charge(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX).max(MIN_DATA_CHARGE)
}

/// The largest number of DATA frames of one window.
///
/// The value is the window divided by the charge of one frame. A
/// receiver whose queue holds this many frames never meets a full queue
/// from a peer that keeps its credit.
pub const MAX_FRAMES_IN_WINDOW: usize = (INITIAL_STREAM_CREDIT / MIN_DATA_CHARGE) as usize;

/// The exact body length of a CREDIT message, in bytes.
pub const CREDIT_BODY_LEN: usize = 8;

/// The body of a CREDIT message.
///
/// The message rides the control stream, so the body names the stream
/// that gains the credit. The two fields are big-endian `u32` values.
/// The body has one fixed length, so a peer cannot make the receiver
/// read or allocate more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditMsg {
    /// The stream that gains the credit. Never the control stream.
    pub stream_id: u32,
    /// The number of bytes that the sender may send in addition.
    pub bytes: u32,
}

impl CreditMsg {
    /// Encode the body of this CREDIT message.
    pub fn encode(&self) -> [u8; CREDIT_BODY_LEN] {
        let mut body = [0u8; CREDIT_BODY_LEN];
        body[0..4].copy_from_slice(&self.stream_id.to_be_bytes());
        body[4..8].copy_from_slice(&self.bytes.to_be_bytes());
        body
    }

    /// Decode the body of a CREDIT message.
    ///
    /// The body must hold exactly [`CREDIT_BODY_LEN`] bytes. Every
    /// other length gives [`ProtoError::BadCreditBody`], and the
    /// session closes.
    pub fn decode(body: &[u8]) -> Result<Self, ProtoError> {
        let fixed: [u8; CREDIT_BODY_LEN] = body
            .try_into()
            .map_err(|_| ProtoError::BadCreditBody { len: body.len() })?;
        // The pattern names every byte, so the read needs no index.
        let [s0, s1, s2, s3, c0, c1, c2, c3] = fixed;
        Ok(Self {
            stream_id: u32::from_be_bytes([s0, s1, s2, s3]),
            bytes: u32::from_be_bytes([c0, c1, c2, c3]),
        })
    }
}

// ---------------------------------------------------------------------------
// Stream ID allocation
// ---------------------------------------------------------------------------

/// The control stream ID. Always open, carries PING/PONG.
pub const CONTROL_STREAM: u32 = 0;

/// Return the first data stream ID for the given role.
///
/// The initiator uses odd IDs (1, 3, 5, ...). The responder uses even IDs
/// (2, 4, 6, ...).
pub fn first_data_stream(is_initiator: bool) -> u32 {
    if is_initiator { 1 } else { 2 }
}

/// Advance to the next stream ID for the given role (step by 2).
///
/// Returns `None` when the ID space is exhausted. The caller must refuse to
/// open a new stream rather than wrap onto the control stream.
pub fn next_stream_id(current: u32) -> Option<u32> {
    current.checked_add(2).filter(|&id| id != CONTROL_STREAM)
}

/// Return true when the stream ID belongs to the initiator (odd).
pub fn is_initiator_stream(stream_id: u32) -> bool {
    stream_id != CONTROL_STREAM && stream_id % 2 == 1
}

/// Return true when the stream ID belongs to the responder (even, nonzero).
pub fn is_responder_stream(stream_id: u32) -> bool {
    stream_id != CONTROL_STREAM && stream_id.is_multiple_of(2)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from protocol parsing and validation.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProtoError {
    /// The 4-byte magic does not match "LPTR".
    #[error("bad magic: expected LPTR")]
    BadMagic,

    /// The protocol version is not supported.
    #[error("unsupported protocol version {found}")]
    UnsupportedVersion {
        /// The received version byte.
        found: u8,
    },

    /// The kind byte of the preamble names no dial intent.
    #[error("unknown dial intent {found}")]
    UnknownDialKind {
        /// The received kind byte.
        found: u8,
    },

    /// The reserved bytes of a preamble or of a version answer are not
    /// zero.
    #[error("non-zero reserved bytes")]
    NonZeroReserved,

    /// The inner header is too short to parse.
    #[error("truncated inner header: {len} bytes, expected {expected}")]
    TruncatedHeader {
        /// The actual length.
        len: usize,
        /// The required length.
        expected: usize,
    },

    /// The message type byte is not in the registry.
    #[error("unknown message type 0x{code:02x}")]
    UnknownMessageType {
        /// The received type byte.
        code: u8,
    },

    /// The body of a CREDIT message has the wrong length.
    #[error("credit body of {len} bytes, expected {CREDIT_BODY_LEN}")]
    BadCreditBody {
        /// The received body length.
        len: usize,
    },
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Preamble tests --

    /// Both dial intents round-trip through build and parse.
    ///
    /// The version byte of both preambles is 5, the version of this
    /// release.
    ///
    /// Falsification: write `0x00` in place of the kind byte in
    /// `build_preamble`. Both parse calls then fail, and the test goes RED.
    /// Set `PROTOCOL_VERSION` back to 4. The two byte assertions then go
    /// RED.
    #[test]
    fn preamble_roundtrip() {
        let link = build_preamble(DialKind::Link);
        assert_eq!(link, [0x4C, 0x50, 0x54, 0x52, 0x05, 0x01, 0x00, 0x00]);
        assert_eq!(link[4], 5, "the version byte must be 5");
        assert_eq!(
            parse_preamble(&link).expect("the link preamble must parse"),
            DialKind::Link
        );

        let linked = build_preamble(DialKind::Linked);
        assert_eq!(linked, [0x4C, 0x50, 0x54, 0x52, 0x05, 0x02, 0x00, 0x00]);
        assert_eq!(
            parse_preamble(&linked).expect("the linked preamble must parse"),
            DialKind::Linked
        );
    }

    /// The kind byte carries the wire numbers of the two intents.
    ///
    /// The link dial is byte 1 and the linked dial is byte 2. Both run
    /// under protocol version 5. A preamble of version 4 names a device
    /// of the earlier release. The parse refuses it and names that
    /// version, so the person reads which device needs the upgrade.
    #[test]
    fn dial_kind_link_values() {
        assert_eq!(DialKind::Link.as_u8(), 1);
        assert_eq!(DialKind::Linked.as_u8(), 2);
        assert_eq!(
            DialKind::from_u8(1).expect("kind 1 must parse"),
            DialKind::Link
        );
        assert_eq!(
            DialKind::from_u8(2).expect("kind 2 must parse"),
            DialKind::Linked
        );
        assert_eq!(PROTOCOL_VERSION, 5);
        assert_eq!(build_preamble(DialKind::Link)[4], PROTOCOL_VERSION);
        assert_eq!(build_preamble(DialKind::Linked)[4], PROTOCOL_VERSION);

        let mut older = build_preamble(DialKind::Linked);
        older[4] = 4;
        match parse_preamble(&older) {
            Err(ProtoError::UnsupportedVersion { found }) => {
                assert_eq!(found, 4, "the refusal must name the version of the dialer")
            }
            other => panic!("expected the version refusal, got {other:?}"),
        }
    }

    /// A kind byte that names no intent is rejected.
    ///
    /// Falsification: return `Ok(Self::Linked)` for every byte in
    /// `DialKind::from_u8`. The two matches then go RED.
    #[test]
    fn preamble_unknown_dial_kind() {
        for found in [0u8, 3, 0xFF] {
            let mut buf = build_preamble(DialKind::Linked);
            buf[5] = found;
            match parse_preamble(&buf) {
                Err(ProtoError::UnknownDialKind { found: got }) => assert_eq!(got, found),
                other => panic!("expected UnknownDialKind for {found}, got {other:?}"),
            }
        }
    }

    /// Bad magic is rejected.
    #[test]
    fn preamble_bad_magic() {
        let mut buf = build_preamble(DialKind::Linked);
        buf[0] = 0xFF;
        assert!(matches!(parse_preamble(&buf), Err(ProtoError::BadMagic)));
    }

    /// A version 1 preamble is rejected with the version number.
    ///
    /// The listener maps this error to its refusal reason of the
    /// protocol version.
    #[test]
    fn preamble_version_one_rejected() {
        let mut buf = build_preamble(DialKind::Linked);
        buf[4] = 1;
        match parse_preamble(&buf) {
            Err(ProtoError::UnsupportedVersion { found }) => {
                assert_eq!(found, 1);
            }
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }

    /// Any other version is rejected with the version number.
    #[test]
    fn preamble_wrong_version() {
        let mut buf = build_preamble(DialKind::Linked);
        buf[4] = 99;
        match parse_preamble(&buf) {
            Err(ProtoError::UnsupportedVersion { found }) => {
                assert_eq!(found, 99);
            }
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }

    /// A non-zero byte in either reserved byte is rejected.
    #[test]
    fn preamble_nonzero_reserved() {
        for index in 6..8 {
            let mut buf = build_preamble(DialKind::Linked);
            buf[index] = 1;
            assert!(
                matches!(parse_preamble(&buf), Err(ProtoError::NonZeroReserved)),
                "byte {index} must be reserved"
            );
        }
    }

    // -- Version answer tests --

    /// The answer of a version 4 listener has its fixed bytes.
    ///
    /// Every version byte survives the build and the parse.
    ///
    /// Falsification: write the version of this release in place of the
    /// argument in `build_version_answer`. The byte assertion and the
    /// round trip then go RED.
    #[test]
    fn version_answer_roundtrip() {
        assert_eq!(
            build_version_answer(4),
            [0x4C, 0x50, 0x54, 0x52, 0x04, 0x00, 0x00, 0x00]
        );
        assert_eq!(VERSION_ANSWER_LEN, 8);
        for version in 0..=u8::MAX {
            let answer = build_version_answer(version);
            match parse_version_answer(&answer) {
                Ok(found) => assert_eq!(found, version, "the version must round-trip"),
                Err(error) => panic!("the answer of version {version} must parse: {error:?}"),
            }
        }
    }

    /// A wrong byte at any place of the magic is refused.
    ///
    /// Falsification: drop the magic check in `parse_version_answer`. Each
    /// match then goes RED.
    #[test]
    fn version_answer_bad_magic() {
        for index in 0..4 {
            let mut answer = build_version_answer(4);
            answer[index] ^= 0x20;
            assert!(
                matches!(parse_version_answer(&answer), Err(ProtoError::BadMagic)),
                "byte {index} belongs to the magic"
            );
        }
        // A TLS record header is no answer.
        let record = [0x16, 0x03, 0x03, 0x00, 0x7A, 0x02, 0x00, 0x00];
        assert!(matches!(
            parse_version_answer(&record),
            Err(ProtoError::BadMagic)
        ));
    }

    /// A byte that is not zero in any of the last three places is refused.
    ///
    /// Falsification: check only byte 5 in `parse_version_answer`. The
    /// assertions on bytes 6 and 7 then go RED.
    #[test]
    fn version_answer_nonzero_tail() {
        for index in 5..8 {
            for value in [0x01u8, 0x80, 0xFF] {
                let mut answer = build_version_answer(4);
                answer[index] = value;
                assert!(
                    matches!(
                        parse_version_answer(&answer),
                        Err(ProtoError::NonZeroReserved)
                    ),
                    "byte {index} with {value:#04x} must be refused"
                );
            }
        }
    }

    /// The preamble of a dialer is no version answer.
    ///
    /// The kind byte sits in the place of the first zero byte. So the parse
    /// refuses a preamble that a peer sends back.
    #[test]
    fn version_answer_refuses_a_preamble() {
        for kind in [DialKind::Link, DialKind::Linked] {
            assert!(matches!(
                parse_version_answer(&build_preamble(kind)),
                Err(ProtoError::NonZeroReserved)
            ));
        }
    }

    // -- Frame codec tests --

    /// Frame length encodes and decodes correctly.
    #[test]
    fn frame_len_roundtrip() {
        for len in [0u16, 1, 255, 256, 65535] {
            let encoded = encode_frame_len(len);
            let decoded = decode_frame_len(&encoded);
            assert_eq!(decoded, len);
        }
    }

    /// Chunking splits data into the right number of pieces.
    #[test]
    fn chunking_splits_correctly() {
        let data = vec![0u8; MAX_FRAME_PAYLOAD * 2 + 100];
        let chunks = chunk_payload(&data, MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(chunks[1].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(chunks[2].len(), 100);
    }

    /// Chunking a payload that fits in one frame returns one chunk.
    #[test]
    fn chunking_single() {
        let data = vec![0u8; 100];
        let chunks = chunk_payload(&data, MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), 100);
    }

    /// Chunking an empty payload returns one empty chunk.
    #[test]
    fn chunking_empty() {
        let chunks = chunk_payload(&[], MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].is_empty());
    }

    // -- Inner header tests --

    /// Inner header round-trips through encode and decode.
    #[test]
    fn inner_header_roundtrip() {
        for msg_type in [
            MessageType::OpenStream,
            MessageType::Data,
            MessageType::CloseStream,
            MessageType::Ping,
            MessageType::Pong,
            MessageType::Credit,
        ] {
            let stream_id = 42u32;
            let header = encode_inner_header(msg_type, stream_id);
            let payload = b"hello";
            let mut buf = Vec::new();
            buf.extend_from_slice(&header);
            buf.extend_from_slice(payload);

            let (decoded_type, decoded_id, decoded_payload) =
                decode_inner_header(&buf).expect("valid header");
            assert_eq!(decoded_type, msg_type);
            assert_eq!(decoded_id, stream_id);
            assert_eq!(decoded_payload, payload);
        }
    }

    /// A truncated inner header is rejected.
    #[test]
    fn inner_header_truncated() {
        let buf = [0u8; 3];
        assert!(matches!(
            decode_inner_header(&buf),
            Err(ProtoError::TruncatedHeader { .. })
        ));
    }

    // -- Message type tests --

    /// Each known type round-trips through as_u8 and from_u8.
    #[test]
    fn message_type_roundtrip() {
        let types = [
            (MessageType::OpenStream, 0x01),
            (MessageType::Data, 0x02),
            (MessageType::CloseStream, 0x03),
            (MessageType::Ping, 0x04),
            (MessageType::Pong, 0x05),
            (MessageType::Credit, 0x06),
        ];
        for (mt, code) in types {
            assert_eq!(mt.as_u8(), code);
            assert_eq!(MessageType::from_u8(code).unwrap(), mt);
        }
    }

    /// An unknown message type code is rejected.
    #[test]
    fn message_type_unknown() {
        assert!(matches!(
            MessageType::from_u8(0x00),
            Err(ProtoError::UnknownMessageType { code: 0x00 })
        ));
        assert!(matches!(
            MessageType::from_u8(0x07),
            Err(ProtoError::UnknownMessageType { code: 0x07 })
        ));
        assert!(matches!(
            MessageType::from_u8(0xFF),
            Err(ProtoError::UnknownMessageType { code: 0xFF })
        ));
    }

    /// The credit message carries the type byte 0x06 and a fixed body.
    ///
    /// The body names the stream that gains the credit and the number
    /// of bytes. The type byte held the removed REKEY type in an
    /// earlier draft. This release gives it to CREDIT.
    ///
    /// Falsification: return `0x05` from `MessageType::as_u8` for
    /// `Credit`. The header assertion goes RED.
    #[test]
    fn credit_message_round_trip() {
        assert_eq!(MessageType::Credit.as_u8(), 0x06);
        assert!(MessageType::Credit.is_control());
        assert_eq!(INITIAL_STREAM_CREDIT, 1_048_576);

        for (stream_id, bytes) in [
            (1u32, 0u32),
            (3, 1),
            (7, INITIAL_STREAM_CREDIT),
            (9, u32::MAX),
        ] {
            let msg = CreditMsg { stream_id, bytes };
            let body = msg.encode();
            assert_eq!(body.len(), CREDIT_BODY_LEN);
            let decoded = CreditMsg::decode(&body).expect("the credit body must decode");
            assert_eq!(decoded, msg);

            // The message rides the control stream. The body names the
            // stream that gains the credit.
            let header = encode_inner_header(MessageType::Credit, CONTROL_STREAM);
            let mut frame = Vec::from(header);
            frame.extend_from_slice(&body);
            let (msg_type, frame_stream, payload) =
                decode_inner_header(&frame).expect("the header must decode");
            assert_eq!(msg_type, MessageType::Credit);
            assert_eq!(frame_stream, CONTROL_STREAM);
            assert_eq!(
                CreditMsg::decode(payload).expect("the payload must decode"),
                msg
            );
        }
    }

    /// A credit body of any other length is rejected.
    ///
    /// The length comes from the peer. The decode reads a fixed array,
    /// so no other length reaches the fields.
    ///
    /// Falsification: pad a short body with zeros in `CreditMsg::decode`.
    /// The short cases go RED.
    #[test]
    fn credit_body_wrong_length_rejected() {
        for len in [0usize, 1, 7, 9, 64] {
            let body = vec![0u8; len];
            match CreditMsg::decode(&body) {
                Err(ProtoError::BadCreditBody { len: got }) => assert_eq!(got, len),
                other => panic!("expected BadCreditBody for {len} bytes, got {other:?}"),
            }
        }
    }

    /// Control message detection is correct.
    #[test]
    fn control_message_detection() {
        assert!(MessageType::OpenStream.is_control());
        assert!(MessageType::CloseStream.is_control());
        assert!(MessageType::Ping.is_control());
        assert!(MessageType::Pong.is_control());
        assert!(MessageType::Credit.is_control());
        assert!(!MessageType::Data.is_control());
    }

    // -- Stream ID allocation tests --

    /// Initiator gets odd IDs, responder gets even IDs.
    #[test]
    fn stream_id_allocation() {
        assert_eq!(first_data_stream(true), 1);
        assert_eq!(first_data_stream(false), 2);

        // Step forward.
        assert_eq!(next_stream_id(1), Some(3));
        assert_eq!(next_stream_id(2), Some(4));
        assert_eq!(next_stream_id(3), Some(5));
        assert_eq!(next_stream_id(4), Some(6));

        // Exhaustion near the u32 limit: wrapping onto 0 must return None.
        assert_eq!(next_stream_id(u32::MAX - 1), None);
        assert_eq!(next_stream_id(u32::MAX), None);
    }

    /// Stream ownership detection is correct.
    #[test]
    fn stream_ownership() {
        assert!(!is_initiator_stream(CONTROL_STREAM));
        assert!(!is_responder_stream(CONTROL_STREAM));

        assert!(is_initiator_stream(1));
        assert!(!is_responder_stream(1));

        assert!(!is_initiator_stream(2));
        assert!(is_responder_stream(2));

        assert!(is_initiator_stream(3));
        assert!(is_responder_stream(4));
    }

    /// The frame limits equal the documented values of the protocol.
    #[test]
    fn frame_limits() {
        assert_eq!(MAX_PLAINTEXT, 65535);
        assert_eq!(MAX_FRAME_PAYLOAD, 65530);
    }

    // -- Boundary round-trip and chunking content tests --

    /// A 1-byte payload round-trips through the inner header codec
    /// with the exact content preserved.
    #[test]
    fn one_byte_payload_roundtrip() {
        let payload = [0x42u8];
        let header = encode_inner_header(MessageType::Data, 1);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&payload);

        let (msg_type, stream_id, decoded) = decode_inner_header(&frame).unwrap();
        assert_eq!(msg_type, MessageType::Data);
        assert_eq!(stream_id, 1);
        assert_eq!(
            decoded, &payload,
            "1-byte payload must round-trip byte-identical"
        );
    }

    /// A MAX_PLAINTEXT-sized payload round-trips through the inner header
    /// codec with the exact content preserved. This is the largest frame
    /// that the length prefix can carry. The largest body per frame is
    /// MAX_FRAME_PAYLOAD, which is MAX_PLAINTEXT minus the inner header.
    #[test]
    fn max_plaintext_payload_roundtrip() {
        // Fill with a recognizable pattern (not all zeros).
        let payload: Vec<u8> = (0..MAX_PLAINTEXT).map(|i| (i % 251) as u8).collect();
        assert_eq!(payload.len(), 65535);

        let header = encode_inner_header(MessageType::Data, 5);
        let mut frame = Vec::with_capacity(INNER_HEADER_LEN + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&payload);

        let (msg_type, stream_id, decoded) = decode_inner_header(&frame).unwrap();
        assert_eq!(msg_type, MessageType::Data);
        assert_eq!(stream_id, 5);
        assert_eq!(
            decoded,
            &payload[..],
            "the largest payload must round-trip byte-identical"
        );
    }

    /// A payload larger than MAX_FRAME_PAYLOAD splits into chunks that
    /// reassemble to the original bytes.
    #[test]
    fn oversize_payload_chunks_reassemble() {
        // Use a payload that spans three chunks: 2 * MAX_FRAME_PAYLOAD + 100.
        let total = MAX_FRAME_PAYLOAD * 2 + 100;
        let data: Vec<u8> = (0..total).map(|i| (i % 199) as u8).collect();

        let chunks = chunk_payload(&data, MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 3, "must split into 3 chunks");
        assert_eq!(chunks[0].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(chunks[1].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(chunks[2].len(), 100);

        // Reassemble and verify byte-identical content.
        let mut reassembled = Vec::with_capacity(total);
        for chunk in &chunks {
            reassembled.extend_from_slice(chunk);
        }
        assert_eq!(
            reassembled, data,
            "reassembled chunks must be byte-identical to the original"
        );
    }

    /// A MAX_FRAME_PAYLOAD-sized payload fits exactly in one chunk.
    #[test]
    fn exact_boundary_payload_one_chunk() {
        let data: Vec<u8> = (0..MAX_FRAME_PAYLOAD).map(|i| (i % 173) as u8).collect();
        let chunks = chunk_payload(&data, MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 1, "exact boundary must be one chunk");
        assert_eq!(
            chunks[0],
            &data[..],
            "exact boundary chunk must be byte-identical"
        );
    }

    /// A payload one byte over MAX_FRAME_PAYLOAD splits into two chunks
    /// that reassemble correctly.
    #[test]
    fn boundary_plus_one_splits_into_two() {
        let total = MAX_FRAME_PAYLOAD + 1;
        let data: Vec<u8> = (0..total).map(|i| (i % 137) as u8).collect();
        let chunks = chunk_payload(&data, MAX_FRAME_PAYLOAD);
        assert_eq!(chunks.len(), 2, "boundary+1 must split into 2 chunks");
        assert_eq!(chunks[0].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(chunks[1].len(), 1);

        let mut reassembled = Vec::with_capacity(total);
        reassembled.extend_from_slice(chunks[0]);
        reassembled.extend_from_slice(chunks[1]);
        assert_eq!(
            reassembled, data,
            "boundary+1 chunks must reassemble byte-identical"
        );
    }

    // -- Path stream messages --

    /// Encode a path message form with no check of its values.
    ///
    /// The test builds bodies over a bound with it. The production
    /// encode refuses such a value before it writes.
    fn raw_path_body(
        kind: &str,
        network: &str,
        token: Option<&str>,
        key: Option<&[u8]>,
        number: Option<u64>,
    ) -> Vec<u8> {
        let mut map = vec![
            (
                ciborium::Value::Text("type".into()),
                ciborium::Value::Text(kind.into()),
            ),
            (
                ciborium::Value::Text("network".into()),
                ciborium::Value::Text(network.into()),
            ),
        ];
        if let Some(token) = token {
            map.push((
                ciborium::Value::Text("token".into()),
                ciborium::Value::Text(token.into()),
            ));
        }
        if let Some(key) = key {
            map.push((
                ciborium::Value::Text("client_key".into()),
                ciborium::Value::Bytes(key.to_vec()),
            ));
        }
        if let Some(number) = number {
            map.push((
                ciborium::Value::Text("number".into()),
                ciborium::Value::from(number),
            ));
        }
        let mut body = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(map), &mut body).unwrap();
        body
    }

    /// The path messages take each value at its bound and refuse each
    /// value one byte over it. The encode and the decode hold the same
    /// bounds. The largest good body fits the body bound, and that bound
    /// is far under one frame. The debug form names no token.
    ///
    /// Falsification: let `check_token` in `lptr-proto/src/path.rs` skip
    /// the length. The token of 1025 bytes then decodes, and the test
    /// goes RED.
    #[test]
    fn the_path_messages_keep_their_bounds() {
        let token_at = "t".repeat(PATH_TOKEN_MAX_BYTES);
        let token_over = "t".repeat(PATH_TOKEN_MAX_BYTES + 1);
        let network_at = "n".repeat(PATH_NETWORK_MAX_BYTES);
        let network_over = "n".repeat(PATH_NETWORK_MAX_BYTES + 1);
        let key = [7u8; PATH_CLIENT_KEY_BYTES];

        // Each value at its bound passes the encode and the decode.
        let offer = PathMsg::Offer {
            network: network_at.clone(),
            token: zeroize::Zeroizing::new(token_at.clone()),
            client_key: key,
            number: u64::MAX,
        };
        let body = encode_path_msg(&offer).expect("each value at its bound encodes");
        assert!(body.len() <= PATH_BODY_MAX_BYTES, "{} bytes", body.len());
        assert_eq!(decode_path_msg(&body), Ok(offer.clone()));
        let tailcat = PathMsg::Offer {
            network: PATH_NETWORK_TAILCAT.to_string(),
            token: zeroize::Zeroizing::new(token_at.clone()),
            client_key: key,
            number: 7,
        };
        let good = encode_path_msg(&tailcat).expect("the largest good offer encodes");
        assert!(good.len() <= PATH_BODY_MAX_BYTES, "{} bytes", good.len());
        // The offer with each value at its bound and the largest number
        // fills the body bound to its last byte.
        let largest = encode_path_msg(&offer).expect("the largest offer encodes");
        assert_eq!(largest.len(), PATH_BODY_MAX_BYTES, "the largest body");
        assert_eq!(PATH_BODY_MAX_BYTES, 1136);
        const { assert!(PATH_BODY_MAX_BYTES < MAX_FRAME_PAYLOAD) };
        let none = PathMsg::None {
            network: network_at.clone(),
        };
        let body = encode_path_msg(&none).expect("path_none encodes");
        assert_eq!(decode_path_msg(&body), Ok(none));
        assert_eq!(
            decode_path_msg(&raw_path_body("path_none", "tailcat", None, None, None)),
            Ok(PathMsg::None {
                network: "tailcat".to_string()
            })
        );

        // The encode refuses each value over its bound.
        let over_token = PathMsg::Offer {
            network: PATH_NETWORK_TAILCAT.to_string(),
            token: zeroize::Zeroizing::new(token_over.clone()),
            client_key: key,
            number: 1,
        };
        assert_eq!(encode_path_msg(&over_token), Err(PathMsgError::TokenBound));
        let over_network = PathMsg::None {
            network: network_over.clone(),
        };
        assert_eq!(
            encode_path_msg(&over_network),
            Err(PathMsgError::NetworkBound)
        );

        // The decode refuses each value over its bound.
        let body = raw_path_body(
            "path_offer",
            "tailcat",
            Some(&token_over),
            Some(&key),
            Some(1),
        );
        assert!(
            body.len() <= PATH_BODY_MAX_BYTES,
            "the body bound comes later"
        );
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::TokenBound));
        let body = raw_path_body("path_none", &network_over, None, None, None);
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::NetworkBound));
        let body = raw_path_body("path_offer", &network_over, Some("tc"), Some(&key), Some(1));
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::NetworkBound));
        for len in [PATH_CLIENT_KEY_BYTES - 1, PATH_CLIENT_KEY_BYTES + 1, 0] {
            let short = vec![7u8; len];
            let body = raw_path_body("path_offer", "tailcat", Some("tc"), Some(&short), Some(1));
            assert_eq!(
                decode_path_msg(&body),
                Err(PathMsgError::ClientKeyLength),
                "a key of {len} bytes"
            );
        }
        let body = raw_path_body("path_offer", "tailcat", Some(""), Some(&key), Some(1));
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::TokenBound));
        let body = raw_path_body("path_offer", "tailcat", None, Some(&key), Some(1));
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::Incomplete));
        let body = raw_path_body("path_other", "tailcat", None, None, None);
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::UnknownType));
        assert_eq!(decode_path_msg(b"{"), Err(PathMsgError::NotParsed));
        let long = vec![0u8; PATH_BODY_MAX_BYTES + 1];
        assert_eq!(decode_path_msg(&long), Err(PathMsgError::BodyTooLong));

        // A key as an array of numbers is another form.
        let mut map = std::collections::BTreeMap::new();
        map.insert("type", ciborium::Value::Text("path_offer".into()));
        map.insert("network", ciborium::Value::Text("tailcat".into()));
        map.insert("token", ciborium::Value::Text("tc".into()));
        map.insert("number", ciborium::Value::from(1u64));
        map.insert(
            "client_key",
            ciborium::Value::Array(key.iter().map(|b| ciborium::Value::from(*b)).collect()),
        );
        let mut body = Vec::new();
        ciborium::into_writer(&map, &mut body).unwrap();
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::NotParsed));

        // The debug form names no token.
        let debug = format!("{tailcat:?}");
        assert!(!debug.contains(&token_at[..16]), "{debug}");
    }

    /// An offer carries its number as an unsigned integer of 64 bits. An
    /// offer with no number does not parse. A number that is negative or
    /// a text does not parse either. A `path_none` needs no number.
    ///
    /// Falsification: let `decode_path_msg` take an offer with no number
    /// as number 0. The offer with no number then decodes, and the test
    /// goes RED.
    #[test]
    fn a_path_offer_with_no_number_does_not_parse() {
        let key = [7u8; PATH_CLIENT_KEY_BYTES];
        let body = raw_path_body("path_offer", "tailcat", Some("tcAAAA"), Some(&key), None);
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::Incomplete));
        let body = raw_path_body("path_offer", "tailcat", Some("tcAAAA"), Some(&key), Some(0));
        let Ok(PathMsg::Offer { number, .. }) = decode_path_msg(&body) else {
            panic!("an offer with number 0 parses");
        };
        assert_eq!(number, 0);
        for bad in [
            ciborium::Value::from(-1i64),
            ciborium::Value::Text("1".into()),
        ] {
            let mut map = std::collections::BTreeMap::new();
            map.insert("type", ciborium::Value::Text("path_offer".into()));
            map.insert("network", ciborium::Value::Text("tailcat".into()));
            map.insert("token", ciborium::Value::Text("tcAAAA".into()));
            map.insert("client_key", ciborium::Value::Bytes(key.to_vec()));
            map.insert("number", bad);
            let mut body = Vec::new();
            ciborium::into_writer(&map, &mut body).unwrap();
            assert_eq!(decode_path_msg(&body), Err(PathMsgError::NotParsed));
        }
        let none = encode_path_msg(&PathMsg::None {
            network: PATH_NETWORK_TAILCAT.to_string(),
        })
        .expect("path_none encodes");
        assert_eq!(
            decode_path_msg(&none),
            Ok(PathMsg::None {
                network: PATH_NETWORK_TAILCAT.to_string()
            })
        );
    }

    /// The decode takes a body only when the path message uses each byte
    /// of it. One more byte after a valid offer is refused. So is a second
    /// CBOR value after it. Both bodies stay under the body bound.
    ///
    /// Falsification: drop the check of the unread bytes in
    /// `decode_path_msg`. Both bodies then decode, and the test goes RED.
    #[test]
    fn a_path_body_with_bytes_after_its_message_is_refused() {
        let offer = PathMsg::Offer {
            network: PATH_NETWORK_TAILCAT.to_string(),
            token: zeroize::Zeroizing::new("tc".repeat(100)),
            client_key: [7u8; PATH_CLIENT_KEY_BYTES],
            number: 3,
        };
        let body = encode_path_msg(&offer).expect("the offer encodes");
        assert_eq!(decode_path_msg(&body), Ok(offer.clone()), "the body alone");

        let mut one_more = body.to_vec();
        one_more.push(0xff);
        assert!(one_more.len() <= PATH_BODY_MAX_BYTES);
        assert_eq!(decode_path_msg(&one_more), Err(PathMsgError::NotParsed));

        let none = encode_path_msg(&PathMsg::None {
            network: PATH_NETWORK_TAILCAT.to_string(),
        })
        .expect("path_none encodes");
        let mut two_values = body.to_vec();
        two_values.extend_from_slice(&none);
        assert!(two_values.len() <= PATH_BODY_MAX_BYTES);
        assert_eq!(decode_path_msg(&two_values), Err(PathMsgError::NotParsed));
    }

    /// The decode reads a token only as a text of one definite length.
    /// A text in parts would grow a buffer that frees plain copies of
    /// the token. So the decode refuses that form. A body with values
    /// nested deeper than the limit of the decoder is refused too, with
    /// no crash.
    ///
    /// Falsification: let the token visitor of `path.rs` read through
    /// `deserialize_string`. The text in parts then decodes, and the test
    /// goes RED.
    #[test]
    fn a_token_text_in_parts_is_refused() {
        // A map of five entries: type, network, the token in two parts,
        // the client key, and the number.
        let mut body = Vec::new();
        body.push(0xa5);
        for (key, value) in [("type", "path_offer"), ("network", "tailcat")] {
            ciborium::into_writer(&key, &mut body).unwrap();
            ciborium::into_writer(&value, &mut body).unwrap();
        }
        ciborium::into_writer(&"token", &mut body).unwrap();
        body.push(0x7f);
        ciborium::into_writer(&"tcAAAA", &mut body).unwrap();
        ciborium::into_writer(&"BBBB", &mut body).unwrap();
        body.push(0xff);
        ciborium::into_writer(&"client_key", &mut body).unwrap();
        ciborium::into_writer(
            &ciborium::Value::Bytes(vec![7u8; PATH_CLIENT_KEY_BYTES]),
            &mut body,
        )
        .unwrap();
        ciborium::into_writer(&"number", &mut body).unwrap();
        ciborium::into_writer(&1u64, &mut body).unwrap();
        assert_eq!(decode_path_msg(&body), Err(PathMsgError::NotParsed));

        // An unknown field with arrays nested 600 deep.
        let mut deep = vec![0xa3];
        for (key, value) in [("type", "path_none"), ("network", "tailcat")] {
            ciborium::into_writer(&key, &mut deep).unwrap();
            ciborium::into_writer(&value, &mut deep).unwrap();
        }
        ciborium::into_writer(&"other", &mut deep).unwrap();
        deep.extend(std::iter::repeat_n(0x81, 600));
        deep.push(0x00);
        assert!(deep.len() <= PATH_BODY_MAX_BYTES);
        assert_eq!(decode_path_msg(&deep), Err(PathMsgError::NotParsed));
    }
}
