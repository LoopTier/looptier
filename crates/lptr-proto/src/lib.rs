//! Wire protocol types for LoopTier: preamble, frame codec, inner header,
//! message type registry, and stream ID allocation.
//!
//! This crate owns the on-the-wire shapes. It does not perform encryption or
//! decryption; those belong to `lptr-secure`. The types here describe what
//! goes inside the Noise plaintext and what wraps it on the wire.

// ---------------------------------------------------------------------------
// Preamble
// ---------------------------------------------------------------------------

/// The 4-byte magic prefix of every LoopTier connection.
pub const MAGIC: [u8; 4] = [0x4C, 0x50, 0x54, 0x52]; // "LPTR"

/// The current protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Handshake kind: first-contact (XX pattern).
pub const HANDSHAKE_XX: u8 = 1;

/// Handshake kind: paired (IK pattern).
pub const HANDSHAKE_IK: u8 = 2;

/// Total preamble length in bytes.
pub const PREAMBLE_LEN: usize = 8;

/// Build the 8-byte preamble for the given handshake kind.
///
/// Layout: `"LPTR" (4 bytes) | version (1) | kind (1) | reserved (2, zeroed)`.
pub fn build_preamble(kind: u8) -> [u8; PREAMBLE_LEN] {
    [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        PROTOCOL_VERSION,
        kind,
        0x00,
        0x00,
    ]
}

/// Parse and validate an 8-byte preamble.
///
/// Returns the handshake kind on success. Returns an error when the magic,
/// version, or reserved bytes are wrong.
pub fn parse_preamble(buf: &[u8; PREAMBLE_LEN]) -> Result<u8, ProtoError> {
    if buf[0..4] != MAGIC {
        return Err(ProtoError::BadMagic);
    }
    if buf[4] != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion { found: buf[4] });
    }
    let kind = buf[5];
    if kind != HANDSHAKE_XX && kind != HANDSHAKE_IK {
        return Err(ProtoError::UnknownHandshakeKind { kind });
    }
    if buf[6] != 0 || buf[7] != 0 {
        return Err(ProtoError::NonZeroReserved);
    }
    Ok(kind)
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

/// Maximum Noise message size (ciphertext + tag).
pub const MAX_NOISE_MSG: usize = 65535;

/// Overhead added by Noise AEAD (Poly1305 tag).
pub const NOISE_TAG_LEN: usize = 16;

/// Maximum plaintext bytes per frame (65535 - 16).
pub const MAX_PLAINTEXT: usize = MAX_NOISE_MSG - NOISE_TAG_LEN;

/// Size of the frame length prefix in bytes (u16 big-endian).
pub const FRAME_LEN_SIZE: usize = 2;

/// Encode a frame length prefix. The length is the size of the Noise message
/// (ciphertext), not the plaintext.
pub fn encode_frame_len(len: u16) -> [u8; FRAME_LEN_SIZE] {
    len.to_be_bytes()
}

/// Decode a frame length prefix from a 2-byte big-endian buffer.
pub fn decode_frame_len(buf: &[u8; FRAME_LEN_SIZE]) -> u16 {
    u16::from_be_bytes(*buf)
}

/// Split a plaintext payload into chunks that each fit in one frame.
///
/// Each chunk is at most `MAX_PLAINTEXT - INNER_HEADER_LEN` bytes. The caller
/// prepends the inner header to each chunk before encryption.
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
/// The code `0x06` stays reserved. It carried the removed REKEY type. LoopTier
/// never reassigns it. TLS 1.3 refreshes the traffic keys instead.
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
        }
    }

    /// Parse a wire byte into a message type.
    ///
    /// The reserved code `0x06` returns
    /// [`ProtoError::UnknownMessageType`] like any other unknown byte.
    pub fn from_u8(b: u8) -> Result<Self, ProtoError> {
        match b {
            0x01 => Ok(Self::OpenStream),
            0x02 => Ok(Self::Data),
            0x03 => Ok(Self::CloseStream),
            0x04 => Ok(Self::Ping),
            0x05 => Ok(Self::Pong),
            _ => Err(ProtoError::UnknownMessageType { code: b }),
        }
    }

    /// Return true when this type carries a control message (CBOR-encoded).
    pub fn is_control(self) -> bool {
        matches!(
            self,
            Self::OpenStream | Self::CloseStream | Self::Ping | Self::Pong
        )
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

    /// The handshake kind byte is not recognized.
    #[error("unknown handshake kind {kind}")]
    UnknownHandshakeKind {
        /// The received kind byte.
        kind: u8,
    },

    /// The reserved bytes in the preamble are not zero.
    #[error("non-zero reserved bytes in preamble")]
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
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Preamble tests --

    /// A valid XX preamble round-trips through build and parse.
    #[test]
    fn preamble_roundtrip_xx() {
        let buf = build_preamble(HANDSHAKE_XX);
        assert_eq!(buf, [0x4C, 0x50, 0x54, 0x52, 0x01, 0x01, 0x00, 0x00]);
        let kind = parse_preamble(&buf).expect("valid preamble");
        assert_eq!(kind, HANDSHAKE_XX);
    }

    /// A valid IK preamble round-trips through build and parse.
    #[test]
    fn preamble_roundtrip_ik() {
        let buf = build_preamble(HANDSHAKE_IK);
        assert_eq!(buf, [0x4C, 0x50, 0x54, 0x52, 0x01, 0x02, 0x00, 0x00]);
        let kind = parse_preamble(&buf).expect("valid preamble");
        assert_eq!(kind, HANDSHAKE_IK);
    }

    /// Bad magic is rejected.
    #[test]
    fn preamble_bad_magic() {
        let mut buf = build_preamble(HANDSHAKE_XX);
        buf[0] = 0xFF;
        assert!(matches!(parse_preamble(&buf), Err(ProtoError::BadMagic)));
    }

    /// Wrong version is rejected with the version number.
    #[test]
    fn preamble_wrong_version() {
        let mut buf = build_preamble(HANDSHAKE_XX);
        buf[4] = 99;
        match parse_preamble(&buf) {
            Err(ProtoError::UnsupportedVersion { found }) => {
                assert_eq!(found, 99);
            }
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }

    /// Unknown handshake kind is rejected.
    #[test]
    fn preamble_unknown_kind() {
        let mut buf = build_preamble(HANDSHAKE_XX);
        buf[5] = 0xFF;
        assert!(matches!(
            parse_preamble(&buf),
            Err(ProtoError::UnknownHandshakeKind { .. })
        ));
    }

    /// Non-zero reserved bytes are rejected.
    #[test]
    fn preamble_nonzero_reserved() {
        let mut buf = build_preamble(HANDSHAKE_XX);
        buf[7] = 1;
        assert!(matches!(
            parse_preamble(&buf),
            Err(ProtoError::NonZeroReserved)
        ));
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

    /// The reserved code 0x06 is an unknown message type.
    ///
    /// The REKEY type is gone. TLS 1.3 refreshes the traffic keys. A frame
    /// with the type byte 0x06 fails to decode, and the session closes.
    ///
    /// Falsification: add `0x06 => Ok(Self::Ping)` to `from_u8`. The match on
    /// `UnknownMessageType` goes RED.
    #[test]
    fn rekey_type_rejected() {
        assert!(matches!(
            MessageType::from_u8(0x06),
            Err(ProtoError::UnknownMessageType { code: 0x06 })
        ));

        // The same byte inside an inner header fails the same way.
        let mut frame = vec![0u8; INNER_HEADER_LEN];
        frame[0] = 0x06;
        assert!(matches!(
            decode_inner_header(&frame),
            Err(ProtoError::UnknownMessageType { code: 0x06 })
        ));
    }

    /// Control message detection is correct.
    #[test]
    fn control_message_detection() {
        assert!(MessageType::OpenStream.is_control());
        assert!(MessageType::CloseStream.is_control());
        assert!(MessageType::Ping.is_control());
        assert!(MessageType::Pong.is_control());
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

    /// MAX_PLAINTEXT equals the documented constant 65519.
    #[test]
    fn max_plaintext_value() {
        assert_eq!(MAX_PLAINTEXT, 65519);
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

    /// A MAX_PLAINTEXT-sized payload (65519 bytes) round-trips through
    /// the inner header codec with the exact content preserved. This is
    /// the largest plaintext that fits in one Noise message (including
    /// the inner header). The largest user payload per frame is
    /// MAX_FRAME_PAYLOAD (65514), which is MAX_PLAINTEXT minus the
    /// inner header.
    #[test]
    fn max_plaintext_payload_roundtrip() {
        // Fill with a recognizable pattern (not all zeros).
        let payload: Vec<u8> = (0..MAX_PLAINTEXT).map(|i| (i % 251) as u8).collect();
        assert_eq!(payload.len(), 65519);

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
            "65519-byte payload must round-trip byte-identical"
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
}
