//! The messages of the `clipboard` stream.
//!
//! Every message is one CBOR map in one DATA frame, tagged by `type`. The
//! Controller sends one request first: `clip_get` or `clip_set`. The
//! Target answers with an item header, the chunks of the item, and an end
//! message. A `clip_set` carries its chunks the other way, and the Target
//! answers `clip_done`. `error` ends any exchange.
//!
//! A `clip_watch` item with text and an image carries two runs of chunks,
//! each with its own end: the text first, then the image. `clip_skip`
//! tells the Controller of a watch that the Target passed over one change.
//! The error code [`END_GRANT_REVOKED`] ends a watch at a revoke of the
//! grant of the Controller.
//!
//! The codec checks every field bound when it encodes and when it
//! decodes. A body that fails a check is a protocol violation of the peer.

use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Serialize};

/// The largest body of one clipboard message, in bytes.
///
/// One body fills one DATA frame at most.
pub const MAX_BODY_BYTES: usize = MAX_FRAME_PAYLOAD;

/// The largest data of one `chunk` message, in bytes.
///
/// The bound leaves room for the CBOR map around the data in one frame.
pub const CHUNK_LIMIT: usize = 65_000;

/// The length of a SHA-256 hash, in bytes.
pub const SHA256_LEN: usize = 32;

/// The longest error code of an `error` message, in bytes.
pub const MAX_CODE_LEN: usize = 64;

/// The longest Device ID text of an origin, in bytes.
///
/// A full Device ID holds 52 characters. The bound leaves room for a
/// longer form of a later version.
pub const MAX_ID_LEN: usize = 128;

/// The error code that ends a watch when the Target revokes the grant
/// of the Controller.
///
/// The Target sends it on the watch stream before the stream closes.
pub const END_GRANT_REVOKED: &str = "grant_revoked";

/// The largest number of types of one item.
pub const MAX_TYPES: usize = 2;

/// The CBOR recursion limit of one message.
const CBOR_RECURSION_LIMIT: usize = 8;

/// The type of one item on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemType {
    /// UTF-8 plain text.
    Text,
    /// A PNG image.
    Image,
}

impl ItemType {
    /// The wire word of the type.
    pub fn as_word(self) -> &'static str {
        match self {
            ItemType::Text => "text",
            ItemType::Image => "image",
        }
    }

    /// Parse a wire word into a type.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "text" => Some(ItemType::Text),
            "image" => Some(ItemType::Image),
            _ => None,
        }
    }
}

/// The type that a `clip_get` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Want {
    /// The text of the item.
    Text,
    /// The image of the item.
    Image,
    /// The text, or the image when the item holds no text.
    Any,
}

impl Want {
    /// Parse a wire word into a want.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "text" => Some(Want::Text),
            "image" => Some(Want::Image),
            "any" => Some(Want::Any),
            _ => None,
        }
    }

    /// The wire word of the want.
    pub fn as_word(self) -> &'static str {
        match self {
            Want::Text => "text",
            Want::Image => "image",
            Want::Any => "any",
        }
    }
}

/// Who wrote an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Origin {
    /// A program on the Target wrote the item.
    #[serde(rename = "target")]
    Target,
    /// A LoopTier Controller wrote the item through this Service.
    #[serde(rename = "controller")]
    Controller {
        /// The full Device ID of the Controller, from a trusted Point
        /// record of the Target.
        id: String,
        /// The short Device ID of the Controller.
        short_id: String,
    },
}

/// One type of an item with its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeSize {
    /// The type, under the key `item_type` as in every other message.
    #[serde(rename = "item_type")]
    pub kind: ItemType,
    /// The size of the data of this type, in bytes.
    pub size: u64,
}

/// One message of the `clipboard` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClipMsg {
    /// The Controller asks for the current item.
    #[serde(rename = "clip_get")]
    ClipGet {
        /// The type that the Controller wants.
        want: Want,
    },
    /// The Controller asks for the current item and one item for every
    /// later change, until it closes the stream.
    #[serde(rename = "clip_watch")]
    ClipWatch {
        /// The data of a concealed or transient item follows its header
        /// too.
        include_concealed: bool,
    },
    /// The Controller writes an item. The chunks and `clip_end` follow.
    #[serde(rename = "clip_set")]
    ClipSet {
        /// The type of the item. The tag of the message holds the key
        /// `type`, so this field takes the key `item_type`.
        #[serde(rename = "item_type")]
        kind: ItemType,
        /// The size of the item, in bytes.
        size: u64,
    },
    /// The header of one item of the Target.
    #[serde(rename = "clip_item")]
    ClipItem {
        /// The change sequence of the Target Service.
        seq: u64,
        /// Who wrote the item.
        origin: Origin,
        /// The types of the item with their sizes.
        types: Vec<TypeSize>,
        /// A password manager marked the item as concealed.
        concealed: bool,
        /// A program marked the item as transient.
        transient: bool,
    },
    /// One part of the data of an item.
    #[serde(rename = "chunk")]
    Chunk {
        /// The bytes, at most [`CHUNK_LIMIT`].
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The end of the data of an item.
    ///
    /// The Target names the type and the size of the data it sent. The
    /// Controller of a `clip_set` sends the hash alone.
    #[serde(rename = "clip_end")]
    ClipEnd {
        /// The type of the data, under the key `item_type`.
        #[serde(rename = "item_type", default, skip_serializing_if = "Option::is_none")]
        kind: Option<ItemType>,
        /// The size of the data, in bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        /// The SHA-256 hash of the data.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The Target wrote the item of a `clip_set`.
    #[serde(rename = "clip_done")]
    ClipDone {
        /// The change sequence after the write.
        seq: u64,
    },
    /// The Target passed over one change of a watch. The watch goes on.
    #[serde(rename = "clip_skip")]
    ClipSkip {
        /// Why the Target passed over the change: `clipboard_busy`.
        code: String,
    },
    /// The exchange failed with this code.
    #[serde(rename = "error")]
    Error {
        /// The error code.
        code: String,
    },
}

impl ClipMsg {
    /// Return true for a message that may open the stream.
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            ClipMsg::ClipGet { .. } | ClipMsg::ClipSet { .. } | ClipMsg::ClipWatch { .. }
        )
    }

    /// Check every field bound of the message.
    fn check(&self) -> Result<(), ClipMsgError> {
        match self {
            ClipMsg::ClipItem { origin, types, .. } => {
                check_origin(origin)?;
                check_types(types)
            }
            ClipMsg::Chunk { data } => {
                if data.is_empty() || data.len() > CHUNK_LIMIT {
                    return Err(ClipMsgError::Bound {
                        field: "chunk.data",
                    });
                }
                Ok(())
            }
            ClipMsg::ClipEnd { sha256, .. } => {
                if sha256.len() != SHA256_LEN {
                    return Err(ClipMsgError::Bound {
                        field: "clip_end.sha256",
                    });
                }
                Ok(())
            }
            ClipMsg::Error { code } => {
                if !is_code(code) {
                    return Err(ClipMsgError::Bound {
                        field: "error.code",
                    });
                }
                Ok(())
            }
            ClipMsg::ClipSkip { code } => {
                if !is_code(code) {
                    return Err(ClipMsgError::Bound {
                        field: "clip_skip.code",
                    });
                }
                Ok(())
            }
            ClipMsg::ClipGet { .. }
            | ClipMsg::ClipSet { .. }
            | ClipMsg::ClipWatch { .. }
            | ClipMsg::ClipDone { .. } => Ok(()),
        }
    }
}

/// Check the Device ID texts of an origin.
fn check_origin(origin: &Origin) -> Result<(), ClipMsgError> {
    if let Origin::Controller { id, short_id } = origin
        && !(is_id_text(id) && is_id_text(short_id))
    {
        return Err(ClipMsgError::Bound {
            field: "clip_item.origin",
        });
    }
    Ok(())
}

/// Check the type list of an item: one or two types, each once.
fn check_types(types: &[TypeSize]) -> Result<(), ClipMsgError> {
    let twice = types.len() == MAX_TYPES && types[0].kind == types[1].kind;
    if types.is_empty() || types.len() > MAX_TYPES || twice {
        return Err(ClipMsgError::Bound {
            field: "clip_item.types",
        });
    }
    Ok(())
}

/// Return true for a Device ID text: lowercase base32, bounded.
pub fn is_id_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Return true for an error code: lowercase words with underscores.
fn is_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_CODE_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Why a clipboard message did not encode or decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClipMsgError {
    /// The body is longer than one frame.
    #[error("the body holds {len} bytes, more than one frame")]
    BodyTooLong {
        /// The length of the body.
        len: usize,
    },
    /// The CBOR encoder failed.
    #[error("the message did not encode: {detail}")]
    Encode {
        /// What the encoder reported.
        detail: String,
    },
    /// The body is no clipboard message.
    #[error("the body is no clipboard message: {detail}")]
    Decode {
        /// What the decoder reported.
        detail: String,
    },
    /// A field breaks its bound.
    #[error("the field {field} breaks its bound")]
    Bound {
        /// The name of the field.
        field: &'static str,
    },
}

/// Encode one message as a CBOR body.
///
/// The call checks every field bound and the length of the body.
pub fn encode(msg: &ClipMsg) -> Result<Vec<u8>, ClipMsgError> {
    msg.check()?;
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| ClipMsgError::Encode {
        detail: error.to_string(),
    })?;
    if body.len() > MAX_BODY_BYTES {
        return Err(ClipMsgError::BodyTooLong { len: body.len() });
    }
    Ok(body)
}

/// Decode one message from a CBOR body.
///
/// The body comes from the peer. The call checks the length first and
/// every field bound after the read. A byte after the value fails.
pub fn decode(body: &[u8]) -> Result<ClipMsg, ClipMsgError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ClipMsgError::BodyTooLong { len: body.len() });
    }
    let mut reader = std::io::Cursor::new(body);
    let msg: ClipMsg =
        ciborium::de::from_reader_with_recursion_limit(&mut reader, CBOR_RECURSION_LIMIT).map_err(
            |error| ClipMsgError::Decode {
                detail: error.to_string(),
            },
        )?;
    let read = usize::try_from(reader.position()).unwrap_or(usize::MAX);
    if read != body.len() {
        return Err(ClipMsgError::Decode {
            detail: format!(
                "{} bytes follow the message",
                body.len().saturating_sub(read)
            ),
        });
    }
    msg.check()?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One message of each kind, with every field set.
    fn every_message() -> Vec<ClipMsg> {
        vec![
            ClipMsg::ClipGet { want: Want::Any },
            ClipMsg::ClipWatch {
                include_concealed: true,
            },
            ClipMsg::ClipSet {
                kind: ItemType::Text,
                size: 5,
            },
            ClipMsg::ClipItem {
                seq: 7,
                origin: Origin::Controller {
                    id: "abcdefghijkl".repeat(4),
                    short_id: "abcdefghijkl".to_string(),
                },
                types: vec![
                    TypeSize {
                        kind: ItemType::Text,
                        size: 5,
                    },
                    TypeSize {
                        kind: ItemType::Image,
                        size: 9,
                    },
                ],
                concealed: true,
                transient: false,
            },
            ClipMsg::Chunk {
                data: vec![1; CHUNK_LIMIT],
            },
            ClipMsg::ClipEnd {
                kind: Some(ItemType::Image),
                size: Some(9),
                sha256: vec![3; SHA256_LEN],
            },
            ClipMsg::ClipEnd {
                kind: None,
                size: None,
                sha256: vec![4; SHA256_LEN],
            },
            ClipMsg::ClipDone { seq: 8 },
            ClipMsg::Error {
                code: "no_display".to_string(),
            },
        ]
    }

    /// Every message survives the round trip, and the wire names hold.
    ///
    /// Falsification: rename `clip_get` to `get` in the enum. The name
    /// assertion goes RED.
    #[test]
    fn every_message_round_trips() {
        for msg in every_message() {
            let body = encode(&msg).expect("the message must encode");
            assert!(body.len() <= MAX_BODY_BYTES, "a full chunk fits a frame");
            assert_eq!(decode(&body).expect("the body must decode"), msg);
        }
        let body = encode(&ClipMsg::ClipGet { want: Want::Text }).expect("encode");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        let text = format!("{value:?}");
        assert!(text.contains("clip_get") && text.contains("want"), "{text}");
    }

    /// The origin carries `kind`, and a Target origin carries no ID.
    /// Each entry of the type list names its type under `item_type`.
    ///
    /// Falsification: rename the `TypeSize` key to `type`. The
    /// `item_type` assertion goes RED.
    #[test]
    fn origin_names_its_kind() {
        let body = encode(&ClipMsg::ClipItem {
            seq: 1,
            origin: Origin::Target,
            types: vec![TypeSize {
                kind: ItemType::Text,
                size: 1,
            }],
            concealed: false,
            transient: false,
        })
        .expect("encode");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        let text = format!("{value:?}");
        assert!(text.contains("kind") && text.contains("target"), "{text}");
        assert!(text.contains("item_type"), "{text}");
    }

    /// Each bound refuses its value at both ends.
    ///
    /// Falsification: drop the length check of `Chunk` in `check`. The
    /// oversized chunk assertion goes RED.
    #[test]
    fn bounds_refuse_their_values() {
        let broken = [
            ClipMsg::Chunk {
                data: vec![1; CHUNK_LIMIT + 1],
            },
            ClipMsg::Chunk { data: Vec::new() },
            ClipMsg::ClipEnd {
                kind: None,
                size: None,
                sha256: vec![1; SHA256_LEN - 1],
            },
            ClipMsg::Error {
                code: "Bad Code".to_string(),
            },
            ClipMsg::Error {
                code: "a".repeat(MAX_CODE_LEN + 1),
            },
            ClipMsg::ClipItem {
                seq: 1,
                origin: Origin::Target,
                types: Vec::new(),
                concealed: false,
                transient: false,
            },
            ClipMsg::ClipItem {
                seq: 1,
                origin: Origin::Target,
                types: vec![
                    TypeSize {
                        kind: ItemType::Text,
                        size: 1,
                    };
                    2
                ],
                concealed: false,
                transient: false,
            },
            ClipMsg::ClipItem {
                seq: 1,
                origin: Origin::Controller {
                    id: "x\u{1b}[31m".to_string(),
                    short_id: "abcd".to_string(),
                },
                types: vec![TypeSize {
                    kind: ItemType::Text,
                    size: 1,
                }],
                concealed: false,
                transient: false,
            },
        ];
        for msg in broken {
            assert!(
                matches!(encode(&msg), Err(ClipMsgError::Bound { .. })),
                "the encoder refuses {msg:?}"
            );
            // The peer side: the same value, written without the check.
            let mut body = Vec::new();
            ciborium::into_writer(&msg, &mut body).expect("raw encode");
            if body.len() <= MAX_BODY_BYTES {
                assert!(
                    matches!(decode(&body), Err(ClipMsgError::Bound { .. })),
                    "the decoder refuses {msg:?}"
                );
            } else {
                assert!(matches!(
                    decode(&body),
                    Err(ClipMsgError::BodyTooLong { .. })
                ));
            }
        }
    }

    /// A long body, a trailing byte, and an unknown type fail the decode.
    #[test]
    fn hostile_bodies_fail() {
        assert!(matches!(
            decode(&vec![0; MAX_BODY_BYTES + 1]),
            Err(ClipMsgError::BodyTooLong { .. })
        ));
        let mut body = encode(&ClipMsg::ClipDone { seq: 1 }).expect("encode");
        body.push(0);
        assert!(matches!(decode(&body), Err(ClipMsgError::Decode { .. })));
        let mut unknown = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![(
                ciborium::Value::Text("type".into()),
                ciborium::Value::Text("clip_paste".into()),
            )]),
            &mut unknown,
        )
        .expect("raw encode");
        assert!(matches!(decode(&unknown), Err(ClipMsgError::Decode { .. })));
    }

    /// Only the three requests may open a stream.
    #[test]
    fn only_requests_open_a_stream() {
        let requests: Vec<bool> = every_message().iter().map(ClipMsg::is_request).collect();
        assert_eq!(
            requests,
            [true, true, true, false, false, false, false, false, false]
        );
    }

    /// One CBOR map, written by hand with its keys in order.
    fn raw_map(entries: &[(&str, &str)]) -> Vec<u8> {
        let map = entries
            .iter()
            .map(|(key, value)| {
                (
                    ciborium::Value::Text((*key).to_string()),
                    ciborium::Value::Text((*value).to_string()),
                )
            })
            .collect();
        let mut body = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(map), &mut body).expect("raw encode");
        body
    }

    /// The skip of a busy change keeps its wire words: `clip_skip` and
    /// `clipboard_busy`. The end of a revoke keeps `error` and
    /// `grant_revoked`. A hand-written body decodes to the message, and
    /// the message encodes to the same bytes.
    ///
    /// Falsification: rename `clip_skip` in the enum, or change the value
    /// of `END_GRANT_REVOKED`. The case goes RED.
    #[test]
    fn the_skip_and_the_revoke_end_keep_their_words() {
        let skip = raw_map(&[("type", "clip_skip"), ("code", "clipboard_busy")]);
        let msg = ClipMsg::ClipSkip {
            code: "clipboard_busy".to_string(),
        };
        assert_eq!(decode(&skip).expect("the skip decodes"), msg);
        assert_eq!(encode(&msg).expect("the skip encodes"), skip);

        let end = raw_map(&[("type", "error"), ("code", "grant_revoked")]);
        let msg = ClipMsg::Error {
            code: END_GRANT_REVOKED.to_string(),
        };
        assert_eq!(decode(&end).expect("the end decodes"), msg);
        assert_eq!(encode(&msg).expect("the end encodes"), end);
    }

    /// The code of a skip keeps the bound of an error code at both ends.
    ///
    /// Falsification: drop the code check of `ClipSkip` in `check`. The
    /// case goes RED.
    #[test]
    fn a_skip_code_keeps_its_bound() {
        for code in [
            "Bad Code".to_string(),
            "a".repeat(MAX_CODE_LEN + 1),
            String::new(),
        ] {
            let msg = ClipMsg::ClipSkip { code };
            assert_eq!(
                encode(&msg),
                Err(ClipMsgError::Bound {
                    field: "clip_skip.code"
                }),
                "the encoder refuses {msg:?}"
            );
            let mut body = Vec::new();
            ciborium::into_writer(&msg, &mut body).expect("raw encode");
            assert_eq!(
                decode(&body),
                Err(ClipMsgError::Bound {
                    field: "clip_skip.code"
                }),
                "the decoder refuses {msg:?}"
            );
        }
        let longest = ClipMsg::ClipSkip {
            code: "a".repeat(MAX_CODE_LEN),
        };
        let body = encode(&longest).expect("the longest code encodes");
        assert_eq!(decode(&body).expect("the longest code decodes"), longest);
    }
}
