//! The messages of the `path` stream.
//!
//! Two linked Points exchange the connection data of a private network
//! on this stream. The opener sends one message, and the Target answers
//! with one message. Each end then closes the stream. Each message is
//! one CBOR body in one DATA frame, tagged by `type`.
//!
//! A `path_offer` carries the connection token of the tunnel server of
//! the sender and the public key of the tunnel client that the sender
//! keeps for the receiver. It also carries the number of the message.
//! The numbers of one sender only go up, so the receiver can tell a newer
//! offer from an older one. The token is a secret. The debug form of a
//! message names no token, and each buffer that holds a token clears
//! its bytes at its drop.
//!
//! The decode refuses each value over its bound, and each body with
//! bytes after its message. The scratch buffer of the decoder and each
//! token text have an owner that clears its bytes at its drop.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// The stream purpose of the path exchange.
pub const PATH_STREAM_PURPOSE: &str = "path";

/// The network value of the Tailcat type.
pub const PATH_NETWORK_TAILCAT: &str = "tailcat";

/// The longest `network` value, in bytes.
pub const PATH_NETWORK_MAX_BYTES: usize = 16;

/// The longest `token` value, in bytes.
pub const PATH_TOKEN_MAX_BYTES: usize = 1024;

/// The length of the `client_key` value, in bytes.
pub const PATH_CLIENT_KEY_BYTES: usize = 32;

/// The longest body of one path message, in bytes.
///
/// The value is the encoded size of an offer with each value at its
/// bound. A longer body holds a value over a bound or a field outside
/// the message. The decode refuses it before it reads a field.
pub const PATH_BODY_MAX_BYTES: usize = 1136;

/// The `type` value of an offer.
const OFFER_TYPE: &str = "path_offer";

/// The `type` value of the answer of a Point with no such network.
const NONE_TYPE: &str = "path_none";

/// Why a path message does not encode or decode.
///
/// The text of each value is fixed. It names no value of the message, so
/// no error text holds a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PathMsgError {
    /// The body is longer than [`PATH_BODY_MAX_BYTES`].
    #[error("the path message is longer than its bound")]
    BodyTooLong,
    /// The body is no CBOR form of a path message.
    #[error("the path message does not parse")]
    NotParsed,
    /// The `type` value names no path message.
    #[error("the path message has an unknown type")]
    UnknownType,
    /// The `network` value is empty or longer than its bound.
    #[error("the network value is outside its bound")]
    NetworkBound,
    /// The `token` value is empty or longer than its bound.
    #[error("the token is outside its bound")]
    TokenBound,
    /// The `client_key` value does not have its length.
    #[error("the client key does not have its length")]
    ClientKeyLength,
    /// An offer has no token, no client key, or no number.
    #[error("the offer is not complete")]
    Incomplete,
}

/// One message of the `path` stream.
#[derive(Clone, PartialEq, Eq)]
pub enum PathMsg {
    /// The connection data of the sender for one network type.
    Offer {
        /// The network type, such as [`PATH_NETWORK_TAILCAT`].
        network: String,
        /// The connection token of the tunnel server of the sender.
        token: Zeroizing<String>,
        /// The public key of the tunnel client that the sender keeps
        /// for the receiver.
        client_key: [u8; PATH_CLIENT_KEY_BYTES],
        /// The number of the message. A later message of the same
        /// sender has a higher number.
        number: u64,
    },
    /// The sender has no profile of this network type.
    None {
        /// The network type of the answer.
        network: String,
    },
}

impl PathMsg {
    /// The network value of the message.
    pub fn network(&self) -> &str {
        match self {
            PathMsg::Offer { network, .. } | PathMsg::None { network } => network,
        }
    }
}

impl std::fmt::Debug for PathMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathMsg::Offer {
                network, number, ..
            } => f
                .debug_struct("Offer")
                .field("network", network)
                .field("number", number)
                .finish_non_exhaustive(),
            PathMsg::None { network } => f.debug_struct("None").field("network", network).finish(),
        }
    }
}

/// The flat wire form of each path message.
///
/// Serde reads a tagged enum through a buffer of its own. That buffer
/// frees a plain copy of the token. This form has no tag, so the
/// decode moves the token into its owner at once.
#[derive(Serialize, Deserialize)]
struct WireForm {
    #[serde(rename = "type")]
    kind: String,
    network: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "token_text",
        deserialize_with = "wiped_token"
    )]
    token: Option<Zeroizing<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "key_bytes",
        deserialize_with = "key_of_bytes"
    )]
    client_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    number: Option<u64>,
}

/// Write the token as a CBOR text.
fn token_text<S: Serializer>(
    token: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match token {
        Some(token) => serializer.serialize_str(token),
        None => serializer.serialize_none(),
    }
}

/// Read the token into an owner that clears it at its drop.
///
/// The decoder reads a text of one definite length into its scratch
/// buffer and lends it to the visitor. The visitor copies the text into
/// an owner of the exact size, so no buffer grows and frees a copy. A
/// text in parts gives an error. The owner clears the text also when a
/// later field fails.
fn wiped_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    /// The visitor of the token.
    struct TokenText;

    impl serde::de::Visitor<'_> for TokenText {
        type Value = Zeroizing<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a text")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Zeroizing<String>, E> {
            let mut token = Zeroizing::new(String::with_capacity(v.len()));
            token.push_str(v);
            Ok(token)
        }
    }

    deserializer.deserialize_str(TokenText).map(Some)
}

/// Write the client key as a CBOR byte string.
fn key_bytes<S: Serializer>(key: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error> {
    match key {
        Some(key) => serializer.serialize_bytes(key),
        None => serializer.serialize_none(),
    }
}

/// Read the client key from a CBOR byte string.
///
/// The visitor takes a byte string only. An array of numbers is another
/// form, and the decode refuses it.
fn key_of_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
    /// The visitor of the client key.
    struct KeyBytes;

    impl serde::de::Visitor<'_> for KeyBytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a byte string")
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
    }

    deserializer.deserialize_bytes(KeyBytes).map(Some)
}

/// Check the `network` value against its bound.
fn check_network(network: &str) -> Result<(), PathMsgError> {
    if network.is_empty() || network.len() > PATH_NETWORK_MAX_BYTES {
        return Err(PathMsgError::NetworkBound);
    }
    Ok(())
}

/// Check the `token` value against its bound.
fn check_token(token: &str) -> Result<(), PathMsgError> {
    if token.is_empty() || token.len() > PATH_TOKEN_MAX_BYTES {
        return Err(PathMsgError::TokenBound);
    }
    Ok(())
}

/// Encode one path message as a CBOR body.
///
/// The body buffer has its full size before the write. It never grows,
/// so it frees no copy of the token. The buffer clears its bytes at its
/// drop. A value over its bound gives an error and no body.
pub fn encode_path_msg(msg: &PathMsg) -> Result<Zeroizing<Vec<u8>>, PathMsgError> {
    check_network(msg.network())?;
    let form = match msg {
        PathMsg::Offer {
            network,
            token,
            client_key,
            number,
        } => {
            check_token(token)?;
            WireForm {
                kind: OFFER_TYPE.to_string(),
                network: network.clone(),
                token: Some(token.clone()),
                client_key: Some(client_key.to_vec()),
                number: Some(*number),
            }
        }
        PathMsg::None { network } => WireForm {
            kind: NONE_TYPE.to_string(),
            network: network.clone(),
            token: None,
            client_key: None,
            number: None,
        },
    };
    let mut body = Zeroizing::new(Vec::with_capacity(PATH_BODY_MAX_BYTES));
    ciborium::into_writer(&form, &mut *body).map_err(|_| PathMsgError::NotParsed)?;
    if body.len() > PATH_BODY_MAX_BYTES {
        return Err(PathMsgError::BodyTooLong);
    }
    Ok(body)
}

/// Decode one path message from a CBOR body.
///
/// The call refuses a body over [`PATH_BODY_MAX_BYTES`] before it reads
/// a field. It refuses a body with bytes after the message and each
/// value over its bound. It refuses an unknown type and an offer with
/// no token, no client key, or no number. A number is an unsigned
/// integer of 64 bits. The caller clears the body.
///
/// The decoder reads each text through a scratch buffer of the call. The
/// buffer holds the whole body, so each text of a body fits in it. The
/// buffer clears its bytes at its drop. The decoder of this buffer form
/// stops at a depth of 256 values.
pub fn decode_path_msg(body: &[u8]) -> Result<PathMsg, PathMsgError> {
    if body.len() > PATH_BODY_MAX_BYTES {
        return Err(PathMsgError::BodyTooLong);
    }
    let mut scratch = Zeroizing::new(vec![0u8; PATH_BODY_MAX_BYTES]);
    let mut rest = body;
    let form: WireForm = ciborium::de::from_reader_with_buffer(&mut rest, &mut scratch[..])
        .map_err(|_| PathMsgError::NotParsed)?;
    if !rest.is_empty() {
        return Err(PathMsgError::NotParsed);
    }
    check_network(&form.network)?;
    match form.kind.as_str() {
        OFFER_TYPE => {
            let (Some(token), Some(key), Some(number)) = (form.token, form.client_key, form.number)
            else {
                return Err(PathMsgError::Incomplete);
            };
            check_token(&token)?;
            let client_key: [u8; PATH_CLIENT_KEY_BYTES] = key
                .as_slice()
                .try_into()
                .map_err(|_| PathMsgError::ClientKeyLength)?;
            Ok(PathMsg::Offer {
                network: form.network,
                token,
                client_key,
                number,
            })
        }
        NONE_TYPE => Ok(PathMsg::None {
            network: form.network,
        }),
        _ => Err(PathMsgError::UnknownType),
    }
}
