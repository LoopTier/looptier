//! IPC envelope, codec, and body types for the `lptr` client-service protocol.
//!
//! The IPC protocol uses a length-prefixed CBOR envelope over a Unix domain
//! socket. One connection carries one command invocation.
//!
//! The envelope has four message kinds:
//!
//! - **Request** (client to service): version, command name, and embedded
//!   CBOR params.
//! - **Input** (client to service): an embedded CBOR body, used for the
//!   verification card pick.
//! - **Update** (service to client): an embedded CBOR body for progress
//!   data sent before the final reply.
//! - **Final** (service to client): a success flag with either an embedded
//!   CBOR result or a structured error.
//!
//! The `params`, `body`, and `result` fields carry pre-encoded CBOR byte
//! strings. The envelope decoder never touches their content. The command
//! handler decodes them into typed structures.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// The current envelope version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum encoded message size in bytes (1 MiB).
pub const MAX_MESSAGE_SIZE: u32 = 1_048_576;

/// CBOR recursion limit for untrusted input.
pub const CBOR_RECURSION_LIMIT: usize = 16;

/// Maximum concurrent IPC connections.
pub const MAX_CONNECTIONS: usize = 64;

/// Pre-request idle timeout in seconds.
pub const PRE_REQUEST_TIMEOUT_SECS: u64 = 10;

/// Client connect timeout in seconds.
pub const CLIENT_CONNECT_TIMEOUT_SECS: u64 = 2;

/// Exit code for the "stopped" state reported by `service status`.
pub const EXIT_CODE_STOPPED: i32 = 3;

/// Exit code for a usage error, such as a removed command.
pub const EXIT_CODE_USAGE: i32 = 2;

/// Exit code for a command that the Service or the client refused.
///
/// Every refusal of a command ends with this code. A refused capability
/// stream carries `no_grant` or `no_provider` to the CLI. The CLI then
/// prints the catalog line of that code and exits with this code.
pub const EXIT_CODE_ERROR: i32 = 1;

// ---------------------------------------------------------------------------
// Envelope types
// ---------------------------------------------------------------------------

/// A message from the client to the service.
///
/// The `params` of a request can hold a key. The decode is therefore
/// written by hand. It reads `params` and `body` into an owner that
/// wipes its bytes at its drop. It does so as each field arrives. A
/// message that fails later in the decode thus drops no plain copy. The
/// decode takes the two forms of the derived decode. They are a map with
/// the `type` tag and an array with the tag first. It refuses some odd
/// inputs that the derived decode accepts, such as a mistyped field of
/// the other variant. No client sends such input.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum ClientMsg {
    /// A command request with version, command name, and embedded CBOR params.
    #[serde(rename = "request")]
    Request {
        /// The protocol version (must equal [`PROTOCOL_VERSION`]).
        v: u32,
        /// The command name (e.g. `"status"`, `"self"`, `"discover"`).
        cmd: String,
        /// The command parameters as a pre-encoded CBOR byte string.
        #[serde(with = "serde_bytes")]
        params: Vec<u8>,
    },
    /// An input message during an exchange (e.g. the verification pick).
    #[serde(rename = "input")]
    Input {
        /// The input body as a pre-encoded CBOR byte string.
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
}

impl<'de> Deserialize<'de> for ClientMsg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(wiped::ClientMsgVisitor)
    }
}

/// The hand-written decode of the messages that can hold a key.
///
/// The derived decode of an internally tagged enum buffers every field
/// in plain memory before it knows the variant. The derived decode of a
/// struct keeps each field in a plain local until the map ends. An error
/// after a key field then frees a plain copy of the key. The decode here
/// reads each byte, key, or secret field into a [`zeroize::Zeroizing`] owner when
/// the field arrives. On success the owned buffer moves out without a
/// copy.
///
/// The decode of the login, the add, and the set params follows the
/// derived decode. The accepted forms and the error texts match. The decode of the envelope
/// accepts each form that a client sends, as the derived decode does. It
/// refuses some odd inputs that the derived decode accepts, and some of
/// its error texts differ. No client sends such input. The parity test of
/// the envelope lists each known difference.
mod wiped {
    use super::{
        ClientMsg, NetworkAddExtraParams, NetworkAddParams, NetworkLoginParams, NetworkSetParams,
    };
    use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
    use std::fmt;
    use zeroize::Zeroizing;

    /// The two variant names of [`ClientMsg`].
    const CLIENT_MSG_VARIANTS: &[&str] = &["request", "input"];

    /// A byte field that wipes its bytes at its drop.
    pub(super) struct WipedBytes(Zeroizing<Vec<u8>>);

    impl WipedBytes {
        /// Move the bytes out of the owner without a copy.
        fn into_inner(mut self) -> Vec<u8> {
            std::mem::take(&mut *self.0)
        }
    }

    impl<'de> Deserialize<'de> for WipedBytes {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            // The derived decode read the field through `deserialize_any`
            // too, so the same CBOR forms pass.
            deserializer.deserialize_any(WipedBytesVisitor)
        }
    }

    /// The visitor of [`WipedBytes`]. It takes the forms of `serde_bytes`.
    struct WipedBytesVisitor;

    impl<'de> Visitor<'de> for WipedBytesVisitor {
        type Value = WipedBytes;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("byte array")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<WipedBytes, E> {
            Ok(WipedBytes(Zeroizing::new(v.to_vec())))
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<WipedBytes, E> {
            Ok(WipedBytes(Zeroizing::new(v)))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<WipedBytes, E> {
            self.visit_bytes(v.as_bytes())
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<WipedBytes, E> {
            self.visit_byte_buf(v.into_bytes())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WipedBytes, A::Error> {
            let hint = seq.size_hint().unwrap_or(0).min(4096);
            let mut bytes = Zeroizing::new(Vec::with_capacity(hint));
            while let Some(byte) = seq.next_element::<u8>()? {
                if bytes.len() == bytes.capacity() {
                    // A grow in place of the vector would free the old
                    // buffer unwiped. The old owner wipes it instead.
                    let mut grown = Vec::with_capacity(bytes.capacity().max(32) * 2);
                    grown.extend_from_slice(&bytes);
                    bytes = Zeroizing::new(grown);
                }
                bytes.push(byte);
            }
            Ok(WipedBytes(bytes))
        }
    }

    /// A text field that wipes its bytes at its drop.
    struct WipedString(Zeroizing<String>);

    impl WipedString {
        /// Move the text out of the owner without a copy.
        fn into_inner(mut self) -> String {
            std::mem::take(&mut *self.0)
        }
    }

    impl<'de> Deserialize<'de> for WipedString {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_string(WipedStringVisitor)
        }
    }

    /// The visitor of [`WipedString`].
    struct WipedStringVisitor;

    impl<'de> Visitor<'de> for WipedStringVisitor {
        type Value = WipedString;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<WipedString, E> {
            Ok(WipedString(Zeroizing::new(v.to_owned())))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<WipedString, E> {
            Ok(WipedString(Zeroizing::new(v)))
        }
    }

    /// Read the value of a field that may come one time only.
    fn once<'de, A, T>(
        map: &mut A,
        slot: &mut Option<T>,
        name: &'static str,
    ) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
        T: Deserialize<'de>,
    {
        if slot.is_some() {
            return Err(de::Error::duplicate_field(name));
        }
        *slot = Some(map.next_value()?);
        Ok(())
    }

    /// The name of a map key, read from a text or a byte string.
    struct Key(Option<&'static str>);

    impl Key {
        /// The known name that `name` matches, or `None`.
        fn of(name: &[u8], known: &[&'static str]) -> Self {
            Key(known.iter().copied().find(|k| k.as_bytes() == name))
        }
    }

    /// Read a map key, and match it against the names in `known`.
    struct KeySeed(&'static [&'static str]);

    impl<'de> de::DeserializeSeed<'de> for KeySeed {
        type Value = Key;

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Key, D::Error> {
            deserializer.deserialize_identifier(self)
        }
    }

    impl<'de> Visitor<'de> for KeySeed {
        type Value = Key;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("field identifier")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Key, E> {
            Ok(Key::of(v.as_bytes(), self.0))
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Key, E> {
            Ok(Key::of(v, self.0))
        }
    }

    /// The variant of a [`ClientMsg`], read from its `type` tag.
    enum Kind {
        Request,
        Input,
    }

    impl<'de> Deserialize<'de> for Kind {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_identifier(KindVisitor)
        }
    }

    /// The visitor of [`Kind`].
    struct KindVisitor;

    impl<'de> Visitor<'de> for KindVisitor {
        type Value = Kind;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("variant identifier")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Kind, E> {
            match v {
                "request" => Ok(Kind::Request),
                "input" => Ok(Kind::Input),
                other => Err(de::Error::unknown_variant(other, CLIENT_MSG_VARIANTS)),
            }
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Kind, E> {
            match v {
                b"request" => Ok(Kind::Request),
                b"input" => Ok(Kind::Input),
                other => Err(de::Error::unknown_variant(
                    &String::from_utf8_lossy(other),
                    CLIENT_MSG_VARIANTS,
                )),
            }
        }
    }

    /// The visitor of [`ClientMsg`].
    pub(super) struct ClientMsgVisitor;

    impl<'de> Visitor<'de> for ClientMsgVisitor {
        type Value = ClientMsg;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("internally tagged enum ClientMsg")
        }

        /// The map form: the `type` tag and the fields, in any order.
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ClientMsg, A::Error> {
            const KEYS: &[&str] = &["type", "v", "cmd", "params", "body"];
            let mut kind: Option<Kind> = None;
            let mut v: Option<u32> = None;
            let mut cmd: Option<String> = None;
            let mut params: Option<WipedBytes> = None;
            let mut body: Option<WipedBytes> = None;
            while let Some(Key(key)) = map.next_key_seed(KeySeed(KEYS))? {
                match key {
                    Some("type") => once(&mut map, &mut kind, "type")?,
                    Some("v") => once(&mut map, &mut v, "v")?,
                    Some("cmd") => once(&mut map, &mut cmd, "cmd")?,
                    Some("params") => once(&mut map, &mut params, "params")?,
                    Some("body") => once(&mut map, &mut body, "body")?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            match kind.ok_or_else(|| de::Error::missing_field("type"))? {
                Kind::Request => Ok(ClientMsg::Request {
                    v: v.ok_or_else(|| de::Error::missing_field("v"))?,
                    cmd: cmd.ok_or_else(|| de::Error::missing_field("cmd"))?,
                    params: params
                        .ok_or_else(|| de::Error::missing_field("params"))?
                        .into_inner(),
                }),
                Kind::Input => Ok(ClientMsg::Input {
                    body: body
                        .ok_or_else(|| de::Error::missing_field("body"))?
                        .into_inner(),
                }),
            }
        }

        /// The array form: the tag first, then the fields in their order.
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ClientMsg, A::Error> {
            const REQUEST: &str = "struct variant ClientMsg::Request with 3 elements";
            const INPUT: &str = "struct variant ClientMsg::Input with 1 element";
            let kind: Kind = seq
                .next_element()?
                .ok_or_else(|| de::Error::missing_field("type"))?;
            match kind {
                Kind::Request => {
                    let v = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(0, &REQUEST))?;
                    let cmd = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(1, &REQUEST))?;
                    let params: WipedBytes = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(2, &REQUEST))?;
                    no_more(&mut seq, 3, REQUEST)?;
                    Ok(ClientMsg::Request {
                        v,
                        cmd,
                        params: params.into_inner(),
                    })
                }
                Kind::Input => {
                    let body: WipedBytes = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(0, &INPUT))?;
                    no_more(&mut seq, 1, INPUT)?;
                    Ok(ClientMsg::Input {
                        body: body.into_inner(),
                    })
                }
            }
        }
    }

    /// Refuse an array form that holds more than `read` fields.
    fn no_more<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        read: usize,
        expected: &'static str,
    ) -> Result<(), A::Error> {
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(read + 1, &expected));
        }
        Ok(())
    }

    impl<'de> Deserialize<'de> for NetworkLoginParams {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_struct(
                "NetworkLoginParams",
                NETWORK_LOGIN_FIELDS,
                NetworkLoginVisitor,
            )
        }
    }

    /// The two field names of [`NetworkLoginParams`].
    const NETWORK_LOGIN_FIELDS: &[&str] = &["network", "auth_key"];

    /// The visitor of [`NetworkLoginParams`].
    struct NetworkLoginVisitor;

    impl<'de> Visitor<'de> for NetworkLoginVisitor {
        type Value = NetworkLoginParams;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("struct NetworkLoginParams")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NetworkLoginParams, A::Error> {
            let mut network: Option<String> = None;
            let mut auth_key: Option<Option<WipedString>> = None;
            while let Some(Key(key)) = map.next_key_seed(KeySeed(NETWORK_LOGIN_FIELDS))? {
                match key {
                    Some("network") => once(&mut map, &mut network, "network")?,
                    Some("auth_key") => once(&mut map, &mut auth_key, "auth_key")?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            let network = network.ok_or_else(|| de::Error::missing_field("network"))?;
            let auth_key = auth_key.flatten().map(WipedString::into_inner);
            Ok(NetworkLoginParams { network, auth_key })
        }
    }

    impl<'de> Deserialize<'de> for NetworkAddParams {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_struct(
                "NetworkAddParams",
                NETWORK_ADD_FIELDS,
                NetworkAddVisitor,
            )
        }
    }

    /// The four field names of [`NetworkAddParams`] on the wire.
    const NETWORK_ADD_FIELDS: &[&str] = &["type", "name", "secret", "params"];

    /// The visitor of [`NetworkAddParams`].
    struct NetworkAddVisitor;

    impl<'de> Visitor<'de> for NetworkAddVisitor {
        type Value = NetworkAddParams;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("struct NetworkAddParams")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NetworkAddParams, A::Error> {
            let mut network_type: Option<String> = None;
            let mut name: Option<String> = None;
            let mut secret: Option<Option<WipedString>> = None;
            let mut params: Option<Option<NetworkAddExtraParams>> = None;
            while let Some(Key(key)) = map.next_key_seed(KeySeed(NETWORK_ADD_FIELDS))? {
                match key {
                    Some("type") => once(&mut map, &mut network_type, "type")?,
                    Some("name") => once(&mut map, &mut name, "name")?,
                    Some("secret") => once(&mut map, &mut secret, "secret")?,
                    Some("params") => once(&mut map, &mut params, "params")?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            // The derived decode checks the required fields in their
            // order in the type. The first missing one names the error.
            let network_type = network_type.ok_or_else(|| de::Error::missing_field("type"))?;
            let name = name.ok_or_else(|| de::Error::missing_field("name"))?;
            Ok(NetworkAddParams {
                network_type,
                name,
                secret: secret.flatten().map(WipedString::into_inner),
                params: params.flatten(),
            })
        }
    }

    impl<'de> Deserialize<'de> for NetworkSetParams {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_struct(
                "NetworkSetParams",
                NETWORK_SET_FIELDS,
                NetworkSetVisitor,
            )
        }
    }

    /// The seven field names of [`NetworkSetParams`] on the wire.
    const NETWORK_SET_FIELDS: &[&str] = &[
        "network", "name", "secret", "peers", "address", "hostname", "relay",
    ];

    /// The visitor of [`NetworkSetParams`].
    struct NetworkSetVisitor;

    impl<'de> Visitor<'de> for NetworkSetVisitor {
        type Value = NetworkSetParams;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("struct NetworkSetParams")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NetworkSetParams, A::Error> {
            let mut network: Option<String> = None;
            let mut name: Option<Option<String>> = None;
            let mut secret: Option<Option<WipedString>> = None;
            let mut peers: Option<Option<Vec<String>>> = None;
            let mut address: Option<Option<String>> = None;
            let mut hostname: Option<Option<String>> = None;
            let mut relay: Option<Option<String>> = None;
            while let Some(Key(key)) = map.next_key_seed(KeySeed(NETWORK_SET_FIELDS))? {
                match key {
                    Some("network") => once(&mut map, &mut network, "network")?,
                    Some("name") => once(&mut map, &mut name, "name")?,
                    Some("secret") => once(&mut map, &mut secret, "secret")?,
                    Some("peers") => once(&mut map, &mut peers, "peers")?,
                    Some("address") => once(&mut map, &mut address, "address")?,
                    Some("hostname") => once(&mut map, &mut hostname, "hostname")?,
                    Some("relay") => once(&mut map, &mut relay, "relay")?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            let network = network.ok_or_else(|| de::Error::missing_field("network"))?;
            Ok(NetworkSetParams {
                network,
                name: name.flatten(),
                secret: secret.flatten().map(WipedString::into_inner),
                peers: peers.flatten(),
                address: address.flatten(),
                hostname: hostname.flatten(),
                relay: relay.flatten(),
            })
        }
    }
}

/// A message from the service to the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMsg {
    /// A progress update sent before the final reply.
    #[serde(rename = "update")]
    Update {
        /// The update body as a pre-encoded CBOR byte string.
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// The final reply for a command invocation.
    #[serde(rename = "final")]
    Final {
        /// Whether the command completed with success.
        ok: bool,
        /// The result body as a pre-encoded CBOR byte string (present when
        /// `ok` is true).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "option_serde_bytes"
        )]
        result: Option<Vec<u8>>,
        /// The structured error (present when `ok` is false).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
        /// The build text of the Service that sent the reply.
        ///
        /// A Service of an earlier build sends no value. A reader of an
        /// earlier build skips the field. The text is boxed, so the
        /// message stays below the size bound of an error variant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<Box<str>>,
    },
}

/// A structured error carried in the final reply.
///
/// The `code` is a stable identifier for programmatic use. The `key` is a
/// Fluent message key for localized rendering. The `args` map holds the
/// substitution arguments for the message template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcError {
    /// A stable error code (e.g. `"no_link"`, `"unknown_command"`).
    pub code: String,
    /// A Fluent message key for client-side rendering.
    pub key: String,
    /// Substitution arguments for the message template.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

/// Errors from the IPC codec.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    /// The encoded message exceeds the size cap.
    #[error("message too large: {size} bytes (limit {limit})")]
    MessageTooLarge {
        /// The actual size.
        size: u32,
        /// The size limit.
        limit: u32,
    },

    /// The CBOR data is malformed or exceeds the recursion limit.
    #[error("CBOR decode error: {detail}")]
    CborDecode {
        /// A description of the decode failure.
        detail: String,
    },

    /// An I/O error during read or write.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The connection closed before a complete message arrived.
    #[error("connection closed")]
    ConnectionClosed,
}

/// Encode a value as a length-prefixed CBOR message.
///
/// Returns the framed bytes: a 4-byte big-endian length followed by the
/// CBOR payload. Returns [`CodecError::MessageTooLarge`] when the encoded
/// size exceeds [`MAX_MESSAGE_SIZE`].
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    let mut payload = Vec::new();
    ciborium::into_writer(value, &mut payload).map_err(|e| CodecError::CborDecode {
        detail: e.to_string(),
    })?;
    let len = payload.len();
    if len > MAX_MESSAGE_SIZE as usize {
        return Err(CodecError::MessageTooLarge {
            size: len as u32,
            limit: MAX_MESSAGE_SIZE,
        });
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Encode a serde value as CBOR bytes for embedding inside an envelope
/// field (`params`, `body`, or `result`).
pub fn encode_body<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| CodecError::CborDecode {
        detail: e.to_string(),
    })?;
    Ok(buf)
}

/// Decode CBOR bytes from an embedded envelope field into a typed value.
///
/// Uses the recursion-limited decoder for safety.
pub fn decode_body<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, CodecError> {
    ciborium::de::from_reader_with_recursion_limit(data, CBOR_RECURSION_LIMIT).map_err(|e| {
        CodecError::CborDecode {
            detail: e.to_string(),
        }
    })
}

/// Refuse CBOR bytes that hold an indefinite-length text or byte string.
///
/// RFC 8949 section 3 starts each data item with an initial byte. Its
/// high 3 bits are the major type, and its low 5 bits are the additional
/// information. Section 3.2.3 gives an indefinite-length string the major
/// type 2 (bytes) or 3 (text) with the additional information 31. The
/// check refuses each initial byte of that form.
///
/// The CBOR decoder joins the chunks of such a string in a plain buffer
/// that grows. A grow frees the old buffer unwiped. A key in that string
/// would thus stay in freed memory. No LoopTier client sends such a string.
///
/// The walk refuses two more forms. Each one could leave a plain copy, or
/// hide a later string from the walk:
///
/// - A reserved additional information (28 to 30, RFC 8949 section 3). The
///   walk cannot read past it, so a later string could hide there.
/// - A definite text (section 3.1, major type 3) that is not valid UTF-8.
///   The decoder keeps the valid start of such a text in a plain string,
///   and then fails.
///
/// Inside the first item, the decoder refuses both forms too. The walk
/// also refuses all three forms in bytes after the first item, which the
/// decoder does not read. No LoopTier client sends any of them.
///
/// The walk reads the initial bytes in their order. It skips the argument
/// bytes and the content of each definite string, and it copies no value.
/// The items inside an array, a map, or a tag follow their initial byte,
/// so the walk needs no stack. It also reads bytes after the first item.
/// The walk stops at an argument or a string past the end. The decode
/// refuses the bytes at that point too, and it reads no item after it.
pub fn refuse_indefinite_strings(cbor: &[u8]) -> Result<(), CodecError> {
    let mut at = 0usize;
    while let Some(&initial) = cbor.get(at) {
        let major = initial >> 5;
        let info = initial & 0x1f;
        let string = major == 2 || major == 3;
        if string && info == 31 {
            return Err(CodecError::CborDecode {
                detail: format!("indefinite-length string at byte {at}"),
            });
        }
        let width = match info {
            0..=23 | 31 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => {
                return Err(CodecError::CborDecode {
                    detail: format!("reserved additional information at byte {at}"),
                });
            }
        };
        let Some(argument) = cbor.get(at + 1..at + 1 + width) else {
            return Ok(());
        };
        at += 1 + width;
        if string {
            let len = if width == 0 {
                u64::from(info)
            } else {
                argument
                    .iter()
                    .fold(0u64, |len, byte| (len << 8) | u64::from(*byte))
            };
            match usize::try_from(len)
                .ok()
                .and_then(|len| at.checked_add(len))
            {
                Some(next) => {
                    let text = cbor.get(at..next);
                    if major == 3 && text.is_some_and(|text| std::str::from_utf8(text).is_err()) {
                        return Err(CodecError::CborDecode {
                            detail: format!("text that is not UTF-8 at byte {at}"),
                        });
                    }
                    at = next;
                }
                None => return Ok(()),
            }
        }
    }
    Ok(())
}

/// Read one length-prefixed message from a byte slice.
///
/// Returns the decoded value and the number of bytes consumed. Uses the
/// recursion-limited CBOR decoder.
pub fn decode_frame<T: serde::de::DeserializeOwned>(buf: &[u8]) -> Result<(T, usize), CodecError> {
    if buf.len() < 4 {
        return Err(CodecError::ConnectionClosed);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if len > MAX_MESSAGE_SIZE {
        return Err(CodecError::MessageTooLarge {
            size: len,
            limit: MAX_MESSAGE_SIZE,
        });
    }
    let total = 4 + len as usize;
    if buf.len() < total {
        return Err(CodecError::ConnectionClosed);
    }
    let payload = &buf[4..total];
    let value: T = ciborium::de::from_reader_with_recursion_limit(payload, CBOR_RECURSION_LIMIT)
        .map_err(|e| CodecError::CborDecode {
            detail: e.to_string(),
        })?;
    Ok((value, total))
}

/// Read one length-prefixed message from an async reader.
///
/// Reads the 4-byte length header, validates the size cap, reads the
/// payload, and decodes with the recursion-limited CBOR decoder.
pub async fn read_msg<T: serde::de::DeserializeOwned>(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<T, CodecError> {
    let payload = read_frame(reader).await?;
    let value: T =
        ciborium::de::from_reader_with_recursion_limit(payload.as_slice(), CBOR_RECURSION_LIMIT)
            .map_err(|e| CodecError::CborDecode {
                detail: e.to_string(),
            })?;
    Ok(value)
}

/// Read one length-prefixed frame from an async reader.
///
/// Reads the 4-byte length header, validates the size cap, and returns
/// the payload bytes. The caller decodes the payload with its own codec.
pub async fn read_frame(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<Vec<u8>, CodecError> {
    let mut payload = Vec::new();
    read_frame_into(reader, &mut payload).await?;
    Ok(payload)
}

/// Read one length-prefixed frame into `payload`, a buffer of the caller.
///
/// The call reads the 4-byte length header and validates the size cap.
/// It then sizes `payload` to the length and reads the payload bytes into
/// it. The old content of `payload` goes first. The caller owns the
/// buffer on every path, also after a partial read. A caller that must
/// wipe the bytes can thus wipe them after an error or a cancel too. The
/// reader of a request with a key is such a caller.
pub async fn read_frame_into(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
    payload: &mut Vec<u8>,
) -> Result<(), CodecError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CodecError::ConnectionClosed);
        }
        Err(e) => return Err(CodecError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_MESSAGE_SIZE {
        return Err(CodecError::MessageTooLarge {
            size: len,
            limit: MAX_MESSAGE_SIZE,
        });
    }
    payload.clear();
    payload.resize(len as usize, 0);
    match reader.read_exact(payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CodecError::ConnectionClosed);
        }
        Err(e) => return Err(CodecError::Io(e)),
    }
    Ok(())
}

/// Write one payload as a length-prefixed frame to an async writer.
///
/// The payload is one encoded message of the caller's codec. The call
/// checks the size cap, then writes the 4-byte length header and the
/// payload in one write.
pub async fn write_frame(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    payload: &[u8],
) -> Result<(), CodecError> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if len > MAX_MESSAGE_SIZE {
        return Err(CodecError::MessageTooLarge {
            size: len,
            limit: MAX_MESSAGE_SIZE,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await.map_err(CodecError::Io)
}

/// Write one length-prefixed message to an async writer.
///
/// Encodes the value as CBOR, checks the size cap, writes the 4-byte
/// length header followed by the payload.
pub async fn write_msg<T: Serialize>(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    value: &T,
) -> Result<(), CodecError> {
    let frame = encode_frame(value)?;
    writer.write_all(&frame).await.map_err(CodecError::Io)
}

// ---------------------------------------------------------------------------
// IpcError constructors
// ---------------------------------------------------------------------------

impl IpcError {
    /// Create an error with no arguments.
    pub fn simple(code: &str, key: &str) -> Self {
        Self {
            code: code.to_string(),
            key: key.to_string(),
            args: BTreeMap::new(),
        }
    }

    /// Create an error with arguments.
    pub fn with_args(code: &str, key: &str, args: BTreeMap<String, String>) -> Self {
        Self {
            code: code.to_string(),
            key: key.to_string(),
            args,
        }
    }
}

// ---------------------------------------------------------------------------
// Well-known error codes
// ---------------------------------------------------------------------------

/// Error code: no link with the target Point exists.
pub const ERR_NO_LINK: &str = "no_link";
/// Error code: the peer holds no grant on this Point.
pub const ERR_NO_GRANT: &str = "no_grant";
/// Error code: the Session drains and takes no new stream.
///
/// The opener retries the stream on the active Session of the peer.
pub const ERR_SESSION_DRAINING: &str = "session_draining";
/// Error code: no provider serves the asked capability.
pub const ERR_NO_PROVIDER: &str = "no_provider";
/// Error code: the point prefix argument is empty.
pub const ERR_PREFIX_EMPTY: &str = "prefix_empty";
/// Error code: the point prefix argument is too long.
pub const ERR_PREFIX_TOO_LONG: &str = "prefix_too_long";
/// Error code: the point prefix argument is too short.
pub const ERR_PREFIX_TOO_SHORT: &str = "prefix_too_short";
/// Error code: the point prefix argument is not base32.
pub const ERR_PREFIX_NOT_BASE32: &str = "prefix_not_base32";
/// Error code: a link request is already pending.
pub const ERR_ALREADY_PENDING: &str = "already_pending";
/// Error code: the target Point is already linked.
///
/// The local record of this Point holds the marker that the flow would
/// write. The command reports the link and stops with the zero exit
/// code.
pub const ERR_LINK_EXISTS: &str = "link_exists";
/// Error code: the peer reports a link that this Point does not hold.
///
/// The claim comes from the peer, and this Point cannot check it. The
/// command therefore reports a failure. The repair runs at the peer.
pub const ERR_PEER_LINK_EXISTS: &str = "peer_link_exists";
/// Error code: a cooldown is active after failed verifications.
pub const ERR_COOLDOWN_ACTIVE: &str = "cooldown_active";
/// Error code: the link request ID was not found.
pub const ERR_REQUEST_NOT_FOUND: &str = "request_not_found";
/// Error code: the request is in the wrong state.
pub const ERR_WRONG_STATE: &str = "wrong_state";
/// Error code: the verification pick was wrong.
pub const ERR_WRONG_PICK: &str = "wrong_pick";
/// Error code: the verification window expired.
pub const ERR_VERIFICATION_TIMEOUT: &str = "verification_timeout";
/// Error code: the peer binding check failed.
pub const ERR_PEER_BINDING_MISMATCH: &str = "peer_binding_mismatch";
/// Error code: the listener refused the connection of this device.
pub const ERR_PEER_REJECTED: &str = "peer_rejected";
/// Error code: no target found in the discovery result.
pub const ERR_TARGET_NOT_FOUND: &str = "target_not_found";
/// Error code: envelope version mismatch.
pub const ERR_VERSION_MISMATCH: &str = "version_mismatch";
/// Error code: unknown command.
pub const ERR_UNKNOWN_COMMAND: &str = "unknown_command";
/// Error code: the outbound dial to the peer failed.
pub const ERR_DIAL_FAILED: &str = "dial_failed";
/// Error code: no dial candidate answered inside the walk budget.
pub const ERR_DIAL_WALK_TIMEOUT: &str = "dial_walk_timeout";
/// Error code: the network name is not in the registry.
pub const ERR_UNKNOWN_NETWORK: &str = "unknown_network";
/// Error code: `network peers` was called with `local`.
pub const ERR_PEERS_LOCAL: &str = "peers_local";
/// Error code: a profile with this name already exists.
pub const ERR_DUPLICATE_NAME: &str = "duplicate_name";
/// Error code: the network add join failed.
pub const ERR_JOIN_FAILED: &str = "join_failed";
/// Error code: the Point already holds a profile of a type that allows
/// one profile only.
pub const ERR_NETWORK_TYPE_EXISTS: &str = "network_type_exists";
/// Error code: a link command names a network of a type that carries
/// no link, such as a Tailcat network.
pub const ERR_NETWORK_TYPE_UNSUPPORTED: &str = "network_type_unsupported";
/// Error code: the command needs a network profile with its enabled
/// flag, and the profile is stopped.
pub const ERR_NETWORK_STOPPED: &str = "network_stopped";
/// Error code: the login of a network node failed. No login URL came
/// inside the deadline, or the control server refused the key.
pub const ERR_LOGIN_FAILED: &str = "login_failed";
/// Error code: the wait of a login passed the bound of the client. The
/// login stays in flight on the node.
pub const ERR_LOGIN_TIMEOUT: &str = "login_timeout";
/// Error code: the control server did not accept the logout of a node.
/// The node key stays valid.
pub const ERR_LOGOUT_FAILED: &str = "logout_failed";
/// Error code: the node of a network needs a login or the approval of
/// an admin before it can join.
pub const ERR_NEEDS_AUTH: &str = "needs_auth";
/// Error code: the working directory of the command does not exist.
pub const ERR_CWD_MISSING: &str = "cwd_missing";
/// Error code: the Service user cannot read the working directory.
pub const ERR_CWD_UNREADABLE: &str = "cwd_unreadable";
/// Error code: the Target could not start the process.
pub const ERR_SPAWN_FAILED: &str = "spawn_failed";
/// Error code: the Session to the Target ended during the command.
pub const ERR_SESSION_LOST: &str = "session_lost";
/// Error code: no entry of the process registry holds that identifier.
///
/// An identifier that no entry holds, and an entry that already left
/// the registry, both give this code.
pub const ERR_PROCESS_NOT_FOUND: &str = "process_not_found";
/// Error code: the named network has no path to the Point.
///
/// No candidate of that network exists, or every candidate failed. The
/// args name the network and the networks that have a path.
pub const ERR_NO_PATH_ON_NETWORK: &str = "no_path_on_network";
/// The message key of [`ERR_NO_PATH_ON_NETWORK`].
pub const KEY_NO_PATH_ON_NETWORK: &str = "error-no-path-on-network";
/// Error code: the live Session runs over another network.
///
/// The Session carries an open stream, so the Service keeps it. The
/// args name the network of the live Session.
pub const ERR_SESSION_ON_OTHER_NETWORK: &str = "session_on_other_network";
/// The message key of [`ERR_SESSION_ON_OTHER_NETWORK`].
pub const KEY_SESSION_ON_OTHER_NETWORK: &str = "error-session-on-other-network";
/// Error code: the peer answered with another wire version.
///
/// The dial ended at the version answer of the peer, before TLS. The
/// args are [`PEER_VERSION_OURS`], [`PEER_VERSION_THEIRS`], and
/// [`PEER_VERSION_UPGRADE`].
pub const ERR_PEER_VERSION: &str = "peer_version";
/// The message key of [`ERR_PEER_VERSION`].
pub const KEY_PEER_VERSION: &str = "error-peer-version";
/// The arg of [`ERR_PEER_VERSION`] that holds the wire version of this
/// Point, as a decimal number.
pub const PEER_VERSION_OURS: &str = "ours";
/// The arg of [`ERR_PEER_VERSION`] that holds the wire version of the
/// peer, as a decimal number.
pub const PEER_VERSION_THEIRS: &str = "theirs";
/// The arg of [`ERR_PEER_VERSION`] that names the Point to upgrade:
/// [`UPGRADE_SELF`] or [`UPGRADE_PEER`].
pub const PEER_VERSION_UPGRADE: &str = "upgrade";
/// The value of [`PEER_VERSION_UPGRADE`] when this Point has the lower
/// wire version.
pub const UPGRADE_SELF: &str = "self";
/// The value of [`PEER_VERSION_UPGRADE`] when the peer has the lower
/// wire version.
pub const UPGRADE_PEER: &str = "peer";

/// Error code: the clipboard of the Point holds no item.
pub const ERR_CLIPBOARD_EMPTY: &str = "empty";
/// Error code: the item holds an image and no text, and the client
/// asked for text.
pub const ERR_IMAGE_ONLY: &str = "image_only";
/// Error code: the text is not valid UTF-8.
pub const ERR_NOT_TEXT: &str = "not_text";
/// Error code: the image is not a PNG.
pub const ERR_NOT_PNG: &str = "not_png";
/// Error code: the hash of the received bytes differs from the sent hash.
///
/// The clipboard and the files capability share this code. Each maps
/// it to its own catalog key.
pub const ERR_HASH_MISMATCH: &str = "hash_mismatch";
/// Error code: the Point has no display session.
pub const ERR_NO_DISPLAY: &str = "no_display";
/// Error code: the display of the Point offers no data-control protocol,
/// and the X11 fallback failed too.
pub const ERR_NO_DATA_CONTROL: &str = "no_data_control";
/// Error code: the system refused the pasteboard read.
pub const ERR_PASTEBOARD_DENIED: &str = "pasteboard_denied";
/// Error code: the platform refused the clipboard for each of its tries.
pub const ERR_CLIPBOARD_BUSY: &str = "clipboard_busy";

/// Every error code of the clipboard capability.
///
/// Each code crosses the wire and the IPC surface unchanged. The client
/// prints the catalog line of the code and exits with
/// [`EXIT_CODE_ERROR`].
pub const CLIPBOARD_ERROR_CODES: &[&str] = &[
    ERR_CLIPBOARD_EMPTY,
    ERR_IMAGE_ONLY,
    ERR_NOT_TEXT,
    ERR_NOT_PNG,
    ERR_HASH_MISMATCH,
    ERR_NO_DISPLAY,
    ERR_NO_DATA_CONTROL,
    ERR_PASTEBOARD_DENIED,
    ERR_CLIPBOARD_BUSY,
];

/// The message key of one clipboard error code.
///
/// A code outside [`CLIPBOARD_ERROR_CODES`] gives nothing.
pub fn clipboard_error_key(code: &str) -> Option<&'static str> {
    let key = match code {
        ERR_CLIPBOARD_EMPTY => "error-clipboard-empty",
        ERR_IMAGE_ONLY => "error-clipboard-image-only",
        ERR_NOT_TEXT => "error-clipboard-not-text",
        ERR_NOT_PNG => "error-clipboard-not-png",
        ERR_HASH_MISMATCH => "error-clipboard-hash-mismatch",
        ERR_NO_DISPLAY => "error-clipboard-no-display",
        ERR_NO_DATA_CONTROL => "error-clipboard-no-data-control",
        ERR_PASTEBOARD_DENIED => "error-clipboard-pasteboard-denied",
        ERR_CLIPBOARD_BUSY => "error-clipboard-busy",
        _ => return None,
    };
    Some(key)
}

/// Error code of the agent capability: an Agent with the ID exists.
pub const ERR_DUPLICATE_AGENT: &str = "duplicate_agent";
/// Error code of the agent capability: no Agent holds the ID.
pub const ERR_UNKNOWN_AGENT: &str = "unknown_agent";
/// Error code of the agent capability: a session of the Agent runs, so
/// the removal waits for its end.
pub const ERR_AGENT_BUSY: &str = "agent_busy";
/// Error code of the agent capability: the type word is not a type of
/// this build.
pub const ERR_UNKNOWN_TYPE: &str = "unknown_type";
/// Error code of the agent capability: the Agent registry file does not
/// parse. No command rewrites it.
pub const ERR_AGENT_REGISTRY_INVALID: &str = "agent_registry_invalid";
/// Error code: a parameter of a command breaks its rule. The `detail`
/// argument names the item.
pub const ERR_INVALID_PARAMS: &str = "invalid_params";

/// Error code of an Agent session: the probe of the executable failed.
/// The `detail` argument holds the probe result.
pub const ERR_AGENT_UNAVAILABLE: &str = "agent_unavailable";
/// Error code of an Agent session: the pty took no more bytes for 5 s.
pub const ERR_INPUT_STALLED: &str = "input_stalled";
/// Error code of an Agent session: `send` or `interrupt` on an ended
/// session. The line names `agent session attach`.
pub const ERR_SESSION_ENDED: &str = "session_ended";
/// Error code of an Agent session: a custom Agent has no resume form.
pub const ERR_NO_RESUME_FORM: &str = "no_resume_form";
/// Error code of an Agent session: the record holds no native session
/// ID, so no resume runs.
pub const ERR_NATIVE_ID_UNKNOWN: &str = "native_id_unknown";
/// Error code of the branch step: the directory is no git work tree.
pub const ERR_NOT_A_GIT_TREE: &str = "not_a_git_tree";
/// Error code of the branch step: the tree holds tracked changes.
pub const ERR_TREE_DIRTY: &str = "tree_dirty";
/// Error code of the branch step: no branch of that name exists. The
/// `detail` argument lists the branches.
pub const ERR_BRANCH_NOT_FOUND: &str = "branch_not_found";
/// Error code of the branch step: a git call failed, or it passed its
/// bound. The `detail` argument holds the text of git, or the call name
/// and the word `timeout`.
pub const ERR_CHECKOUT_FAILED: &str = "checkout_failed";
/// The detail of [`ERR_CHECKOUT_FAILED`] for a checkout that passed its
/// bound. The tree can then be between two branches.
pub const DETAIL_CHECKOUT_TIMEOUT: &str = "checkout: timeout";
/// Error code of the branch step: no `git` is on the search path of the
/// Service.
pub const ERR_GIT_UNAVAILABLE: &str = "git_unavailable";
/// Warning code of `agent session list --all`: the store of one Agent
/// did not read. The `detail` holds the path or the command.
pub const ERR_STORE_UNREADABLE: &str = "store_unreadable";
/// Warning code of `agent session list --all`: the list leaves out the
/// older saved sessions of one Agent. The `detail` holds their count as
/// a decimal number.
pub const WARN_SAVED_LEFT_OUT: &str = "saved_left_out";

/// The error codes of the Agent sessions, each with its message key.
pub const AGENT_SESSION_ERROR_CODES: &[(&str, &str)] = &[
    (ERR_AGENT_UNAVAILABLE, "error-agent-unavailable"),
    (ERR_INPUT_STALLED, "error-agent-input-stalled"),
    (ERR_SESSION_ENDED, "error-agent-session-ended"),
    (ERR_NO_RESUME_FORM, "error-agent-no-resume-form"),
    (ERR_NATIVE_ID_UNKNOWN, "error-agent-native-id-unknown"),
    (ERR_NOT_A_GIT_TREE, "error-agent-not-a-git-tree"),
    (ERR_TREE_DIRTY, "error-agent-tree-dirty"),
    (ERR_BRANCH_NOT_FOUND, "error-agent-branch-not-found"),
    (ERR_CHECKOUT_FAILED, "error-agent-checkout-failed"),
    (ERR_GIT_UNAVAILABLE, "error-agent-git-unavailable"),
    (ERR_STORE_UNREADABLE, "msg-agent-store-warning"),
];

/// The message key of a checkout that passed its bound.
pub const KEY_CHECKOUT_TIMEOUT: &str = "error-agent-checkout-timeout";
/// The message key of a branch name that starts with `-`.
pub const KEY_BRANCH_NAME: &str = "error-agent-branch-name";

/// The message key of one error code of the Agent sessions.
///
/// A code outside [`AGENT_SESSION_ERROR_CODES`] gives nothing.
pub fn agent_session_error_key(code: &str) -> Option<&'static str> {
    AGENT_SESSION_ERROR_CODES
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, key)| *key)
}

/// The message key of one error of the Agent sessions, by its code and
/// its detail.
///
/// Two errors have a line of their own. A checkout that passed its bound
/// names the tree between two branches. A `branch_not_found` without a
/// branch list names the refused branch name. Every other error takes
/// the key of its code.
pub fn agent_session_error_key_for(code: &str, detail: Option<&str>) -> Option<&'static str> {
    match (code, detail) {
        (ERR_CHECKOUT_FAILED, Some(DETAIL_CHECKOUT_TIMEOUT)) => Some(KEY_CHECKOUT_TIMEOUT),
        (ERR_BRANCH_NOT_FOUND, None) => Some(KEY_BRANCH_NAME),
        _ => agent_session_error_key(code),
    }
}

/// Error code of the files capability: the path does not exist.
pub const ERR_NOT_FOUND: &str = "not_found";
/// Error code of the files capability: the name exists.
pub const ERR_EXISTS: &str = "exists";
/// Error code of the files capability: the path is no file.
pub const ERR_NOT_A_FILE: &str = "not_a_file";
/// Error code of the files capability: the path is no folder.
pub const ERR_NOT_A_FOLDER: &str = "not_a_folder";
/// Error code of the files capability: the folder is not empty.
pub const ERR_NOT_EMPTY: &str = "not_empty";
/// Error code of the files capability: a FIFO, a device node, or a socket.
pub const ERR_SPECIAL_FILE: &str = "special_file";
/// Error code of the files capability: the system refused the access
/// with `EACCES`.
pub const ERR_PERMISSION_DENIED: &str = "permission_denied";
/// Error code of the files capability: macOS refused the access to a
/// protected location with `EPERM`.
pub const ERR_PROTECTED_FOLDER: &str = "protected_folder";
/// Error code of the files capability: the disk is full.
pub const ERR_NO_SPACE: &str = "no_space";
/// Error code of the files capability: the name is not valid on the
/// Target.
pub const ERR_NAME_INVALID: &str = "name_invalid";
/// Error code of the files capability: another error of the system.
///
/// The `errno` argument holds the error number.
pub const ERR_IO_ERROR: &str = "io_error";
/// Reason of a skipped entry of a removal: the folder lies deeper than
/// the walk opens. The folder and the folders above it stay.
pub const ERR_TOO_DEEP: &str = "too_deep";

/// Error code of the files capability: the Target sent nothing inside
/// the bound of one wait.
///
/// The Service ends the command and closes its stream. The Session
/// stays.
pub const ERR_TARGET_SILENT: &str = "target_silent";
/// The message key of [`ERR_TARGET_SILENT`].
pub const KEY_TARGET_SILENT: &str = "error-file-target-silent";

/// Error code of a watch: the event queue of the watch was full.
///
/// The Service ends that watch alone. The client prints the lost line
/// with this reason and exits 1. A new watch gives a fresh state.
pub const ERR_WATCH_LAGGED: &str = "watch_lagged";
/// The message key of [`ERR_WATCH_LAGGED`].
pub const KEY_WATCH_LAGGED: &str = "error-watch-lagged";

/// The argument of a files error that names the path.
pub const FILE_ARG_PATH: &str = "path";
/// The argument of an `io_error` that holds the error number.
pub const FILE_ARG_ERRNO: &str = "errno";

/// The message key of one error code of the files capability.
///
/// A code outside the files capability gives nothing.
pub fn file_error_key(code: &str) -> Option<&'static str> {
    Some(match code {
        ERR_NOT_FOUND => "error-file-not-found",
        ERR_EXISTS => "error-file-exists",
        ERR_NOT_A_FILE => "error-file-not-a-file",
        ERR_NOT_A_FOLDER => "error-file-not-a-folder",
        ERR_NOT_EMPTY => "error-file-not-empty",
        ERR_SPECIAL_FILE => "error-file-special",
        ERR_PERMISSION_DENIED => "error-file-permission-denied",
        ERR_PROTECTED_FOLDER => "error-file-protected-folder",
        ERR_NO_SPACE => "error-file-no-space",
        ERR_NAME_INVALID => "error-file-name-invalid",
        ERR_HASH_MISMATCH => "error-file-hash-mismatch",
        ERR_IO_ERROR => "error-file-io",
        ERR_TARGET_SILENT => KEY_TARGET_SILENT,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Well-known command names
// ---------------------------------------------------------------------------

/// Command name: query the full status overview.
pub const CMD_STATUS: &str = "status";
/// Command name: query the service state and uptime.
pub const CMD_SERVICE_INFO: &str = "service_info";
/// Command name: query the local device identity.
pub const CMD_SELF: &str = "self";
/// Command name: discover peers on a network.
pub const CMD_DISCOVER: &str = "discover";
/// Command name: send ping probes to a peer.
pub const CMD_PING: &str = "ping";
/// Command name: list the connection paths to a peer.
pub const CMD_PATHS: &str = "paths";
/// Command name: start a link request.
pub const CMD_CONTROL_REQUEST: &str = "control_request";
/// Command name: query the status of a link request.
pub const CMD_CONTROL_STATUS: &str = "control_status";
/// Command name: cancel a pending link request.
pub const CMD_CONTROL_CANCEL: &str = "control_cancel";
/// Command name: list the Points that this Point controls.
pub const CMD_CONTROL_LIST: &str = "control_list";
/// Command name: list inbound link requests.
pub const CMD_GRANT_REQUESTS: &str = "grant_requests";
/// Command name: allow an inbound link request.
pub const CMD_GRANT_ALLOW: &str = "grant_allow";
/// Command name: deny an inbound link request.
pub const CMD_GRANT_DENY: &str = "grant_deny";
/// Command name: list the Points that hold a grant on this Point.
pub const CMD_GRANT_LIST: &str = "grant_list";
/// Command name: show one Point that holds a grant on this Point.
pub const CMD_GRANT_SHOW: &str = "grant_show";
/// Command name: grant control of this Point to another Point.
pub const CMD_GRANT_ADD: &str = "grant_add";
/// Command name: revoke the grant of one Point.
pub const CMD_GRANT_REVOKE: &str = "grant_revoke";
/// Command name: remove a linked Point.
pub const CMD_POINT_REMOVE: &str = "point_remove";
/// Command name: list all network profiles.
pub const CMD_NETWORK_LIST: &str = "network_list";
/// Command name: show the local network status.
pub const CMD_NETWORK_LOCAL: &str = "network_local";
/// Command name: show one network profile detail.
pub const CMD_NETWORK_SHOW: &str = "network_show";
/// Command name: list the overlay peers of a network.
pub const CMD_NETWORK_PEERS: &str = "network_peers";
/// Command name: add a network profile.
pub const CMD_NETWORK_ADD: &str = "network_add";
/// Command name: change the settings of a network profile.
///
/// A change on a profile with the enabled flag restarts its instance.
pub const CMD_NETWORK_SET: &str = "network_set";
/// Command name: start the instance of a stopped network profile.
pub const CMD_NETWORK_UP: &str = "network_up";
/// Command name: stop the instance of a network profile and mark it.
pub const CMD_NETWORK_DOWN: &str = "network_down";
/// Command name: restart the instance of an enabled network profile.
pub const CMD_NETWORK_RECONNECT: &str = "network_reconnect";
/// Command name: remove a network profile with its state and hints.
pub const CMD_NETWORK_REMOVE: &str = "network_remove";
/// Command name: log the node of a network profile in.
///
/// The reply is a stream. One [`NetworkLoginUpdate::AuthUrl`] update
/// comes when the node has a login URL. One
/// [`NetworkLoginUpdate::State`] update follows per state change. The
/// final carries [`NetworkLoginResult`]. The Service ends its wait when
/// the client closes the connection, and the node keeps the login.
pub const CMD_NETWORK_LOGIN: &str = "network_login";
/// Command name: log the node of a network profile out.
///
/// The control server expires the node key. The reply is one final
/// with [`NetworkLifecycleResult`].
pub const CMD_NETWORK_LOGOUT: &str = "network_logout";
/// Command name: run one command on a Point.
///
/// The reply is a stream: zero or more updates and one final.
pub const CMD_TERMINAL_EXEC: &str = "terminal_exec";
/// Command name: create a terminal session on a Point.
///
/// Without an attach the reply is one final. With an attach the reply
/// is a stream, as for [`CMD_TERMINAL_ATTACH`].
pub const CMD_TERMINAL_NEW: &str = "terminal_new";
/// Command name: attach to a terminal session on a Point.
///
/// The reply is a stream. Each update carries one body of the session
/// protocol, unchanged. Each input of the client carries one body of the
/// session protocol too. That body holds keys, a size, a scrollback
/// fetch, a continue, or a detach.
pub const CMD_TERMINAL_ATTACH: &str = "terminal_attach";
/// Command name: list the terminal sessions of a Point.
pub const CMD_TERMINAL_LIST: &str = "terminal_list";
/// Command name: show one terminal session of a Point with its clients.
pub const CMD_TERMINAL_SHOW: &str = "terminal_show";
/// Command name: stop one terminal session of a Point.
///
/// The Target closes the pty of the session. The reply names how the
/// shell ended, or the process ID of a shell that still runs.
pub const CMD_TERMINAL_STOP: &str = "terminal_stop";
/// Command name: read the result of an asynchronous exec child once.
///
/// The reply is a stream, as for [`CMD_TERMINAL_EXEC`]: output updates,
/// then the final with the exit status.
pub const CMD_TERMINAL_RESULT: &str = "terminal_result";
/// Command name: move the session holder of a Point to a new binary in
/// place.
///
/// The params are [`HolderRestartParams`], and the final carries
/// [`HolderRestartResult`]. The holder keeps its process, and every
/// session keeps its shell, its screen, and its scrollback.
pub const CMD_HOLDER_RESTART: &str = "holder_restart";
/// Command name: end the session holder of a Point and every session.
///
/// The params are [`HolderStopParams`], and the final carries
/// [`HolderStopResult`].
pub const CMD_HOLDER_STOP: &str = "holder_stop";
/// Command name: list the processes that the Service runs.
pub const CMD_PROCESS_LIST: &str = "process_list";
/// Command name: show one process that the Service runs.
pub const CMD_PROCESS_SHOW: &str = "process_show";
/// Command name: stop one process that the Service runs.
pub const CMD_PROCESS_STOP: &str = "process_stop";
/// Command name: read the clipboard item of a Point.
///
/// The reply is a stream: one `item` update, `chunk` updates, one `end`
/// update, and one empty final.
pub const CMD_CLIPBOARD_GET: &str = "clipboard_get";
/// Command name: write a clipboard item on a Point.
///
/// The client sends `chunk` inputs and one `end` input after the
/// request. The final carries the change sequence of the Target.
pub const CMD_CLIPBOARD_SET: &str = "clipboard_set";
/// Command name: watch the clipboard of a Point.
///
/// The reply is a stream. `ready` comes first, then one `item` update
/// for each item. Each type of the item then gets its `chunk` updates
/// and one `end` update. An item that the Target does not show sends its `item` update
/// alone: a concealed or transient item without `include_concealed`. A
/// change that the Target passed over sends one `skip` update. The watch
/// runs until the client closes the connection. A final comes only when
/// the Target or the Session ends the watch, and it carries the error.
pub const CMD_CLIPBOARD_WATCH: &str = "clipboard_watch";
/// Command name: list one folder of a Point.
///
/// The reply streams one update per part of the listing, then a final.
pub const CMD_FILE_LS: &str = "file_ls";
/// Command name: describe one path of a Point.
pub const CMD_FILE_STAT: &str = "file_stat";
/// Command name: read one file of a Point to the standard output.
///
/// The reply streams the updates of [`FileReadUpdate`], then a final
/// with [`FileReadResult`].
pub const CMD_FILE_CAT: &str = "file_cat";
/// Command name: read one file of a Point into a local file.
///
/// The reply is the reply of [`CMD_FILE_CAT`]. The command line writes
/// the local file.
pub const CMD_FILE_GET: &str = "file_get";
/// Command name: write one local file, or stdin, to a file of a Point.
///
/// The reply streams one [`FilePutUpdate`]. The client then sends the
/// bytes as [`FilePutInput`] messages. The final carries
/// [`FilePutResult`].
pub const CMD_FILE_PUT: &str = "file_put";
/// Command name: make one folder on a Point.
///
/// The reply is one final with [`FileManageResult::Done`].
pub const CMD_FILE_MKDIR: &str = "file_mkdir";
/// Command name: create an empty file on a Point, or set its time to now.
///
/// The reply is one final with [`FileManageResult::Done`].
pub const CMD_FILE_TOUCH: &str = "file_touch";
/// Command name: rename or move one path on a Point.
///
/// The reply is one final with [`FileManageResult::Done`], or with
/// [`FileManageResult::Plan`] for a dry run.
pub const CMD_FILE_MV: &str = "file_mv";
/// Command name: remove one path on a Point.
///
/// A removal sends one [`FileRmUpdate::Removing`] update, then one final
/// with [`FileManageResult::Removed`]. A dry run sends one final with
/// [`FileManageResult::Plan`]. The client may send one [`StopInput`]: the
/// Target then stops before its next entry.
pub const CMD_FILE_RM: &str = "file_rm";
/// Command name: list the Agents of a Point with their availability.
pub const CMD_AGENT_LIST: &str = "agent_list";
/// Command name: show one Agent of a Point.
pub const CMD_AGENT_SHOW: &str = "agent_show";
/// Command name: add one Agent to the registry of a Point.
pub const CMD_AGENT_ADD: &str = "agent_add";
/// Command name: change the fields of one Agent of a Point.
pub const CMD_AGENT_SET: &str = "agent_set";
/// Command name: remove one Agent from the registry of a Point.
pub const CMD_AGENT_REMOVE: &str = "agent_remove";
/// Command name: start an Agent session on a Point.
///
/// The params are [`AgentSessionNewParams`]. Without `attach` the final
/// carries [`AgentSessionNewResult`]. With it the reply is the stream of
/// [`CMD_TERMINAL_ATTACH`] after one update of [`AgentSessionResumed`].
pub const CMD_AGENT_SESSION_NEW: &str = "agent_session_new";
/// Command name: attach to an Agent session of a Point.
///
/// The params are [`AgentSessionAttachParams`]. The reply is the stream
/// of [`CMD_TERMINAL_ATTACH`]. Its first update is [`AgentSessionResumed`].
pub const CMD_AGENT_SESSION_ATTACH: &str = "agent_session_attach";
/// Command name: list the Agent sessions of a Point.
pub const CMD_AGENT_SESSION_LIST: &str = "agent_session_list";
/// Command name: show one Agent session of a Point.
pub const CMD_AGENT_SESSION_SHOW: &str = "agent_session_show";
/// Command name: write a prompt into the input of an Agent session.
pub const CMD_AGENT_SESSION_SEND: &str = "agent_session_send";
/// Command name: send the interrupt key of the type to an Agent session.
pub const CMD_AGENT_SESSION_INTERRUPT: &str = "agent_session_interrupt";
/// Command name: stop one Agent session of a Point.
pub const CMD_AGENT_SESSION_STOP: &str = "agent_session_stop";
/// Command name: follow the state of one read command.
///
/// The params are [`WatchParams`]. The reply is a stream. The first
/// update is [`WatchUpdate::Snapshot`] with the result body of the
/// embedded command. Then one [`WatchUpdate::Change`] follows per
/// change event of the Service. The watch runs until the client closes
/// the connection. A final comes only when the Service ends the watch
/// with an error: the code of the command, or [`ERR_WATCH_LAGGED`].
pub const CMD_WATCH: &str = "watch";

/// The commands that [`CMD_WATCH`] serves.
///
/// A `cmd` outside this list gets the unknown-command error.
pub const WATCH_COMMANDS: &[&str] = &[
    CMD_STATUS,
    CMD_PATHS,
    CMD_PROCESS_LIST,
    CMD_TERMINAL_LIST,
    CMD_CONTROL_LIST,
    CMD_GRANT_LIST,
    CMD_GRANT_REQUESTS,
    CMD_NETWORK_LOCAL,
    CMD_NETWORK_PEERS,
    CMD_AGENT_SESSION_LIST,
];

/// Every request kind of the IPC surface.
///
/// The router of the Service reads this list before it dispatches a
/// request. A name outside the list gets the unknown-command error, so
/// a kind that leaves the list leaves the IPC surface. The surface test
/// reads the same list, and a new kind therefore needs one entry only.
pub const REQUEST_KINDS: &[&str] = &[
    CMD_STATUS,
    CMD_SERVICE_INFO,
    CMD_SELF,
    CMD_DISCOVER,
    CMD_PING,
    CMD_PATHS,
    CMD_CONTROL_REQUEST,
    CMD_CONTROL_STATUS,
    CMD_CONTROL_CANCEL,
    CMD_CONTROL_LIST,
    CMD_GRANT_REQUESTS,
    CMD_GRANT_ALLOW,
    CMD_GRANT_DENY,
    CMD_GRANT_LIST,
    CMD_GRANT_SHOW,
    CMD_GRANT_ADD,
    CMD_GRANT_REVOKE,
    CMD_POINT_REMOVE,
    CMD_NETWORK_LIST,
    CMD_NETWORK_LOCAL,
    CMD_NETWORK_SHOW,
    CMD_NETWORK_PEERS,
    CMD_NETWORK_ADD,
    CMD_NETWORK_SET,
    CMD_NETWORK_UP,
    CMD_NETWORK_DOWN,
    CMD_NETWORK_RECONNECT,
    CMD_NETWORK_REMOVE,
    CMD_NETWORK_LOGIN,
    CMD_NETWORK_LOGOUT,
    CMD_TERMINAL_EXEC,
    CMD_TERMINAL_NEW,
    CMD_TERMINAL_ATTACH,
    CMD_TERMINAL_LIST,
    CMD_TERMINAL_SHOW,
    CMD_TERMINAL_STOP,
    CMD_TERMINAL_RESULT,
    CMD_HOLDER_RESTART,
    CMD_HOLDER_STOP,
    CMD_PROCESS_LIST,
    CMD_PROCESS_SHOW,
    CMD_PROCESS_STOP,
    CMD_CLIPBOARD_GET,
    CMD_CLIPBOARD_SET,
    CMD_CLIPBOARD_WATCH,
    CMD_FILE_LS,
    CMD_FILE_STAT,
    CMD_FILE_CAT,
    CMD_FILE_GET,
    CMD_FILE_PUT,
    CMD_FILE_MKDIR,
    CMD_FILE_TOUCH,
    CMD_FILE_MV,
    CMD_FILE_RM,
    CMD_AGENT_LIST,
    CMD_AGENT_SHOW,
    CMD_AGENT_ADD,
    CMD_AGENT_SET,
    CMD_AGENT_REMOVE,
    CMD_AGENT_SESSION_NEW,
    CMD_AGENT_SESSION_ATTACH,
    CMD_AGENT_SESSION_LIST,
    CMD_AGENT_SESSION_SHOW,
    CMD_AGENT_SESSION_SEND,
    CMD_AGENT_SESSION_INTERRUPT,
    CMD_AGENT_SESSION_STOP,
    CMD_WATCH,
];

// ---------------------------------------------------------------------------
// ServerMsg constructors
// ---------------------------------------------------------------------------

impl ServerMsg {
    /// Build a success final with an encoded result body.
    pub fn ok_result(result: Vec<u8>) -> Self {
        ServerMsg::Final {
            ok: true,
            result: Some(result),
            error: None,
            build: None,
        }
    }

    /// Build a success final with no result body.
    pub fn ok_empty() -> Self {
        ServerMsg::Final {
            ok: true,
            result: None,
            error: None,
            build: None,
        }
    }

    /// Build an error final from an [`IpcError`].
    pub fn err(error: IpcError) -> Self {
        ServerMsg::Final {
            ok: false,
            result: None,
            error: Some(error),
            build: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Body types — typed structures for each command's params and result
// ---------------------------------------------------------------------------

/// Parameters for the `discover` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverParams {
    /// The network to browse. Only `"local"` is supported.
    pub network: String,
}

/// Parameters for a command that names one Point.
///
/// `ping`, `paths`, `point_remove`, `grant_show`, and `grant_revoke`
/// take this body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `control_request` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequestParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The overlay network name (for overlay link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The overlay peer address (for overlay link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
}

/// Parameters for the `grant_add` command.
///
/// `point` is a prefix or a full Device ID on the local network. On the
/// overlay path it is the peer candidate, and `peer` holds the same
/// text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantAddParams {
    /// A prefix or full Device ID of the Point that gains control.
    pub point: String,
    /// The overlay network name (for an overlay peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The overlay peer address or hostname (for an overlay peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
}

/// Parameters for the `control_status` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlStatusParams {
    /// The request ID (8 hex characters), or empty for the current.
    pub id: Option<String>,
}

/// Parameters for a command that names one identifier.
///
/// `control_cancel`, `grant_deny`, `process_show`, and `process_stop`
/// take this body. The value is a request ID or a process ID, and both
/// hold 8 hex characters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdParams {
    /// The request ID or the process ID (8 hex characters).
    pub id: String,
}

/// Input body for the verification card pick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PickInput {
    /// The chosen card index (0-based: 0, 1, or 2).
    pub pick: usize,
}

/// An update sent during the `control_request` flow.
///
/// The service streams these to the client so the client can render the
/// emoji verification display. The triple is the requester's own emoji
/// indices; the requester legitimately shows them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequestUpdate {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The phase of the link flow.
    pub phase: String,
    /// The verification triple (3 emoji indices, 0..63). Present only
    /// when `phase` is `"verifying"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triple: Option<Vec<u8>>,
    /// Seconds remaining in the current window.
    pub remaining_secs: u64,
    /// The short Device ID of the peer (learned from the handshake).
    /// Present on overlay paths where the identity is discovered, not
    /// known in advance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_short_id: Option<String>,
}

/// The result returned when the `control_request` flow completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequestResult {
    /// The request ID.
    pub id: String,
    /// The peer's short (12-character) Device ID.
    pub peer_short_id: String,
    /// Whether the link was made.
    pub linked: bool,
    /// The final state label.
    pub state: String,
}

/// The fields returned by `point self`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfInfo {
    /// The full 52-character Device ID.
    pub device_id: String,

    /// The display name.
    pub display_name: String,

    /// The public key as a lowercase base32 string (no padding).
    pub public_key: String,

    /// Whether this device can control others.
    pub can_control: bool,

    /// Whether this device can be controlled by others.
    pub can_be_controlled: bool,

    /// The capability list. Empty until capabilities are implemented.
    pub capabilities: Vec<String>,

    /// Where the private key of this device lives.
    ///
    /// The values are `software` and `secure-enclave`. The field is
    /// additive. A service that does not know it sends no value, and the
    /// default is then the empty string. A client that does not know the
    /// field ignores it.
    #[serde(default)]
    pub key_residency: String,
}

/// The result of a `Discover` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverResult {
    /// The discovered peers.
    pub points: Vec<DiscoveredPointInfo>,
}

/// One discovered peer, as returned by the Discover IPC reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPointInfo {
    /// The full 52-character Device ID.
    pub device_id: String,
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The resolved network addresses.
    pub addrs: Vec<String>,
    /// The service port.
    pub port: u16,
    /// Whether this Point can be controlled.
    pub target_capable: bool,
    /// The direction of the link with this Point.
    #[serde(default)]
    pub link: LinkDirection,
}

/// The direction of the link between this Point and another Point.
///
/// The two markers of an identity record give the value. A Point
/// without a record, or with a record without a marker, is
/// [`LinkDirection::None`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkDirection {
    /// No link exists in either direction.
    #[default]
    None,
    /// This Point controls the other Point.
    Control,
    /// The other Point controls this Point.
    Grant,
    /// Each Point controls the other one.
    Both,
}

impl LinkDirection {
    /// Build the direction from the two markers of one record.
    ///
    /// `control_link` says that this Point controls the other Point.
    /// `control_grant` says that the other Point controls this Point.
    /// This function is the one rule of the link direction.
    pub fn from_markers(control_link: bool, control_grant: bool) -> Self {
        match (control_link, control_grant) {
            (true, true) => Self::Both,
            (true, false) => Self::Control,
            (false, true) => Self::Grant,
            (false, false) => Self::None,
        }
    }

    /// The stable English word of the direction.
    ///
    /// The `--json` output of the commands holds this word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Control => "control",
            Self::Grant => "grant",
            Self::Both => "both",
        }
    }
}

/// The combined ping result: all probes and the summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResultReply {
    /// One entry per probe, in send order.
    pub probes: Vec<PingProbeResult>,
    /// The summary after all probes complete.
    pub summary: PingSummary,
}

/// One ping probe result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingProbeResult {
    /// The probe sequence number (1-based).
    pub seq: u32,
    /// The round-trip time in microseconds, or `None` on timeout/error.
    pub rtt_us: Option<u64>,
    /// A typed error when the probe failed. The CLI renders each variant
    /// through the message catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PingProbeError>,
}

/// Typed errors for a single ping probe.
///
/// The CLI renders each variant through the message catalog. No user-facing
/// text is produced by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PingProbeError {
    /// The probe timed out without a reply.
    Timeout,
    /// The connection to the peer failed.
    ConnectionFailed,
}

/// Summary after all ping probes complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingSummary {
    /// Number of probes sent.
    pub sent: u32,
    /// Number of probes that received a reply.
    pub received: u32,
    /// Minimum round-trip time in microseconds.
    pub min_us: Option<u64>,
    /// Average round-trip time in microseconds.
    pub avg_us: Option<u64>,
    /// Maximum round-trip time in microseconds.
    pub max_us: Option<u64>,
}

/// The result of a `Paths` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathsResult {
    /// The known connection paths for the peer.
    pub paths: Vec<PathInfo>,
}

/// One connection path to a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathInfo {
    /// The network name (e.g. "local").
    pub network: String,
    /// The resolved address.
    pub address: String,
    /// The port.
    pub port: u16,
    /// The last measured latency in microseconds, if known.
    pub latency_us: Option<u64>,
    /// Whether this is the currently active path.
    pub active: bool,
    /// Whether this path is a draining Session.
    ///
    /// A draining Session takes no new stream. It closes after its last
    /// stream ends. An older Service omits the field, which reads false.
    #[serde(default)]
    pub draining: bool,
}

// ---------------------------------------------------------------------------
// Network IPC types
// ---------------------------------------------------------------------------

/// Parameters for the `network_add` command.
///
/// The `secret` field carries the auth key (Tailscale) or the network
/// secret (EasyTier). It crosses the IPC socket one time. The Tailscale
/// auth key stays in memory only. The EasyTier secret is stored in the
/// profile directory with mode 0600 and never in networks.json.
///
/// The decode is written by hand next to the one of [`ClientMsg`]. It
/// reads the secret into an owner that wipes it at its drop. A map that
/// fails after the secret, such as one without `name`, thus drops no
/// plain copy of the secret.
#[derive(Clone, Serialize)]
pub struct NetworkAddParams {
    /// The network type: `"tailscale"` or `"easytier"`.
    #[serde(rename = "type")]
    pub network_type: String,
    /// A display name for the profile.
    pub name: String,
    /// The join secret (auth key or network secret). One-time use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Type-specific parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<NetworkAddExtraParams>,
}

impl std::fmt::Debug for NetworkAddParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkAddParams")
            .field("network_type", &self.network_type)
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("params", &self.params)
            .finish()
    }
}

/// Type-specific parameters for `network_add`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAddExtraParams {
    /// The Tailscale control server URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_server: Option<String>,
    /// The Tailscale node hostname override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The EasyTier network ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    /// The EasyTier peer URL of an older client.
    ///
    /// A client of this version sends `peers`. The Service reads
    /// `peers` first, and this field when `peers` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// The EasyTier peer URLs, in the order of the command line.
    ///
    /// An empty list makes the profile a seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<String>>,
    /// The EasyTier virtual address (auto or a CIDR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The relay source of a Tailcat profile: `public` or the DNS name
    /// of one relay server of the user. At most [`MAX_RELAY_LEN`] bytes.
    /// An absent value reads as `public`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
}

/// The relay source of a Tailcat profile with the free relay servers of
/// Tailscale.
pub const RELAY_PUBLIC: &str = "public";

/// The longest relay value of a Tailcat profile, in bytes. It is the
/// longest DNS name.
pub const MAX_RELAY_LEN: usize = 253;

/// Whether `value` is a relay source of a Tailcat profile.
///
/// The value is `public`, or a DNS name of at most [`MAX_RELAY_LEN`]
/// bytes. Each label of the name has 1 to 63 bytes. A label holds ASCII
/// letters, digits, and hyphens. It does not start or end with a hyphen.
/// Another case of `public`, such as `Public`, is not a relay value.
/// The client and the Service run the same check.
pub fn is_relay_value(value: &str) -> bool {
    if value.eq_ignore_ascii_case(RELAY_PUBLIC) {
        return value == RELAY_PUBLIC;
    }
    if value.is_empty() || value.len() > MAX_RELAY_LEN {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Parameters for the `network_set` command.
///
/// Every field but `network` is optional. A request without a field
/// to change gets the invalid-params error. The `secret` crosses the
/// IPC socket one time, as the `network_add` secret does.
///
/// The decode is written by hand, as the one of [`NetworkAddParams`]. It
/// reads the secret into an owner that wipes it at its drop. A map that
/// fails after the secret, such as one without `network`, thus drops no
/// plain copy of the secret.
#[derive(Clone, Serialize)]
pub struct NetworkSetParams {
    /// The network profile ID or display name.
    pub network: String,
    /// The new display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The new network secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// The new peer list. It replaces the whole list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<String>>,
    /// The new virtual address (auto or a CIDR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The new hostname of a Tailscale node. The node takes it live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The new relay source of a Tailcat profile: `public` or the DNS
    /// name of one relay server of the user. At most [`MAX_RELAY_LEN`]
    /// bytes. The Service runs the check of `network_add`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
}

impl std::fmt::Debug for NetworkSetParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkSetParams")
            .field("network", &self.network)
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("peers", &self.peers)
            .field("address", &self.address)
            .field("hostname", &self.hostname)
            .field("relay", &self.relay)
            .finish()
    }
}

/// Parameters for `network_up`, `network_down`, `network_reconnect`,
/// `network_remove`, and `network_logout`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLifecycleParams {
    /// The network profile ID or display name.
    pub network: String,
}

/// The result of `network_set`, `network_up`, `network_down`,
/// `network_reconnect`, `network_remove`, and `network_logout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLifecycleResult {
    /// The profile ID.
    pub id: String,
    /// The display name after the command.
    pub name: String,
    /// The state word after the command. A removed profile has none.
    pub state: String,
    /// The number of Sessions over the profile that the command closed.
    pub sessions_closed: u32,
    /// Whether the command restarted the instance.
    pub restarted: bool,
    /// The fields that `network_set` changed. Empty for the other
    /// commands.
    #[serde(default)]
    pub changed: Vec<String>,
    /// Whether `network_set` gave a Tailcat profile a new relay source.
    /// The token of the profile then changes. The field is absent when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub token_changed: bool,
    /// Whether the logout before a removal failed. The machine then
    /// stays on the control server with a valid key.
    #[serde(default)]
    pub logout_failed: bool,
    /// The hostname of the machine that stays on the control server,
    /// when the logout before a removal failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

/// The result of `network_add`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAddResult {
    /// The profile ID assigned to the new profile.
    pub id: String,
    /// The display name.
    pub name: String,
    /// The state after the join attempt.
    pub state: String,
    /// The login URL of a Tailscale node that the add started without
    /// a key. Absent for every other add.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
}

/// Parameters for the `network_login` command.
///
/// The `auth_key` crosses the IPC socket one time, as the
/// `network_add` secret does. Without a key the node starts a login
/// through the browser.
///
/// The decode is written by hand next to the one of [`ClientMsg`]. It
/// reads the key into an owner that wipes it at its drop. A map that
/// fails after the key, such as one without `network`, thus drops no
/// plain copy of the key.
#[derive(Clone, Serialize)]
pub struct NetworkLoginParams {
    /// The network profile ID or display name.
    pub network: String,
    /// The auth key of a login without a browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
}

impl std::fmt::Debug for NetworkLoginParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkLoginParams")
            .field("network", &self.network)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// One update of the `network_login` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkLoginUpdate {
    /// The node has a login URL. The person opens it in a browser.
    AuthUrl {
        /// The login URL of the control server.
        url: String,
    },
    /// The state word of the node changed.
    State {
        /// The state word after the change.
        state: String,
    },
}

/// The result of `network_login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLoginResult {
    /// The profile ID.
    pub id: String,
    /// The display name.
    pub name: String,
    /// The state word at the end of the login.
    pub state: String,
    /// The Tailscale IP addresses of the node.
    #[serde(default)]
    pub ips: Vec<String>,
    /// Whether the login gave the node a new machine identity.
    #[serde(default)]
    pub identity_changed: bool,
    /// Whether the node was joined before the command. The login then
    /// changed nothing.
    #[serde(default)]
    pub already_joined: bool,
}

/// Parameters for the `network_show` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkShowParams {
    /// The network profile ID or display name.
    pub network: String,
}

/// Parameters for the `network_peers` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPeersParams {
    /// The network profile ID.
    pub network: String,
}

/// One row in the `network list` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkListRow {
    /// The profile ID.
    pub id: String,
    /// The network type.
    pub network_type: String,
    /// The state word.
    pub state: String,
    /// The own address on this network, if available.
    pub address: String,
}

/// The result of `network_list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkListResult {
    /// The network profiles.
    pub networks: Vec<NetworkListRow>,
}

/// The result of `network_local`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLocalResult {
    /// The state word.
    pub state: String,
    /// The interface type (e.g. "Wi-Fi", "Ethernet").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_type: Option<String>,
    /// The interface name (e.g. "en0", "eth0").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    /// The local IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ip: Option<String>,
    /// The number of Points that discovery found nearby.
    ///
    /// Absent when the view carries no discovery result. The client
    /// renders the count in the user's language.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_count: Option<u64>,
    /// The permission name (macOS, when state is "permission-off").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_name: Option<String>,
    /// The system settings path (macOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_path: Option<String>,
}

/// The result of `network_show` for a Tailscale profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkShowTailscale {
    /// The network type.
    pub network_type: String,
    /// The state word.
    pub state: String,
    /// The Tailscale IP addresses.
    pub ips: Vec<String>,
    /// The tailnet name.
    pub tailnet_name: String,
    /// The authentication state.
    pub auth_state: String,
    /// The endpoint variant used for detection.
    pub endpoint_variant: String,
    /// The enabled flag of the profile.
    ///
    /// An older Service sends no flag, and the profile then reads as
    /// enabled.
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// The hostname of the node.
    #[serde(default)]
    pub hostname: String,
    /// The control server URL of the profile.
    #[serde(default)]
    pub control_server: String,
    /// Whether the node is in a map poll of the control server.
    #[serde(default)]
    pub control_connected: bool,
    /// The texts of the health warnings of the node.
    #[serde(default)]
    pub health: Vec<String>,
    /// The login URL while the node needs a login. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
}

/// The result of `network_show` for an EasyTier profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkShowEasytier {
    /// The network type.
    pub network_type: String,
    /// The state word.
    pub state: String,
    /// The virtual IPv4 address.
    pub virtual_ipv4: String,
    /// The hostname.
    pub hostname: String,
    /// The network name.
    pub network_name: String,
    /// The node version.
    pub node_version: String,
    /// The enabled flag of the profile.
    ///
    /// An older Service sends no flag, and the profile then reads as
    /// enabled.
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// The address setting of the profile: `auto` or a CIDR.
    #[serde(default)]
    pub address: String,
    /// One row per peer URL of the profile, in the order of the file.
    #[serde(default)]
    pub peers: Vec<NetworkPeerDial>,
}

/// The result of `network_show` for a Tailcat profile.
///
/// No field holds a tunnel key or a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkShowTailcat {
    /// The profile ID.
    pub id: String,
    /// The display name.
    pub name: String,
    /// The network type: `tailcat`.
    #[serde(rename = "type")]
    pub network_type: String,
    /// The state word.
    pub state: String,
    /// The cause of the `error` state. Absent in every other state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// The enabled flag of the profile.
    pub enabled: bool,
    /// The tunnel address of the Point. Absent with no running tunnel
    /// server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The relay source: `public` or the host name of the relay server.
    pub relay: String,
    /// The number of the relay region of the tunnel server. Absent
    /// before the first start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<i32>,
    /// One entry for each Point with a recorded cause, in the order of
    /// the names. The list is empty when no Point has a cause. An older
    /// Service sends no list, and the list then reads as empty.
    #[serde(default)]
    pub refused: Vec<NetworkRefusedPoint>,
}

/// One Point whose offer the Tailcat profile refused, with the cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRefusedPoint {
    /// The name of the Point.
    pub point: String,
    /// The cause code, for example `relay_differs`.
    pub cause: String,
}

/// The value of an absent `enabled` field.
fn enabled_default() -> bool {
    true
}

/// One peer URL of an EasyTier profile with its dial status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPeerDial {
    /// The peer URL of the profile.
    pub url: String,
    /// The connector word of the URL while the instance runs:
    /// `connected`, `connecting`, or `disconnected`. Absent without an
    /// instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The error text of the newest connect error of the URL. Absent
    /// for a URL without such an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
}

/// The result of `network_show`. The variant depends on the network type.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum NetworkShowResult {
    /// The local network view.
    #[serde(rename = "local")]
    Local(NetworkLocalResult),
    /// The Tailscale detail.
    #[serde(rename = "tailscale")]
    Tailscale(NetworkShowTailscale),
    /// The EasyTier detail.
    #[serde(rename = "easytier")]
    Easytier(NetworkShowEasytier),
    /// The Tailcat detail.
    #[serde(rename = "tailcat")]
    Tailcat(NetworkShowTailcat),
}

/// One overlay peer in the `network_peers` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPeerRow {
    /// The peer name or hostname.
    pub name: String,
    /// The overlay address.
    pub address: String,
    /// A presence hint word.
    pub presence: String,
    /// The path kind: `direct` or `relay`. `None` when the node gives
    /// no path.
    #[serde(default)]
    pub path: Option<String>,
    /// The host name of the next hop of a relayed peer. `None` for a
    /// direct peer and for a node that gives no path.
    #[serde(default)]
    pub relay: Option<String>,
    /// The latency to the peer in whole milliseconds. `None` without
    /// a value.
    #[serde(default)]
    pub latency_ms: Option<u32>,
}

/// The result of `network_peers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPeersResult {
    /// The overlay peers.
    pub peers: Vec<NetworkPeerRow>,
    /// The state word of the profile that the peers belong to.
    ///
    /// The client prints the state with the list. A profile that did not
    /// join yet has no peer, and the state tells the user why.
    ///
    /// The field is additive. An older daemon sends no state, so the
    /// value defaults to an empty string and the client omits the line.
    #[serde(default)]
    pub state: String,
}

// ---------------------------------------------------------------------------
// Link IPC types
// ---------------------------------------------------------------------------

/// The status of a link request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlStatusInfo {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The peer's short Point ID.
    pub peer_short_id: String,
    /// The peer's claimed display name.
    pub peer_name: String,
    /// The current state label.
    pub state: String,
    /// Seconds remaining in the current window.
    pub remaining_secs: u64,
    /// The direction ("outbound" or "inbound").
    pub direction: String,
}

/// Information about an ended link request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEndedInfo {
    /// The request ID.
    pub id: String,
    /// The final state label.
    pub state: String,
}

/// The list of inbound link requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRequestsList {
    /// The pending inbound requests.
    pub requests: Vec<GrantRequestInfo>,
}

/// One inbound link request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRequestInfo {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The peer's short Point ID.
    pub peer_short_id: String,
    /// The peer's claimed display name.
    pub peer_name: String,
    /// The kind of the request: `control` or `grant`.
    ///
    /// `control` means the peer asks for control of this Point.
    /// `grant` means the peer offers control of itself.
    pub kind: String,
    /// Seconds remaining in the pending window.
    pub remaining_secs: u64,
}

/// The verification cards from `grant allow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantAllowResult {
    /// The request ID.
    pub id: String,
    /// The three verification cards. Each card is three indices into
    /// the SAS emoji table. The cards are in shuffled order. No true-card
    /// marker is present.
    pub cards: Vec<Vec<u8>>,
    /// Seconds remaining in the verification window.
    pub remaining_secs: u64,
}

/// The result of a verification pick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantPickResult {
    /// Whether the pick was correct.
    pub correct: bool,
    /// The request ID.
    pub id: String,
    /// The terminal state. Present only when the flow ended before a
    /// pick result (for example, `"cancelled"` when the requester
    /// cancelled the request). Absent in the normal path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// The value of an address or a network that no source knows.
///
/// `grant show` gives this value when no open Session, no discovery
/// entry, and no route hint names the Point.
pub const ADDRESS_UNKNOWN: &str = "-";

/// The result of the `control_list` command.
///
/// The list holds every Point that this Point controls. The Service
/// reads its local records only and opens no connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlListResult {
    /// The Points that this Point controls.
    pub points: Vec<ControlledPointInfo>,
}

/// The result of the `point_remove` command.
///
/// A Service of an earlier version answers with no body. The client
/// then knows no removed Device ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointRemoveResult {
    /// The full Device ID of the removed record.
    pub id: String,
}

/// One Point that this Point controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledPointInfo {
    /// The full Device ID.
    ///
    /// A Service of an earlier version sends no value, and the field is
    /// then empty.
    #[serde(default)]
    pub id: String,
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name that the record holds.
    pub name: String,
    /// When this Point gained control of the Point (Unix timestamp in
    /// seconds).
    pub since: u64,
    /// Whether the Point has an open Session or a discovery entry.
    pub online: bool,
}

/// The result of the `grant_list` command.
///
/// The list holds every Point that holds a grant on this Point. The
/// Service reads its local records only and opens no connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantListResult {
    /// The Points that hold a grant on this Point.
    pub points: Vec<GrantedPointInfo>,
}

/// One Point that holds a grant on this Point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedPointInfo {
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name that the record holds.
    pub name: String,
    /// When the grant was created (Unix timestamp in seconds).
    pub granted: u64,
    /// Whether the Point has an open Session or a discovery entry.
    pub online: bool,
}

/// The result of the `grant_show` command.
///
/// The address and the network come from the first source that knows
/// them. The order is the open Session, the discovery cache, and the
/// route hint. Without a source both fields hold [`ADDRESS_UNKNOWN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantShowResult {
    /// The full 52-character Device ID.
    pub id: String,
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name that the record holds.
    pub name: String,
    /// When the grant was created (Unix timestamp in seconds).
    pub granted: u64,
    /// Whether the Point has an open Session or a discovery entry.
    pub online: bool,
    /// The last known address of the Point.
    pub address: String,
    /// The network of that address: `local` or an overlay profile ID.
    pub network: String,
    /// The number of processes that run for the Point.
    pub processes: u64,
}

/// The result of the `grant_revoke` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRevokeResult {
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name that the record held.
    pub name: String,
    /// The number of Sessions with the Point that the command closed.
    pub sessions_closed: u64,
    /// The number of processes of the Point that the command ended.
    pub processes_ended: u64,
}

/// The result of the `grant_add` command.
///
/// `state` holds one of:
///
/// * `exists`: the peer already holds a grant on this Point.
/// * `granted`: the peer holds a grant on this Point from now on.
/// * `denied`: the person at the peer denied the offer.
/// * `failed`: the verification failed, or the peer refused the stream.
/// * `cancelled`: the peer sent a cancel message on the link stream.
///
/// `grant add` has no cancel command, so this Point never cancels the
/// flow. The Service of this release never sends the cancel message
/// either. The state therefore reports a peer of another build.
///
/// A window of the ceremony that runs out is no state of the result.
/// It reaches the client as the [`ERR_VERIFICATION_TIMEOUT`] error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantAddResult {
    /// The peer's short (12-character) Device ID.
    pub peer_short_id: String,
    /// The final state label.
    pub state: String,
}

// ---------------------------------------------------------------------------
// Status types
// ---------------------------------------------------------------------------

/// The full status overview returned by the `status` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResult {
    /// The local Point identity.
    pub point: StatusPoint,
    /// The service state.
    pub service: StatusService,
    /// The link counts per direction.
    pub links: StatusLinks,
    /// The open link requests.
    pub requests: StatusRequests,
    /// The number of open Sessions.
    pub sessions: usize,
    /// The number of processes: the rows of `process list`.
    pub processes: usize,
    /// The discovery state.
    pub discovery: StatusDiscovery,
}

/// The local Point in the status overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPoint {
    /// The full 52-character Device ID.
    pub id: String,
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name.
    pub name: String,
    /// Whether this device can control others.
    pub can_control: bool,
    /// Whether this device can be controlled by others.
    pub can_be_controlled: bool,
}

/// The service state in the status overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusService {
    /// The service state label (e.g. "running").
    pub state: String,
    /// The package version of the Service.
    pub version: String,
    /// The service uptime in seconds.
    pub uptime_seconds: u64,
    /// The build text of the Service. A Service before the build text
    /// sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

/// The link counts in the status overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusLinks {
    /// The number of Points that this Point controls.
    pub control: usize,
    /// The number of Points that control this Point.
    pub grant: usize,
    /// The number of linked Points that are online.
    pub online: usize,
}

/// The link request counts in the status overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusRequests {
    /// The number of open link requests of both directions.
    pub pending: usize,
}

/// The discovery state in the status overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusDiscovery {
    /// Whether the service is advertising its presence.
    pub advertising: bool,
}

/// The result of the `service_info` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfoResult {
    /// The service state label.
    pub state: String,
    /// The package version of the Service.
    pub version: String,
    /// The service uptime in seconds.
    pub uptime_seconds: u64,
    /// The build text of the Service. A Service before the build text
    /// sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// The build text of the running session holder, as the mirror of the
    /// Service last found it. It is absent with no holder. The read
    /// starts no holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_build: Option<String>,
}

// ---------------------------------------------------------------------------
// Terminal exec types
// ---------------------------------------------------------------------------

/// The largest output block of one update, in bytes.
///
/// The Target reads its pipes in blocks of this size, so one update
/// carries at most this many bytes. The client reads the same bound.
pub const TERMINAL_OUTPUT_LIMIT: usize = 32_768;

/// The file descriptor number of the standard output.
pub const FD_STDOUT: u8 = 1;

/// The file descriptor number of the standard error.
pub const FD_STDERR: u8 = 2;

/// Parameters for the `terminal_exec` command.
///
/// The words come from the command line of the client, after the `--`
/// separator. The Target joins them with one space and runs the result
/// through the login shell of the Service user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalExecParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The words of the command. The list is never empty.
    pub words: Vec<String>,
    /// The working directory on the Target, when the client names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// The selector of the terminal session that runs the command: a
    /// name, or `$` and a session ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Whether the command runs on after the reply. Only a command in a
    /// terminal session takes it.
    #[serde(rename = "async", default)]
    pub run_async: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `terminal_result` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalResultParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The handle of the asynchronous child: `<session>:<n>`.
    pub handle: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `holder_restart` command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderRestartParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// Whether a failed check stops the old holder, so its sessions end.
    #[serde(default)]
    pub force: bool,
    /// Whether the command runs the checks of a restart alone.
    #[serde(default)]
    pub dry_run: bool,
    /// Whether the holder restarts only when its build differs from the
    /// build of the Service. `service install` sets it.
    #[serde(default)]
    pub only_other_build: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// One session of a holder in the answer of a holder command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderSessionRef {
    /// The session ID.
    pub id: String,
    /// The session name.
    pub name: String,
    /// The kind word of the session: `terminal` or `agent`.
    pub kind: String,
}

/// The result of the checks of a dry run of `holder_restart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderRestartCheck {
    /// Whether the checks passed.
    pub passed: bool,
    /// The error code of the check that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The sessions of the holder.
    #[serde(default)]
    pub sessions: Vec<HolderSessionRef>,
}

/// The final reply of the `holder_restart` command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderRestartResult {
    /// Whether a holder ran when the command came.
    pub running: bool,
    /// Whether the holder restarted in place.
    #[serde(default)]
    pub restarted: bool,
    /// Whether a forced restart stopped the old holder after a failed
    /// check.
    #[serde(default)]
    pub forced: bool,
    /// The build text of the old holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// The build text of the new holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The number of sessions that moved, or that the forced restart
    /// ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<u32>,
    /// The time of the restart in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub millis: Option<u64>,
    /// The result of the checks of a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<HolderRestartCheck>,
}

/// Parameters for the `holder_stop` command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderStopParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// Whether open sessions end with the holder.
    #[serde(default)]
    pub force: bool,
    /// Whether the command only lists the sessions and stops nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `holder_stop` command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderStopResult {
    /// Whether a holder ran when the command came.
    pub running: bool,
    /// Whether the holder stopped.
    #[serde(default)]
    pub stopped: bool,
    /// The sessions of the holder, of both kinds.
    #[serde(default)]
    pub sessions: Vec<HolderSessionRef>,
}

/// Parameters for the `file_ls` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLsParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path of the folder on the Point, as the person wrote it.
    pub path: String,
    /// Whether the person asked for the hidden entries.
    #[serde(default)]
    pub all: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `file_stat` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStatParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path on the Point, as the person wrote it.
    pub path: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `file_mkdir` and `file_touch` commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePathParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path on the Point, as the person wrote it.
    pub path: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `file_mv` command.
///
/// Both paths name places on the one Point of `point`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMvParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path that moves, as the person wrote it.
    pub from: String,
    /// The new path, as the person wrote it.
    pub to: String,
    /// Whether an existing `to` is replaced.
    #[serde(default)]
    pub overwrite: bool,
    /// Whether the reply is the plan only. A dry run changes nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `file_rm` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRmParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path to remove, as the person wrote it. It is never empty.
    pub path: String,
    /// Whether a folder goes with its content.
    #[serde(default)]
    pub recursive: bool,
    /// Whether the reply is the plan only. A dry run changes nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The result of `file_mkdir`, `file_touch`, `file_mv`, and `file_rm`.
///
/// Every path is the absolute path on the Point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FileManageResult {
    /// The folder or the file exists now, or the path moved.
    Done {
        /// The path of `file_mkdir` and `file_touch`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "option_serde_bytes"
        )]
        path: Option<Vec<u8>>,
        /// The old path of `file_mv`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "option_serde_bytes"
        )]
        from: Option<Vec<u8>>,
        /// The new path of `file_mv`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "option_serde_bytes"
        )]
        to: Option<Vec<u8>>,
    },
    /// The path is gone, or the removal stopped.
    Removed {
        /// The removed path.
        #[serde(with = "serde_bytes")]
        path: Vec<u8>,
        /// The number of removed paths: the path and its content.
        count: u64,
        /// Whether the removal stopped before its end. The rest of the
        /// tree then stays, and `count` names the paths that went.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stopped: bool,
    },
    /// The paths that the request would change. Nothing changed.
    Plan {
        /// The listed paths.
        #[serde(with = "vec_serde_bytes")]
        entries: Vec<Vec<u8>>,
        /// The number of paths that the list leaves out.
        more: u64,
    },
}

/// One update of the `file_rm` reply stream.
///
/// A removal that is no dry run sends `removing` once, when the Target
/// starts the removal. The client then waits with no fixed limit for the
/// final. A `skipped` update names each entry that the walk left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FileRmUpdate {
    /// The Target removes the path now.
    Removing {},
    /// The walk left one entry and the folders above it.
    Skipped {
        /// The path of the entry, relative to the removed path.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The error code that names the reason.
        reason: String,
    },
}

/// Parameters for the `file_cat` and `file_get` commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReadParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path of the file on the Point, as the person wrote it.
    pub path: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Whether `path` names a folder tree to read.
    ///
    /// A tree read sends `entry`, `chunk`, and `entry_end` updates, and
    /// its final carries a [`FileTreeResult`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recursive: bool,
}

/// The final result of a tree read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeResult {
    /// The number of files that the Target sent.
    pub files: u64,
    /// The number of entries that the Target skipped. Each one came as
    /// a `skipped` update.
    pub skipped: u64,
}

/// One update of the `file_cat` and `file_get` reply streams.
///
/// The Service sends one `begin`, then one `chunk` per chunk of the
/// Target. The credit of a chunk returns to the Target after the update
/// reaches the client. A slow client thus holds the Target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FileReadUpdate {
    /// The file as the Target opened it.
    Begin {
        /// The size at the open, in bytes. The final gives the size of
        /// the bytes sent.
        size: u64,
        /// The modification time: RFC 3339, UTC, nanoseconds when known.
        mtime: String,
        /// The Unix mode bits.
        mode: u32,
    },
    /// One chunk of the bytes of the file.
    Chunk {
        /// The bytes.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// One entry of a tree read. The chunks of a file follow it.
    Entry {
        /// The path of the entry, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The kind: `folder`, `file`, or `link`.
        kind: String,
        /// The size in bytes at the walk.
        size: u64,
        /// The Unix mode bits.
        mode: u32,
        /// The modification time: RFC 3339, UTC, nanoseconds when known.
        mtime: String,
        /// The target text of a link.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
        target: Option<Vec<u8>>,
    },
    /// One entry that the walk of the Target skipped, with the reason.
    Skipped {
        /// The path of the entry, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The error code that names the reason.
        reason: String,
    },
    /// The end of the bytes of one file of a tree read.
    EntryEnd {
        /// The path of the file, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The SHA-256 of the bytes that the Target read.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
}

/// The final result of the `file_cat` and `file_get` commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResult {
    /// The number of bytes that the Target sent.
    pub size: u64,
    /// The SHA-256 of the bytes that the Target read.
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
}

/// The largest data of one [`FilePutInput`] chunk, in bytes.
///
/// One input message holds the data and its frame. The bound leaves
/// room for that frame inside [`MAX_MESSAGE_SIZE`].
pub const MAX_PUT_INPUT_DATA: usize = MAX_MESSAGE_SIZE as usize - 1024;

/// Parameters for the `file_put` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePutParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The path on the Point, as the person wrote it.
    ///
    /// An existing folder takes the file under `name`.
    pub path: String,
    /// The base name of the source, for a folder destination.
    pub name: String,
    /// Whether an existing file on the Point is replaced.
    pub overwrite: bool,
    /// The size of the source, when the client knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// The Unix mode bits of the source.
    pub mode: u32,
    /// The modification time of the source: RFC 3339, UTC.
    pub mtime: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Whether the source is a folder tree.
    ///
    /// A tree put sends `entry`, `chunk`, `entry_end`, and `done`
    /// inputs. The Service answers `entry_result` updates, and the
    /// final carries a [`FileTreeWritten`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recursive: bool,
}

/// The final result of a tree put.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeWritten {
    /// The number of written files.
    pub files: u64,
    /// The number of skipped entries.
    pub skipped: u64,
    /// The number of rejected entries.
    pub rejected: u64,
}

/// One update of the `file_put` reply stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FilePutUpdate {
    /// The Target holds its temporary file and waits for the bytes.
    Ready {},
    /// The answer of the Target to one entry of a tree put.
    EntryResult {
        /// The path of the entry, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// `written`, `skipped`, or `rejected`.
        status: String,
        /// The error code of a skipped or rejected entry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// One input of the `file_put` client.
///
/// The client sends the chunks after the ready update, then one end.
/// The Service sends each chunk on inside the credit of the stream. A
/// client that writes faster than the Target takes the bytes waits on
/// its socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FilePutInput {
    /// One part of the bytes, at most [`MAX_PUT_INPUT_DATA`].
    Chunk {
        /// The bytes.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The end of the bytes, with their SHA-256.
    End {
        /// The SHA-256 of every byte that the client sent.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// One entry of a tree put. The chunks of a file follow it.
    Entry {
        /// The path of the entry, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The kind: `folder`, `file`, or `link`.
        kind: String,
        /// The size in bytes at the walk.
        size: u64,
        /// The Unix mode bits.
        mode: u32,
        /// The modification time: RFC 3339, UTC.
        mtime: String,
        /// The target text of a link.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
        target: Option<Vec<u8>>,
    },
    /// The end of the bytes of one file of a tree put.
    EntryEnd {
        /// The path of the file, relative to the root of the tree.
        #[serde(with = "serde_bytes")]
        rel: Vec<u8>,
        /// The SHA-256 of the bytes of the file.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The end of the entries of a tree put.
    Done {},
}

/// The final result of the `file_put` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePutResult {
    /// The absolute path of the file on the Point.
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
    /// The number of bytes that the Target wrote.
    pub size: u64,
    /// The SHA-256 of the bytes that the Target wrote.
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
}

/// One entry of a folder of a Point.
///
/// A name or a link text is a byte string, because a file system name
/// need not be UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// The name of the entry in its folder.
    #[serde(with = "serde_bytes")]
    pub name: Vec<u8>,
    /// The kind: `folder`, `file`, `link`, or `other`.
    pub kind: String,
    /// The size in bytes.
    pub size: u64,
    /// The modification time: RFC 3339, UTC, nanoseconds when known.
    pub mtime: String,
    /// The Unix mode bits.
    pub mode: u32,
    /// Whether the name starts with `.`.
    pub hidden: bool,
    /// The target text of a link.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_serde_bytes"
    )]
    pub target: Option<Vec<u8>>,
}

/// One update of the `file_ls` reply stream: one part of the listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLsUpdate {
    /// The entries of this part.
    pub entries: Vec<FileEntry>,
}

/// The final result of the `file_ls` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLsResult {
    /// The absolute path of the folder on the Point.
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
}

/// The result of the `file_stat` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatResult {
    /// The absolute path on the Point.
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
    /// The kind: `folder`, `file`, `link`, or `other`.
    pub kind: String,
    /// The size in bytes.
    pub size: u64,
    /// The modification time: RFC 3339, UTC, nanoseconds when known.
    pub mtime: String,
    /// The Unix mode bits.
    pub mode: u32,
    /// Whether the last name of the path starts with `.`.
    pub hidden: bool,
    /// The target text of a link.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_serde_bytes"
    )]
    pub target: Option<Vec<u8>>,
    /// The number of direct children of a folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub children: Option<u64>,
}

/// An update of the `terminal_exec` reply stream.
///
/// The Service sends one `started` update, then one `output` update per
/// block that the process writes. The final reply carries the exit
/// status. No update carries localized text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TerminalExecUpdate {
    /// The Target started the process.
    #[serde(rename = "started")]
    Started {
        /// The registry ID of the process (8 hex characters).
        id: String,
        /// The short (12-character) Device ID of the Target.
        peer_short_id: String,
    },
    /// The process wrote a block of output.
    #[serde(rename = "output")]
    Output {
        /// The file descriptor: [`FD_STDOUT`] or [`FD_STDERR`].
        fd: u8,
        /// The bytes, unchanged. At most [`TERMINAL_OUTPUT_LIMIT`].
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The Target started an asynchronous child. An empty final follows.
    #[serde(rename = "queued")]
    Queued {
        /// The registry ID of the child (8 hex characters).
        id: String,
        /// The handle of the child: `<session>:<n>`.
        handle: String,
    },
}

/// Parameters for the `terminal_new` command.
///
/// The name, the start directory, and the shell are optional. The size
/// is the size of the client terminal, or 80 by 24 without one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalNewParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The session name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The start directory on the Target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// The shell on the Target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// The first number of columns.
    pub cols: u16,
    /// The first number of rows.
    pub rows: u16,
    /// Whether the attach flow follows the start.
    pub attach: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `terminal_new` command without an attach.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalNewResult {
    /// The session ID (8 hex characters).
    pub session: String,
    /// The session name.
    pub name: String,
    /// The pane ID.
    pub pane: u32,
}

/// Parameters for the `terminal_attach` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalAttachParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The selector: a session name, or `$` and a session ID.
    pub session: String,
    /// The number of columns of the client terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    /// The number of rows of the client terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// Whether the client is a control client.
    pub control: bool,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `terminal_list` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalListResult {
    /// The state of the session holder: `running`, `absent`, or
    /// `needs_restart`.
    pub holder: String,
    /// The terminal sessions, in the order of creation.
    pub sessions: Vec<TerminalSessionEntry>,
}

/// One terminal session of a list reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSessionEntry {
    /// The session ID (8 hex characters).
    pub id: String,
    /// The session name.
    pub name: String,
    /// The shell path.
    pub shell: String,
    /// The start directory.
    pub start_dir: String,
    /// The creation time, in milliseconds since the Unix epoch.
    pub created: u64,
    /// The short Device ID of the Controller that created the session.
    pub creator_short_id: String,
    /// The display name of that Controller on the Target.
    pub creator_name: String,
    /// The process ID of the shell.
    pub shell_pid: u32,
    /// The number of attached clients.
    pub attached: u32,
    /// The state word of the session.
    pub state: String,
}

/// Parameters for a command that names one terminal session of a Point.
///
/// `terminal_show` and `terminal_stop` take this body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalSessionParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The selector: a session name, or `$` and a session ID.
    pub session: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `terminal_show` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalShowResult {
    /// The terminal session, with the fields of a list row.
    pub session: TerminalSessionEntry,
    /// The attached clients, in the order of their attach.
    pub clients: Vec<TerminalClientEntry>,
    /// The exec children of the session.
    pub children: Vec<TerminalChildEntry>,
}

/// One attached client of a terminal session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalClientEntry {
    /// The client ID that the session holder gave.
    pub client: u32,
    /// The short Device ID of the Controller of the client.
    pub short_id: String,
    /// The display name of that Controller on the Target.
    pub name: String,
    /// The attach time, in milliseconds since the Unix epoch.
    pub attached: u64,
    /// The kind of the client: `interactive` or `control`.
    pub kind: String,
}

/// One exec child of a terminal session.
///
/// A child that runs carries neither `code` nor `signal`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalChildEntry {
    /// The child ID (8 hex characters), also its process ID in the
    /// registry.
    pub id: String,
    /// The handle of an asynchronous child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// The short Device ID of the Controller that started the child.
    pub controller_short_id: String,
    /// The display name of that Controller on the Target.
    pub controller_name: String,
    /// The command text.
    pub command: String,
    /// The working directory of the child.
    pub cwd: String,
    /// The process ID of the child.
    pub pid: u32,
    /// The exit code, when the child ended by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    /// The signal number, when a signal ended the child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
}

/// How a stopped process ended.
///
/// `process_stop` and `terminal_stop` name one of the three forms. The
/// form is always true: no form stands in for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessEnd {
    /// A signal with this number ended the process.
    Signal {
        /// The signal number.
        number: i32,
    },
    /// The process ended by itself with this exit code.
    Exited {
        /// The exit code.
        code: i32,
    },
    /// The terminal session ended, and its shell still runs.
    ///
    /// Only the stop of a terminal session gives this form: the shell
    /// ignored the hang-up of its pty.
    StillRunning {
        /// The process ID of the shell.
        pid: u32,
    },
}

/// The final reply of the `terminal_stop` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalStopResult {
    /// The ID of the session that ended.
    pub session: String,
    /// How the shell of the session ended.
    pub end: ProcessEnd,
}

/// The final reply of the `terminal_exec` command.
///
/// A command that ended on its own carries `code`. A command that a
/// signal ended carries `signal` and `signal_name`. One of the two
/// fields is always present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalExecResult {
    /// The exit code of the command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    /// The number of the signal that ended the command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// The name of that signal, such as `SIGTERM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
}

/// The input body that stops a running command.
///
/// The client sends it when the person presses Ctrl-C. The Service
/// then ends the remote process group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopInput {
    /// Always true. The field names the one meaning of the message.
    pub stop: bool,
}

// ---------------------------------------------------------------------------
// Clipboard types
// ---------------------------------------------------------------------------

/// The largest data of one clipboard chunk, in bytes.
///
/// The bound is the chunk bound of the `clipboard` stream. One update
/// and one input carry at most this many bytes.
pub const CLIPBOARD_CHUNK_LIMIT: usize = 65_000;

/// Parameters for the `clipboard_get` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardGetParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The type that the client wants: `text`, `image`, or `any`.
    pub want: String,
}

/// Parameters for the `clipboard_set` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSetParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The type of the item, `text` or `image`, under the key
    /// `item_type`.
    #[serde(rename = "item_type")]
    pub kind: String,
    /// The size of the item, in bytes.
    pub size: u64,
}

/// Parameters for the `clipboard_watch` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardWatchParams {
    /// A prefix or full Device ID of the target Point.
    pub point: String,
    /// The network of the Session: `local` or a network profile name.
    ///
    /// A missing value lets the Service pick the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Send the data of a concealed or transient item too.
    #[serde(default)]
    pub include_concealed: bool,
}

/// Who wrote a clipboard item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardOrigin {
    /// `target` or `controller`.
    pub kind: String,
    /// The Device ID of the Controller. Absent for the Target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The short Device ID of the Controller. Absent for the Target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
}

/// One type of a clipboard item with its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardType {
    /// `text` or `image`, under the key `item_type`.
    #[serde(rename = "item_type")]
    pub kind: String,
    /// The size of the data of this type, in bytes.
    pub size: u64,
}

/// An update of the `clipboard_get`, `clipboard_set`, and
/// `clipboard_watch` reply streams.
///
/// The Service sends `ready` when the Target admitted the clipboard
/// stream. A get then gets one `item` update, one `chunk` update per
/// chunk of the Target, and one `end` update. A watch item gets one run
/// of `chunk` updates and one `end` for each of its types, the text
/// first. A watch also gets `skip` for a change that the Target passed
/// over. No update carries localized text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClipboardUpdate {
    /// The Target admitted the clipboard stream.
    ///
    /// The update ends the wait for the first reply. Later messages have
    /// no first-reply deadline.
    #[serde(rename = "ready")]
    Ready,
    /// The header of the item.
    #[serde(rename = "item")]
    Item {
        /// The change sequence of the Target Service.
        seq: u64,
        /// Who wrote the item.
        origin: ClipboardOrigin,
        /// The types of the item with their sizes.
        types: Vec<ClipboardType>,
        /// A password manager marked the item as concealed.
        concealed: bool,
        /// A program marked the item as transient.
        transient: bool,
    },
    /// One part of the data, at most [`CLIPBOARD_CHUNK_LIMIT`] bytes.
    #[serde(rename = "chunk")]
    Chunk {
        /// The bytes, unchanged.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The end of the data.
    #[serde(rename = "end")]
    End {
        /// The type of the data: `text` or `image`. The tag of the update
        /// holds the key `type`, so this field takes the key `item_type`.
        #[serde(rename = "item_type")]
        kind: String,
        /// The size of the data, in bytes.
        size: u64,
        /// The SHA-256 hash of the data. The client checks it.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The Target passed over one change of a watch. The watch goes on.
    #[serde(rename = "skip")]
    Skip {
        /// Why the Target passed over the change: `clipboard_busy`.
        code: String,
    },
}

/// An input of the `clipboard_set` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClipboardInput {
    /// One part of the data, at most [`CLIPBOARD_CHUNK_LIMIT`] bytes.
    #[serde(rename = "chunk")]
    Chunk {
        /// The bytes, unchanged.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The end of the data with its SHA-256 hash.
    #[serde(rename = "end")]
    End {
        /// The SHA-256 hash of the data.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
}

/// The final reply of the `clipboard_set` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardSetResult {
    /// The change sequence of the Target after the write.
    pub seq: u64,
}

// ---------------------------------------------------------------------------
// Process registry types
// ---------------------------------------------------------------------------

/// Parameters for the `process_list` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessListParams {
    /// The kind of the entries to keep, or `None` for every entry.
    ///
    /// The value is a stable word, such as `terminal`. A word that no
    /// entry carries gives the empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// One entry of the process registry.
///
/// The Service builds the value from the entry and from the record of
/// the Controller. No field holds localized text. The client renders
/// `kind` and `state` through its message catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// The process ID (8 hex characters).
    pub id: String,
    /// The kind of the process, such as `terminal`.
    pub kind: String,
    /// The short (12-character) Device ID of the Controller.
    pub controller_short_id: String,
    /// The display name that the record of the Controller holds.
    ///
    /// The value is empty when no record names the Controller.
    pub controller_name: String,
    /// The start time, in the time form of the point discover table.
    pub started: String,
    /// The state word: `starting`, `running`, or `ending`.
    pub state: String,
    /// The command text, as the Target joined it.
    pub command: String,
    /// The working directory of the process.
    pub cwd: String,
    /// The process ID of the operating system, after the spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The ID of the terminal session of an exec child.
    ///
    /// The field is absent for every other entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// The result of the `process_list` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessListResult {
    /// The entries of the registry, in start order.
    pub processes: Vec<ProcessInfo>,
    /// The state of the session holder: `running`, `absent`, or
    /// `needs_restart`. A holder whose `hello` failed reads as
    /// `needs_restart`. A Service of an earlier build sends no value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_state: Option<String>,
}

/// The result of the `process_stop` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessStopResult {
    /// The process ID of the entry that the command ended.
    pub id: String,
    /// How the process ended.
    pub end: ProcessEnd,
}

// ---------------------------------------------------------------------------
// Transport error types
// ---------------------------------------------------------------------------

/// A structured transport error passed through the IPC reply.
///
/// This carries the variant kind and a detail string so the CLI can render
/// the error through the message catalog instead of passing a pre-formatted
/// string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportErrorInfo {
    /// The error variant kind.
    pub kind: TransportErrorKind,
    /// A human-readable detail string.
    pub detail: String,
    /// The port number, when the error is port-specific (e.g. `BindFailed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// The transport error variant kind.
///
/// Mirrors the variant names in `lptr_transport::TransportError` without
/// pulling in the transport crate as a dependency. The CLI uses this enum
/// to route to the correct catalog entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportErrorKind {
    /// The DNS-SD daemon is not available.
    DaemonUnavailable,
    /// DNS-SD registration failed.
    RegistrationFailed,
    /// DNS-SD browse failed.
    BrowseFailed,
    /// All resolved addresses were unreachable.
    AllAddressesUnreachable,
    /// TCP bind failed.
    BindFailed,
    /// A general I/O error.
    Io,
    /// Unknown network name.
    UnknownNetwork,
}

// ---------------------------------------------------------------------------
// serde_bytes helper for Option<Vec<u8>>
// ---------------------------------------------------------------------------

/// Serde helper module for `Option<Vec<u8>>` that uses the CBOR byte string
/// encoding when the value is `Some`.
mod option_serde_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialize an optional byte vector using the byte string encoding.
    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serde_bytes::Bytes::new(bytes).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    /// Deserialize an optional byte vector using the byte string encoding.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<serde_bytes::ByteBuf>::deserialize(deserializer)
            .map(|opt| opt.map(|bb| bb.into_vec()))
    }
}

/// Serde helper module for `Vec<Vec<u8>>` that encodes each item as one
/// CBOR byte string.
mod vec_serde_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialize a list of byte vectors, each as a byte string.
    pub fn serialize<S: Serializer>(value: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let items: Vec<&serde_bytes::Bytes> = value
            .iter()
            .map(|bytes| serde_bytes::Bytes::new(bytes))
            .collect();
        items.serialize(serializer)
    }

    /// Deserialize a list of byte strings.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<serde_bytes::ByteBuf>::deserialize(deserializer).map(|items| {
            items
                .into_iter()
                .map(serde_bytes::ByteBuf::into_vec)
                .collect()
        })
    }
}

// ---------------------------------------------------------------------------
// Watch types
// ---------------------------------------------------------------------------

/// The bound of the event queue of one watch.
///
/// The Service keeps this many change events for a watch whose client
/// reads slowly. At the bound the Service ends that watch with
/// [`ERR_WATCH_LAGGED`]. No event is dropped in silence.
pub const WATCH_QUEUE_EVENTS: usize = 1024;

/// The parameters of [`CMD_WATCH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchParams {
    /// The IPC name of the command to follow, one of [`WATCH_COMMANDS`].
    pub cmd: String,
    /// The params of that command as a pre-encoded CBOR byte string.
    #[serde(with = "serde_bytes")]
    pub params: Vec<u8>,
}

/// An update of the [`CMD_WATCH`] reply stream.
///
/// The update is a map with one key: `snapshot` or `change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchUpdate {
    /// The full state at the start of the watch.
    ///
    /// The value is the result body of the embedded command, as its
    /// one-final reply carries it. The update is the first server
    /// message. It ends the first-reply deadline of the client.
    #[serde(rename = "snapshot")]
    Snapshot(#[serde(with = "serde_bytes")] Vec<u8>),
    /// One change of the state.
    #[serde(rename = "change")]
    Change(ChangeBody),
}

/// The kind of a row change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// The row is new.
    Added,
    /// The row holds new values.
    Updated,
    /// The row is gone. The body carries its last values.
    Removed,
}

impl ChangeKind {
    /// The stable word of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Updated => "updated",
            ChangeKind::Removed => "removed",
        }
    }
}

/// The body of one change of a watch.
///
/// The row form reports one row of a list command. The field form
/// reports one top-level key of the snapshot. The two forms share no
/// key, so the body carries no tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ChangeBody {
    /// One row of a list command changed.
    Row {
        /// What happened to the row.
        kind: ChangeKind,
        /// The row object as a pre-encoded CBOR byte string, with the
        /// values after the change. A removed row carries its last
        /// values.
        #[serde(with = "serde_bytes")]
        row: Vec<u8>,
    },
    /// One top-level value of the snapshot changed.
    Field {
        /// The key of the value in the snapshot.
        field: String,
        /// The new value as a pre-encoded CBOR byte string, with the
        /// shape that the snapshot gives it.
        #[serde(with = "serde_bytes")]
        value: Vec<u8>,
    },
}

// ---------------------------------------------------------------------------
// The agent commands
// ---------------------------------------------------------------------------

/// Parameters for the `agent_list` command.
///
/// A missing `point` names the own Point. The Service then reads its
/// own registry and opens no Session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentListParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Parameters for the `agent_show` and `agent_remove` commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The ID of the Agent.
    pub agent: String,
}

/// Parameters for the `agent_add` command.
///
/// An environment value crosses the IPC socket here. The `Debug` form
/// shows the keys and never a value.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentAddParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The immutable ID of the new Agent.
    pub id: String,
    /// The type word: `codex`, `claude`, `pi`, `opencode`, or `custom`.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The display name.
    pub name: String,
    /// The configured absolute path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<String>,
    /// The typed fields of the type, keyed by their JSON name.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// The launch arguments, in their order.
    #[serde(default)]
    pub args: Vec<String>,
    /// The environment of the launch.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for AgentAddParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentAddParams")
            .field("point", &self.point)
            .field("network", &self.network)
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("name", &REDACTED)
            .field("exec", &self.exec)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("args", &self.args.len())
            .field("env", &redacted_env(Some(&self.env)))
            .finish()
    }
}

/// The `Debug` form of a protected value: a display name, an argument,
/// or an environment value.
const REDACTED: &str = "[redacted]";

/// The `Debug` form of an environment: each key with `[redacted]`.
fn redacted_env(env: Option<&BTreeMap<String, String>>) -> Option<BTreeMap<&str, &'static str>> {
    env.map(|env| env.keys().map(|key| (key.as_str(), "[redacted]")).collect())
}

/// Parameters for the `agent_set` command.
///
/// Every field but `agent` is optional, and an absent field keeps its
/// value. An empty text clears an optional typed field or the
/// executable path of a known type. A list or a map replaces the whole
/// value; an empty one clears it. The `Debug` form never shows an
/// environment value.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AgentSetParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The ID of the Agent to change.
    pub agent: String,
    /// The new display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The new executable path; an empty text clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<String>,
    /// The typed fields to change; an empty value clears one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, String>>,
    /// The new launch arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    /// The new environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    /// A new type. The type is immutable: the Service refuses a body
    /// that carries one.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    /// A new ID. The ID is immutable: the Service refuses a body that
    /// carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl std::fmt::Debug for AgentSetParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSetParams")
            .field("point", &self.point)
            .field("network", &self.network)
            .field("agent", &self.agent)
            .field("name", &self.name.as_ref().map(|_| REDACTED))
            .field("exec", &self.exec)
            .field(
                "fields",
                &self
                    .fields
                    .as_ref()
                    .map(|fields| fields.keys().collect::<Vec<_>>()),
            )
            .field("args", &self.args.as_ref().map(Vec::len))
            .field("env", &redacted_env(self.env.as_ref()))
            .field("agent_type", &self.agent_type)
            .field("id", &self.id)
            .finish()
    }
}

/// The probe result of one Agent.
///
/// `state` is `available`, `unavailable`, or `unsupported`. `path` is
/// the probed path. `version` is the first line of the version output.
/// `cause` is the word of an `unavailable` state. An absent value is
/// `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Availability {
    /// The state word.
    pub state: String,
    /// The probed path.
    #[serde(default)]
    pub path: Option<String>,
    /// The probed version.
    #[serde(default)]
    pub version: Option<String>,
    /// The cause word of an `unavailable` state.
    #[serde(default)]
    pub cause: Option<String>,
}

/// One row of `agent_list`.
///
/// The `Debug` form never shows the display name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRow {
    /// The ID of the Agent.
    pub id: String,
    /// The type word.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The display name.
    pub name: String,
    /// The probe result.
    pub availability: Availability,
}

/// The result of the `agent_list` command: the rows in the order of
/// the registry file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentListResult {
    /// The rows.
    pub agents: Vec<AgentRow>,
}

/// The result of the `agent_show` command.
///
/// Each `env` value is the text on the own Point. It is `None` on a
/// remote Point, because the Target never sends a value.
///
/// The `Debug` form shows the IDs, the counts, and the environment keys.
/// It never shows the display name, an argument, or a value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentShowResult {
    /// The ID of the Agent.
    pub id: String,
    /// The type word.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The display name.
    pub name: String,
    /// The configured path of the executable.
    #[serde(default)]
    pub exec: Option<String>,
    /// The typed fields that hold a value, keyed by their JSON name.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// The launch arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// The environment keys with their values.
    #[serde(default)]
    pub env: BTreeMap<String, Option<String>>,
    /// The time of the add, in UTC Unix seconds.
    pub created: u64,
    /// The probe result.
    pub availability: Availability,
}

/// The result of the `agent_add` command.
///
/// The `Debug` form never shows the display name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAddResult {
    /// The ID of the new Agent.
    pub id: String,
    /// The type word.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The display name.
    pub name: String,
    /// The probe result.
    pub availability: Availability,
}

impl std::fmt::Debug for AgentRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRow")
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("name", &REDACTED)
            .field("availability", &self.availability)
            .finish()
    }
}

impl std::fmt::Debug for AgentShowResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentShowResult")
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("name", &REDACTED)
            .field("exec", &self.exec)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("created", &self.created)
            .field("availability", &self.availability)
            .finish()
    }
}

impl std::fmt::Debug for AgentAddResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentAddResult")
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("name", &REDACTED)
            .field("availability", &self.availability)
            .finish()
    }
}

/// The result of the `agent_set` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSetResult {
    /// The ID of the Agent.
    pub id: String,
    /// The names of the fields that the command carried.
    pub changed: Vec<String>,
}

/// The result of the `agent_remove` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRemoveResult {
    /// The ID of the removed Agent.
    pub id: String,
}

// ---------------------------------------------------------------------------
// The Agent session commands
// ---------------------------------------------------------------------------

/// Parameters for the `agent_session_new` command.
///
/// A missing `point` names the own Point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSessionNewParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The ID of the Agent.
    pub agent: String,
    /// The absolute session directory on the Point.
    pub cwd: String,
    /// The branch to check out before the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The LoopTier name of the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The first number of columns.
    pub cols: u16,
    /// The first number of rows.
    pub rows: u16,
    /// Whether the attach flow follows the start.
    pub attach: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `agent_session_new` command without an attach.
///
/// The `Debug` form shows only whether a native session ID is there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionNewResult {
    /// The LoopTier ID of the session (8 hex characters).
    pub id: String,
    /// The LoopTier name of the session.
    pub name: String,
    /// The holder session ID of the current process.
    pub session: String,
    /// The pane ID.
    pub pane: u32,
    /// The native session ID, when the Target knows it at the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_id: Option<String>,
}

impl std::fmt::Debug for AgentSessionNewResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSessionNewResult")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("session", &self.session)
            .field("pane", &self.pane)
            .field("native_id", &self.native_id.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// The kind word of an Agent session selector: `name`, `id`, or
/// `native_id`.
///
/// A selector is a name, `$` and the LoopTier ID, or `@` and a native
/// session ID. The `Debug` form of an attach request shows this word in
/// the place of its selector. A native session ID thus never shows.
pub fn agent_selector_kind(selector: &str) -> &'static str {
    match selector.chars().next() {
        Some('@') => "native_id",
        Some('$') => "id",
        _ => "name",
    }
}

/// Parameters for the `agent_session_attach` command.
///
/// The `Debug` form shows the kind of the selector, and never its text.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentSessionAttachParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The selector: a name, `$` and the LoopTier ID, or `@` and a native
    /// session ID.
    pub session: String,
    /// The Agent of an `@` selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The number of columns of the client terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    /// The number of rows of the client terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// Whether the client is a control client.
    pub control: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

impl std::fmt::Debug for AgentSessionAttachParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSessionAttachParams")
            .field("point", &self.point)
            .field("selector", &agent_selector_kind(&self.session))
            .field("agent", &self.agent)
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("control", &self.control)
            .field("network", &self.network)
            .finish()
    }
}

/// The first update of an Agent session attach.
///
/// `resumed` is true when the attach started a new process with the
/// resume form of the type. The attach flow of [`CMD_TERMINAL_ATTACH`]
/// follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionResumed {
    /// The LoopTier ID of the session.
    pub id: String,
    /// The holder session ID of the current process.
    pub session: String,
    /// The pane ID.
    pub pane: u32,
    /// Whether the attach started a new process.
    pub resumed: bool,
}

/// Parameters for the `agent_session_list` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentSessionListParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// Keep the rows of this Agent alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Add the saved sessions of the stores of the agents.
    #[serde(default)]
    pub all: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// One Agent session of a list or a show reply.
///
/// The `Debug` form shows only whether a native session ID is there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionEntry {
    /// The LoopTier ID (8 hex characters).
    pub id: String,
    /// The LoopTier name.
    pub name: String,
    /// The Agent ID.
    pub agent: String,
    /// The display name of the Agent; empty when the Agent left the
    /// registry.
    pub agent_name: String,
    /// The type word of the Agent.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The absolute session directory.
    pub directory: String,
    /// The branch of the directory at the start, when git named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The creation time, in milliseconds since the Unix epoch.
    pub created: u64,
    /// The short Device ID of the Controller that created the session.
    pub creator_short_id: String,
    /// The display name of that Controller on the Target.
    pub creator_name: String,
    /// The state word: `running` or `ended`.
    pub state: String,
    /// The holder session ID of the current process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The process ID of the current process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The start time of the current process, in milliseconds since the
    /// Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<u64>,
    /// The number of attached clients; 0 for an ended session.
    pub attached: u32,
    /// The native session ID, when the Target knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_id: Option<String>,
}

impl std::fmt::Debug for AgentSessionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSessionEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("agent", &self.agent)
            .field("agent_name", &self.agent_name)
            .field("agent_type", &self.agent_type)
            .field("directory", &self.directory)
            .field("branch", &self.branch)
            .field("created", &self.created)
            .field("creator_short_id", &self.creator_short_id)
            .field("creator_name", &self.creator_name)
            .field("state", &self.state)
            .field("session", &self.session)
            .field("pid", &self.pid)
            .field("started", &self.started)
            .field("attached", &self.attached)
            .field("native_id", &self.native_id.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// One saved session of the store of an agent.
///
/// The `Debug` form never shows the native session ID.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSessionEntry {
    /// The Agent ID.
    pub agent: String,
    /// The type word of the Agent.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The native session ID.
    pub native_id: String,
    /// The directory of the saved session, when the store names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// The time of the saved session, in milliseconds since the Unix
    /// epoch, when the store names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
}

impl std::fmt::Debug for SavedSessionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedSessionEntry")
            .field("agent", &self.agent)
            .field("agent_type", &self.agent_type)
            .field("native_id", &REDACTED)
            .field("directory", &self.directory)
            .field("created", &self.created)
            .finish()
    }
}

/// One warning of the saved sessions of an Agent.
///
/// A store that did not read gives [`ERR_STORE_UNREADABLE`] with its
/// path or its command. A list that leaves saved sessions out gives
/// [`WARN_SAVED_LEFT_OUT`] with their count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreWarning {
    /// The Agent ID.
    pub agent: String,
    /// The warning code: [`ERR_STORE_UNREADABLE`] or
    /// [`WARN_SAVED_LEFT_OUT`].
    pub code: String,
    /// The path or the command of the store, or the count of the saved
    /// sessions that are left out.
    pub detail: String,
}

/// The final reply of the `agent_session_list` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionListResult {
    /// The state of the session holder: `running`, `absent`, or
    /// `needs_restart`.
    pub holder: String,
    /// The Agent sessions of the records, in the order of creation.
    pub sessions: Vec<AgentSessionEntry>,
    /// The saved sessions of `--all`.
    #[serde(default)]
    pub saved: Vec<SavedSessionEntry>,
    /// The stores of `--all` that did not read.
    #[serde(default)]
    pub warnings: Vec<StoreWarning>,
}

/// Parameters for a command that names one Agent session of a Point.
///
/// `agent_session_show`, `agent_session_interrupt`, and
/// `agent_session_stop` take this body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSessionParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The selector: a name, or `$` and the LoopTier ID.
    pub session: String,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The final reply of the `agent_session_show` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionShowResult {
    /// The session, with the fields of a list row.
    pub session: AgentSessionEntry,
    /// The attached clients, in the order of their attach.
    pub clients: Vec<TerminalClientEntry>,
}

/// Parameters for the `agent_session_send` command.
///
/// The prompt crosses the IPC socket here. The `Debug` form shows its
/// length and never a byte.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentSessionSendParams {
    /// A prefix or full Device ID of the Point; absent for the own Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The selector: a name, or `$` and the LoopTier ID.
    pub session: String,
    /// The prompt, at most 1 000 000 bytes.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    /// Whether the prompt takes the paste form also without a line feed:
    /// a prompt from the standard input.
    #[serde(default)]
    pub paste: bool,
    /// The network of the Session: `local` or a network profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

impl std::fmt::Debug for AgentSessionSendParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSessionSendParams")
            .field("point", &self.point)
            .field("session", &self.session)
            .field("data", &self.data.len())
            .field("paste", &self.paste)
            .field("network", &self.network)
            .finish()
    }
}

/// The final reply of the `agent_session_send` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionSendResult {
    /// The LoopTier ID of the session.
    pub id: String,
    /// The number of prompt bytes that reached the agent.
    pub bytes: u64,
}

/// The final reply of the `agent_session_interrupt` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionActionResult {
    /// The LoopTier ID of the session.
    pub id: String,
}

/// The final reply of the `agent_session_stop` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionStopResult {
    /// The LoopTier ID of the session that ended.
    pub id: String,
    /// The holder session ID of the process that ended, or empty for a
    /// record that read `ended`.
    pub session: String,
    /// How the process ended. A record that read `ended` gives none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ProcessEnd>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The relay check takes `public` and a DNS name. It refuses a text
    /// with a space and an empty label. It refuses a label with a hyphen
    /// at an end and a label over 63 bytes. A label of 63 bytes passes.
    /// It refuses a name over 253 bytes. It refuses another case of
    /// `public`, such as `Public`.
    ///
    /// Falsification: lower the label limit of `is_relay_value` to 62
    /// bytes. The label of 63 bytes then fails, and the test goes RED.
    #[test]
    fn the_relay_value_is_public_or_a_dns_name() {
        let label_63 = format!("{}.example.org", "a".repeat(63));
        for good in [
            "public",
            "relay.example.org",
            "a-1.b2",
            "localhost",
            label_63.as_str(),
        ] {
            assert!(is_relay_value(good), "{good}");
        }
        let label_64 = format!("{}.example.org", "a".repeat(64));
        assert!(!is_relay_value(&label_64), "a label of 64 bytes");
        let long_label = "a".repeat(64);
        let long_name = format!("{}bb", "a.".repeat(126));
        assert_eq!(long_name.len(), MAX_RELAY_LEN + 1);
        for bad in [
            "",
            "not a host",
            "a..b",
            "-a.b",
            "a-.b",
            "a_b.c",
            "tcp://a.b",
            "a.b:443",
            "Public",
            "PUBLIC",
            "pUbliC",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(!is_relay_value(bad), "{bad}");
        }
        let longest = format!("a{}", &long_name[2..]);
        assert_eq!(longest.len(), MAX_RELAY_LEN);
        assert!(is_relay_value(&longest), "a name of 253 bytes");
    }

    /// The show result of a Tailcat profile carries `kind` and `type`.
    /// An absent cause, address, and region stay out of the document.
    #[test]
    fn the_tailcat_show_result_names_its_type() {
        let result = NetworkShowResult::Tailcat(NetworkShowTailcat {
            id: "tailcat-01".to_string(),
            name: "cat".to_string(),
            network_type: "tailcat".to_string(),
            state: "joined".to_string(),
            cause: None,
            enabled: true,
            address: None,
            relay: "public".to_string(),
            region: None,
            refused: Vec::new(),
        });
        let body = encode_body(&result).unwrap();
        let value: ciborium::value::Value = ciborium::from_reader(body.as_slice()).unwrap();
        let text = |key: &str| {
            value.as_map().and_then(|map| {
                map.iter()
                    .find(|(k, _)| k.as_text() == Some(key))
                    .and_then(|(_, v)| v.as_text().map(str::to_string))
            })
        };
        assert_eq!(text("kind").as_deref(), Some("tailcat"));
        assert_eq!(text("type").as_deref(), Some("tailcat"));
        for absent in ["cause", "address", "region"] {
            let present = value
                .as_map()
                .is_some_and(|map| map.iter().any(|(k, _)| k.as_text() == Some(absent)));
            assert!(!present, "{absent} must stay out");
        }
        match decode_body::<NetworkShowResult>(&body).unwrap() {
            NetworkShowResult::Tailcat(back) => assert_eq!(back.relay, "public"),
            other => panic!("the variant must stay: {other:?}"),
        }
    }

    /// The show result of a Tailcat profile carries the list of the
    /// refused Points. A reply of an older Service has no list, and it
    /// still parses with an empty list.
    #[test]
    fn the_tailcat_show_result_carries_the_refused_points() {
        let shown = NetworkShowTailcat {
            id: "tailcat-01".to_string(),
            name: "cat".to_string(),
            network_type: "tailcat".to_string(),
            state: "joined".to_string(),
            cause: None,
            enabled: true,
            address: None,
            relay: "relay.example.org".to_string(),
            region: Some(900),
            refused: vec![NetworkRefusedPoint {
                point: "beta".to_string(),
                cause: "relay_differs".to_string(),
            }],
        };
        let body = encode_body(&NetworkShowResult::Tailcat(shown.clone())).unwrap();
        match decode_body::<NetworkShowResult>(&body).unwrap() {
            NetworkShowResult::Tailcat(back) => assert_eq!(back, shown),
            other => panic!("the variant must stay: {other:?}"),
        }

        let mut value: ciborium::value::Value = ciborium::from_reader(body.as_slice()).unwrap();
        if let Some(map) = value.as_map_mut() {
            map.retain(|(key, _)| key.as_text() != Some("refused"));
        }
        let older = encode_body(&value).unwrap();
        match decode_body::<NetworkShowResult>(&older).unwrap() {
            NetworkShowResult::Tailcat(back) => {
                assert!(back.refused.is_empty(), "an absent list reads as empty");
                assert_eq!(back.region, Some(900));
            }
            other => panic!("the variant must stay: {other:?}"),
        }
    }

    /// The five agent commands stand on the IPC surface.
    ///
    /// Falsification: drop `CMD_AGENT_SET` from `REQUEST_KINDS`. The
    /// loop then goes RED on that name.
    #[test]
    fn request_kinds_hold_the_agent_commands() {
        let names = [
            (CMD_AGENT_LIST, "agent_list"),
            (CMD_AGENT_SHOW, "agent_show"),
            (CMD_AGENT_ADD, "agent_add"),
            (CMD_AGENT_SET, "agent_set"),
            (CMD_AGENT_REMOVE, "agent_remove"),
        ];
        for (kind, name) in names {
            assert_eq!(kind, name);
            assert!(REQUEST_KINDS.contains(&kind), "the surface serves {kind}");
        }
    }

    /// The watch serves ten commands, and the tenth is the list of the
    /// Agent sessions. No other agent command has a watch form.
    ///
    /// Falsification: drop `CMD_AGENT_SESSION_LIST` from
    /// `WATCH_COMMANDS`. The list then holds nine names, and the test
    /// goes RED.
    #[test]
    fn watch_commands_hold_ten_names() {
        assert_eq!(
            WATCH_COMMANDS,
            [
                "status",
                "paths",
                "process_list",
                "terminal_list",
                "control_list",
                "grant_list",
                "grant_requests",
                "network_local",
                "network_peers",
                "agent_session_list",
            ]
        );
        for cmd in WATCH_COMMANDS {
            assert!(REQUEST_KINDS.contains(cmd), "{cmd} is a request kind");
        }
    }

    /// The send params of an older client have no `paste` field, and they
    /// decode with `paste: false`.
    ///
    /// The body is a CBOR map with the fields `point`, `session`, and
    /// `data` alone.
    ///
    /// Falsification: drop the serde default of `paste` in
    /// `AgentSessionSendParams`. The body then does not decode, and the
    /// test goes RED.
    #[test]
    fn send_params_without_the_paste_field_decode_as_false() {
        use ciborium::value::Value;
        let text = |text: &str| Value::Text(text.to_string());
        let map = Value::Map(vec![
            (text("point"), text("p")),
            (text("session"), text("task-1")),
            (text("data"), Value::Bytes(b"hi".to_vec())),
        ]);
        let mut body = Vec::new();
        ciborium::into_writer(&map, &mut body).expect("the map encodes");
        let params: AgentSessionSendParams = decode_body(&body).expect("the old params decode");
        assert!(!params.paste);
        assert_eq!(params.data, b"hi");
        assert_eq!(params.session, "task-1");
    }

    /// The seven Agent session commands stand on the IPC surface. Each
    /// error code has its message key. The send params hide the prompt.
    ///
    /// Falsification: drop `CMD_AGENT_SESSION_STOP` from `REQUEST_KINDS`.
    /// The loop then goes RED on that name.
    #[test]
    fn request_kinds_hold_the_agent_session_commands() {
        let names = [
            (CMD_AGENT_SESSION_NEW, "agent_session_new"),
            (CMD_AGENT_SESSION_ATTACH, "agent_session_attach"),
            (CMD_AGENT_SESSION_LIST, "agent_session_list"),
            (CMD_AGENT_SESSION_SHOW, "agent_session_show"),
            (CMD_AGENT_SESSION_SEND, "agent_session_send"),
            (CMD_AGENT_SESSION_INTERRUPT, "agent_session_interrupt"),
            (CMD_AGENT_SESSION_STOP, "agent_session_stop"),
        ];
        for (kind, name) in names {
            assert_eq!(kind, name);
            assert!(REQUEST_KINDS.contains(&kind), "the surface serves {kind}");
        }
        let codes = [
            "agent_unavailable",
            "input_stalled",
            "session_ended",
            "no_resume_form",
            "native_id_unknown",
            "not_a_git_tree",
            "tree_dirty",
            "branch_not_found",
            "checkout_failed",
            "git_unavailable",
            "store_unreadable",
        ];
        for code in codes {
            assert!(
                agent_session_error_key(code).is_some(),
                "{code} has a message key"
            );
        }
        assert_eq!(agent_session_error_key("no_link"), None);
        // Two errors take the key of their detail.
        assert_eq!(
            agent_session_error_key_for("checkout_failed", Some("checkout: timeout")),
            Some("error-agent-checkout-timeout")
        );
        assert_eq!(
            agent_session_error_key_for("checkout_failed", Some("status: timeout")),
            Some("error-agent-checkout-failed")
        );
        assert_eq!(
            agent_session_error_key_for("branch_not_found", None),
            Some("error-agent-branch-name")
        );
        assert_eq!(
            agent_session_error_key_for("branch_not_found", Some("")),
            Some("error-agent-branch-not-found")
        );
        assert_eq!(agent_session_error_key_for("no_link", None), None);
        let params = AgentSessionSendParams {
            point: None,
            session: "task-1".to_string(),
            data: b"secret-prompt".to_vec(),
            paste: false,
            network: None,
        };
        let text = format!("{params:?}");
        assert!(
            text.contains("task-1") && !text.contains("secret"),
            "{text}"
        );
    }

    /// The results of the agent commands show no display name, no
    /// argument, and no environment value in their `Debug` form.
    ///
    /// Falsification: derive `Debug` for `AgentShowResult`. The text then
    /// holds the name, the argument, and the value, and the test goes RED.
    #[test]
    fn agent_results_debug_hides_names_args_and_values() {
        let availability = Availability {
            state: "available".to_string(),
            path: Some("/bin/x".to_string()),
            version: None,
            cause: None,
        };
        let row = AgentRow {
            id: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            name: "Secret Name".to_string(),
            availability: availability.clone(),
        };
        let shown = AgentShowResult {
            id: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            name: "Secret Name".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args: vec!["secret-arg".to_string()],
            env: BTreeMap::from([("TOKEN".to_string(), Some("secret-env".to_string()))]),
            created: 1,
            availability: availability.clone(),
        };
        let added = AgentAddResult {
            id: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            name: "Secret Name".to_string(),
            availability,
        };
        let list = AgentListResult {
            agents: vec![row.clone()],
        };
        for text in [
            format!("{row:?}"),
            format!("{list:?}"),
            format!("{shown:?}"),
            format!("{added:?}"),
        ] {
            assert!(text.contains("codex-work"), "the ID shows: {text}");
            for secret in ["Secret Name", "secret-arg", "secret-env"] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
        }
        assert!(format!("{shown:?}").contains("TOKEN"), "the key shows");
    }

    /// The `Debug` form of each Agent session type hides a native
    /// session ID.
    ///
    /// The result of a start, a list row, and a saved row each hold the
    /// native ID `native-secret`. The texts hold no part of it. The start
    /// result and the list row show that an ID is there, and a row
    /// without one shows `None`. The list and the show results hold the
    /// rows, and their texts hide the ID too. An attach request shows the
    /// kind of its selector, and never the selector. Its text holds no
    /// native ID and no name. The LoopTier ID of a row still shows.
    ///
    /// Falsification: derive `Debug` for `AgentSessionEntry`. The text of
    /// the row then holds the native ID, and the test goes RED.
    #[test]
    fn agent_session_debug_hides_native_ids() {
        let secret = "native-secret";
        let started = AgentSessionNewResult {
            id: "0a1b2c3d".to_string(),
            name: "task-1".to_string(),
            session: "5e551010".to_string(),
            pane: 1,
            native_id: Some(secret.to_string()),
        };
        let row = AgentSessionEntry {
            id: "0a1b2c3d".to_string(),
            name: "task-1".to_string(),
            agent: "codex-work".to_string(),
            agent_name: "Codex".to_string(),
            agent_type: "codex".to_string(),
            directory: "/work".to_string(),
            branch: None,
            created: 1,
            creator_short_id: "cccccccc".to_string(),
            creator_name: "desk".to_string(),
            state: "running".to_string(),
            session: Some("5e551010".to_string()),
            pid: Some(4242),
            started: Some(1),
            attached: 0,
            native_id: Some(secret.to_string()),
        };
        let saved = SavedSessionEntry {
            agent: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            native_id: secret.to_string(),
            directory: Some("/work".to_string()),
            created: Some(1),
        };
        let list = AgentSessionListResult {
            holder: "running".to_string(),
            sessions: vec![row.clone()],
            saved: vec![saved.clone()],
            warnings: Vec::new(),
        };
        let shown = AgentSessionShowResult {
            session: row.clone(),
            clients: Vec::new(),
        };
        let attach = |selector: &str| AgentSessionAttachParams {
            point: None,
            session: selector.to_string(),
            agent: Some("codex-work".to_string()),
            cols: None,
            rows: None,
            control: false,
            network: None,
        };
        let texts = [
            format!("{started:?}"),
            format!("{row:?}"),
            format!("{saved:?}"),
            format!("{list:?}"),
            format!("{shown:?}"),
            format!("{:?}", attach("@native-secret")),
        ];
        for text in &texts {
            assert!(!text.contains("secret"), "{text}");
        }
        for text in &texts[..2] {
            assert!(text.contains("0a1b2c3d"), "the LoopTier ID shows: {text}");
            assert!(
                text.contains(r#"native_id: Some("[redacted]")"#),
                "an ID is there: {text}"
            );
        }
        assert!(
            texts[2].contains(r#"native_id: "[redacted]""#),
            "{}",
            texts[2]
        );
        let without = AgentSessionEntry {
            native_id: None,
            ..row
        };
        assert!(format!("{without:?}").contains("native_id: None"));
        assert!(
            texts[5].contains(r#"selector: "native_id""#),
            "{}",
            texts[5]
        );
        let by_name = format!("{:?}", attach("task-1"));
        assert!(by_name.contains(r#"selector: "name""#), "{by_name}");
        assert!(!by_name.contains("task-1"), "{by_name}");
        let by_id = format!("{:?}", attach("$0a1b2c3d"));
        assert!(by_id.contains(r#"selector: "id""#), "{by_id}");
        assert!(!by_id.contains("0a1b2c3d"), "{by_id}");
    }

    /// The `Debug` form of the add and set bodies hides each
    /// environment value.
    ///
    /// Falsification: derive `Debug` for `AgentAddParams`. The value
    /// then shows in the text, and the test goes RED.
    #[test]
    fn agent_params_debug_redacts_env_values() {
        let env = BTreeMap::from([("TOKEN".to_string(), "secret-1".to_string())]);
        let add = AgentAddParams {
            point: None,
            network: None,
            id: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            name: "Codex".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args: vec!["secret-arg".to_string()],
            env: env.clone(),
        };
        let set = AgentSetParams {
            agent: "codex-work".to_string(),
            env: Some(env),
            args: Some(vec!["secret-arg".to_string()]),
            ..AgentSetParams::default()
        };
        let set = AgentSetParams {
            name: Some("Secret Name".to_string()),
            ..set
        };
        let add = AgentAddParams {
            name: "Secret Name".to_string(),
            ..add
        };
        for text in [format!("{add:?}"), format!("{set:?}")] {
            assert!(!text.contains("Secret Name"), "no display name: {text}");
            assert!(text.contains("[redacted]"), "{text}");
            assert!(text.contains("TOKEN"), "{text}");
            assert!(!text.contains("secret-1"), "{text}");
            assert!(!text.contains("secret-arg"), "{text}");
        }
        let body = encode_body(&add).expect("the body encodes");
        let back: AgentAddParams = decode_body(&body).expect("the body decodes");
        assert_eq!(back.env.get("TOKEN").map(String::as_str), Some("secret-1"));
        assert_eq!(back.agent_type, "codex");
    }

    /// The skip update of a watch keeps its wire words: `skip` and
    /// `code`. A hand-written body decodes to the update, and the update
    /// encodes to the same bytes.
    ///
    /// Falsification: rename `skip` in `ClipboardUpdate`. The case goes
    /// RED.
    #[test]
    fn the_skip_update_keeps_its_word() {
        let map = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("type".to_string()),
                ciborium::Value::Text("skip".to_string()),
            ),
            (
                ciborium::Value::Text("code".to_string()),
                ciborium::Value::Text("clipboard_busy".to_string()),
            ),
        ]);
        let mut raw = Vec::new();
        ciborium::into_writer(&map, &mut raw).expect("raw encode");
        let update: ClipboardUpdate = decode_body(&raw).expect("the skip decodes");
        assert!(
            matches!(&update, ClipboardUpdate::Skip { code } if code == "clipboard_busy"),
            "{update:?}"
        );
        assert_eq!(encode_body(&update).expect("the skip encodes"), raw);
    }

    /// The IPC surface serves the two login commands of a network.
    ///
    /// Falsification: drop `CMD_NETWORK_LOGIN` from `REQUEST_KINDS`.
    /// The surface assertion goes RED.
    #[test]
    fn request_kinds_hold_the_login_commands() {
        assert_eq!(CMD_NETWORK_LOGIN, "network_login");
        assert_eq!(CMD_NETWORK_LOGOUT, "network_logout");
        for kind in [CMD_NETWORK_LOGIN, CMD_NETWORK_LOGOUT] {
            assert!(
                REQUEST_KINDS.contains(&kind),
                "the IPC surface must serve {kind}"
            );
        }
        assert_eq!(ERR_LOGIN_FAILED, "login_failed");
        assert_eq!(ERR_LOGIN_TIMEOUT, "login_timeout");
        assert_eq!(ERR_LOGOUT_FAILED, "logout_failed");
        assert_eq!(ERR_NEEDS_AUTH, "needs_auth");
    }

    /// The `Debug` form of the login params hides the auth key. The
    /// key still crosses the socket in the encoded params.
    ///
    /// Falsification: print the key in the `Debug` form of
    /// `NetworkLoginParams`. The text check goes RED.
    #[test]
    fn the_login_params_redact_the_key() {
        let key = "tskey-auth-kSECRETVALUE-0123456789";
        let params = NetworkLoginParams {
            network: "t".to_string(),
            auth_key: Some(key.to_string()),
        };
        let text = format!("{params:?}");
        assert!(
            text.contains("[redacted]"),
            "the form marks the key: {text}"
        );
        assert!(!text.contains(key), "the form must not show the key");
        assert!(!text.contains("SECRET"), "no part of the key may show");
        let body = encode_body(&params).expect("the params encode");
        let back: NetworkLoginParams = decode_body(&body).expect("the params decode");
        assert_eq!(back.auth_key.as_deref(), Some(key));
        let bare = NetworkLoginParams {
            network: "t".to_string(),
            auth_key: None,
        };
        assert!(format!("{bare:?}").contains("auth_key: None"));
    }

    /// A login update carries its kind tag and its one field.
    #[test]
    fn a_login_update_carries_its_kind() {
        let url = NetworkLoginUpdate::AuthUrl {
            url: "http://127.0.0.1:1/register/abc".to_string(),
        };
        let state = NetworkLoginUpdate::State {
            state: "joined".to_string(),
        };
        for update in [url, state] {
            let body = encode_body(&update).expect("the update encodes");
            let back: NetworkLoginUpdate = decode_body(&body).expect("the update decodes");
            assert_eq!(back, update);
        }
        let body = encode_body(&NetworkLoginUpdate::State {
            state: "joined".to_string(),
        })
        .expect("the update encodes");
        let fields: BTreeMap<String, String> = decode_body(&body).expect("a map of two texts");
        assert_eq!(fields.get("kind").map(String::as_str), Some("state"));
        assert_eq!(fields.get("state").map(String::as_str), Some("joined"));
    }

    /// The request kinds and the error codes carry the link words.
    ///
    /// The test reads [`REQUEST_KINDS`], the list that the router of
    /// the Service dispatches from. A kind that leaves that list leaves
    /// the IPC surface, and a kind that joins it reaches this test.
    ///
    /// The eleven request kinds of the two command groups are in the
    /// list. The removed point list kind is not. The codes `no_link`
    /// and `link_exists` replace the two retired codes, and `no_grant`
    /// and `no_provider` join them. No kind and no code holds a retired
    /// word.
    ///
    /// The test builds each retired word from two parts. No source file
    /// of the workspace may hold the whole word. The word check of the
    /// `lptr` crate scans this file too.
    ///
    /// Falsification: give `CMD_CONTROL_REQUEST` the value of the
    /// retired kind. The word check and the kind list then go RED.
    #[test]
    fn kinds_and_codes_say_link() {
        let kinds = [
            CMD_CONTROL_REQUEST,
            CMD_CONTROL_STATUS,
            CMD_CONTROL_CANCEL,
            CMD_CONTROL_LIST,
            CMD_GRANT_REQUESTS,
            CMD_GRANT_ALLOW,
            CMD_GRANT_DENY,
            CMD_GRANT_LIST,
            CMD_GRANT_SHOW,
            CMD_GRANT_ADD,
            CMD_GRANT_REVOKE,
        ];
        assert_eq!(
            kinds,
            [
                "control_request",
                "control_status",
                "control_cancel",
                "control_list",
                "grant_requests",
                "grant_allow",
                "grant_deny",
                "grant_list",
                "grant_show",
                "grant_add",
                "grant_revoke",
            ]
        );
        for kind in kinds {
            assert!(
                REQUEST_KINDS.contains(&kind),
                "the IPC surface must serve {kind}"
            );
        }
        // The two command groups own every kind with these two stems.
        // The count comes from the surface list, so a twelfth kind of a
        // group reaches this assertion.
        let group_kinds = REQUEST_KINDS
            .iter()
            .filter(|kind| kind.starts_with("control_") || kind.starts_with("grant_"))
            .count();
        assert_eq!(group_kinds, 11, "the two groups hold eleven kinds");

        // The two retired words, built from parts. See the note above.
        let retired = [concat!("pa", "ir"), concat!("acc", "ess")];
        let retired_kind = concat!("po", "int_list");
        for kind in REQUEST_KINDS {
            assert_ne!(*kind, retired_kind, "the point list kind is gone");
            for word in retired {
                assert!(!kind.contains(word), "kind holds {word}: {kind}");
            }
        }

        assert_eq!(ERR_NO_LINK, "no_link");
        assert_eq!(ERR_LINK_EXISTS, "link_exists");
        assert_eq!(ERR_NO_GRANT, "no_grant");
        assert_eq!(ERR_NO_PROVIDER, "no_provider");

        let codes = [
            ERR_NO_LINK,
            ERR_LINK_EXISTS,
            ERR_PEER_LINK_EXISTS,
            ERR_NO_GRANT,
            ERR_NO_PROVIDER,
            ERR_PREFIX_EMPTY,
            ERR_PREFIX_TOO_LONG,
            ERR_PREFIX_TOO_SHORT,
            ERR_PREFIX_NOT_BASE32,
            ERR_ALREADY_PENDING,
            ERR_COOLDOWN_ACTIVE,
            ERR_REQUEST_NOT_FOUND,
            ERR_WRONG_STATE,
            ERR_WRONG_PICK,
            ERR_VERIFICATION_TIMEOUT,
            ERR_PEER_BINDING_MISMATCH,
            ERR_PEER_REJECTED,
            ERR_TARGET_NOT_FOUND,
            ERR_VERSION_MISMATCH,
            ERR_UNKNOWN_COMMAND,
            ERR_DIAL_FAILED,
            ERR_DIAL_WALK_TIMEOUT,
            ERR_PEER_VERSION,
            ERR_UNKNOWN_NETWORK,
            ERR_PEERS_LOCAL,
            ERR_DUPLICATE_NAME,
            ERR_JOIN_FAILED,
            ERR_NETWORK_STOPPED,
        ];
        for code in codes {
            for word in retired {
                assert!(!code.contains(word), "code holds {word}: {code}");
            }
        }
    }

    /// The five network management commands are in the request kinds.
    ///
    /// The router dispatches from [`REQUEST_KINDS`]. A kind outside the
    /// list gets the unknown-command error, so the five names must be
    /// in it. The names carry the `network_` stem.
    ///
    /// Falsification: drop `CMD_NETWORK_RECONNECT` from `REQUEST_KINDS`.
    /// The list assertion then goes RED.
    #[test]
    fn request_kinds_hold_the_network_management_commands() {
        let kinds = [
            CMD_NETWORK_SET,
            CMD_NETWORK_UP,
            CMD_NETWORK_DOWN,
            CMD_NETWORK_RECONNECT,
            CMD_NETWORK_REMOVE,
        ];
        assert_eq!(
            kinds,
            [
                "network_set",
                "network_up",
                "network_down",
                "network_reconnect",
                "network_remove",
            ]
        );
        for kind in kinds {
            assert!(
                REQUEST_KINDS.contains(&kind),
                "the IPC surface must serve {kind}"
            );
        }
        let network_kinds = REQUEST_KINDS
            .iter()
            .filter(|kind| kind.starts_with("network_"))
            .count();
        // The two login commands join the group: twelve kinds.
        assert_eq!(network_kinds, 12, "the network group holds twelve kinds");
        assert_eq!(ERR_NETWORK_STOPPED, "network_stopped");
    }

    /// The two holder commands are in the request kinds, and their
    /// bodies round-trip.
    ///
    /// The router dispatches from [`REQUEST_KINDS`], so a holder command
    /// outside the list gets the unknown-command error. The params and the
    /// results carry the fields of the holder commands.
    ///
    /// Falsification: drop `CMD_HOLDER_STOP` from `REQUEST_KINDS`. The
    /// list assertion goes RED.
    #[test]
    fn request_kinds_hold_the_holder_commands() {
        assert_eq!(
            [CMD_HOLDER_RESTART, CMD_HOLDER_STOP],
            ["holder_restart", "holder_stop"]
        );
        for kind in [CMD_HOLDER_RESTART, CMD_HOLDER_STOP] {
            assert!(
                REQUEST_KINDS.contains(&kind),
                "the IPC surface must serve {kind}"
            );
        }
        let restart = HolderRestartParams {
            point: Some("abcd".to_string()),
            force: true,
            dry_run: false,
            only_other_build: true,
            network: Some("local".to_string()),
        };
        let body = encode_body(&restart).unwrap();
        assert_eq!(decode_body::<HolderRestartParams>(&body).unwrap(), restart);
        let session = HolderSessionRef {
            id: "0a1b2c3d".to_string(),
            name: "alpha".to_string(),
            kind: "agent".to_string(),
        };
        let result = HolderRestartResult {
            running: true,
            restarted: false,
            forced: false,
            before: Some("build-a".to_string()),
            after: None,
            sessions: Some(1),
            millis: None,
            check: Some(HolderRestartCheck {
                passed: false,
                code: Some("state_version".to_string()),
                sessions: vec![session.clone()],
            }),
        };
        let body = encode_body(&result).unwrap();
        assert_eq!(decode_body::<HolderRestartResult>(&body).unwrap(), result);
        let stop = HolderStopParams {
            point: None,
            force: false,
            dry_run: true,
            network: None,
        };
        let body = encode_body(&stop).unwrap();
        assert_eq!(decode_body::<HolderStopParams>(&body).unwrap(), stop);
        let stopped = HolderStopResult {
            running: true,
            stopped: false,
            sessions: vec![session],
        };
        let body = encode_body(&stopped).unwrap();
        assert_eq!(decode_body::<HolderStopResult>(&body).unwrap(), stopped);
    }

    /// The derived decodes of the types with a hand-written decode. They
    /// keep the names of the types, so the error texts can match.
    mod derived {
        use serde::Deserialize;

        /// The derived decode of the client envelope.
        #[derive(Deserialize)]
        #[serde(tag = "type")]
        pub(super) enum ClientMsg {
            #[serde(rename = "request")]
            Request {
                v: u32,
                cmd: String,
                #[serde(with = "serde_bytes")]
                params: Vec<u8>,
            },
            #[serde(rename = "input")]
            Input {
                #[serde(with = "serde_bytes")]
                body: Vec<u8>,
            },
        }

        /// The derived decode of the login params.
        #[derive(Deserialize)]
        pub(super) struct NetworkLoginParams {
            pub(super) network: String,
            #[serde(default)]
            pub(super) auth_key: Option<String>,
        }

        /// The derived decode of the add params.
        #[derive(Deserialize)]
        pub(super) struct NetworkAddParams {
            #[serde(rename = "type")]
            pub(super) network_type: String,
            pub(super) name: String,
            #[serde(default)]
            pub(super) secret: Option<String>,
            #[serde(default)]
            pub(super) params: Option<crate::NetworkAddExtraParams>,
        }

        /// The derived decode of the set params.
        #[derive(Deserialize)]
        pub(super) struct NetworkSetParams {
            pub(super) network: String,
            #[serde(default)]
            pub(super) name: Option<String>,
            #[serde(default)]
            pub(super) secret: Option<String>,
            #[serde(default)]
            pub(super) peers: Option<Vec<String>>,
            #[serde(default)]
            pub(super) address: Option<String>,
            #[serde(default)]
            pub(super) hostname: Option<String>,
            #[serde(default)]
            pub(super) relay: Option<String>,
        }
    }

    /// The text form of a decode, for the compare of two decoders.
    ///
    /// Without `full_text` an error keeps only its kind. The text of the
    /// derived decode then quotes the bad value, and the other does not.
    fn outcome<T>(
        decoded: Result<T, CodecError>,
        full_text: bool,
        form: impl Fn(T) -> String,
    ) -> String {
        match decoded {
            Ok(value) => format!("ok {}", form(value)),
            Err(e) if full_text => format!("err {e}"),
            Err(_) => "err".to_string(),
        }
    }

    /// The text form of a decoded client message.
    fn client_msg_form(msg: ClientMsg) -> String {
        match msg {
            ClientMsg::Request { v, cmd, params } => format!("request {v} {cmd} {params:?}"),
            ClientMsg::Input { body } => format!("input {body:?}"),
        }
    }

    /// The text form of a client message of the derived decode.
    fn derived_msg_form(msg: derived::ClientMsg) -> String {
        match msg {
            derived::ClientMsg::Request { v, cmd, params } => {
                format!("request {v} {cmd} {params:?}")
            }
            derived::ClientMsg::Input { body } => format!("input {body:?}"),
        }
    }

    /// A CBOR map from text keys and values.
    fn cbor_map(entries: &[(&str, ciborium::Value)]) -> ciborium::Value {
        ciborium::Value::Map(
            entries
                .iter()
                .map(|(k, v)| (ciborium::Value::Text((*k).to_string()), v.clone()))
                .collect(),
        )
    }

    /// What the compare of one envelope case expects.
    enum Parity {
        /// The outcome and the error text match.
        Same,
        /// Both decodes fail. The derived text quotes the bad value, and
        /// the other text does not.
        BothFail,
        /// A known difference: the outcome of the hand-written decode, and
        /// the outcome of the derived decode. No client sends such input.
        Known {
            /// The outcome of the hand-written decode.
            ours: &'static str,
            /// The outcome of the derived decode.
            derived: &'static str,
        },
    }

    /// The hand-written decode of the client envelope matches the derived
    /// decode. It does so for each form that a client sends.
    ///
    /// The inputs cover the map form in two field orders, an unknown
    /// field, and each missing field. They also cover a duplicate field,
    /// a wrong tag, and the text, array, and long forms of the params.
    /// The array form of the envelope is a case too. The outcome and the
    /// error text must match. For a bad `v`, only the failure must match.
    ///
    /// The hand-written decode reads the keys as identifiers, and it reads
    /// the fields of both variants with their types. It thus refuses some
    /// odd inputs that the derived decode accepts. Some error texts differ
    /// too. Each known difference is a case with the outcome of each
    /// decode. A change of either outcome makes the test RED.
    ///
    /// Falsification: let the map form of the hand-written decode accept
    /// a missing `v` as version zero. The case without `v` then decodes,
    /// and the compare goes RED.
    #[test]
    fn the_client_envelope_decodes_as_the_derived_form() {
        use ciborium::Value as V;
        let text = |s: &str| V::Text(s.to_string());
        let bytes = |b: &[u8]| V::Bytes(b.to_vec());
        let ty = ("type", text("request"));
        let v = ("v", V::Integer(1.into()));
        let cmd = ("cmd", text("status"));
        let params = ("params", bytes(&[0xa0, 1, 2]));
        let body = ("body", bytes(&[7, 8]));
        let long = ("params", bytes(&[0x5a; 5000]));
        let input = ("type", text("input"));
        let long_key = "k".repeat(5000);
        let mut cases: Vec<(&str, V, Parity)> = vec![
            (
                "request",
                cbor_map(&[ty.clone(), v.clone(), cmd.clone(), params.clone()]),
                Parity::Same,
            ),
            (
                "tag last",
                cbor_map(&[params.clone(), cmd.clone(), v.clone(), ty.clone()]),
                Parity::Same,
            ),
            (
                "unknown field",
                cbor_map(&[
                    ty.clone(),
                    ("x", V::Array(vec![V::Null])),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                ]),
                Parity::Same,
            ),
            (
                "input",
                cbor_map(&[("type", text("input")), body.clone()]),
                Parity::Same,
            ),
            (
                "no tag",
                cbor_map(&[v.clone(), cmd.clone(), params.clone()]),
                Parity::Same,
            ),
            (
                "bad tag",
                cbor_map(&[
                    ("type", text("nope")),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                ]),
                Parity::Same,
            ),
            (
                "byte tag",
                cbor_map(&[
                    ("type", bytes(b"request")),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                ]),
                Parity::Same,
            ),
            (
                "no v",
                cbor_map(&[ty.clone(), params.clone(), cmd.clone()]),
                Parity::Same,
            ),
            (
                "no cmd",
                cbor_map(&[ty.clone(), params.clone(), v.clone()]),
                Parity::Same,
            ),
            (
                "no params",
                cbor_map(&[ty.clone(), v.clone(), cmd.clone()]),
                Parity::Same,
            ),
            (
                "no body",
                cbor_map(&[("type", text("input"))]),
                Parity::Same,
            ),
            (
                "text v",
                cbor_map(&[ty.clone(), ("v", text("1")), cmd.clone(), params.clone()]),
                Parity::BothFail,
            ),
            (
                "two params",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                    params.clone(),
                ]),
                Parity::Same,
            ),
            (
                "two tags",
                cbor_map(&[
                    ty.clone(),
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                ]),
                Parity::Same,
            ),
            (
                "text params",
                cbor_map(&[ty.clone(), v.clone(), cmd.clone(), ("params", text("abc"))]),
                Parity::Same,
            ),
            (
                "array params",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    (
                        "params",
                        V::Array(vec![V::Integer(1.into()), V::Integer(255.into())]),
                    ),
                ]),
                Parity::Same,
            ),
            (
                "long params",
                cbor_map(&[ty.clone(), v.clone(), cmd.clone(), long]),
                Parity::Same,
            ),
            (
                "array form",
                V::Array(vec![
                    text("request"),
                    V::Integer(1.into()),
                    text("status"),
                    bytes(&[1, 2]),
                ]),
                Parity::Same,
            ),
            (
                "array input",
                V::Array(vec![text("input"), bytes(&[3])]),
                Parity::Same,
            ),
            (
                "short array",
                V::Array(vec![text("request"), V::Integer(1.into())]),
                Parity::Same,
            ),
            ("not a map", V::Integer(7.into()), Parity::Same),
        ];
        let unknown = |key: V| {
            V::Map(vec![
                (text("type"), text("request")),
                (key, V::Null),
                (text("v"), V::Integer(1.into())),
                (text("cmd"), text("status")),
                (text("params"), bytes(&[1])),
            ])
        };
        let known = |ours, derived| Parity::Known { ours, derived };
        cases.extend([
            (
                "integer key",
                unknown(V::Integer(9.into())),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: integer `9`, expected str or bytes")"#,
 r#"ok request 1 status [1]"#,
),
            ),
            ("long text key", unknown(text(&long_key)), known(
 r#"err CBOR decode error: Semantic(None, "invalid type: string, expected str or bytes")"#,
 r#"ok request 1 status [1]"#,
)),
            (
                "long byte key",
                unknown(bytes(long_key.as_bytes())),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: bytes, expected str or bytes")"#,
 r#"ok request 1 status [1]"#,
),
            ),
            (
                "byte cmd",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    ("cmd", bytes(b"status")),
                    params.clone(),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: bytes, expected string")"#,
 r#"ok request 1 status [160, 1, 2]"#,
),
            ),
            (
                "number body in a request",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                    ("body", V::Integer(1.into())),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: integer `1`, expected byte array")"#,
 r#"ok request 1 status [160, 1, 2]"#,
),
            ),
            (
                "two bodies in a request",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    params.clone(),
                    body.clone(),
                    body.clone(),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "duplicate field `body`")"#,
 r#"ok request 1 status [160, 1, 2]"#,
),
            ),
            (
                "text v in an input",
                cbor_map(&[input.clone(), body.clone(), ("v", text("bad"))]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: string, expected integer")"#,
 r#"ok input [7, 8]"#,
),
            ),
            (
                "number cmd in an input",
                cbor_map(&[input.clone(), body.clone(), ("cmd", V::Integer(1.into()))]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: integer `1`, expected string")"#,
 r#"ok input [7, 8]"#,
),
            ),
            (
                "number params in an input",
                cbor_map(&[
                    input.clone(),
                    body.clone(),
                    ("params", V::Integer(1.into())),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: integer `1`, expected byte array")"#,
 r#"ok input [7, 8]"#,
),
            ),
            (
                "no tag and a text v",
                cbor_map(&[("v", text("1")), cmd.clone(), params.clone()]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: string, expected integer")"#,
 r#"err CBOR decode error: Semantic(None, "missing field `type`")"#,
),
            ),
            (
                "negative v",
                cbor_map(&[
                    ty.clone(),
                    ("v", V::Integer((-1).into())),
                    cmd.clone(),
                    params.clone(),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "unexpected negative integer")"#,
 r#"err CBOR decode error: Semantic(None, "invalid value: integer `-1`, expected u32")"#,
),
            ),
            (
                "float v",
                cbor_map(&[
                    ty.clone(),
                    ("v", V::Float(1.5)),
                    cmd.clone(),
                    params.clone(),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: floating point `1.5`, expected integer")"#,
 r#"err CBOR decode error: Semantic(None, "invalid type: floating point `1.5`, expected u32")"#,
),
            ),
            (
                "array params of a text",
                cbor_map(&[
                    ty.clone(),
                    v.clone(),
                    cmd.clone(),
                    ("params", V::Array(vec![V::Integer(1.into()), text("a")])),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid type: string, expected integer")"#,
 r#"err CBOR decode error: Semantic(None, "invalid type: string \"a\", expected u8")"#,
),
            ),
            (
                "long array form",
                V::Array(vec![
                    text("request"),
                    V::Integer(1.into()),
                    text("status"),
                    bytes(&[1, 2]),
                    V::Integer(9.into()),
                ]),
                known(
 r#"err CBOR decode error: Semantic(None, "invalid length 4, expected struct variant ClientMsg::Request with 3 elements")"#,
 r#"err CBOR decode error: Semantic(None, "invalid length 4, expected 3 elements in sequence")"#,
),
            ),
        ]);
        let mut differ = Vec::new();
        for (name, value, parity) in cases {
            let encoded = encode_body(&value).expect("the case encodes");
            let full_text = !matches!(parity, Parity::BothFail);
            let ours = outcome(
                decode_body::<ClientMsg>(&encoded),
                full_text,
                client_msg_form,
            );
            let derived = outcome(
                decode_body::<derived::ClientMsg>(&encoded),
                full_text,
                derived_msg_form,
            );
            let expected = match parity {
                Parity::Same | Parity::BothFail => ours == derived,
                Parity::Known {
                    ours: want_ours,
                    derived: want_derived,
                } => ours == want_ours && derived == want_derived && ours != derived,
            };
            if !expected {
                differ.push(format!("{name}: ours {ours} / derived {derived}"));
            }
        }
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// The hand-written decode of the login params gives the result of
    /// the derived decode, for good and for bad maps.
    ///
    /// Falsification: let the hand-written decode take a missing
    /// `network` as the empty name. The case without `network` then
    /// decodes, and the compare goes RED.
    #[test]
    fn the_login_params_decode_as_the_derived_form() {
        use ciborium::Value as V;
        let text = |s: &str| V::Text(s.to_string());
        let net = ("network", text("ts"));
        let key = ("auth_key", text("tskey-abc"));
        let cases: Vec<(&str, V)> = vec![
            ("both", cbor_map(&[net.clone(), key.clone()])),
            ("key first", cbor_map(&[key.clone(), net.clone()])),
            ("no key", cbor_map(std::slice::from_ref(&net))),
            ("null key", cbor_map(&[net.clone(), ("auth_key", V::Null)])),
            (
                "unknown field",
                cbor_map(&[("x", V::Bool(true)), net.clone(), key.clone()]),
            ),
            ("no network", cbor_map(std::slice::from_ref(&key))),
            (
                "two keys",
                cbor_map(&[net.clone(), key.clone(), key.clone()]),
            ),
            (
                "number key",
                cbor_map(&[net.clone(), ("auth_key", V::Integer(3.into()))]),
            ),
            (
                "long key",
                cbor_map(&[net.clone(), ("auth_key", text(&"k".repeat(5000)))]),
            ),
            ("not a map", V::Array(vec![text("ts")])),
        ];
        let mut differ = Vec::new();
        for (name, value) in cases {
            let encoded = encode_body(&value).expect("the case encodes");
            let ours = outcome(decode_body::<NetworkLoginParams>(&encoded), true, |p| {
                format!("{} {:?}", p.network, p.auth_key)
            });
            let derived = outcome(
                decode_body::<derived::NetworkLoginParams>(&encoded),
                true,
                |p| format!("{} {:?}", p.network, p.auth_key),
            );
            if ours != derived {
                differ.push(format!("{name}: ours {ours} / derived {derived}"));
            }
        }
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// The hand-written decode of the add params gives the result of the
    /// derived decode, for good and for bad maps.
    ///
    /// The inputs cover two field orders, a missing and a null secret, an
    /// unknown field, and each missing required field. They also cover a
    /// duplicate field and a wrong type of the secret and of the params.
    /// The last cases are a long secret, byte keys, and an array.
    ///
    /// Falsification: let the hand-written decode take a missing `name`
    /// as the empty name. The case without `name` then decodes, and the
    /// compare goes RED.
    #[test]
    fn the_add_params_decode_as_the_derived_form() {
        use ciborium::Value as V;
        let text = |s: &str| V::Text(s.to_string());
        let ty = ("type", text("easytier"));
        let name = ("name", text("home"));
        let secret = ("secret", text("join-secret"));
        let extra = (
            "params",
            cbor_map(&[
                ("network_id", text("net-1")),
                ("peers", V::Array(vec![text("tcp://127.0.0.1:1")])),
                ("address", text("auto")),
            ]),
        );
        let cases: Vec<(&str, V)> = vec![
            (
                "all",
                cbor_map(&[ty.clone(), name.clone(), secret.clone(), extra.clone()]),
            ),
            (
                "secret first",
                cbor_map(&[secret.clone(), extra.clone(), name.clone(), ty.clone()]),
            ),
            ("no secret", cbor_map(&[ty.clone(), name.clone()])),
            (
                "null secret",
                cbor_map(&[ty.clone(), name.clone(), ("secret", V::Null)]),
            ),
            (
                "null params",
                cbor_map(&[ty.clone(), name.clone(), ("params", V::Null)]),
            ),
            (
                "unknown field",
                cbor_map(&[
                    ("x", V::Bool(true)),
                    ty.clone(),
                    name.clone(),
                    secret.clone(),
                ]),
            ),
            ("no type", cbor_map(&[secret.clone(), name.clone()])),
            ("no name", cbor_map(&[secret.clone(), ty.clone()])),
            ("only a secret", cbor_map(std::slice::from_ref(&secret))),
            (
                "two secrets",
                cbor_map(&[ty.clone(), name.clone(), secret.clone(), secret.clone()]),
            ),
            (
                "two names",
                cbor_map(&[secret.clone(), ty.clone(), name.clone(), name.clone()]),
            ),
            (
                "number secret",
                cbor_map(&[ty.clone(), name.clone(), ("secret", V::Integer(3.into()))]),
            ),
            (
                "bad params after the secret",
                cbor_map(&[
                    ty.clone(),
                    name.clone(),
                    secret.clone(),
                    ("params", V::Integer(1.into())),
                ]),
            ),
            (
                "long secret",
                cbor_map(&[
                    ty.clone(),
                    name.clone(),
                    ("secret", text(&"s".repeat(5000))),
                ]),
            ),
            (
                "byte keys",
                V::Map(vec![
                    (V::Bytes(b"type".to_vec()), text("tailscale")),
                    (V::Bytes(b"name".to_vec()), text("ts")),
                    (V::Bytes(b"secret".to_vec()), text("tskey-abc")),
                ]),
            ),
            ("not a map", V::Array(vec![text("easytier"), text("home")])),
        ];
        let form = |network_type: String,
                    name: String,
                    secret: Option<String>,
                    params: Option<NetworkAddExtraParams>| {
            format!("{network_type} {name} {secret:?} {params:?}")
        };
        let mut differ = Vec::new();
        for (case, value) in cases {
            let encoded = encode_body(&value).expect("the case encodes");
            let ours = outcome(decode_body::<NetworkAddParams>(&encoded), true, |p| {
                form(p.network_type, p.name, p.secret, p.params)
            });
            let derived = outcome(
                decode_body::<derived::NetworkAddParams>(&encoded),
                true,
                |p| form(p.network_type, p.name, p.secret, p.params),
            );
            if ours != derived {
                differ.push(format!("{case}: ours {ours} / derived {derived}"));
            }
        }
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// The hand-written decode of the set params gives the result of the
    /// derived decode, for good and for bad maps.
    ///
    /// The inputs cover all seven fields in two orders. They cover a missing
    /// and a null secret, and a null of each other optional field. Other
    /// cases hold an unknown field, a missing `network`, and only the
    /// secret. An empty map and a duplicate field are cases too. Further
    /// cases hold a wrong type of the secret, of `network`, and of the peers
    /// after the secret. The last cases are a long secret, byte keys, and an
    /// array.
    ///
    /// Falsification: let the hand-written decode take a missing `network`
    /// as the empty name. The case without `network` then decodes, and the
    /// compare goes RED.
    #[test]
    fn the_set_params_decode_as_the_derived_form() {
        use ciborium::Value as V;
        let text = |s: &str| V::Text(s.to_string());
        let net = ("network", text("home"));
        let name = ("name", text("office"));
        let secret = ("secret", text("join-secret"));
        let peers = ("peers", V::Array(vec![text("tcp://127.0.0.1:1")]));
        let address = ("address", text("auto"));
        let hostname = ("hostname", text("box"));
        let relay = ("relay", text("relay.example.org"));
        let all = [
            net.clone(),
            name.clone(),
            secret.clone(),
            peers.clone(),
            address.clone(),
            hostname.clone(),
            relay.clone(),
        ];
        let mut reversed = all.clone();
        reversed.reverse();
        let cases: Vec<(&str, V)> = vec![
            ("all", cbor_map(&all)),
            ("reversed", cbor_map(&reversed)),
            ("no secret", cbor_map(&[net.clone(), name.clone()])),
            ("null secret", cbor_map(&[net.clone(), ("secret", V::Null)])),
            (
                "null others",
                cbor_map(&[
                    net.clone(),
                    ("name", V::Null),
                    secret.clone(),
                    ("peers", V::Null),
                    ("address", V::Null),
                    ("hostname", V::Null),
                    ("relay", V::Null),
                ]),
            ),
            (
                "unknown field",
                cbor_map(&[("x", V::Bool(true)), net.clone(), secret.clone()]),
            ),
            ("no network", cbor_map(&[secret.clone(), name.clone()])),
            ("only a secret", cbor_map(std::slice::from_ref(&secret))),
            ("empty map", cbor_map(&[])),
            (
                "two secrets",
                cbor_map(&[net.clone(), secret.clone(), secret.clone()]),
            ),
            (
                "two networks",
                cbor_map(&[secret.clone(), net.clone(), net.clone()]),
            ),
            (
                "number secret",
                cbor_map(&[net.clone(), ("secret", V::Integer(3.into()))]),
            ),
            (
                "null network",
                cbor_map(&[secret.clone(), ("network", V::Null)]),
            ),
            (
                "bad peers after the secret",
                cbor_map(&[net.clone(), secret.clone(), ("peers", text("one"))]),
            ),
            (
                "long secret",
                cbor_map(&[net.clone(), ("secret", text(&"s".repeat(5000)))]),
            ),
            (
                "byte keys",
                V::Map(vec![
                    (V::Bytes(b"network".to_vec()), text("home")),
                    (V::Bytes(b"secret".to_vec()), text("join-secret")),
                    (V::Bytes(b"address".to_vec()), text("auto")),
                ]),
            ),
            ("not a map", V::Array(vec![text("home"), text("office")])),
        ];
        let form = |network: String,
                    name: Option<String>,
                    secret: Option<String>,
                    peers: Option<Vec<String>>,
                    address: Option<String>,
                    hostname: Option<String>,
                    relay: Option<String>| {
            format!("{network} {name:?} {secret:?} {peers:?} {address:?} {hostname:?} {relay:?}")
        };
        let mut differ = Vec::new();
        for (case, value) in cases {
            let encoded = encode_body(&value).expect("the case encodes");
            let ours = outcome(decode_body::<NetworkSetParams>(&encoded), true, |p| {
                form(
                    p.network, p.name, p.secret, p.peers, p.address, p.hostname, p.relay,
                )
            });
            let derived = outcome(
                decode_body::<derived::NetworkSetParams>(&encoded),
                true,
                |p| {
                    form(
                        p.network, p.name, p.secret, p.peers, p.address, p.hostname, p.relay,
                    )
                },
            );
            if ours != derived {
                differ.push(format!("{case}: ours {ours} / derived {derived}"));
            }
        }
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// The walk refuses its three forms at any place, and it passes every
    /// other item.
    ///
    /// The refused rows hold an indefinite-length string at the top, and
    /// inside a map, an array, and a tag. Other rows hold it after items
    /// with argument bytes. Further rows hold each reserved value, also
    /// after the first item, and a definite text that is not UTF-8. Each
    /// refusal names its form. The passed rows hold the two initial bytes
    /// inside definite content and as argument bytes. They also hold
    /// indefinite arrays and maps, a text of a two-byte character, and heads
    /// past the end. The frames of the encoder pass too: it never writes a
    /// refused form.
    ///
    /// Falsification: let the walk skip the check of the initial byte.
    /// The rows of an indefinite string then pass, and the test goes RED.
    #[test]
    fn the_walk_refuses_its_three_forms_alone() {
        const INDEFINITE: &str = "indefinite-length string";
        const RESERVED: &str = "reserved additional information";
        const NOT_UTF8: &str = "not UTF-8";
        let mut after_long = vec![0x82, 0x59, 0x01, 0x00];
        after_long.extend_from_slice(&[0x7f; 256]);
        after_long.extend_from_slice(&[0x7f, 0xff]);
        let mut float_then_text = vec![0x82, 0xfb];
        float_then_text.extend_from_slice(&[0x5f; 8]);
        float_then_text.extend_from_slice(&[0x7f, 0x61, 0x61, 0xff]);
        let refused: Vec<(&str, Vec<u8>, &str)> = vec![
            ("bytes at the top", vec![0x5f, 0x41, 0x61, 0xff], INDEFINITE),
            ("text at the top", vec![0x7f, 0x61, 0x61, 0xff], INDEFINITE),
            (
                "text as a map value",
                vec![0xa1, 0x61, 0x6b, 0x7f, 0x61, 0x61, 0xff],
                INDEFINITE,
            ),
            (
                "bytes in an indefinite array",
                vec![0x9f, 0x01, 0x5f, 0xff, 0xff],
                INDEFINITE,
            ),
            ("text after a tag", vec![0xc1, 0x7f, 0xff], INDEFINITE),
            ("text after a double", float_then_text, INDEFINITE),
            ("text after a long string", after_long, INDEFINITE),
            (
                "text after the first item",
                vec![0x01, 0x7f, 0xff],
                INDEFINITE,
            ),
            ("the reserved value 28", vec![0x1c], RESERVED),
            ("the reserved value 29", vec![0x3d], RESERVED),
            ("the reserved value 30", vec![0xfe], RESERVED),
            (
                "a reserved value after the first item",
                vec![0x01, 0x1c, 0x7f, 0xff],
                RESERVED,
            ),
            (
                "a text with a bad last byte",
                vec![0x62, 0x61, 0xff],
                NOT_UTF8,
            ),
            (
                "a text with a cut character",
                vec![0x62, 0x61, 0xc3],
                NOT_UTF8,
            ),
            (
                "a bad text as a map value",
                vec![0xa1, 0x61, 0x6b, 0x62, 0x61, 0xff],
                NOT_UTF8,
            ),
        ];
        for (name, cbor, form) in &refused {
            match refuse_indefinite_strings(cbor) {
                Err(e) => assert!(e.to_string().contains(form), "{name}: {e}"),
                Ok(()) => panic!("{name}: the walk must refuse"),
            }
        }
        let request = encode_body(&ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: CMD_NETWORK_LOGIN.to_string(),
            params: encode_body(&NetworkLoginParams {
                network: "ts".to_string(),
                auth_key: Some("\u{7f}_".repeat(40)),
            })
            .expect("the params encode"),
        })
        .expect("the request encodes");
        let passed: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            (
                "definite bytes that hold both heads",
                vec![0x42, 0x5f, 0x7f],
            ),
            (
                "definite text that holds both heads",
                vec![0x62, 0x7f, 0x5f],
            ),
            ("indefinite array and map", vec![0x9f, 0xbf, 0xff, 0xff]),
            ("a simple value of one byte", vec![0xf8, 0x7f]),
            ("a half float", vec![0xf9, 0x7f, 0x5f]),
            ("a text of a two-byte character", vec![0x62, 0xc3, 0xa9]),
            ("a text past the end", vec![0x63, 0x61]),
            ("an argument past the end", vec![0x19, 0x01]),
            ("a string past the end", vec![0x45, 0x01]),
            ("a whole request", request),
        ];
        for (name, cbor) in &passed {
            assert!(
                refuse_indefinite_strings(cbor).is_ok(),
                "{name}: the walk must pass"
            );
        }
    }

    /// Encode and decode a Request envelope through the frame codec.
    #[test]
    fn request_roundtrip() {
        let params = encode_body(&DiscoverParams {
            network: "local".to_string(),
        })
        .unwrap();
        let msg = ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: CMD_DISCOVER.to_string(),
            params,
        };
        let frame = encode_frame(&msg).unwrap();
        let (decoded, consumed): (ClientMsg, usize) = decode_frame(&frame).unwrap();
        assert_eq!(consumed, frame.len());
        match decoded {
            ClientMsg::Request { v, cmd, params } => {
                assert_eq!(v, PROTOCOL_VERSION);
                assert_eq!(cmd, CMD_DISCOVER);
                let dp: DiscoverParams = decode_body(&params).unwrap();
                assert_eq!(dp.network, "local");
            }
            _ => panic!("expected Request"),
        }
    }

    /// Encode and decode a Final success reply through the frame codec.
    #[test]
    fn final_ok_roundtrip() {
        let body = encode_body(&SelfInfo {
            device_id: "abc".to_string(),
            display_name: "test".to_string(),
            public_key: "pk".to_string(),
            can_control: true,
            can_be_controlled: false,
            capabilities: vec![],
            key_residency: "software".to_string(),
        })
        .unwrap();
        let msg = ServerMsg::ok_result(body);
        let frame = encode_frame(&msg).unwrap();
        let (decoded, _): (ServerMsg, usize) = decode_frame(&frame).unwrap();
        match decoded {
            ServerMsg::Final {
                ok,
                result: Some(data),
                error: None,
                ..
            } => {
                assert!(ok);
                let info: SelfInfo = decode_body(&data).unwrap();
                assert_eq!(info.device_id, "abc");
                assert_eq!(info.key_residency, "software");
            }
            _ => panic!("expected Final ok"),
        }
    }

    /// A self reply without the residency field decodes with an empty value.
    ///
    /// The field is additive. A service that does not know it sends a reply
    /// without the key. The client must still read that reply.
    ///
    /// Falsification: remove `#[serde(default)]` from
    /// `SelfInfo::key_residency`. The decode then fails and the test goes
    /// RED.
    #[test]
    fn self_reply_without_the_residency_field() {
        /// The reply shape of a service that does not know the field.
        #[derive(serde::Serialize)]
        struct OldSelfInfo {
            device_id: String,
            display_name: String,
            public_key: String,
            can_control: bool,
            can_be_controlled: bool,
            capabilities: Vec<String>,
        }

        let body = encode_body(&OldSelfInfo {
            device_id: "abc".to_string(),
            display_name: "test".to_string(),
            public_key: "pk".to_string(),
            can_control: true,
            can_be_controlled: false,
            capabilities: vec![],
        })
        .expect("the old reply must encode");

        let info: SelfInfo = decode_body(&body).expect("the old reply must decode");
        assert_eq!(info.device_id, "abc");
        assert!(
            info.key_residency.is_empty(),
            "an old reply must give an empty residency value"
        );
    }

    /// Encode and decode a Final error reply through the frame codec.
    #[test]
    fn final_error_roundtrip() {
        let mut args = BTreeMap::new();
        args.insert("prefix".to_string(), "xyz".to_string());
        let err = IpcError::with_args(ERR_TARGET_NOT_FOUND, "error-target-not-found", args.clone());
        let msg = ServerMsg::err(err);
        let frame = encode_frame(&msg).unwrap();
        let (decoded, _): (ServerMsg, usize) = decode_frame(&frame).unwrap();
        match decoded {
            ServerMsg::Final {
                ok,
                result: None,
                error: Some(e),
                ..
            } => {
                assert!(!ok);
                assert_eq!(e.code, ERR_TARGET_NOT_FOUND);
                assert_eq!(e.key, "error-target-not-found");
                assert_eq!(e.args.get("prefix").map(|s| s.as_str()), Some("xyz"));
            }
            _ => panic!("expected Final error"),
        }
    }

    /// Encode and decode an Update message.
    #[test]
    fn update_roundtrip() {
        let body = encode_body(&GrantAllowResult {
            id: "abcd1234".to_string(),
            cards: vec![vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]],
            remaining_secs: 30,
        })
        .unwrap();
        let msg = ServerMsg::Update { body };
        let frame = encode_frame(&msg).unwrap();
        let (decoded, _): (ServerMsg, usize) = decode_frame(&frame).unwrap();
        match decoded {
            ServerMsg::Update { body } => {
                let result: GrantAllowResult = decode_body(&body).unwrap();
                assert_eq!(result.id, "abcd1234");
                assert_eq!(result.cards.len(), 3);
            }
            _ => panic!("expected Update"),
        }
    }

    /// Encode and decode an Input message.
    #[test]
    fn input_roundtrip() {
        let body = encode_body(&PickInput { pick: 2 }).unwrap();
        let msg = ClientMsg::Input { body };
        let frame = encode_frame(&msg).unwrap();
        let (decoded, _): (ClientMsg, usize) = decode_frame(&frame).unwrap();
        match decoded {
            ClientMsg::Input { body } => {
                let pick: PickInput = decode_body(&body).unwrap();
                assert_eq!(pick.pick, 2);
            }
            _ => panic!("expected Input"),
        }
    }

    /// A message that exceeds the 1 MiB cap returns MessageTooLarge.
    #[test]
    fn cap_violation() {
        let big = vec![0u8; MAX_MESSAGE_SIZE as usize + 1];
        // Build a frame header that claims a size above the cap.
        let len = MAX_MESSAGE_SIZE + 1;
        let mut buf = Vec::with_capacity(4 + big.len());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&big);
        let result = decode_frame::<ClientMsg>(&buf);
        assert!(
            matches!(result, Err(CodecError::MessageTooLarge { .. })),
            "expected MessageTooLarge, got: {result:?}"
        );
    }

    /// Deeply nested CBOR triggers a decode error (recursion limit).
    #[test]
    fn recursion_limit() {
        // Build a CBOR payload with nested arrays deeper than the limit.
        // Each 0x81 byte opens a 1-element array.
        let depth = CBOR_RECURSION_LIMIT + 5;
        let mut payload = vec![0x81u8; depth]; // CBOR: array(1)
        payload.push(0x00); // CBOR: integer 0
        let mut buf = Vec::with_capacity(4 + payload.len());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&payload);
        let result = decode_frame::<ciborium::Value>(&buf);
        assert!(
            matches!(result, Err(CodecError::CborDecode { .. })),
            "expected CborDecode error from recursion limit, got: {result:?}"
        );
    }

    /// A truncated frame (fewer bytes than the length header claims)
    /// returns ConnectionClosed.
    #[test]
    fn truncated_frame() {
        let buf = [0, 0, 0, 10, 1, 2]; // claims 10 bytes but only 2 follow
        let result = decode_frame::<ClientMsg>(&buf);
        assert!(
            matches!(result, Err(CodecError::ConnectionClosed)),
            "expected ConnectionClosed, got: {result:?}"
        );
    }

    /// Malformed CBOR returns a CborDecode error.
    #[test]
    fn malformed_cbor() {
        let garbage = [0xFF, 0xFE, 0xFD];
        let mut buf = Vec::with_capacity(4 + garbage.len());
        buf.extend_from_slice(&(garbage.len() as u32).to_be_bytes());
        buf.extend_from_slice(&garbage);
        let result = decode_frame::<ClientMsg>(&buf);
        assert!(
            matches!(result, Err(CodecError::CborDecode { .. })),
            "expected CborDecode, got: {result:?}"
        );
    }

    /// Async read/write roundtrip through two connected sockets.
    #[tokio::test]
    async fn async_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let msg = ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: CMD_STATUS.to_string(),
            params: vec![],
        };
        write_msg(&mut client, &msg).await.unwrap();
        drop(client); // close the write half
        let decoded: ClientMsg = read_msg(&mut server).await.unwrap();
        match decoded {
            ClientMsg::Request { v, cmd, .. } => {
                assert_eq!(v, PROTOCOL_VERSION);
                assert_eq!(cmd, CMD_STATUS);
            }
            _ => panic!("expected Request"),
        }
    }

    /// A partial frame leaves its bytes in the buffer of the caller.
    ///
    /// The header names ten bytes, and four come before the close. The
    /// read fails, and the buffer holds the four bytes. The caller can
    /// therefore wipe them.
    ///
    /// Falsification: let `read_frame_into` read into a buffer of its
    /// own. The buffer of the caller then stays empty, and the length
    /// assertion goes RED.
    #[tokio::test]
    async fn a_partial_frame_stays_in_the_buffer_of_the_caller() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&10u32.to_be_bytes()).await.unwrap();
        client.write_all(b"abcd").await.unwrap();
        drop(client);
        let mut payload = Vec::new();
        let read = read_frame_into(&mut server, &mut payload).await;
        assert!(
            matches!(read, Err(CodecError::ConnectionClosed)),
            "{read:?}"
        );
        assert_eq!(payload.len(), 10, "the buffer holds the sized frame");
        assert_eq!(
            &payload[..4],
            b"abcd",
            "the buffer holds the bytes that came"
        );
    }

    /// A raw frame round-trips, and the size cap holds in both directions.
    ///
    /// The session holder socket carries the payloads of its own codec in
    /// these frames. The frame layer never reads the payload.
    ///
    /// Falsification: drop the size check of `write_frame`. The refusal
    /// of the oversize payload then goes RED.
    #[tokio::test]
    async fn raw_frame_roundtrip_and_cap() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let payload = b"\xa1\x64type\x64ping".to_vec();
        write_frame(&mut client, &payload).await.unwrap();
        write_frame(&mut client, &[]).await.unwrap();
        drop(client);
        assert_eq!(read_frame(&mut server).await.unwrap(), payload);
        assert_eq!(read_frame(&mut server).await.unwrap(), Vec::<u8>::new());
        assert!(matches!(
            read_frame(&mut server).await,
            Err(CodecError::ConnectionClosed)
        ));

        let (mut client, _server) = tokio::io::duplex(8192);
        let oversize = vec![0u8; MAX_MESSAGE_SIZE as usize + 1];
        match write_frame(&mut client, &oversize).await {
            Err(CodecError::MessageTooLarge { size, limit }) => {
                assert_eq!(size, MAX_MESSAGE_SIZE + 1);
                assert_eq!(limit, MAX_MESSAGE_SIZE);
            }
            other => panic!("expected MessageTooLarge, got: {other:?}"),
        }

        // A header over the cap fails before the payload is read.
        let (mut client, mut server) = tokio::io::duplex(8192);
        tokio::io::AsyncWriteExt::write_all(&mut client, &(MAX_MESSAGE_SIZE + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut server).await,
            Err(CodecError::MessageTooLarge { .. })
        ));
    }

    /// A 30000-level nested body inside an envelope does not cause a stack
    /// overflow. The recursion-limited decoder must reject it with a decode
    /// error, not a crash.
    #[test]
    fn deeply_nested_body_no_stack_overflow() {
        // Build a deeply nested CBOR array (30000 levels).
        let depth = 30000;
        let mut nested = vec![0x81u8; depth];
        nested.push(0x00);
        // Embed this as the `params` field of a Request envelope.
        let msg = ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: "test".to_string(),
            params: nested.clone(),
        };
        let frame = encode_frame(&msg).unwrap();
        // The envelope itself decodes (params is just bytes).
        let (decoded, _): (ClientMsg, usize) = decode_frame(&frame).unwrap();
        match decoded {
            ClientMsg::Request { params, .. } => {
                // Decode the nested body with the recursion limit.
                let result = decode_body::<ciborium::Value>(&params);
                assert!(
                    result.is_err(),
                    "30000-level nested body must be rejected, not crash"
                );
            }
            _ => panic!("expected Request"),
        }
    }

    /// A deeply nested envelope (the envelope itself is 30000 levels)
    /// must be rejected.
    #[test]
    fn deeply_nested_envelope_rejected() {
        let depth = 30000;
        let mut payload = vec![0x81u8; depth];
        payload.push(0x00);
        let mut buf = Vec::with_capacity(4 + payload.len());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&payload);
        let result = decode_frame::<ClientMsg>(&buf);
        assert!(
            matches!(result, Err(CodecError::CborDecode { .. })),
            "30000-level envelope must be rejected, got: {result:?}"
        );
    }

    /// `decode_body` uses the recursion-limited decoder. A nested CBOR
    /// payload that a plain `ciborium::from_reader` would accept must be
    /// rejected by `decode_body`. Falsification: replacing
    /// `from_reader_with_recursion_limit` with plain `from_reader` in
    /// `decode_body` makes this test pass where it must fail.
    #[test]
    fn decode_body_recursion_limit() {
        // Build a nested CBOR array just over the limit.
        let depth = CBOR_RECURSION_LIMIT + 2;
        let mut nested = vec![0x81u8; depth]; // each byte = array(1)
        nested.push(0x00); // integer 0 at the bottom

        let result = decode_body::<ciborium::Value>(&nested);
        assert!(
            result.is_err(),
            "decode_body must reject nesting beyond the recursion limit"
        );

        // Verify that a depth within the limit passes.
        let safe_depth = CBOR_RECURSION_LIMIT - 2;
        let mut safe = vec![0x81u8; safe_depth];
        safe.push(0x00);
        let ok = decode_body::<ciborium::Value>(&safe);
        assert!(ok.is_ok(), "depth within the limit must succeed");
    }

    /// The `final` message of a Service before the build text.
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type")]
    enum OldServerMsg {
        #[serde(rename = "final")]
        Final {
            ok: bool,
            #[serde(
                default,
                skip_serializing_if = "Option::is_none",
                with = "option_serde_bytes"
            )]
            result: Option<Vec<u8>>,
        },
    }

    /// The `process_list` result of a Service before the holder state.
    #[derive(Serialize, Deserialize)]
    struct OldProcessListResult {
        processes: Vec<ProcessInfo>,
    }

    /// A `final` of an earlier Service decodes with no build. A new
    /// `final` keeps its build through one encode and decode. A reader of
    /// an earlier build still decodes the new `final`. The same holds for
    /// the holder state of the `process_list` result.
    ///
    /// Falsification: make the `build` field of `ServerMsg::Final` a
    /// `String`. The decode of the old form then fails with a missing
    /// field error, and the first `expect` goes RED.
    #[test]
    fn a_final_without_a_build_still_decodes() {
        let old = OldServerMsg::Final {
            ok: true,
            result: Some(vec![1, 2]),
        };
        let body = encode_body(&old).expect("the old final must encode");
        let msg: ServerMsg = decode_body(&body).expect("a final without a build must decode");
        let ServerMsg::Final {
            ok, result, build, ..
        } = msg
        else {
            panic!("the message must be a final");
        };
        assert!(ok);
        assert_eq!(result, Some(vec![1, 2]));
        assert_eq!(build, None);

        let new = ServerMsg::Final {
            ok: true,
            result: Some(vec![3]),
            error: None,
            build: Some("0.1.0+aaaaaaaaa".into()),
        };
        let body = encode_body(&new).expect("the new final must encode");
        let ServerMsg::Final { build, .. } =
            decode_body::<ServerMsg>(&body).expect("the new final must decode")
        else {
            panic!("the message must be a final");
        };
        assert_eq!(build.as_deref(), Some("0.1.0+aaaaaaaaa"));
        let OldServerMsg::Final { ok, result } =
            decode_body(&body).expect("an old reader must decode the new final");
        assert!(ok);
        assert_eq!(result, Some(vec![3]));
        let empty = encode_body(&ServerMsg::ok_empty()).expect("a final must encode");
        assert!(
            !String::from_utf8_lossy(&empty).contains("build"),
            "a final with no build sends no key"
        );

        let list: ProcessListResult = decode_body(
            &encode_body(&OldProcessListResult {
                processes: Vec::new(),
            })
            .expect("the old list must encode"),
        )
        .expect("a list without the holder state must decode");
        assert_eq!(list.holder_state, None);
        let body = encode_body(&ProcessListResult {
            processes: Vec::new(),
            holder_state: Some("needs_restart".to_string()),
        })
        .expect("the new list must encode");
        let again: ProcessListResult = decode_body(&body).expect("the new list must decode");
        assert_eq!(again.holder_state.as_deref(), Some("needs_restart"));
        let old: OldProcessListResult = decode_body(&body).expect("an old reader must decode");
        assert!(old.processes.is_empty());
    }

    /// The `service_info` result of a Service before the build text.
    #[derive(Serialize, Deserialize)]
    struct OldServiceInfoResult {
        state: String,
        version: String,
        uptime_seconds: u64,
    }

    /// The `service_info` result of a Service before the build text
    /// decodes, and both build fields read as absent. A new result keeps
    /// both fields through one encode and decode, and an old reader
    /// still decodes it.
    ///
    /// Falsification: make `ServiceInfoResult::holder_build` a `String`.
    /// The decode of the old form then fails with a missing field error.
    /// The removal of `#[serde(default)]` alone changes nothing: serde
    /// reads an absent `Option` field as `None`.
    #[test]
    fn service_info_result_decodes_without_the_builds() {
        let old = OldServiceInfoResult {
            state: "running".to_string(),
            version: "0.1.0".to_string(),
            uptime_seconds: 7,
        };
        let body = encode_body(&old).expect("the old payload must encode");
        let result: ServiceInfoResult =
            decode_body(&body).expect("a payload without the builds must decode");
        assert_eq!(result.version, "0.1.0");
        assert_eq!(result.uptime_seconds, 7);
        assert_eq!(result.build, None);
        assert_eq!(result.holder_build, None);

        let new = ServiceInfoResult {
            build: Some("0.1.0+012345678".to_string()),
            holder_build: Some("0.1.0+abcdef012.dirty".to_string()),
            ..result
        };
        let body = encode_body(&new).expect("the new payload must encode");
        let again: ServiceInfoResult = decode_body(&body).expect("the new payload must decode");
        assert_eq!(again.build.as_deref(), Some("0.1.0+012345678"));
        assert_eq!(again.holder_build.as_deref(), Some("0.1.0+abcdef012.dirty"));
        let old: OldServiceInfoResult = decode_body(&body).expect("an old reader must decode");
        assert_eq!(old.version, "0.1.0");

        let service: StatusService = decode_body(
            &encode_body(&OldServiceInfoResult {
                state: "running".to_string(),
                version: "0.1.0".to_string(),
                uptime_seconds: 1,
            })
            .expect("the old status part must encode"),
        )
        .expect("a status part without the build must decode");
        assert_eq!(service.build, None);
    }

    /// The reply shape of an older daemon, before the state field
    /// existed. One test encodes this shape to build the old payload.
    /// The other test decodes a new payload into this shape, in the
    /// role of an old client.
    #[derive(Serialize, Deserialize)]
    struct OldNetworkPeersResult {
        peers: Vec<NetworkPeerRow>,
    }

    /// A `network_peers` payload without the state field decodes. A new
    /// client must read the reply of an old daemon in the upgrade
    /// window. The state is then empty.
    ///
    /// Falsification: remove `#[serde(default)]` from
    /// `NetworkPeersResult::state` -> the decode fails with a missing
    /// field error.
    #[test]
    fn network_peers_result_decodes_without_state() {
        let old = OldNetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            }],
        };
        let body = encode_body(&old).expect("the old payload must encode");

        let result: NetworkPeersResult =
            decode_body(&body).expect("a payload without the state field must decode");
        assert_eq!(result.peers.len(), 1);
        assert_eq!(result.peers[0].name, "node");
        assert!(
            result.state.is_empty(),
            "a payload without the state field must leave the state empty"
        );
    }

    /// A `network_peers` payload with the state field survives one
    /// encode and decode cycle.
    #[test]
    fn network_peers_result_roundtrips_with_state() {
        let value = NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            }],
            state: "joined".to_string(),
        };
        let body = encode_body(&value).expect("the payload must encode");

        let result: NetworkPeersResult = decode_body(&body).expect("the payload must decode");
        assert_eq!(result.state, "joined");
        assert_eq!(result.peers.len(), 1);
        assert_eq!(result.peers[0].address, "198.51.100.2");
        assert_eq!(result.peers[0].presence, "online");
    }

    /// An old client decodes the reply of a new daemon. The new payload
    /// carries the state field. The old shape has no such field, and the
    /// decode must drop it and keep the peers.
    ///
    /// This test is a contract pin. The protection comes from the
    /// default unknown-field tolerance of serde, not from code in this
    /// crate. There is no production mutation that removes it, so the
    /// test records the contract instead of a falsification.
    #[test]
    fn old_client_decodes_result_with_state() {
        let new = NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            }],
            state: "joined".to_string(),
        };
        let body = encode_body(&new).expect("the new payload must encode");

        let old: OldNetworkPeersResult =
            decode_body(&body).expect("an old client must decode a payload with the state field");
        assert_eq!(old.peers.len(), 1);
        assert_eq!(old.peers[0].name, "node");
        assert_eq!(old.peers[0].address, "198.51.100.2");
        assert_eq!(old.peers[0].presence, "online");
    }

    /// The two markers give the four link directions.
    ///
    /// The rule is one function. The discover handler reads it for
    /// every reported Point.
    ///
    /// Falsification: return `Control` for a grant alone in
    /// `LinkDirection::from_markers` of `crates/lptr-ipc/src/lib.rs`.
    /// The run then fails on "a grant alone is the grant direction".
    #[test]
    fn markers_give_the_four_directions() {
        assert_eq!(
            LinkDirection::from_markers(false, false),
            LinkDirection::None,
            "no marker is no link"
        );
        assert_eq!(
            LinkDirection::from_markers(true, false),
            LinkDirection::Control,
            "a control link alone is the control direction"
        );
        assert_eq!(
            LinkDirection::from_markers(false, true),
            LinkDirection::Grant,
            "a grant alone is the grant direction"
        );
        assert_eq!(
            LinkDirection::from_markers(true, true),
            LinkDirection::Both,
            "two markers are both directions"
        );
    }

    /// Each direction holds its stable English word.
    ///
    /// The `--json` output of `point discover` prints this word.
    ///
    /// Falsification: print the word of the control direction for the
    /// grant direction in `LinkDirection::as_str` of
    /// `crates/lptr-ipc/src/lib.rs`. The run then fails on "each
    /// direction holds its word".
    #[test]
    fn each_direction_holds_its_word() {
        let words: Vec<&str> = [
            LinkDirection::None,
            LinkDirection::Control,
            LinkDirection::Grant,
            LinkDirection::Both,
        ]
        .into_iter()
        .map(LinkDirection::as_str)
        .collect();
        assert_eq!(
            words,
            ["none", "control", "grant", "both"],
            "each direction holds its word"
        );
    }

    /// The exec bodies round-trip through the embedded CBOR codec.
    ///
    /// The output bytes cross the codec unchanged, so a binary stream
    /// reaches the client byte for byte. The kind is on the surface
    /// list, so the router of the Service reads the request.
    ///
    /// Falsification: drop `with = "serde_bytes"` from the output
    /// field. The decode of the binary block then fails, and the case
    /// goes RED.
    #[test]
    fn terminal_exec_bodies_round_trip() {
        assert_eq!(CMD_TERMINAL_EXEC, "terminal_exec");
        assert!(
            REQUEST_KINDS.contains(&CMD_TERMINAL_EXEC),
            "the IPC surface must serve the exec kind"
        );

        let params = TerminalExecParams {
            point: "abcdefghijkl".to_string(),
            words: vec!["echo".to_string(), "a  b".to_string()],
            cwd: Some("/tmp".to_string()),
            session: Some("build".to_string()),
            run_async: true,
            network: None,
        };
        let body = encode_body(&params).expect("the params must encode");
        let back: TerminalExecParams = decode_body(&body).expect("the params must decode");
        assert_eq!(back.point, params.point);
        assert_eq!(back.words, params.words);
        assert_eq!(back.cwd, params.cwd);
        assert_eq!(back.session, params.session);
        assert!(back.run_async, "the async flag crosses");
        let old_form = encode_body(&TerminalResultParams {
            point: "abcdefghijkl".to_string(),
            handle: "build:1".to_string(),
            network: None,
        })
        .expect("the params must encode");
        let result: TerminalResultParams = decode_body(&old_form).expect("the params must decode");
        assert_eq!(result.handle, "build:1");
        assert!(REQUEST_KINDS.contains(&CMD_TERMINAL_RESULT));
        let queued = TerminalExecUpdate::Queued {
            id: "0a1b2c3d".to_string(),
            handle: "build:1".to_string(),
        };
        let body = encode_body(&queued).expect("the update must encode");
        assert!(matches!(
            decode_body::<TerminalExecUpdate>(&body),
            Ok(TerminalExecUpdate::Queued { handle, .. }) if handle == "build:1"
        ));

        let started = TerminalExecUpdate::Started {
            id: "0a1b2c3d".to_string(),
            peer_short_id: "abcdefghijkl".to_string(),
        };
        let body = encode_body(&started).expect("the update must encode");
        match decode_body::<TerminalExecUpdate>(&body).expect("the update must decode") {
            TerminalExecUpdate::Started { id, peer_short_id } => {
                assert_eq!(id, "0a1b2c3d");
                assert_eq!(peer_short_id, "abcdefghijkl");
            }
            other => panic!("expected the started update, got {other:?}"),
        }

        // Every byte value, with the two line bytes inside.
        let raw: Vec<u8> = (0..=255u8).collect();
        let output = TerminalExecUpdate::Output {
            fd: FD_STDERR,
            data: raw.clone(),
        };
        let body = encode_body(&output).expect("the output must encode");
        match decode_body::<TerminalExecUpdate>(&body).expect("the output must decode") {
            TerminalExecUpdate::Output { fd, data } => {
                assert_eq!(fd, FD_STDERR);
                assert_eq!(data, raw, "the output bytes must cross unchanged");
            }
            other => panic!("expected the output update, got {other:?}"),
        }
        assert_eq!(FD_STDOUT, 1);
        assert_eq!(TERMINAL_OUTPUT_LIMIT, 32_768);

        let result = TerminalExecResult {
            code: None,
            signal: Some(15),
            signal_name: Some("SIGTERM".to_string()),
        };
        let body = encode_body(&result).expect("the result must encode");
        let back: TerminalExecResult = decode_body(&body).expect("the result must decode");
        assert_eq!(back.code, None);
        assert_eq!(back.signal, Some(15));
        assert_eq!(back.signal_name.as_deref(), Some("SIGTERM"));

        let stop = StopInput { stop: true };
        let body = encode_body(&stop).expect("the input must encode");
        let back: StopInput = decode_body(&body).expect("the input must decode");
        assert!(back.stop);

        // The four codes of this command are the stable words.
        assert_eq!(ERR_CWD_MISSING, "cwd_missing");
        assert_eq!(ERR_CWD_UNREADABLE, "cwd_unreadable");
        assert_eq!(ERR_SPAWN_FAILED, "spawn_failed");
        assert_eq!(ERR_SESSION_LOST, "session_lost");
    }

    /// The removal bodies round-trip. A stopped removal carries its
    /// flag, and a whole one leaves the flag out of the body.
    #[test]
    fn removal_bodies_round_trip() {
        let update = encode_body(&FileRmUpdate::Removing {}).expect("the update must encode");
        let back: FileRmUpdate = decode_body(&update).expect("the update must decode");
        assert_eq!(back, FileRmUpdate::Removing {});
        let skipped = FileRmUpdate::Skipped {
            rel: b"a/\xffb".to_vec(),
            reason: ERR_TOO_DEEP.to_string(),
        };
        let update = encode_body(&skipped).expect("the update must encode");
        let back: FileRmUpdate = decode_body(&update).expect("the update must decode");
        assert_eq!(back, skipped);
        for stopped in [false, true] {
            let result = FileManageResult::Removed {
                path: b"/x".to_vec(),
                count: 7,
                stopped,
            };
            let body = encode_body(&result).expect("the result must encode");
            let back: FileManageResult = decode_body(&body).expect("the result must decode");
            assert_eq!(back, result);
            let named = body.windows(7).any(|window| window == b"stopped");
            assert_eq!(named, stopped, "the flag travels only when set");
        }
    }

    /// The registry bodies round-trip through the embedded CBOR codec.
    ///
    /// The three kinds stand on the surface list, so the router of
    /// the Service reads each request. The command text crosses as
    /// data of the reply, with every byte of the Target.
    ///
    /// Falsification: drop the `command` field from [`ProcessInfo`].
    /// The decode then loses the text, and the case goes RED.
    #[test]
    fn process_bodies_round_trip() {
        assert_eq!(CMD_PROCESS_LIST, "process_list");
        assert_eq!(CMD_PROCESS_SHOW, "process_show");
        assert_eq!(CMD_PROCESS_STOP, "process_stop");
        assert_eq!(ERR_PROCESS_NOT_FOUND, "process_not_found");
        for kind in [CMD_PROCESS_LIST, CMD_PROCESS_SHOW, CMD_PROCESS_STOP] {
            assert!(
                REQUEST_KINDS.contains(&kind),
                "the IPC surface must serve {kind}"
            );
        }

        let params = ProcessListParams {
            kind: Some("terminal".to_string()),
        };
        let body = encode_body(&params).expect("the params must encode");
        let back: ProcessListResult = decode_body(
            &encode_body(&ProcessListResult {
                processes: vec![ProcessInfo {
                    id: "0a1b2c3d".to_string(),
                    kind: "terminal".to_string(),
                    controller_short_id: "abcdefghijkl".to_string(),
                    controller_name: "laptop".to_string(),
                    started: "2026-09-15 10:00 UTC".to_string(),
                    state: "running".to_string(),
                    command: "echo \"a\nb\"".to_string(),
                    cwd: "/tmp".to_string(),
                    pid: Some(4242),
                    session: Some("0a0b0c0d".to_string()),
                }],
                holder_state: None,
            })
            .expect("the result must encode"),
        )
        .expect("the result must decode");
        let kind: ProcessListParams = decode_body(&body).expect("the params must decode");
        assert_eq!(kind.kind.as_deref(), Some("terminal"));

        let entry = back.processes.first().expect("the result holds one entry");
        assert_eq!(entry.id, "0a1b2c3d");
        assert_eq!(entry.controller_name, "laptop");
        assert_eq!(
            entry.command, "echo \"a\nb\"",
            "the command text crosses unchanged"
        );
        assert_eq!(entry.cwd, "/tmp");
        assert_eq!(entry.pid, Some(4242));
        assert_eq!(
            entry.session.as_deref(),
            Some("0a0b0c0d"),
            "the session field"
        );

        for end in [
            ProcessEnd::Signal { number: 9 },
            ProcessEnd::Exited { code: 0 },
            ProcessEnd::StillRunning { pid: 77 },
        ] {
            let stopped = ProcessStopResult {
                id: "0a1b2c3d".to_string(),
                end,
            };
            let body = encode_body(&stopped).expect("the result must encode");
            let back: ProcessStopResult = decode_body(&body).expect("the result must decode");
            assert_eq!(back.id, "0a1b2c3d");
            assert_eq!(back.end, end, "the end keeps its form");
        }
    }

    /// The bodies of `terminal_show` and `terminal_stop` round-trip.
    ///
    /// The two kinds stand on the surface list. Each of the three forms
    /// of a stop end keeps its form and its number. A running child
    /// carries no end field.
    ///
    /// Falsification: give `ProcessEnd::StillRunning` the field name
    /// `number`. The field assertion of the encoded form then goes RED.
    #[test]
    fn terminal_show_and_stop_round_trip() {
        assert_eq!(CMD_TERMINAL_SHOW, "terminal_show");
        assert_eq!(CMD_TERMINAL_STOP, "terminal_stop");
        for kind in [CMD_TERMINAL_SHOW, CMD_TERMINAL_STOP] {
            assert!(REQUEST_KINDS.contains(&kind), "the surface serves {kind}");
        }
        let params = TerminalSessionParams {
            point: "abcdef012345".to_string(),
            session: "build".to_string(),
            network: None,
        };
        let back: TerminalSessionParams =
            decode_body(&encode_body(&params).expect("the params must encode"))
                .expect("the params must decode");
        assert_eq!(
            (back.point.as_str(), back.session.as_str()),
            ("abcdef012345", "build")
        );

        for (end, word, field) in [
            (ProcessEnd::Signal { number: 1 }, "signal", "number"),
            (ProcessEnd::Exited { code: 7 }, "exited", "code"),
            (
                ProcessEnd::StillRunning { pid: 4242 },
                "still_running",
                "pid",
            ),
        ] {
            let result = TerminalStopResult {
                session: "0a1b2c3d".to_string(),
                end,
            };
            let body = encode_body(&result).expect("the result must encode");
            let value: ciborium::Value =
                ciborium::de::from_reader(body.as_slice()).expect("the body is CBOR");
            let text = format!("{value:?}");
            assert!(
                text.contains(word) && text.contains(field),
                "the form {word} with {field}: {text}"
            );
            let back: TerminalStopResult = decode_body(&body).expect("the result must decode");
            assert_eq!(back.end, end);
            assert_eq!(back.session, "0a1b2c3d");
        }

        let show = TerminalShowResult {
            session: TerminalSessionEntry {
                id: "0a1b2c3d".to_string(),
                name: "build".to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/tmp".to_string(),
                created: 1_700_000_000_000,
                creator_short_id: "abcdef012345".to_string(),
                creator_name: "desk".to_string(),
                shell_pid: 4242,
                attached: 1,
                state: "running".to_string(),
            },
            clients: vec![TerminalClientEntry {
                client: 3,
                short_id: "abcdef012345".to_string(),
                name: "desk".to_string(),
                attached: 1_700_000_001_000,
                kind: "control".to_string(),
            }],
            children: vec![TerminalChildEntry {
                id: "11223344".to_string(),
                handle: Some("build:1".to_string()),
                controller_short_id: "abcdef012345".to_string(),
                controller_name: "desk".to_string(),
                command: "make".to_string(),
                cwd: "/tmp".to_string(),
                pid: 4343,
                code: None,
                signal: None,
            }],
        };
        let body = encode_body(&show).expect("the result must encode");
        let back: TerminalShowResult = decode_body(&body).expect("the result must decode");
        assert_eq!(back.session.name, "build");
        assert_eq!(back.clients[0].kind, "control");
        assert_eq!(back.children[0].handle.as_deref(), Some("build:1"));
        assert_eq!(
            back.children[0].code, None,
            "a running child carries no end"
        );
    }

    /// The network field and the full ID keep the old wire form.
    ///
    /// Params without `network` decode with no network, and params with
    /// no network encode no field. A `control_list` row of an earlier
    /// Service has no `id`, and it decodes with an empty ID.
    ///
    /// Falsification: drop `skip_serializing_if` from the network field
    /// of `PointParams`. The second assertion then goes RED.
    #[test]
    fn network_field_and_full_id_keep_the_old_form() {
        #[derive(Serialize)]
        struct OldPoint {
            point: String,
        }
        let body = encode_body(&OldPoint {
            point: "abcd".to_string(),
        })
        .expect("the old params must encode");
        let back: PointParams = decode_body(&body).expect("the old params must decode");
        assert_eq!(back.network, None, "old params carry no network");

        let none = PointParams {
            point: "abcd".to_string(),
            network: None,
        };
        let plain: ciborium::Value =
            decode_body(&encode_body(&none).expect("the params must encode"))
                .expect("the params must decode as a value");
        let fields = plain.as_map().expect("the params are a map");
        assert_eq!(fields.len(), 1, "no network gives no field: {fields:?}");

        let named = TerminalSessionParams {
            point: "abcd".to_string(),
            session: "build".to_string(),
            network: Some("local".to_string()),
        };
        let back: TerminalSessionParams =
            decode_body(&encode_body(&named).expect("the params must encode"))
                .expect("the params must decode");
        assert_eq!(back.network.as_deref(), Some("local"));

        #[derive(Serialize)]
        struct OldRow {
            short_id: String,
            name: String,
            since: u64,
            online: bool,
        }
        let body = encode_body(&OldRow {
            short_id: "abcdefghijkl".to_string(),
            name: "office".to_string(),
            since: 1,
            online: false,
        })
        .expect("the old row must encode");
        let back: ControlledPointInfo = decode_body(&body).expect("the old row must decode");
        assert_eq!(back.id, "", "an old row has no full ID");
        assert_eq!(back.short_id, "abcdefghijkl");
    }

    /// A type entry of a clipboard item names its type under
    /// `item_type`, and the `ready` update carries its tag alone. The
    /// parameters of `clipboard_set` use the same key.
    ///
    /// Falsification: rename the `ClipboardType` key to `type`, or the
    /// key of `ClipboardSetParams`. A key assertion goes RED.
    #[test]
    fn clipboard_entries_use_the_item_type_key() {
        let body = encode_body(&ClipboardUpdate::Item {
            seq: 1,
            origin: ClipboardOrigin {
                kind: "target".to_string(),
                id: None,
                short_id: None,
            },
            types: vec![ClipboardType {
                kind: "text".to_string(),
                size: 3,
            }],
            concealed: false,
            transient: false,
        })
        .expect("encode");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        let text = format!("{value:?}");
        assert!(text.contains("\"item_type\""), "{text}");
        let ready = encode_body(&ClipboardUpdate::Ready).expect("encode");
        assert!(matches!(
            decode_body::<ClipboardUpdate>(&ready),
            Ok(ClipboardUpdate::Ready)
        ));

        let params = ClipboardSetParams {
            point: "abcd".to_string(),
            network: None,
            kind: "text".to_string(),
            size: 5,
        };
        let body = encode_body(&params).expect("encode");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        let keys: Vec<String> = value
            .as_map()
            .map(|map| {
                map.iter()
                    .filter_map(|(key, _)| key.as_text().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(keys, ["point", "item_type", "size"], "{value:?}");
        assert_eq!(decode_body::<ClipboardSetParams>(&body).ok(), Some(params));
    }

    /// The watch request kind, its two update forms, and the lag code
    /// keep their wire words. The three bodies round-trip through the
    /// codec, and `watch` is in the surface list.
    ///
    /// Falsification: drop `CMD_WATCH` from `REQUEST_KINDS`, or rename
    /// the `snapshot` variant. An assertion goes RED.
    #[test]
    fn watch_bodies_round_trip() {
        assert_eq!(CMD_WATCH, "watch");
        assert_eq!(ERR_WATCH_LAGGED, "watch_lagged");
        assert_eq!(WATCH_QUEUE_EVENTS, 1024);
        assert!(
            REQUEST_KINDS.contains(&CMD_WATCH),
            "the surface serves watch"
        );
        assert_eq!(WATCH_COMMANDS.len(), 10, "ten commands take a watch");
        for cmd in WATCH_COMMANDS {
            assert!(REQUEST_KINDS.contains(cmd), "{cmd} is a request kind");
        }

        let params = WatchParams {
            cmd: CMD_STATUS.to_string(),
            params: Vec::new(),
        };
        let body = encode_body(&params).expect("the params encode");
        assert_eq!(decode_body::<WatchParams>(&body).ok(), Some(params));

        let snapshot = WatchUpdate::Snapshot(vec![0xa0]);
        let body = encode_body(&snapshot).expect("the snapshot encodes");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        assert_eq!(keys_of(&value), ["snapshot"], "{value:?}");
        assert_eq!(decode_body::<WatchUpdate>(&body).ok(), Some(snapshot));

        let row = WatchUpdate::Change(ChangeBody::Row {
            kind: ChangeKind::Removed,
            row: vec![0xa0],
        });
        let body = encode_body(&row).expect("the row change encodes");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        assert_eq!(keys_of(&value), ["change"], "{value:?}");
        let inner = value
            .as_map()
            .and_then(|map| map.first())
            .map(|(_, inner)| inner.clone())
            .expect("the change body");
        assert_eq!(keys_of(&inner), ["kind", "row"], "{inner:?}");
        assert!(
            format!("{inner:?}").contains("\"removed\""),
            "the kind is a lowercase word: {inner:?}"
        );
        assert_eq!(decode_body::<WatchUpdate>(&body).ok(), Some(row));

        let field = WatchUpdate::Change(ChangeBody::Field {
            field: "links".to_string(),
            value: vec![0xa0],
        });
        let body = encode_body(&field).expect("the field change encodes");
        let value: ciborium::Value = ciborium::de::from_reader(&body[..]).expect("cbor");
        let inner = value
            .as_map()
            .and_then(|map| map.first())
            .map(|(_, inner)| inner.clone())
            .expect("the change body");
        assert_eq!(keys_of(&inner), ["field", "value"], "{inner:?}");
        assert_eq!(decode_body::<WatchUpdate>(&body).ok(), Some(field));
        assert_eq!(ChangeKind::Added.as_str(), "added");
        assert_eq!(ChangeKind::Updated.as_str(), "updated");
    }

    /// A lifecycle result holds `token_changed` only when it is true. A
    /// body of an older Service has no such key and decodes as false.
    #[test]
    fn the_token_change_is_on_the_wire_only_when_true() {
        let mut result = NetworkLifecycleResult {
            id: "p".into(),
            name: "cat".into(),
            state: "joined".into(),
            sessions_closed: 0,
            restarted: true,
            changed: vec!["relay".into()],
            token_changed: false,
            logout_failed: false,
            hostname: None,
        };
        let body = encode_body(&result).expect("the body encodes");
        let value: ciborium::Value = decode_body(&body).expect("the body is CBOR");
        assert!(!keys_of(&value).contains(&"token_changed".to_string()));
        assert_eq!(
            decode_body::<NetworkLifecycleResult>(&body).ok(),
            Some(result.clone())
        );
        result.token_changed = true;
        let body = encode_body(&result).expect("the body encodes");
        let value: ciborium::Value = decode_body(&body).expect("the body is CBOR");
        assert!(keys_of(&value).contains(&"token_changed".to_string()));
        assert_eq!(
            decode_body::<NetworkLifecycleResult>(&body).ok(),
            Some(result)
        );
    }

    /// The keys of one CBOR map, in wire order.
    fn keys_of(value: &ciborium::Value) -> Vec<String> {
        value
            .as_map()
            .map(|map| {
                map.iter()
                    .filter_map(|(key, _)| key.as_text().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
}
