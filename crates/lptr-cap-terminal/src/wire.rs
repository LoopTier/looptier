//! The messages of the exec stream.
//!
//! The Controller opens a stream with the terminal purpose. After the
//! answer of the gate it sends [`ExecMsg::Start`]. The Target answers
//! with [`ExecMsg::Started`] or [`ExecMsg::Error`], then sends one
//! [`ExecMsg::Output`] per block of the process, then
//! [`ExecMsg::Exit`]. The Controller may send [`ExecMsg::Stop`] at any
//! time.
//!
//! Every message is one CBOR body in one DATA frame. Every field of a
//! message comes from the peer, so the decode checks a bound before it
//! keeps a value.

use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Serialize};

/// The largest output block of one message, in bytes.
///
/// The Target reads its pipes in blocks of this size. A larger block
/// never reaches the wire, and a larger block from a peer is refused.
pub const MAX_OUTPUT_BYTES: usize = 32_768;

/// The bytes that one output message adds to its block.
///
/// The message carries the name of the type, the descriptor, and the
/// shape of the CBOR body. The value is the largest such envelope, so
/// the length of one output message is never more than the block plus
/// this number.
///
/// The reader of a pipe takes the credit of a whole frame before it
/// reads. This number is the part of that credit that the block itself
/// does not carry.
pub const OUTPUT_ENVELOPE: usize = 32;

/// The largest number of words of one command.
pub const MAX_WORDS: usize = 1024;

/// The largest joined command text, in bytes.
pub const MAX_COMMAND_BYTES: usize = 16_384;

/// The largest working directory path, in bytes.
pub const MAX_PATH_BYTES: usize = 4_096;

/// The largest identifier or code text of one message, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// The CBOR recursion limit of one exec message.
///
/// No message of this crate nests. The low limit bounds the work of one
/// malformed body.
const CBOR_RECURSION_LIMIT: usize = 8;

/// The file descriptor number of the standard output.
pub const FD_STDOUT: u8 = 1;

/// The file descriptor number of the standard error.
pub const FD_STDERR: u8 = 2;

/// One message of the exec stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ExecMsg {
    /// The Controller asks for one command.
    #[serde(rename = "exec_start")]
    Start {
        /// The words of the command. The Target joins them with one
        /// space.
        words: Vec<String>,
        /// The working directory on the Target, when the Controller
        /// names one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// The Target started the process.
    #[serde(rename = "exec_started")]
    Started {
        /// The registry ID of the process (8 hex characters).
        id: String,
    },
    /// The Target refused the command before any process started.
    #[serde(rename = "exec_error")]
    Error {
        /// The stable code of the refusal.
        code: String,
    },
    /// The process wrote a block of output.
    #[serde(rename = "exec_output")]
    Output {
        /// The file descriptor: [`FD_STDOUT`] or [`FD_STDERR`].
        fd: u8,
        /// The bytes, unchanged. At most [`MAX_OUTPUT_BYTES`].
        #[serde(with = "serde_bytes_vec")]
        data: Vec<u8>,
    },
    /// The process ended.
    #[serde(rename = "exec_exit")]
    Exit {
        /// The exit code, when the process ended on its own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i32>,
        /// The signal number, when a signal ended the process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// The Controller asks the Target to end the process.
    #[serde(rename = "exec_stop")]
    Stop {},
}

impl ExecMsg {
    /// The name of this message for a log line.
    ///
    /// The name carries no field of the message.
    pub fn kind(&self) -> &'static str {
        match self {
            ExecMsg::Start { .. } => "exec_start",
            ExecMsg::Started { .. } => "exec_started",
            ExecMsg::Error { .. } => "exec_error",
            ExecMsg::Output { .. } => "exec_output",
            ExecMsg::Exit { .. } => "exec_exit",
            ExecMsg::Stop {} => "exec_stop",
        }
    }

    /// Check every bound of this message.
    ///
    /// The encode and the decode both run this check, so no message
    /// leaves or enters this crate over a bound.
    fn check(&self) -> Result<(), WireError> {
        match self {
            ExecMsg::Start { words, cwd } => {
                if words.is_empty() {
                    return Err(WireError::NoWords);
                }
                if words.len() > MAX_WORDS {
                    return Err(WireError::TooManyWords { count: words.len() });
                }
                // The joined text carries one space between two words.
                let text: usize = words.iter().map(String::len).sum::<usize>() + words.len() - 1;
                if text > MAX_COMMAND_BYTES {
                    return Err(WireError::CommandTooLong { len: text });
                }
                if let Some(cwd) = cwd
                    && cwd.len() > MAX_PATH_BYTES
                {
                    return Err(WireError::PathTooLong { len: cwd.len() });
                }
                Ok(())
            }
            ExecMsg::Started { id } => label_bound(id),
            ExecMsg::Error { code } => label_bound(code),
            ExecMsg::Output { fd, data } => {
                if *fd != FD_STDOUT && *fd != FD_STDERR {
                    return Err(WireError::UnknownDescriptor { fd: *fd });
                }
                if data.len() > MAX_OUTPUT_BYTES {
                    return Err(WireError::OutputTooLong { len: data.len() });
                }
                Ok(())
            }
            ExecMsg::Exit { code, signal } => match (code, signal) {
                (Some(_), None) | (None, Some(_)) => Ok(()),
                // A command ends with one status: a code or a signal.
                _ => Err(WireError::NoStatus),
            },
            ExecMsg::Stop {} => Ok(()),
        }
    }
}

/// Check the bound of one label of a message.
fn label_bound(label: &str) -> Result<(), WireError> {
    if label.len() > MAX_LABEL_BYTES {
        return Err(WireError::LabelTooLong { len: label.len() });
    }
    Ok(())
}

/// Encode one exec message as a CBOR body.
///
/// The body goes in one DATA frame. The call refuses a message over a
/// bound, so no oversize body reaches the wire.
pub fn encode(msg: &ExecMsg) -> Result<Vec<u8>, WireError> {
    msg.check()?;
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| WireError::Encode {
        detail: error.to_string(),
    })?;
    if body.len() > MAX_FRAME_PAYLOAD {
        return Err(WireError::BodyTooLong { len: body.len() });
    }
    Ok(body)
}

/// Decode one exec message from a CBOR body.
///
/// The body comes from the peer. The call checks the length of the body
/// before it reads, and it checks every field bound after it reads. A
/// body that fails any check closes the stream.
pub fn decode(body: &[u8]) -> Result<ExecMsg, WireError> {
    if body.len() > MAX_FRAME_PAYLOAD {
        return Err(WireError::BodyTooLong { len: body.len() });
    }
    let msg: ExecMsg = ciborium::de::from_reader_with_recursion_limit(body, CBOR_RECURSION_LIMIT)
        .map_err(|error| WireError::Decode {
        detail: error.to_string(),
    })?;
    msg.check()?;
    Ok(msg)
}

/// Serde helper that reads and writes a byte vector as a CBOR byte
/// string.
///
/// The default form of a byte vector is an array of integers. The byte
/// string form keeps one output block small on the wire.
mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Write the bytes as a CBOR byte string.
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(value).serialize(serializer)
    }

    /// Read a CBOR byte string into a byte vector.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        serde_bytes::ByteBuf::deserialize(deserializer).map(serde_bytes::ByteBuf::into_vec)
    }
}

/// Why one exec message did not cross the codec.
#[derive(Debug, Clone, thiserror::Error)]
pub enum WireError {
    /// The command carries no word.
    #[error("the command carries no word")]
    NoWords,

    /// The command carries too many words.
    #[error("the command carries {count} words, the limit is {MAX_WORDS}")]
    TooManyWords {
        /// The number of words.
        count: usize,
    },

    /// The joined command text is too long.
    #[error("the command text is {len} bytes, the limit is {MAX_COMMAND_BYTES}")]
    CommandTooLong {
        /// The length of the joined text.
        len: usize,
    },

    /// The working directory path is too long.
    #[error("the path is {len} bytes, the limit is {MAX_PATH_BYTES}")]
    PathTooLong {
        /// The length of the path.
        len: usize,
    },

    /// An identifier or a code is too long.
    #[error("the label is {len} bytes, the limit is {MAX_LABEL_BYTES}")]
    LabelTooLong {
        /// The length of the label.
        len: usize,
    },

    /// The output block is too long.
    #[error("the output block is {len} bytes, the limit is {MAX_OUTPUT_BYTES}")]
    OutputTooLong {
        /// The length of the block.
        len: usize,
    },

    /// The exit message carries no status, or two.
    #[error("the exit message must carry one code or one signal")]
    NoStatus,

    /// The file descriptor number names neither output.
    #[error("the file descriptor {fd} is neither the output nor the error")]
    UnknownDescriptor {
        /// The received descriptor number.
        fd: u8,
    },

    /// The CBOR body does not fit in one frame.
    #[error("the body is {len} bytes, one frame holds {MAX_FRAME_PAYLOAD}")]
    BodyTooLong {
        /// The length of the body.
        len: usize,
    },

    /// The message did not encode.
    #[error("the message did not encode: {detail}")]
    Encode {
        /// What the encoder reported.
        detail: String,
    },

    /// The body did not decode.
    #[error("the body did not decode: {detail}")]
    Decode {
        /// What the decoder reported.
        detail: String,
    },
}
