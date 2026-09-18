//! The terminal capability of LoopTier.
//!
//! The crate holds the messages of the exec stream, the spawn of one
//! command, and the end of its process group. The Target runs one
//! command for one Controller on a gated stream of a linked Session.
//!
//! The crate owns no transport. It reads and writes message bodies, and
//! the Session of the Service carries them. Every body is one CBOR
//! message in one DATA frame.

pub mod wire;

pub use wire::{
    ExecMsg, MAX_COMMAND_BYTES, MAX_OUTPUT_BYTES, MAX_PATH_BYTES, MAX_WORDS, WireError,
};
