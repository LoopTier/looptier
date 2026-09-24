//! The terminal capability of LoopTier.
//!
//! The crate holds the messages of the exec stream, the spawn of one
//! command, and the end of its process group. The Target runs one
//! command for one Controller on a gated stream of a linked Session.
//!
//! The crate owns no transport and no process table. It works through
//! two ports that the Service fills: one for the stream that carries
//! the messages, and one for the registry that holds the entry of every
//! process. Every body is one CBOR message in one DATA frame.
//!
//! The crate also holds the session holder: the process that keeps the
//! terminal sessions of a Point alive. [`session_msg`] holds the messages
//! of the session protocol, [`holder`] runs the holder, and [`client`]
//! connects the Service to it.

pub mod client;
pub mod config;
pub mod holder;
pub mod port;
pub mod provider;
pub mod session_msg;
pub mod spawn;
pub mod wire;

pub use port::{ExecEvent, ExecEvents, ExecStream, ProcessPort, ProcessRefused, StreamGone};
pub use provider::{CODE_SPAWN_FAILED, TerminalProvider};
pub use spawn::{ExecEnd, LoginShell, end_group, login_shell, service_uid};
pub use wire::{
    ExecMsg, MAX_COMMAND_BYTES, MAX_OUTPUT_BYTES, MAX_PATH_BYTES, MAX_WORDS, WireError,
};
