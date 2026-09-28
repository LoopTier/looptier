//! The terminal capability of LoopTier.
//!
//! The crate holds the session holder: the process that keeps the
//! terminal sessions and the exec children of a Point alive. The Target
//! runs every command of a Controller as a child of the holder.
//! [`session_msg`] holds the messages of the session protocol, [`holder`]
//! runs the holder, and [`client`] connects the Service to it.
//!
//! [`spawn`] holds the rules that the holder applies to each process it
//! starts: the login shell of the user, the directory check, the close of
//! the inherited descriptors, and the end of a process group. Every body
//! is one CBOR message in one DATA frame.

pub mod client;
pub mod config;
pub mod holder;
pub mod session_msg;
pub mod spawn;

pub use session_msg::{MAX_COMMAND_BYTES, MAX_DATA_BYTES, MAX_PATH_BYTES, MAX_WORDS};
pub use spawn::{ExecEnd, LoginShell, login_shell, service_uid};
