//! The process registry of the Service.
//!
//! The session holder runs every process of the terminal capability. The
//! registry mirrors those processes: one entry per terminal session and
//! one per exec child. The holder outlives the Service, so a new Service
//! reads its processes again from the holder.
//!
//! The registry lives in memory. No file holds it.

pub(crate) mod exec_ends;
pub mod registry;
pub mod terminal;

/// How long the Service waits for the end of a streamed exec child.
///
/// The holder signals the group of the child and waits the grace of five
/// seconds. It then sends the last signal and reads the exit status. The
/// relay writes the last message of the command. This bound covers that
/// work.
///
/// The capability crate holds the number. The Service and the holder
/// therefore keep one bound.
pub(crate) const PROCESS_END_DEADLINE: std::time::Duration = lptr_cap_terminal::spawn::END_BOUND;

pub mod mirror;

pub use registry::{
    HolderEntry, ProcessKind, ProcessNotFound, ProcessRegistry, ProcessRow, ProcessState,
    ProcessStopError,
};
pub use terminal::TerminalService;
