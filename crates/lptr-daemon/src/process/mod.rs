//! The process registry of the Service.
//!
//! Every process that the Service runs for a peer has one entry. The
//! entry exists before the spawn and leaves after the exit status is
//! known. The Service therefore reaches every process at a revoke, at
//! the end of a Session, and at its own stop.
//!
//! The registry lives in memory. No file holds it, and nothing survives
//! the Service.

pub mod registry;
pub mod terminal;

/// How long the Service waits for the ends of its processes.
///
/// The owner of a process signals its group and waits the grace of
/// five seconds. It then sends the last signal, reads the exit status,
/// and writes the last message of the command. This bound covers that
/// work.
///
/// The capability crate holds the number. The Service and the owner of
/// a process therefore keep one bound.
pub(crate) const PROCESS_END_DEADLINE: std::time::Duration = lptr_cap_terminal::spawn::END_BOUND;

pub use registry::{
    EndSignal, MAX_PROCESSES, MAX_PROCESSES_PER_CONTROLLER, ProcessEntry, ProcessError,
    ProcessKind, ProcessNotFound, ProcessRegistry, ProcessState,
};
pub use terminal::TerminalService;
