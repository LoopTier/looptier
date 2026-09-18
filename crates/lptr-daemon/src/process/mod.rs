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

pub use registry::{
    EndSignal, MAX_PROCESSES, MAX_PROCESSES_PER_CONTROLLER, ProcessEntry, ProcessError,
    ProcessKind, ProcessRegistry, ProcessState,
};
pub use terminal::TerminalService;
