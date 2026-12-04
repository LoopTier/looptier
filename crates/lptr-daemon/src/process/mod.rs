//! The process registry of the Service.
//!
//! The session holder runs every process of the terminal capability. The
//! registry mirrors those processes: one entry per terminal session and
//! one per exec child. The holder outlives the Service, so a new Service
//! reads its processes again from the holder.
//!
//! The registry lives in memory. No file holds it.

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

#[cfg(test)]
mod tests {
    use lptr_cap_terminal::session_msg::HolderState;

    /// The `process_list` result carries the holder state of the mirror.
    /// A holder whose `hello` failed on the range reads `needs_restart`,
    /// also with no row.
    ///
    /// Falsification: leave the holder state out of the result in
    /// `process_list_marked`. The first assertion goes RED.
    #[test]
    fn the_list_carries_the_holder_state() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            crate::Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        daemon
            .processes()
            .set_holder_state(HolderState::NeedsRestart);
        let mut marks = crate::watch::SnapshotMarks::new(0);
        let list = crate::router::process_list_marked(&daemon, None, &mut marks);
        assert_eq!(list.holder_state.as_deref(), Some("needs_restart"));
        assert!(list.processes.is_empty(), "no row");
        let none = crate::router::process_list_marked(&daemon, Some("no-such-kind"), &mut marks);
        assert_eq!(none.holder_state.as_deref(), Some("needs_restart"));
        daemon.processes().set_holder_state(HolderState::Absent);
        let list = crate::router::process_list_marked(&daemon, None, &mut marks);
        assert_eq!(list.holder_state.as_deref(), Some("absent"));
    }
}
