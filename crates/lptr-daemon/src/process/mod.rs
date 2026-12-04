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
    /// The `process_list` result carries the holder state of the mirror.
    /// A holder whose `hello` fails on the range reads `needs_restart`,
    /// also with no row.
    ///
    /// The test holds the holder lock and listens on the holder socket.
    /// It answers each `hello` with the range 5..=5. The refresh of the
    /// mirror then fails on the version, as at the start of a list. A
    /// Service with no holder reads `absent`.
    ///
    /// Falsification: leave the holder state out of the result in
    /// `process_list_marked`. The first assertion goes RED.
    #[tokio::test]
    async fn the_list_carries_the_holder_state() {
        use lptr_cap_terminal::holder::socket;
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            crate::Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        let mut marks = crate::watch::SnapshotMarks::new(0);
        let list = crate::router::process_list_marked(&daemon, None, &mut marks);
        assert_eq!(list.holder_state.as_deref(), Some("absent"), "no holder");

        socket::ensure_data_dir(tmp.path()).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(tmp.path()))
            .expect("the socket must bind");
        let lock = socket::take_lock(tmp.path())
            .expect("the lock must open")
            .expect("no other holder runs");
        let holder = tokio::spawn(async move {
            let _lock = lock;
            while let Ok((mut connection, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let range = socket::VersionRange { min: 5, max: 5 };
                    let _ = socket::exchange_hello(&mut connection, range).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        daemon.terminal().refresh_mirror().await;
        let list = crate::router::process_list_marked(&daemon, None, &mut marks);
        assert_eq!(list.holder_state.as_deref(), Some("needs_restart"));
        assert!(list.processes.is_empty(), "no row");
        let none = crate::router::process_list_marked(&daemon, Some("no-such-kind"), &mut marks);
        assert_eq!(none.holder_state.as_deref(), Some("needs_restart"));
        holder.abort();
    }
}
