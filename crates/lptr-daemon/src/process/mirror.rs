//! The mirror of the session holder in the process registry.
//!
//! The holder owns the terminal sessions of the Point. The Service shows
//! them in its process registry: one entry per terminal session. The
//! Service reads them from the watch feed of the holder. The feed starts
//! with the list of every session, and one event follows each start and
//! each end of a session.
//!
//! The mirror never starts a holder. It connects to a running holder
//! only. Without a holder the mirror is empty. When the feed ends, the
//! holder ended or dropped the feed, and the mirror empties. The next
//! call of [`HolderMirror::ensure`] reads the list again. The Service calls
//! it before each answer of the registry, so the rows after a restart of
//! the Service come from the holder.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use lptr_cap_terminal::client::{HolderConnection, connect};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{SessionMsg, SessionSummary};
use tokio::task::JoinHandle;

use crate::process::registry::{HolderEntry, ProcessRegistry};

/// The bound of the read of the list at the start of a feed.
///
/// The holder writes the list at once, from its own table. A holder that
/// passes this bound is stalled, and the mirror stays empty.
const LIST_BOUND: Duration = Duration::from_secs(10);

/// The bound of the wait for one change of the mirror.
///
/// The holder puts the event of a change in the feed before it answers
/// the request that made the change. The event thus arrives within a
/// moment. The bound only keeps a Controller from a feed that stalled.
pub(crate) const SETTLE_BOUND: Duration = Duration::from_secs(2);

/// The mirror of the session holder of one data directory.
#[derive(Debug)]
pub struct HolderMirror {
    /// The registry that holds the mirror.
    processes: Arc<ProcessRegistry>,
    /// The data directory of the Service and of its holder.
    data_dir: PathBuf,
    /// The task that reads the feed, while one runs.
    ///
    /// The lock also puts the connects of the feed in a row, so at most
    /// one feed runs.
    feed: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

/// Why the start of a feed failed.
#[derive(Debug, thiserror::Error)]
enum FeedError {
    /// The holder connection failed.
    #[error(transparent)]
    Holder(#[from] HolderError),

    /// The holder sent a message out of the order of a feed.
    #[error("the holder sent {got} where the list belongs")]
    OutOfOrder {
        /// The type word of the message that came.
        got: &'static str,
    },

    /// The list did not come within the bound.
    #[error("the list of the holder did not come within {} s", LIST_BOUND.as_secs())]
    Timeout,
}

impl HolderMirror {
    /// Build the mirror of the holder of one data directory.
    pub fn new(processes: Arc<ProcessRegistry>, data_dir: PathBuf) -> Self {
        Self {
            processes,
            data_dir,
            feed: tokio::sync::Mutex::new(None),
        }
    }

    /// Make sure that a feed runs when a holder runs.
    ///
    /// A running feed keeps the mirror, and the call returns at once.
    /// Without one, the call connects to the holder. It never starts one.
    /// It reads the list, puts it in the registry, and starts the feed. A
    /// Point without a holder, and a holder that fails the start of a
    /// feed, give an empty mirror.
    ///
    /// The answer is true when a feed runs after the call.
    pub async fn ensure(&self) -> bool {
        let mut feed = self.feed.lock().await;
        if feed.as_ref().is_some_and(|task| !task.is_finished()) {
            return true;
        }
        match open_feed(&self.data_dir).await {
            Ok((connection, entries)) => {
                self.processes.mirror_replace(entries);
                let processes = Arc::clone(&self.processes);
                *feed = Some(tokio::spawn(run_feed(connection, processes)));
                true
            }
            Err(error) => {
                if !matches!(error, FeedError::Holder(HolderError::NotRunning { .. })) {
                    tracing::debug!("the registry mirror has no feed: {error}");
                }
                self.processes.mirror_clear();
                *feed = None;
                false
            }
        }
    }

    /// Wait until the mirror shows a change of one session.
    ///
    /// `present` is true after a start and false after an end. The call
    /// first makes sure that a feed runs. It then waits for the change
    /// with [`SETTLE_BOUND`]. Without a feed it waits for nothing: the
    /// list of [`HolderMirror::ensure`] already holds the state of the
    /// holder.
    pub(crate) async fn settle(&self, id: &str, present: bool) {
        if self.ensure().await {
            let deadline = tokio::time::Instant::now() + SETTLE_BOUND;
            self.processes.wait_mirror(id, present, deadline).await;
        }
    }
}

impl Drop for HolderMirror {
    fn drop(&mut self) {
        if let Some(task) = self.feed.get_mut().take() {
            task.abort();
        }
    }
}

/// Connect to the holder, ask for the feed, and read its list.
async fn open_feed(
    data_dir: &std::path::Path,
) -> Result<(HolderConnection, Vec<HolderEntry>), FeedError> {
    let mut connection = connect(data_dir).await?;
    connection.send(&SessionMsg::Watch {}).await?;
    let entries = tokio::time::timeout(LIST_BOUND, read_list(&mut connection))
        .await
        .map_err(|_| FeedError::Timeout)??;
    Ok((connection, entries))
}

/// Read the list at the start of a feed: `sessions`, then its parts.
async fn read_list(connection: &mut HolderConnection) -> Result<Vec<HolderEntry>, FeedError> {
    let mut entries = Vec::new();
    let mut first = true;
    loop {
        let (list, more) = match (connection.recv().await?, first) {
            (SessionMsg::Sessions { list, more, .. }, true) => (list, more),
            (SessionMsg::SessionsMore { list, more }, false) => (list, more),
            (other, _) => return Err(FeedError::OutOfOrder { got: other.kind() }),
        };
        first = false;
        entries.extend(list.iter().map(session_entry));
        if !more {
            return Ok(entries);
        }
    }
}

/// Apply the events of a feed to the registry until the feed ends.
///
/// A message out of the order of a feed ends it too. The mirror then
/// empties, and the next [`HolderMirror::ensure`] reads the list again.
/// The events of exec children are for a later holder, and this Service
/// passes over them.
async fn run_feed(mut connection: HolderConnection, processes: Arc<ProcessRegistry>) {
    loop {
        match connection.recv().await {
            Ok(SessionMsg::SessionAdded { session }) => {
                processes.mirror_add(session_entry(&session));
            }
            Ok(SessionMsg::SessionRemoved { session }) => {
                processes.mirror_remove(&session);
            }
            Ok(SessionMsg::ChildAdded { .. } | SessionMsg::ChildRemoved { .. }) => {}
            _ => break,
        }
    }
    processes.mirror_clear();
}

/// The registry entry of one terminal session.
///
/// The entry names the session by its ID. It also names the creator, the
/// creation time, and the start directory. The shell is the command text, and
/// the process ID is the one of the shell.
pub(crate) fn session_entry(summary: &SessionSummary) -> HolderEntry {
    HolderEntry {
        id: summary.id.clone(),
        controller_id: summary.creator.id.clone(),
        controller_short_id: summary.creator.short_id.clone(),
        controller_name: summary.creator.name.clone(),
        started_at: summary.created / 1000,
        cwd: summary.start_dir.clone(),
        command: summary.shell.clone(),
        pid: summary.shell_pid,
        session: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_cap_terminal::holder::socket;
    use lptr_cap_terminal::session_msg::{ControllerInfo, HolderState};
    use tokio::sync::mpsc;

    /// The messages that a test sends on one feed of the scripted holder.
    ///
    /// `None` closes the connection, as a holder that ends does.
    type Script = mpsc::UnboundedSender<Option<SessionMsg>>;

    /// Run a scripted holder on the socket of a data directory.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. The
    /// test then gets a script of that feed and writes each message.
    fn scripted_holder(data_dir: &std::path::Path) -> mpsc::UnboundedReceiver<Script> {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        let (feeds, scripts) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut connection, _)) = listener.accept().await {
                let feeds = feeds.clone();
                tokio::spawn(async move {
                    socket::exchange_hello(&mut connection, socket::HOLDER_PROTOCOL)
                        .await
                        .expect("the hello must pass");
                    let watch = socket::read_msg(&mut connection).await;
                    assert!(matches!(watch, Ok(SessionMsg::Watch {})), "{watch:?}");
                    let (script, mut steps) = mpsc::unbounded_channel();
                    if feeds.send(script).is_err() {
                        return;
                    }
                    while let Some(Some(message)) = steps.recv().await {
                        if socket::write_msg(&mut connection, &message).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        scripts
    }

    /// One session of a feed.
    fn summary(id: &str) -> SessionSummary {
        SessionSummary {
            id: id.to_string(),
            name: format!("n{id}"),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1_700_000_000_000,
            creator: ControllerInfo {
                id: "full".to_string(),
                short_id: "short".to_string(),
                name: "desk".to_string(),
            },
            shell_pid: 42,
            attached: 0,
            state: "running".to_string(),
        }
    }

    /// The IDs of the mirror, in the order of the rows.
    fn mirrored(processes: &ProcessRegistry) -> Vec<String> {
        processes
            .rows(None)
            .iter()
            .map(|row| row.id().to_string())
            .collect()
    }

    /// Wait until the mirror holds a list of IDs, with a bound.
    async fn wait_rows(processes: &ProcessRegistry, ids: &[&str]) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while mirrored(processes) != ids {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    /// Start one `ensure` beside the test and give the script of its feed.
    async fn start_feed(
        mirror: &Arc<HolderMirror>,
        scripts: &mut mpsc::UnboundedReceiver<Script>,
    ) -> (JoinHandle<bool>, Script) {
        let ensure = tokio::spawn({
            let mirror = Arc::clone(mirror);
            async move { mirror.ensure().await }
        });
        let script = tokio::time::timeout(Duration::from_secs(10), scripts.recv())
            .await
            .expect("the mirror must connect")
            .expect("the holder must run");
        (ensure, script)
    }

    /// The mirror follows the feed of the holder and refuses a feed out
    /// of order.
    ///
    /// Without a holder the mirror is empty. A holder that sends
    /// `session_added` in place of the list gives no feed and an empty
    /// mirror. A list in two parts fills the mirror in order. A start and
    /// an end follow. A list part after the list breaks the order of the
    /// feed: the feed ends and the mirror empties. The next `ensure`
    /// reads a new list. A holder that ends empties the mirror too.
    ///
    /// Falsification: let `run_feed` pass over a message out of order.
    /// The mirror then keeps its rows after the list part, and that wait
    /// goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mirror_follows_the_feed() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));

        processes.mirror_add(session_entry(&summary("0000000a")));
        assert!(!mirror.ensure().await, "no holder runs");
        assert!(mirrored(&processes).is_empty(), "no holder, no session");

        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::SessionAdded {
            session: summary("00000001"),
        }));
        assert!(!ensure.await.expect("the task must end"), "an event first");
        assert!(
            mirrored(&processes).is_empty(),
            "an event first fills nothing"
        );

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        for message in [
            SessionMsg::Sessions {
                holder: HolderState::Running,
                list: vec![summary("00000001"), summary("00000002")],
                more: true,
            },
            SessionMsg::SessionsMore {
                list: vec![summary("00000003")],
                more: false,
            },
        ] {
            let _ = script.send(Some(message));
        }
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(mirrored(&processes), ["00000001", "00000002", "00000003"]);
        let _ = script.send(Some(SessionMsg::SessionAdded {
            session: summary("00000004"),
        }));
        let _ = script.send(Some(SessionMsg::SessionRemoved {
            session: "00000001".to_string(),
        }));
        assert!(
            wait_rows(&processes, &["00000002", "00000003", "00000004"]).await,
            "a start and an end: {:?}",
            mirrored(&processes)
        );
        let _ = script.send(Some(SessionMsg::SessionsMore {
            list: Vec::new(),
            more: false,
        }));
        assert!(
            wait_rows(&processes, &[]).await,
            "a feed out of order empties the mirror: {:?}",
            mirrored(&processes)
        );

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000005")],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert_eq!(mirrored(&processes), ["00000005"]);
        let row = processes
            .mirror_get("00000005")
            .expect("the row must stand");
        assert_eq!(row.command, "/bin/sh", "the shell is the command text");
        assert_eq!(row.pid, 42, "the shell PID");
        assert_eq!(row.controller_short_id, "short", "the creator");
        assert_eq!(row.started_at, 1_700_000_000, "the creation time");
        let _ = script.send(None);
        assert!(
            wait_rows(&processes, &[]).await,
            "a holder that ends empties the mirror"
        );
    }
}
