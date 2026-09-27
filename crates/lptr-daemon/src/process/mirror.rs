//! The mirror of the session holder in the process registry.
//!
//! The holder owns the terminal sessions of the Point. The Service shows
//! them in its process registry: one entry per terminal session and one
//! per running exec child. The Service reads them from the watch feed of
//! the holder. The feed starts with the list of every session, and one
//! event follows each start and each end of a session or a child. The
//! list holds no child, so the start of a feed reads the children of each
//! listed session from one show answer.
//!
//! The mirror never starts a holder. It connects to a running holder
//! only. Without a holder the mirror is empty. When the feed ends, the
//! holder ended or dropped the feed, and the mirror empties. The next
//! call of [`HolderMirror::ensure`] reads the list again. The Service calls
//! it before each answer of the registry, so the rows after a restart of
//! the Service come from the holder.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lptr_cap_terminal::client::{HolderConnection, connect};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{ChildSummary, SessionMsg, SessionSummary, id_selector};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::process::exec_ends::{ExecEnds, ListedChild};
use crate::process::registry::{HolderEntry, ProcessRegistry};
use crate::process::terminal::log_session_end;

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
    /// The task of the feed, while one runs.
    ///
    /// The lock covers only the choice between a join and a new task. No
    /// wait runs under it. At most one task thus connects at a time.
    feed: Mutex<Option<Feed>>,
    /// The once rule of the end line of each exec child.
    ends: Arc<ExecEnds>,
    /// Whether a test lets each new feed fail at once.
    #[cfg(test)]
    refuse: std::sync::atomic::AtomicBool,
}

/// One feed task and the report of its state.
#[derive(Debug)]
struct Feed {
    /// The task: the connect, the list, and then the events.
    task: JoinHandle<()>,
    /// The state that the task reports.
    state: watch::Receiver<FeedState>,
}

impl Feed {
    /// Report whether a caller can join this task.
    ///
    /// A task that connects or applies events can take callers. A task
    /// that reported its end, or that ended, cannot.
    fn joinable(&self) -> bool {
        !self.task.is_finished() && *self.state.borrow() != FeedState::Ended
    }
}

/// The state of one feed task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedState {
    /// The task connects to the holder and reads the list.
    Connecting,
    /// The list is in the registry, and the task applies the events.
    Running,
    /// The connect failed, or the feed ended. The mirror is empty.
    Ended,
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
            feed: Mutex::new(None),
            ends: Arc::new(ExecEnds::default()),
            #[cfg(test)]
            refuse: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The once rule of the end line of each exec child.
    ///
    /// The feed and the relays share it (see [`ExecEnds`]).
    pub(crate) fn exec_ends(&self) -> &Arc<ExecEnds> {
        &self.ends
    }

    /// Let each new feed fail at once, or start again, for a test.
    #[cfg(test)]
    pub(crate) fn refuse_feeds(&self, refuse: bool) {
        self.refuse
            .store(refuse, std::sync::atomic::Ordering::SeqCst);
    }

    /// End the running feed as a lost connection does, for a test.
    ///
    /// The task stops, and the mirror empties. The next
    /// [`HolderMirror::ensure`] starts a new feed.
    #[cfg(test)]
    pub(crate) async fn cut_feed(&self) {
        let feed = self
            .feed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(feed) = feed {
            feed.task.abort();
            let _ = feed.task.await;
        }
        self.processes.mirror_clear();
    }

    /// Make sure that a feed runs when a holder runs.
    ///
    /// A running feed keeps the mirror, and the call returns at once.
    /// Without one, a new task connects to the holder. It never starts
    /// one. It reads the list, puts it in the registry, and applies the
    /// events that follow. A Point without a holder, and a holder that
    /// fails the start of a feed, give an empty mirror.
    ///
    /// At most one connect runs. A call that finds a connect in progress
    /// joins it. The call takes the answer of that connect and starts no
    /// connect of its own. No call thus waits longer than one connect:
    /// the hello bound of the holder client, then [`LIST_BOUND`]. The
    /// connect runs in its task, so a caller that goes away does not stop
    /// it.
    ///
    /// The answer is true when a feed runs after the call.
    pub async fn ensure(&self) -> bool {
        let mut state = self.join_or_start();
        match state
            .wait_for(|state| *state != FeedState::Connecting)
            .await
        {
            Ok(state) => *state == FeedState::Running,
            // The task stopped before its report: the mirror went away.
            Err(_) => false,
        }
    }

    /// Join the current feed task, or start a new one.
    ///
    /// The answer is the report of the task that the caller waits for.
    fn join_or_start(&self) -> watch::Receiver<FeedState> {
        let mut feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(current) = feed.as_ref().filter(|current| current.joinable()) {
            return current.state.clone();
        }
        #[cfg(test)]
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return watch::channel(FeedState::Ended).1;
        }
        let (report, state) = watch::channel(FeedState::Connecting);
        let task = tokio::spawn(follow_holder(
            self.data_dir.clone(),
            Arc::clone(&self.processes),
            Arc::clone(&self.ends),
            report,
        ));
        *feed = Some(Feed {
            task,
            state: state.clone(),
        });
        state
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
        let feed = self.feed.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(feed) = feed.take() {
            feed.task.abort();
        }
    }
}

/// Follow the holder: connect, read the list, then apply the events.
///
/// The task reports each state to the callers of [`HolderMirror::ensure`].
/// It empties the mirror before it reports the end. A later task thus
/// never loses its list to this one.
async fn follow_holder(
    data_dir: PathBuf,
    processes: Arc<ProcessRegistry>,
    ends: Arc<ExecEnds>,
    report: watch::Sender<FeedState>,
) {
    match open_feed(&data_dir).await {
        Ok((connection, mut entries)) => {
            // The feed holds the events after the list. They apply after
            // the children, so a child that ended in between leaves again.
            let (children, running) = read_children(&data_dir, &entries).await;
            entries.extend(children);
            // An exec child that ended while no feed ran gets its end line
            // here.
            ends.feed_started(running.as_deref());
            processes.mirror_replace(entries);
            report.send_replace(FeedState::Running);
            run_feed(connection, &processes, &ends).await;
        }
        Err(error) => {
            if !matches!(error, FeedError::Holder(HolderError::NotRunning { .. })) {
                tracing::debug!("the registry mirror has no feed: {error}");
            }
            processes.mirror_clear();
        }
    }
    report.send_replace(FeedState::Ended);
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
            (SessionMsg::SessionsMore { list, more, .. }, false) => (list, more),
            (other, _) => return Err(FeedError::OutOfOrder { got: other.kind() }),
        };
        first = false;
        entries.extend(list.iter().map(session_entry));
        if !more {
            return Ok(entries);
        }
    }
}

/// Read the running exec children of the listed sessions.
///
/// One show answer per session gives its children. A session that ended
/// since the list gives none. A show that fails, or that passes
/// [`LIST_BOUND`], gives none too. The feed events that follow still add
/// each child that starts later.
///
/// The answer also holds the running children for the once rule of the
/// end lines. It holds `None` when a show failed: the list is then not
/// whole, and it decides no end.
async fn read_children(
    data_dir: &std::path::Path,
    sessions: &[HolderEntry],
) -> (Vec<HolderEntry>, Option<Vec<ListedChild>>) {
    let mut children = Vec::new();
    let mut running = Some(Vec::new());
    for session in sessions {
        match tokio::time::timeout(LIST_BOUND, show_children(data_dir, &session.id)).await {
            Ok(Ok(found)) => {
                for child in found {
                    children.push(child_entry(&child));
                    if let Some(running) = running.as_mut() {
                        running.push(ListedChild {
                            id: child.id,
                            peer: child.controller.short_id,
                        });
                    }
                }
            }
            _ => running = None,
        }
    }
    (children, running)
}

/// Read the running children of one session from its show answer.
async fn show_children(
    data_dir: &std::path::Path,
    session: &str,
) -> Result<Vec<ChildSummary>, FeedError> {
    let mut connection = connect(data_dir).await?;
    connection
        .send(&SessionMsg::SessionShow {
            session: id_selector(session),
            controller: None,
        })
        .await?;
    let mut entries = Vec::new();
    let mut first = true;
    loop {
        let (children, more) = match (connection.recv().await?, first) {
            (SessionMsg::SessionInfo { children, more, .. }, true) => (children, more),
            (SessionMsg::SessionInfoMore { children, more, .. }, false) => (children, more),
            // The session ended since the list.
            (SessionMsg::Error { .. }, true) => return Ok(Vec::new()),
            (other, _) => return Err(FeedError::OutOfOrder { got: other.kind() }),
        };
        first = false;
        entries.extend(children.into_iter().filter(|child| child.end.is_none()));
        if !more {
            return Ok(entries);
        }
    }
}

/// Apply the events of a feed to the registry until the feed ends.
///
/// A message out of the order of a feed ends it too. The mirror then
/// empties, and the next [`HolderMirror::ensure`] reads the list again.
///
/// The feed writes two debug lines. The end of a terminal session in the
/// mirror gives its session end line. Only a removal of a mirrored entry
/// writes one, so each line comes at most once. The end of an exec child
/// goes to the once rule of its end line (see [`ExecEnds`]). The status
/// comes from the event.
///
/// The end line comes before the removal of the row. A relay that waits
/// for the removal thus finds the line written.
async fn run_feed(mut connection: HolderConnection, processes: &ProcessRegistry, ends: &ExecEnds) {
    loop {
        match connection.recv().await {
            Ok(SessionMsg::SessionAdded { session }) => {
                processes.mirror_add(session_entry(&session));
            }
            Ok(SessionMsg::SessionRemoved { session }) => {
                let shell = processes.mirror_get(&session).map(|entry| entry.command);
                if processes.mirror_remove(&session) {
                    log_session_end(&session, shell.as_deref());
                }
            }
            Ok(SessionMsg::ChildAdded { child }) => {
                if child.end.is_none() {
                    processes.mirror_add(child_entry(&child));
                }
            }
            Ok(SessionMsg::ChildRemoved { id, end }) => {
                ends.feed_ended(&id, end);
                processes.mirror_remove(&id);
            }
            _ => break,
        }
    }
    processes.mirror_clear();
}

/// The registry entry of one exec child.
///
/// The entry names the child by its ID and its session by the session
/// ID. The session of an ephemeral child is hidden, so its entry names
/// none. The entry also names the Controller that started it and the
/// start time. The directory, the command text, and the process ID of
/// its shell follow. An asynchronous child also keeps its handle, so the
/// grant count can leave it out.
pub(crate) fn child_entry(child: &ChildSummary) -> HolderEntry {
    HolderEntry {
        id: child.id.clone(),
        controller_id: child.controller.id.clone(),
        controller_short_id: child.controller.short_id.clone(),
        controller_name: child.controller.name.clone(),
        started_at: child.created / 1000,
        cwd: child.cwd.clone(),
        command: child.command.clone(),
        pid: child.pid,
        session: (!child.ephemeral).then(|| child.session.clone()),
        child: true,
        handle: child.handle.clone(),
    }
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
        child: false,
        handle: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_cap_terminal::holder::socket;
    use lptr_cap_terminal::session_msg::{ControllerInfo, HolderState};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    /// The messages that a test sends on one feed of the scripted holder.
    ///
    /// `None` closes the connection, as a holder that ends does.
    type Script = mpsc::UnboundedSender<Option<SessionMsg>>;

    /// Answer a show of the start of a feed: the session has ended.
    ///
    /// The answer is true when the request was a show. A scripted holder
    /// then ends the connection.
    async fn answer_show(
        connection: &mut tokio::net::UnixStream,
        request: &Result<SessionMsg, HolderError>,
    ) -> bool {
        if !matches!(request, Ok(SessionMsg::SessionShow { .. })) {
            return false;
        }
        let ended = SessionMsg::Error {
            code: lptr_cap_terminal::session_msg::ERR_SESSION_NOT_FOUND.to_string(),
            id: None,
        };
        let _ = socket::write_msg(connection, &ended).await;
        true
    }

    /// Run a scripted holder on the socket of a data directory.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. The
    /// test then gets a script of that feed and writes each message. A
    /// show of the start of a feed gets the end of its session.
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
                    if answer_show(&mut connection, &watch).await {
                        return;
                    }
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
                children: Vec::new(),
                more: true,
            },
            SessionMsg::SessionsMore {
                list: vec![summary("00000003")],
                children: Vec::new(),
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
            children: Vec::new(),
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
            children: Vec::new(),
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

    /// Run a holder that stalls on each feed until the test lets it answer.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. While
    /// the switch is off, the connection gets no list, and the holder
    /// keeps it open. A connection after the switch turns on reads a list
    /// of one session. The answer holds the count of the feed connections
    /// and the switch. A show of the start of a feed gets the end of its
    /// session, and it counts as no feed.
    fn stalled_holder(data_dir: &std::path::Path) -> (Arc<AtomicUsize>, Arc<AtomicBool>) {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        let count = Arc::new(AtomicUsize::new(0));
        let answer = Arc::new(AtomicBool::new(false));
        let accepted = Arc::clone(&count);
        let switch = Arc::clone(&answer);
        tokio::spawn(async move {
            while let Ok((mut connection, _)) = listener.accept().await {
                let accepted = Arc::clone(&accepted);
                let answers = switch.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    socket::exchange_hello(&mut connection, socket::HOLDER_PROTOCOL)
                        .await
                        .expect("the hello must pass");
                    let watch = socket::read_msg(&mut connection).await;
                    if answer_show(&mut connection, &watch).await {
                        return;
                    }
                    accepted.fetch_add(1, Ordering::SeqCst);
                    assert!(matches!(watch, Ok(SessionMsg::Watch {})), "{watch:?}");
                    if !answers {
                        // The stall: the connection stays open, and the
                        // list never comes.
                        std::future::pending::<()>().await;
                    }
                    let list = SessionMsg::Sessions {
                        holder: HolderState::Running,
                        list: vec![summary("00000007")],
                        children: Vec::new(),
                        more: false,
                    };
                    let _ = socket::write_msg(&mut connection, &list).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        (count, answer)
    }

    /// Callers that find a connect in progress join it.
    ///
    /// The holder answers `hello`, reads `watch`, and sends no list.
    /// Three callers of a registry list start at once, and a fourth 4
    /// seconds later. The holder sees one connection. Each caller ends
    /// with no feed and no row within 3 seconds after `LIST_BOUND` from
    /// the start. The late caller thus waits less than one connect of its
    /// own. The holder then answers. The next call connects again and
    /// fills the mirror, so a restart of the Service still rebuilds it.
    ///
    /// Falsification: hold one lock across the connect, as the earlier
    /// form of `ensure` did. The second caller then waits for two
    /// connects, and its bound goes RED. Let `join_or_start` start a task
    /// on each call: the holder sees four connections, and the late
    /// caller passes its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_holder_holds_each_caller_one_connect_at_most() {
        const SLACK: Duration = Duration::from_secs(3);
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let (connections, answer) = stalled_holder(&data_dir);

        let start = tokio::time::Instant::now();
        let mut callers = Vec::new();
        for delay in [0, 0, 0, 4] {
            let mirror = Arc::clone(&mirror);
            let processes = Arc::clone(&processes);
            callers.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                let asked = tokio::time::Instant::now();
                let bound = start + LIST_BOUND + SLACK;
                // The work of a registry list: bring the mirror up to
                // date, then read the rows.
                let answer = tokio::time::timeout_at(bound, async {
                    let feed = mirror.ensure().await;
                    (feed, mirrored(&processes))
                })
                .await
                .ok();
                (delay, asked.elapsed(), answer)
            }));
        }
        for caller in callers {
            let (delay, waited, answer) = caller.await.expect("the caller must not panic");
            let (feed, rows) = answer.unwrap_or_else(|| {
                panic!("the caller of {delay} s must end within one connect: {waited:?}")
            });
            assert!(!feed, "a stalled holder gives no feed");
            assert!(rows.is_empty(), "no row: {rows:?}");
            if delay > 0 {
                assert!(
                    waited < LIST_BOUND,
                    "the late caller waits less than one connect: {waited:?}"
                );
            }
        }
        assert_eq!(
            connections.load(Ordering::SeqCst),
            1,
            "one connect for all four callers"
        );

        answer.store(true, Ordering::SeqCst);
        assert!(mirror.ensure().await, "the next call reads the list");
        assert_eq!(mirrored(&processes), ["00000007"], "the mirror is back");
        assert_eq!(connections.load(Ordering::SeqCst), 2, "one more connect");
    }
}
