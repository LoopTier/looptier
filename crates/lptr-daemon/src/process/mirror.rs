//! The mirror of the session holder in the process registry.
//!
//! The holder owns the terminal sessions of the Point. The Service shows
//! them in its process registry: one entry per terminal session and one
//! per running exec child. The Service reads them from the watch feed of
//! the holder. The feed starts with a list: every session, every running
//! exec child, and every end record. One event then follows each start
//! and each end of a session or a child. A holder of protocol version 2
//! also sends the new session summary at each attach and each detach.
//!
//! The feed is the one writer of the end line of an exec child. The
//! holder keeps each ended child as an end record until the Service
//! confirms its line. The feed writes the line of each record in a list
//! and of each `child_removed`, and it then sends `child_end_seen`. A child
//! thus gets its end line also when it ended while no feed ran, or while
//! no Service ran.
//!
//! The mirror never starts a holder. It connects to a running holder
//! only. Without a holder the mirror is empty. A live holder of protocol
//! version 2 closes a feed only with a notice: `watch_lagged` for a Service
//! that fell behind, or `watch_failed` for a feed that it could not set up.
//! A holder that closes its feed with no notice thus ended, in every phase
//! of the feed. Its sessions went with it. The mirror then names the holder
//! absent and empties at once. On the lag notice the mirror keeps its rows
//! and reads the list again at once. On the restart event of a holder of
//! protocol version 4 the mirror keeps its rows too. It closes its write
//! half, and it opens a feed on the new image for at most
//! [`RESTART_RETRY_BOUND`]. A feed that fails in any other way
//! keeps the last rows, so the grant count keeps its value. The next
//! call of [`HolderMirror::ensure`] reads the list again, and a complete
//! list replaces the rows. The Service calls it before each
//! answer of the registry, so the rows after a restart of the Service come
//! from the holder.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lptr_cap_terminal::client::{HolderConnection, connect};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{
    ChildEnd, ChildSummary, ERR_WATCH_LAGGED, HolderState, SessionMsg, SessionSummary,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::process::registry::{HolderEntry, ProcessKind, ProcessRegistry};
use crate::process::terminal::{log_exec_end, log_session_end};

/// The bound of the start of a feed.
///
/// The bound covers the read of the list and the confirmations of its end
/// records. After a confirmation that met a closed connection, it also
/// covers the reads that decide the end of that feed.
///
/// The holder writes the list at once, from its own table, and it reads
/// each confirmation at once. A holder that passes this bound is stalled.
/// The feed then ends, and the mirror keeps its rows.
const LIST_BOUND: Duration = Duration::from_secs(10);

/// The bound of the wait for one change of the mirror.
///
/// The holder puts the event of a change in the feed before it answers
/// the request that made the change. The event thus arrives within a
/// moment. The bound only keeps a Controller from a feed that stalled.
pub(crate) const SETTLE_BOUND: Duration = Duration::from_secs(2);

/// The bound of the tries for a new feed after the restart event.
///
/// The connect waits while the holder runs its restart, so the first try
/// often passes. A try that fails gives way to the next one after
/// [`RESTART_RETRY_STEP`] until this bound.
const RESTART_RETRY_BOUND: Duration = Duration::from_secs(15);

/// The pause between two tries for a new feed after the restart event.
const RESTART_RETRY_STEP: Duration = Duration::from_millis(100);

/// The IDs of the end lines that the Service wrote and could not confirm.
///
/// A confirmation that does not go out keeps its record in the holder.
/// The next list then holds the record again. Its ID waits here, so that list confirms it
/// without a second line. Each list keeps only the IDs that it still holds
/// as records. The set thus stays inside the bound of the holder.
type Unconfirmed = Arc<Mutex<HashSet<String>>>;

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
    /// The end lines that wait for their confirmation.
    unconfirmed: Unconfirmed,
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
    /// The connect failed, or the feed ended. The mirror keeps its last
    /// rows, or it is empty when no holder runs.
    Ended,
}

/// Why the start of a feed failed.
#[derive(Debug, thiserror::Error)]
enum FeedError {
    /// The holder connection failed.
    #[error(transparent)]
    Holder(#[from] HolderError),

    /// The holder sent a notice in place of the list: it runs, and it could
    /// not set up the feed.
    #[error("the holder could not set up its feed: {code}")]
    Notice {
        /// The error code of the notice.
        code: String,
    },

    /// The holder sent a message out of the order of a feed.
    #[error("the holder sent {got} where the list belongs")]
    OutOfOrder {
        /// The type word of the message that came.
        got: &'static str,
    },

    /// The list did not come within the bound.
    #[error("the list of the holder did not come within {} s", LIST_BOUND.as_secs())]
    Timeout,

    /// The holder sent the restart event in place of the list.
    #[error("the holder restarts")]
    Restarting,
}

/// The list at the start of a feed.
#[derive(Debug, Default)]
struct FeedList {
    /// The registry entries: every session and every running exec child.
    entries: Vec<HolderEntry>,
    /// The end records that the Service has not confirmed, with their
    /// ends, in the order of the ends.
    ended: Vec<(ChildSummary, ChildEnd)>,
}

impl HolderMirror {
    /// Build the mirror of the holder of one data directory.
    pub fn new(processes: Arc<ProcessRegistry>, data_dir: PathBuf) -> Self {
        Self {
            processes,
            data_dir,
            feed: Mutex::new(None),
            unconfirmed: Arc::new(Mutex::new(HashSet::new())),
            #[cfg(test)]
            refuse: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Let each new feed fail at once, or start again, for a test.
    #[cfg(test)]
    pub(crate) fn refuse_feeds(&self, refuse: bool) {
        self.refuse
            .store(refuse, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop the running feed, as the end of a Service does, for a test.
    ///
    /// The task stops and closes its connection. The mirror keeps its
    /// rows. The next [`HolderMirror::ensure`] starts a new feed.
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
    }

    /// Make sure that a feed runs when a holder runs.
    ///
    /// A running feed keeps the mirror, and the call returns at once.
    /// Without one, a new task connects to the holder. It never starts
    /// one. It reads the list, puts it in the registry, and writes the end
    /// lines of the records in it. It then applies the events that follow.
    /// A Point without a holder gives an empty mirror. So does a holder that
    /// closes the feed with no notice. A holder that fails the start of a
    /// feed in any other way leaves the last rows.
    ///
    /// At most one connect runs. A call that finds a connect in progress
    /// joins it. The call takes the answer of that connect and starts no
    /// connect of its own. One connect is the hello bound of the holder
    /// client, then [`LIST_BOUND`]. That bound covers the list and the
    /// confirmations of its end records. A call waits for one connect
    /// only when no lag notice follows a closed list confirmation. Each
    /// such lag notice adds one more connect to the wait. The holder can
    /// send such notices again and again, so no bound covers the sum of
    /// the connects.
    /// The connect runs in its task, so a caller that goes away does not
    /// stop it.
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
            Arc::clone(&self.unconfirmed),
            report,
        ));
        *feed = Some(Feed {
            task,
            state: state.clone(),
        });
        state
    }

    /// Wait until the mirror shows a change of one session or child.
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
/// The list replaces the rows of the mirror. The task then writes the end
/// line of each record in the list and confirms it. The list and the
/// confirmations share [`LIST_BOUND`].
///
/// One rule finds the end of the holder: a live holder closes a feed only
/// with a notice. A read that finds the close, in any phase, thus ends the
/// holder. So does a connect that finds no holder. The task then names the
/// holder absent and empties the mirror before it reports its end. A write
/// on the feed never decides. A write that meets a closed connection reads
/// on. The read then gives the notice or the close. After a list
/// confirmation that met the close, the task reports no running feed. The
/// reads of that connection decide its end first, within [`LIST_BOUND`].
///
/// After the lag notice the task keeps the rows. It opens a new feed at
/// once, on the same path as the first feed. Callers then wait for the new
/// list. The restart event keeps the rows too, and the task opens a new
/// feed at once. Until a list comes, a failed try gives way to the next
/// one, within [`RESTART_RETRY_BOUND`] of the first event. The setup
/// notice, a timeout, a message out of order, and any other failure leave
/// the last rows.
async fn follow_holder(
    data_dir: PathBuf,
    processes: Arc<ProcessRegistry>,
    unconfirmed: Unconfirmed,
    report: watch::Sender<FeedState>,
) {
    // The end of the tries after a restart event, while they run.
    let mut retry_until: Option<tokio::time::Instant> = None;
    loop {
        let end = match open_feed(&data_dir).await {
            Ok((mut connection, list, deadline)) => {
                retry_until = None;
                processes.set_holder_build(Some(connection.holder_build()));
                processes.set_holder_state(HolderState::Running);
                processes.mirror_replace(list.entries);
                // A holder that reads no confirmation before the bound ends
                // the feed.
                let confirmed = tokio::time::timeout_at(
                    deadline,
                    end_listed(&mut connection, &list.ended, &unconfirmed),
                )
                .await;
                match confirmed {
                    Ok(Ok(Sent::All)) => {
                        report.send_replace(FeedState::Running);
                        run_feed(connection, &processes, &unconfirmed).await
                    }
                    // The holder closed the connection. The reads that follow
                    // give the notice or the close before any caller sees a
                    // running feed.
                    Ok(Ok(Sent::Closed)) => tokio::time::timeout_at(
                        deadline,
                        run_feed(connection, &processes, &unconfirmed),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        tracing::debug!(
                            "the holder did not end a closed feed within {} s",
                            LIST_BOUND.as_secs()
                        );
                        FeedEnd::Failed
                    }),
                    Ok(Err(error)) => {
                        tracing::debug!("a confirmation of the holder list failed: {error}");
                        FeedEnd::Failed
                    }
                    Err(_) => {
                        tracing::debug!(
                            "the holder did not read the confirmations within {} s",
                            LIST_BOUND.as_secs()
                        );
                        FeedEnd::Failed
                    }
                }
            }
            Err(FeedError::Holder(HolderError::Version { .. })) => {
                processes.set_holder_build(None);
                processes.set_holder_state(HolderState::NeedsRestart);
                FeedEnd::Failed
            }
            Err(FeedError::Restarting) => FeedEnd::Restarted,
            // A Service that stalls past the holder handshake bounds reads
            // that close as a holder end until the next list.
            Err(FeedError::Holder(error))
                if matches!(error, HolderError::NotRunning { .. }) || closed_by_holder(&error) =>
            {
                FeedEnd::Closed
            }
            Err(error) => {
                tracing::debug!("the registry mirror has no feed: {error}");
                FeedEnd::Failed
            }
        };
        match end {
            FeedEnd::Closed => {
                processes.set_holder_build(None);
                processes.set_holder_state(HolderState::Absent);
                processes.mirror_clear();
            }
            FeedEnd::Lagged => {
                report.send_replace(FeedState::Connecting);
                continue;
            }
            FeedEnd::Restarted => {
                report.send_replace(FeedState::Connecting);
                retry_until
                    .get_or_insert_with(|| tokio::time::Instant::now() + RESTART_RETRY_BOUND);
                continue;
            }
            FeedEnd::Failed => {
                if retry_until.is_some_and(|until| tokio::time::Instant::now() < until) {
                    tokio::time::sleep(RESTART_RETRY_STEP).await;
                    continue;
                }
            }
        }
        break;
    }
    report.send_replace(FeedState::Ended);
}

/// Connect to the holder, ask for the feed, and read its list.
///
/// The answer also holds the end of [`LIST_BOUND`], which the list and its
/// confirmations share. A `watch` that meets a closed connection reads on,
/// and the read finds the close.
async fn open_feed(
    data_dir: &std::path::Path,
) -> Result<(HolderConnection, FeedList, tokio::time::Instant), FeedError> {
    let mut connection = connect(data_dir).await?;
    if let Err(error) = connection.send(&SessionMsg::Watch {}).await
        && !closed_by_holder(&error)
    {
        return Err(error.into());
    }
    let deadline = tokio::time::Instant::now() + LIST_BOUND;
    let list = tokio::time::timeout_at(deadline, read_list(&mut connection))
        .await
        .map_err(|_| FeedError::Timeout)??;
    Ok((connection, list, deadline))
}

/// Read the list at the start of a feed: `sessions`, then its parts.
///
/// A child without an end runs, and it gets a row. A child with an end
/// is an end record. The notice of a holder that could not set up the
/// feed comes in place of the list: [`FeedError::Notice`]. A failed read
/// gives its error, also the close of the holder in any part.
async fn read_list(connection: &mut HolderConnection) -> Result<FeedList, FeedError> {
    let mut list = FeedList::default();
    let (mut sessions, mut children, mut more) = match connection.recv().await? {
        SessionMsg::Sessions {
            list: part,
            children,
            more,
            ..
        } => (part, children, more),
        SessionMsg::Error { code, .. } => return Err(FeedError::Notice { code }),
        SessionMsg::HolderRestarting { .. } => return Err(FeedError::Restarting),
        other => return Err(FeedError::OutOfOrder { got: other.kind() }),
    };
    loop {
        list.entries.extend(sessions.iter().map(session_entry));
        for child in children {
            match child.end {
                Some(end) => list.ended.push((child, end)),
                None => list.entries.push(child_entry(&child)),
            }
        }
        if !more {
            return Ok(list);
        }
        (sessions, children, more) = match connection.recv().await? {
            SessionMsg::SessionsMore {
                list: part,
                children,
                more,
            } => (part, children, more),
            other => return Err(FeedError::OutOfOrder { got: other.kind() }),
        };
    }
}

/// Write the end line of each end record of a list, and confirm it.
///
/// A record whose line this Service wrote and could not confirm gets no
/// second line: the call confirms it alone. A confirmation that fails on a
/// connection that the holder closed keeps its ID, and the call goes on.
/// The answer is then [`Sent::Closed`]. A confirmation that fails in any
/// other way stops the call, and the answer is the error of its write. The
/// feed then ends.
///
/// The ID of a record waits for its confirmation from its line on. A bound
/// that stops this call thus keeps the ID, and the next list gives no
/// second line.
async fn end_listed(
    connection: &mut HolderConnection,
    ended: &[(ChildSummary, ChildEnd)],
    unconfirmed: &Unconfirmed,
) -> Result<Sent, HolderError> {
    let mut outcome = Sent::All;
    let written: HashSet<String> = {
        let mut unconfirmed = unconfirmed.lock().unwrap_or_else(PoisonError::into_inner);
        // An ID that the list does not hold is confirmed.
        unconfirmed.retain(|id| ended.iter().any(|(record, _)| record.id == *id));
        unconfirmed.clone()
    };
    for (record, end) in ended {
        if !written.contains(&record.id) {
            unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(record.id.clone());
            log_exec_end(&record.controller.short_id, &record.id, *end);
        }
        if confirm(connection, &record.id, unconfirmed).await? == Sent::Closed {
            outcome = Sent::Closed;
        }
    }
    Ok(outcome)
}

/// How the confirmations of a feed went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Every confirmation went out.
    All,
    /// A confirmation met a connection that the holder closed. The reads
    /// that follow decide the end of the feed.
    Closed,
}

#[cfg(test)]
thread_local! {
    /// The error kind of each confirmation on this thread, for a test. The
    /// write goes out, and its answer is a fault of that kind. With no kind,
    /// the answer is the one of the write.
    static CONFIRM_FAULT: std::cell::Cell<Option<std::io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
}

/// Confirm the end line of one child to the holder.
///
/// The holder then drops its end record. A confirmation that does not go
/// out keeps the ID for the next list. A write that meets a connection that
/// the holder closed is no failure: the answer is [`Sent::Closed`], and the
/// feed reads on. The read then gives the notice or the close. The answer
/// is the error of any other failed write.
async fn confirm(
    connection: &mut HolderConnection,
    id: &str,
    unconfirmed: &Unconfirmed,
) -> Result<Sent, HolderError> {
    let seen = SessionMsg::ChildEndSeen { id: id.to_string() };
    let sent = connection.send(&seen).await;
    #[cfg(test)]
    let sent = match CONFIRM_FAULT.with(std::cell::Cell::get) {
        Some(kind) => Err(HolderError::Io {
            context: "confirm an end line".to_string(),
            source: std::io::Error::new(kind, "a fault of the test"),
        }),
        None => sent,
    };
    {
        let mut unconfirmed = unconfirmed.lock().unwrap_or_else(PoisonError::into_inner);
        if sent.is_ok() {
            unconfirmed.remove(id);
        } else {
            unconfirmed.insert(id.to_string());
        }
    }
    match sent {
        Ok(()) => Ok(Sent::All),
        Err(error) if closed_by_holder(&error) => Ok(Sent::Closed),
        Err(error) => Err(error),
    }
}

/// Report whether a failed read or write found the connection closed by the
/// holder.
///
/// A read finds the end of the connection: [`HolderError::Closed`]. A
/// holder that closes with an unread confirmation in its socket gives a
/// reset to the next read. The kernel fails a write to a closed connection
/// with a broken pipe or a reset. Each of these tells that the holder
/// closed the connection. Every other error is a failure of the feed alone.
pub(crate) fn closed_by_holder(error: &HolderError) -> bool {
    let source = match error {
        HolderError::Closed => return true,
        HolderError::Frame(lptr_ipc::CodecError::Io(source)) => source,
        HolderError::Io { source, .. } => source,
        _ => return false,
    };
    matches!(
        source.kind(),
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
    )
}

/// Why a feed ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedEnd {
    /// The holder ended. No holder answered the connect. Or a read found the
    /// end or a reset of the connection, and no notice came before it.
    Closed,
    /// The holder sent the lag notice: it runs, and it closes the feed.
    Lagged,
    /// The holder sent the restart event: it runs, and a new image serves
    /// the next feed.
    Restarted,
    /// Any other end. Examples are the setup notice, a version that does not
    /// meet, a timeout, and a message out of order. A failed read or write
    /// on an open connection is one too.
    Failed,
}

/// Apply the events of a feed to the registry until the feed ends.
///
/// A message out of the order of a feed ends it too. The mirror keeps its
/// rows, and the next [`HolderMirror::ensure`] reads the list again. The
/// lag notice of the holder ends the feed, and the connection closes. A
/// read that finds the connection closed by the holder is the end of the
/// holder. A confirmation that meets that closed connection reads on, so
/// the read decides. Any other failed read or confirmation is a failure.
/// The restart event ends the feed too. Each confirmation of the feed
/// went out before it. The task then closes its write half, and the
/// holder reads the confirmations to that end. The answer says why the
/// feed ended.
///
/// The feed writes two debug lines. The end of a terminal session in the
/// mirror gives its session end line. Only a removal of a mirrored entry
/// writes one, so each line comes at most once. An Agent session gets no
/// such line: the command text of its entry holds the arguments of its
/// program. The Agent session records write its end line. The end of an
/// exec child gives its end line with the end of the event. The
/// confirmation of that line follows.
///
/// The end line comes before the removal of the row. A relay that waits
/// for the removal thus finds the line written.
async fn run_feed(
    mut connection: HolderConnection,
    processes: &ProcessRegistry,
    unconfirmed: &Unconfirmed,
) -> FeedEnd {
    loop {
        match connection.recv().await {
            // A change of the attached clients keeps the rank of the
            // entry and takes the new summary.
            Ok(SessionMsg::SessionAdded { session } | SessionMsg::SessionChanged { session }) => {
                processes.mirror_add(session_entry(&session));
            }
            Ok(SessionMsg::SessionRemoved { session }) => {
                let entry = processes.mirror_get(&session);
                let removed = processes.mirror_remove(&session);
                if let Some(entry) = entry
                    && removed
                    && entry.kind == ProcessKind::Terminal
                {
                    log_session_end(&session, Some(&entry.command));
                }
            }
            Ok(SessionMsg::ChildAdded { child }) => {
                if child.end.is_none() {
                    processes.mirror_add(child_entry(&child));
                }
            }
            Ok(SessionMsg::ChildRemoved { id, end }) => {
                let peer = processes
                    .mirror_get(&id)
                    .map(|entry| entry.controller_short_id)
                    .unwrap_or_default();
                // An event without an end writes no line. The holder keeps
                // the end record of such a child, and a later event or list
                // names its end.
                let Some(end) = end else {
                    processes.mirror_remove(&id);
                    continue;
                };
                log_exec_end(&peer, &id, end);
                processes.mirror_remove(&id);
                if confirm(&mut connection, &id, unconfirmed).await.is_err() {
                    return FeedEnd::Failed;
                }
            }
            Ok(SessionMsg::Error { code, .. }) if code == ERR_WATCH_LAGGED => {
                return FeedEnd::Lagged;
            }
            Ok(SessionMsg::HolderRestarting { .. }) => {
                use tokio::io::AsyncWriteExt;
                let mut stream = connection.into_stream();
                let _ = stream.shutdown().await;
                return FeedEnd::Restarted;
            }
            Err(error) if closed_by_holder(&error) => return FeedEnd::Closed,
            _ => return FeedEnd::Failed,
        }
    }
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
        summary: None,
        kind: ProcessKind::Terminal,
        agent: None,
    }
}

/// The registry entry of one terminal session.
///
/// The entry names the session by its ID. It also names the creator, the
/// creation time, and the start directory. The shell is the command text, and
/// the process ID is the one of the shell.
///
/// An Agent session of the holder gives an entry of the kind
/// [`ProcessKind::Agent`] with its Agent ID. Its command text is the path
/// and the arguments of its program.
pub(crate) fn session_entry(summary: &SessionSummary) -> HolderEntry {
    let (kind, agent, command) = if summary.is_agent() {
        (
            ProcessKind::Agent,
            summary.agent.clone(),
            summary
                .command
                .clone()
                .unwrap_or_else(|| summary.shell.clone()),
        )
    } else {
        (ProcessKind::Terminal, None, summary.shell.clone())
    };
    HolderEntry {
        id: summary.id.clone(),
        controller_id: summary.creator.id.clone(),
        controller_short_id: summary.creator.short_id.clone(),
        controller_name: summary.creator.name.clone(),
        started_at: summary.created / 1000,
        cwd: summary.start_dir.clone(),
        command,
        pid: summary.shell_pid,
        session: None,
        child: false,
        handle: None,
        summary: Some(Box::new(summary.clone())),
        kind,
        agent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_cap_terminal::holder::socket;
    use lptr_cap_terminal::session_msg::{
        ControllerInfo, ERR_WATCH_FAILED, HolderState, split_watch_list,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    /// The messages that a test sends on one feed of the scripted holder.
    ///
    /// `None` closes the connection, as a holder that ends does.
    type Script = mpsc::UnboundedSender<Option<SessionMsg>>;

    /// Run a scripted holder on the socket of a data directory.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. The
    /// test then gets a script of that feed and writes each message. The
    /// holder reads nothing more, so a confirmation of the Service waits
    /// in the socket.
    fn scripted_holder(data_dir: &std::path::Path) -> mpsc::UnboundedReceiver<Script> {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        let (feeds, scripts) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let _lock = lock;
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
            kind: "terminal".to_string(),
            agent: None,
            command: None,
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

    /// Wait until the mirror entry of a session shows an `attached` count,
    /// with a bound.
    async fn wait_attached(processes: &ProcessRegistry, id: &str, count: u32) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let attached = || {
            processes
                .mirror_get(id)
                .and_then(|entry| entry.summary)
                .map(|summary| summary.attached)
        };
        while attached() != Some(count) {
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

    /// Wait until the feed task of a mirror ended, with a bound.
    ///
    /// A call of `ensure` after this wait starts a new feed.
    async fn wait_feed_ended(mirror: &HolderMirror) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ended = mirror
                .feed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_none_or(|feed| !feed.joinable());
            if ended {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The mirror follows the feed of the holder and refuses a feed out of
    /// order. It keeps its rows while no feed runs.
    ///
    /// Without a holder the mirror is empty. A list in two parts fills the
    /// mirror in order. A start and an end follow. A `session_changed`
    /// gives its session the new summary, and the session keeps its rank.
    /// A list part after the
    /// list breaks the order of the feed, and the feed ends. The session
    /// that follows on that feed never enters. The mirror keeps its rows.
    /// A holder that sends `session_added` in place of the list gives no
    /// feed, and the rows stay too. A new list replaces them. A holder that
    /// closes its feed ended: the mirror empties, and the holder state reads
    /// absent. A Point without a holder keeps both.
    ///
    /// The start of each feed sets the holder state: absent without a
    /// holder, running with one.
    ///
    /// Falsification: let `run_feed` pass over a message out of order. The
    /// feed then goes on, and the wait for its end goes RED. Let
    /// `run_feed` empty the mirror at each end. The rows after the feed out
    /// of order then go, and that assertion goes RED. Let a closed feed keep
    /// the rows, the holder state, or the holder build. The assertions after
    /// the close go RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mirror_follows_the_feed() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));

        processes.mirror_add(session_entry(&summary("0000000a")));
        assert!(!mirror.ensure().await, "no holder runs");
        assert!(mirrored(&processes).is_empty(), "no holder, no session");
        assert_eq!(processes.holder_state(), HolderState::Absent);
        assert_eq!(processes.holder_build(), None, "no holder, no build");

        let mut scripts = scripted_holder(&data_dir);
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
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a feed start sets the holder state"
        );
        assert_eq!(
            processes.holder_build().as_deref(),
            Some(socket::BUILD),
            "a feed start keeps the build of the holder hello"
        );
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
        let mut changed = summary("00000002");
        changed.attached = 1;
        let _ = script.send(Some(SessionMsg::SessionChanged { session: changed }));
        assert!(
            wait_attached(&processes, "00000002", 1).await,
            "an attach gives the new count"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000002", "00000003", "00000004"],
            "a change keeps the rank"
        );
        let _ = script.send(Some(SessionMsg::SessionsMore {
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        }));
        let _ = script.send(Some(SessionMsg::SessionAdded {
            session: summary("00000009"),
        }));
        assert!(wait_feed_ended(&mirror).await, "a feed out of order ends");
        assert_eq!(
            mirrored(&processes),
            ["00000002", "00000003", "00000004"],
            "a feed out of order keeps the rows"
        );

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::SessionAdded {
            session: summary("00000006"),
        }));
        assert!(!ensure.await.expect("the task must end"), "an event first");
        assert_eq!(
            mirrored(&processes),
            ["00000002", "00000003", "00000004"],
            "an event first keeps the rows"
        );

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000005")],
            children: Vec::new(),
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert_eq!(
            mirrored(&processes),
            ["00000005"],
            "a complete list replaces the rows"
        );
        let row = processes
            .mirror_get("00000005")
            .expect("the row must stand");
        assert_eq!(row.command, "/bin/sh", "the shell is the command text");
        assert_eq!(row.pid, 42, "the shell PID");
        assert_eq!(row.controller_short_id, "short", "the creator");
        assert_eq!(row.started_at, 1_700_000_000, "the creation time");
        let _ = script.send(None);
        assert!(wait_feed_ended(&mirror).await, "a closed feed ends");
        assert!(
            mirrored(&processes).is_empty(),
            "a holder that closes its feed takes its rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a holder that closes its feed ended"
        );
        assert_eq!(
            processes.holder_build(),
            None,
            "a holder that ended has no build"
        );
        std::fs::remove_file(socket::socket_path(&data_dir)).expect("the socket must go");
        assert!(!mirror.ensure().await, "no holder answers");
        assert!(mirrored(&processes).is_empty(), "no holder, no session");
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "no holder after a holder that ran"
        );
    }

    /// One exec child of a feed, of the Controller `peer`.
    fn feed_child(
        id: &str,
        peer: &str,
        handle: Option<&str>,
        end: Option<ChildEnd>,
    ) -> ChildSummary {
        ChildSummary {
            id: id.to_string(),
            session: "00000001".to_string(),
            handle: handle.map(str::to_string),
            controller: ControllerInfo {
                id: format!("{peer}-full"),
                short_id: peer.to_string(),
                name: "desk".to_string(),
            },
            command: "true".to_string(),
            cwd: "/".to_string(),
            pid: 7,
            created: 1_700_000_000_000,
            end,
            ephemeral: false,
        }
    }

    /// The grant count keeps its value while the feed is down.
    ///
    /// The list of a feed holds session 1 and two children of Controller P.
    /// One child is synchronous, and one is asynchronous. The count of P reads
    /// 1. The holder then breaks the feed with a message out of order. The
    /// next feed connects, and its list does not come yet: the count still
    /// reads 1. That list names the end of the synchronous child, and the
    /// count reads 0. (A holder that closes its feed ended, and the mirror
    /// empties: `the_mirror_follows_the_feed`.)
    ///
    /// Falsification: let `run_feed` empty the mirror at each end. The count
    /// during the break then reads 0, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_grant_count_keeps_its_value_during_a_feed_break() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![
                feed_child("0000000c", "p", None, None),
                feed_child("0000000d", "p", Some("n00000001:1"), None),
            ],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(processes.sync_children_of("p-full"), 1, "the running child");

        let _ = script.send(Some(SessionMsg::SessionsMore {
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        }));
        assert!(wait_feed_ended(&mirror).await, "the holder broke the feed");
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        assert_eq!(
            processes.sync_children_of("p-full"),
            1,
            "the count keeps its value during the break"
        );
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![
                feed_child("0000000d", "p", Some("n00000001:1"), None),
                feed_child("0000000c", "p", None, Some(ChildEnd::Signal(15))),
            ],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert_eq!(
            processes.sync_children_of("p-full"),
            0,
            "the list names the end"
        );
    }

    /// A lag close keeps the rows and the grant count, and the mirror reads
    /// the list again at once.
    ///
    /// The list of a feed holds session 1 and a synchronous child of
    /// Controller P. The count of P reads 1. The holder then sends the lag
    /// notice and closes the feed. The mirror connects again with no call of
    /// `ensure`. Before the new list comes, the rows, the count, and the
    /// holder state keep their values. The new list names the end of the
    /// child and a new session, and it replaces the rows.
    ///
    /// Falsification: let `run_feed` read the notice as the end of the
    /// holder. The mirror then empties, and the assertion of the rows goes
    /// RED. Let the lag end the task. No new feed then comes, and the wait
    /// for the new feed goes RED after its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lag_close_keeps_the_rows_and_reads_the_list_again() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child("0000000c", "p", None, None)],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(processes.sync_children_of("p-full"), 1, "the running child");

        let _ = script.send(Some(SessionMsg::Error {
            code: ERR_WATCH_LAGGED.to_string(),
            id: None,
        }));
        let _ = script.send(None);
        let next = tokio::time::timeout(Duration::from_secs(5), scripts.recv()).await;
        assert_eq!(
            mirrored(&processes),
            ["00000001", "0000000c"],
            "a lag close keeps the rows"
        );
        assert_eq!(
            processes.sync_children_of("p-full"),
            1,
            "a lag close keeps the grant count"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a lag close keeps the holder running"
        );
        let script = next
            .expect("the mirror must read the list again at once")
            .expect("the holder must run");

        let ensure = tokio::spawn({
            let mirror = Arc::clone(&mirror);
            async move { mirror.ensure().await }
        });
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001"), summary("00000002")],
            children: vec![feed_child("0000000c", "p", None, Some(ChildEnd::Code(0)))],
            more: false,
        }));
        assert!(
            ensure.await.expect("the task must end"),
            "a caller joins the new feed"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000001", "00000002"],
            "the new list replaces the rows"
        );
        assert_eq!(
            processes.sync_children_of("p-full"),
            0,
            "the new list names the end"
        );
    }

    /// The restart event keeps the rows, and the mirror follows the new
    /// image.
    ///
    /// The list of a feed holds session 1. The holder then sends the
    /// restart event and closes. The mirror keeps the row and the holder
    /// state `running`, and it connects again at once. That feed gets the
    /// setup notice, as a new image that is not ready yet. The mirror tries
    /// again within its bound, and the third list replaces the rows.
    ///
    /// Falsification: let the feed read the event as the end of the holder
    /// (`FeedEnd::Closed`). The mirror then empties, and the assertion of
    /// the rows goes RED. Let a failed try end the tries. No third feed
    /// then comes, and its wait goes RED.
    #[tokio::test]
    async fn a_restart_event_keeps_the_rows_and_follows_the_new_image() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: Vec::new(),
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        let _ = script.send(Some(SessionMsg::HolderRestarting { client: None }));
        let _ = script.send(None);
        let second = tokio::time::timeout(Duration::from_secs(5), scripts.recv())
            .await
            .expect("the mirror must connect again at once")
            .expect("the holder must run");
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "the event keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "the event keeps the holder running"
        );
        let _ = second.send(Some(SessionMsg::Error {
            code: lptr_cap_terminal::session_msg::ERR_WATCH_FAILED.to_string(),
            id: None,
        }));
        let _ = second.send(None);
        let third = tokio::time::timeout(Duration::from_secs(5), scripts.recv())
            .await
            .expect("the mirror must try again")
            .expect("the holder must run");
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "a failed try keeps the rows"
        );
        let ensure = tokio::spawn({
            let mirror = Arc::clone(&mirror);
            async move { mirror.ensure().await }
        });
        let _ = third.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001"), summary("00000002")],
            children: Vec::new(),
            more: false,
        }));
        assert!(
            ensure.await.expect("the task must end"),
            "a caller joins the new feed"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000001", "00000002"],
            "the list of the new image replaces the rows"
        );
    }

    /// A confirmation that meets the close after a lag reads on, and the
    /// feed reads the lag notice.
    ///
    /// The list of a feed holds session 1 and a running child. The holder
    /// then sends the end of the child, the lag notice, and the close, in
    /// one poll. The test runs on one thread, so the close comes before the
    /// Service reads the event. The confirmation of the end line then fails
    /// on the closed connection, and the ID waits for its confirmation. The
    /// feed reads on and finds the notice. The mirror keeps session 1 and
    /// the holder state `running`, and it connects again at once.
    ///
    /// Falsification: let a confirmation on a closed connection end the
    /// feed as the end of the holder. The mirror then empties, and the
    /// assertion of the rows goes RED.
    #[tokio::test]
    async fn a_closed_confirmation_before_the_lag_notice_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child("0000000c", "p", None, None)],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(mirrored(&processes), ["00000001", "0000000c"]);

        let _ = script.send(Some(SessionMsg::ChildRemoved {
            id: "0000000c".to_string(),
            end: Some(ChildEnd::Code(0)),
        }));
        let _ = script.send(Some(SessionMsg::Error {
            code: ERR_WATCH_LAGGED.to_string(),
            id: None,
        }));
        let _ = script.send(None);
        let next = tokio::time::timeout(Duration::from_secs(5), scripts.recv()).await;
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "a closed confirmation before the lag notice keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a closed confirmation before the lag notice keeps the holder running"
        );
        assert!(
            next.is_ok_and(|script| script.is_some()),
            "the mirror must read the list again at once"
        );
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000c"),
            "the confirmation found the feed closed"
        );
    }

    /// A confirmation that finds the feed closed is the end of the holder.
    ///
    /// The list of a feed holds session 1 and a running child. The holder
    /// then sends the end of the child and closes the feed at once. The
    /// test runs on one thread, so the close comes before the Service reads
    /// the event. The confirmation of the end line then fails on the closed
    /// connection: the ID waits for its confirmation. The feed reads on and
    /// finds the close. The mirror names the holder absent and empties.
    ///
    /// Falsification: let `confirm` give an error on a closed connection.
    /// The feed then ends as a failure, the mirror keeps its rows, and that
    /// assertion goes RED.
    #[tokio::test]
    async fn a_confirmation_on_a_closed_feed_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child("0000000c", "p", None, None)],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(mirrored(&processes), ["00000001", "0000000c"]);

        let _ = script.send(Some(SessionMsg::ChildRemoved {
            id: "0000000c".to_string(),
            end: Some(ChildEnd::Code(0)),
        }));
        let _ = script.send(None);
        assert!(wait_feed_ended(&mirror).await, "the feed ends");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000c"),
            "the confirmation found the feed closed"
        );
        assert!(
            mirrored(&processes).is_empty(),
            "a confirmation on a closed feed takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a confirmation on a closed feed names the holder absent"
        );
    }

    /// A reset on a read is the end of the holder.
    ///
    /// The list of a feed holds session 1 and a running child. The holder
    /// sends the end of the child. The Service reads it, writes the end line,
    /// and confirms it. The holder reads nothing, so the confirmation waits
    /// in its socket. The holder then closes the feed. The kernel gives the
    /// next read of the Service a reset in place of the end of the
    /// connection. The mirror names the holder absent and empties.
    ///
    /// Falsification: let only `HolderError::Closed` on a read give the
    /// holder end in `run_feed`. The reset then gives a feed failure, and the
    /// assertion of the rows goes RED.
    #[tokio::test]
    async fn a_reset_on_a_read_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child("0000000c", "p", None, None)],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(mirrored(&processes), ["00000001", "0000000c"]);

        let _ = script.send(Some(SessionMsg::ChildRemoved {
            id: "0000000c".to_string(),
            end: Some(ChildEnd::Code(0)),
        }));
        // The test runs on one thread. The feed task writes the
        // confirmation in the poll that removes the row.
        assert!(
            wait_rows(&processes, &["00000001"]).await,
            "the end of the child: {:?}",
            mirrored(&processes)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = script.send(None);
        assert!(wait_feed_ended(&mirror).await, "the feed ends");
        assert!(
            !mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000c"),
            "the confirmation went out before the close"
        );
        assert!(
            mirrored(&processes).is_empty(),
            "a reset on a read takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a reset on a read names the holder absent"
        );
    }

    /// Start a feed with the list of session 1, then break it with a
    /// message out of order.
    ///
    /// The mirror keeps the row of session 1 and the holder state
    /// `running`. A call of `ensure` after this starts a new feed.
    async fn a_broken_feed(
        mirror: &Arc<HolderMirror>,
        processes: &ProcessRegistry,
        scripts: &mut mpsc::UnboundedReceiver<Script>,
    ) {
        let (ensure, script) = start_feed(mirror, scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: Vec::new(),
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        let _ = script.send(Some(SessionMsg::SessionsMore {
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        }));
        assert!(wait_feed_ended(mirror).await, "the holder broke the feed");
        assert_eq!(mirrored(processes), ["00000001"], "a break keeps the rows");
        assert_eq!(processes.holder_state(), HolderState::Running);
    }

    /// A close inside the list is the end of the holder.
    ///
    /// After a feed break the mirror holds session 1. The next feed sends
    /// the first part of a list, and the holder then closes the feed. The
    /// mirror names the holder absent and empties.
    ///
    /// Falsification: let `follow_holder` keep the rows on a close in the
    /// list. The assertion of the rows goes RED.
    #[tokio::test]
    async fn a_close_inside_the_list_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: Vec::new(),
            more: true,
        }));
        let _ = script.send(None);
        assert!(!ensure.await.expect("the task must end"), "no feed runs");
        assert!(
            mirrored(&processes).is_empty(),
            "a close inside the list takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a close inside the list names the holder absent"
        );
    }

    /// A close with no notice before the list is the end of the holder.
    ///
    /// A live holder that cannot set up a feed sends a notice before the
    /// close. After a feed break the mirror holds session 1. The next feed
    /// closes before the list with no notice. The mirror names the holder
    /// absent and empties.
    ///
    /// Falsification: let `follow_holder` keep the rows on a close before
    /// the list. The assertion of the rows goes RED.
    #[tokio::test]
    async fn a_close_before_the_list_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(None);
        assert!(!ensure.await.expect("the task must end"), "no feed runs");
        assert!(
            mirrored(&processes).is_empty(),
            "a close before the list takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a close before the list names the holder absent"
        );
    }

    /// The setup notice keeps the rows and the holder state until the next
    /// refresh.
    ///
    /// A live holder that cannot set up a feed sends `watch_failed` in place
    /// of the list. It then closes the feed. After a feed break the
    /// mirror holds session 1. The next feed gets the notice and the close.
    /// The mirror keeps its row, and the holder state stays `running`. No
    /// feed starts without a call. The next call reads a new list.
    ///
    /// Falsification: let `follow_holder` read the notice as the end of the
    /// holder. The mirror then empties, and the assertion of the rows goes
    /// RED.
    #[tokio::test]
    async fn a_setup_notice_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Error {
            code: ERR_WATCH_FAILED.to_string(),
            id: None,
        }));
        let _ = script.send(None);
        assert!(!ensure.await.expect("the task must end"), "no feed runs");
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "the setup notice keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "the setup notice keeps the holder state"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), scripts.recv())
                .await
                .is_err(),
            "no feed starts without a call"
        );

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: Vec::new(),
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert_eq!(
            mirrored(&processes),
            ["00000002"],
            "the next call reads a new list"
        );
    }

    /// A message out of order inside the list keeps the rows.
    ///
    /// After a feed break the mirror holds session 1. The next feed sends
    /// the first part of a list with `more: true`, then `session_added` in
    /// place of the next part. The holder keeps the connection open. The
    /// mirror keeps its row, and the holder state stays `running`.
    ///
    /// Falsification: let a message out of order inside the list give the
    /// end of the holder. The mirror then empties, and the assertion of the
    /// rows goes RED.
    #[tokio::test]
    async fn a_message_out_of_order_inside_the_list_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: Vec::new(),
            more: true,
        }));
        let _ = script.send(Some(SessionMsg::SessionAdded {
            session: summary("00000003"),
        }));
        assert!(!ensure.await.expect("the task must end"), "no feed runs");
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "a message out of order inside the list keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a message out of order inside the list keeps the holder state"
        );
        drop(script);
    }

    /// A list confirmation that fails on an open connection keeps the rows.
    ///
    /// After a feed break the mirror holds session 1. Each confirmation of
    /// this test then fails with an error that is not a close. The next
    /// feed sends a complete list with session 2 and one end record. The
    /// list replaces the rows. Its confirmation fails, and the ID waits for
    /// its confirmation. The holder keeps the connection open. The mirror
    /// keeps the rows of the list, and the holder state stays `running`.
    /// One debug line names the failed confirmation.
    ///
    /// Falsification: let any failed confirmation of the list give the end
    /// of the holder. The mirror then empties, and the assertion of the
    /// rows goes RED. Drop the debug line: its assertion goes RED.
    #[tokio::test]
    async fn a_failed_list_confirmation_keeps_the_rows() {
        let sink = LogSink::default();
        let writer = sink.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish(),
        );
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        CONFIRM_FAULT.with(|fault| fault.set(Some(std::io::ErrorKind::Other)));
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: vec![feed_child("0000000e", "p", None, Some(ChildEnd::Code(3)))],
            more: false,
        }));
        let feed = ensure.await.expect("the task must end");
        CONFIRM_FAULT.with(|fault| fault.set(None));
        assert!(!feed, "no feed runs");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000e"),
            "the ID waits for its confirmation"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000002"],
            "a failed list confirmation keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a failed list confirmation keeps the holder state"
        );
        assert_eq!(
            sink.count("a confirmation of the holder list failed"),
            1,
            "one debug line names the failed confirmation"
        );
        drop(script);
    }

    /// An event confirmation that fails on an open connection keeps the rows.
    ///
    /// The list of a feed holds session 1 and a running child. Each
    /// confirmation of this test then fails with an error that is not a
    /// close. The holder sends the end of the child and keeps the
    /// connection open. The feed writes the end line, removes the row of the
    /// child, and confirms the line. The confirmation fails, the ID waits for
    /// its confirmation, and the feed ends. The mirror keeps session 1, and
    /// the holder state stays `running`. The next call reads a new list.
    ///
    /// Falsification: let a failed event confirmation that is not a close
    /// give the end of the holder. The mirror then empties, and the
    /// assertion of the rows goes RED.
    #[tokio::test]
    async fn a_failed_event_confirmation_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child("0000000c", "p", None, None)],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "the feed runs");
        assert_eq!(mirrored(&processes), ["00000001", "0000000c"]);

        CONFIRM_FAULT.with(|fault| fault.set(Some(std::io::ErrorKind::Other)));
        let _ = script.send(Some(SessionMsg::ChildRemoved {
            id: "0000000c".to_string(),
            end: Some(ChildEnd::Code(0)),
        }));
        let ended = wait_feed_ended(&mirror).await;
        CONFIRM_FAULT.with(|fault| fault.set(None));
        assert!(ended, "the failed confirmation ends the feed");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000c"),
            "the ID waits for its confirmation"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "a failed event confirmation keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a failed event confirmation keeps the holder state"
        );

        let (ensure, next) = start_feed(&mirror, &mut scripts).await;
        let _ = next.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: Vec::new(),
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert_eq!(
            mirrored(&processes),
            ["00000002"],
            "the next call reads a new list"
        );
        drop(script);
    }

    /// Run a holder that writes fixed frame bodies on each feed.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. It then
    /// writes each body as one frame, and it keeps the connection open.
    fn framed_holder(data_dir: &std::path::Path, bodies: Vec<Vec<u8>>) {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        tokio::spawn(async move {
            let _lock = lock;
            while let Ok((mut connection, _)) = listener.accept().await {
                let bodies = bodies.clone();
                tokio::spawn(async move {
                    socket::exchange_hello(&mut connection, socket::HOLDER_PROTOCOL)
                        .await
                        .expect("the hello must pass");
                    let watch = socket::read_msg(&mut connection).await;
                    assert!(matches!(watch, Ok(SessionMsg::Watch {})), "{watch:?}");
                    for body in bodies {
                        if lptr_ipc::write_frame(&mut connection, &body).await.is_err() {
                            return;
                        }
                    }
                    std::future::pending::<()>().await;
                });
            }
        });
    }

    /// A malformed frame in the event phase keeps the rows.
    ///
    /// The holder sends a list with session 1, then a frame whose body is
    /// no message. It keeps the connection open. The read of the frame
    /// fails, and the feed ends. The mirror keeps its row, and the holder
    /// state stays `running`.
    ///
    /// Falsification: let every failed read of the event phase give the end
    /// of the holder. The mirror then empties, and the assertion of the rows
    /// goes RED.
    #[tokio::test]
    async fn a_malformed_frame_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let list = lptr_cap_terminal::session_msg::encode(&SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: Vec::new(),
            more: false,
        })
        .expect("the list must encode");
        // A lone CBOR break code is no value.
        framed_holder(&data_dir, vec![list, vec![0xff]]);

        let _ = mirror.ensure().await;
        assert!(
            wait_feed_ended(&mirror).await,
            "the malformed frame ends the feed"
        );
        assert_eq!(
            mirrored(&processes),
            ["00000001"],
            "a malformed frame keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a malformed frame keeps the holder state"
        );
    }

    /// A first confirmation that finds the feed closed is the end of the
    /// holder.
    ///
    /// After a feed break the mirror holds session 1. The next feed sends a
    /// complete list with session 2 and one end record. The holder then
    /// closes the feed. The test runs on one thread, so the close comes
    /// before the Service reads the list. The list replaces the rows. The
    /// confirmation of the end line then fails on the closed connection,
    /// and the ID waits for its confirmation. The feed reads on and finds
    /// the close. The mirror names the holder absent and empties.
    ///
    /// Falsification: let a read that finds the close in the event phase
    /// keep the rows. The assertion of the rows goes RED.
    #[tokio::test]
    async fn a_closed_first_confirmation_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: vec![feed_child("0000000e", "p", None, Some(ChildEnd::Code(3)))],
            more: false,
        }));
        let _ = script.send(None);
        assert!(
            !ensure.await.expect("the task must end"),
            "a closed first confirmation gives no feed"
        );
        assert!(wait_feed_ended(&mirror).await, "the feed ends");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000e"),
            "the confirmation found the feed closed"
        );
        assert!(
            mirrored(&processes).is_empty(),
            "a closed first confirmation takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a closed first confirmation names the holder absent"
        );
    }

    /// A list confirmation that meets the close never gives a running feed.
    ///
    /// After a feed break the mirror holds session 1. Each confirmation of
    /// this test then meets a broken pipe, as on a connection that the
    /// holder closed. The next feed sends a complete list with session 2
    /// and one end record. The holder keeps the connection open, so the read
    /// after the confirmation waits. The call gives no answer while it waits.
    /// The holder then closes the feed. The call answers that no feed runs.
    /// The mirror names the holder absent and empties.
    ///
    /// Falsification: let `follow_holder` report a running feed before that
    /// read. The call then answers true while the read waits, and the first
    /// assertion goes RED.
    #[tokio::test]
    async fn a_closed_list_confirmation_never_gives_a_running_feed() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        CONFIRM_FAULT.with(|fault| fault.set(Some(std::io::ErrorKind::BrokenPipe)));
        let (mut ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: vec![feed_child("0000000e", "p", None, Some(ChildEnd::Code(3)))],
            more: false,
        }));
        let early = tokio::time::timeout(Duration::from_millis(300), &mut ensure).await;
        assert!(
            early.is_err(),
            "a closed list confirmation returns no running feed while the read waits: {early:?}"
        );
        let _ = script.send(None);
        let feed = tokio::time::timeout(Duration::from_secs(5), ensure)
            .await
            .expect("the call must end after the close")
            .expect("the task must end");
        CONFIRM_FAULT.with(|fault| fault.set(None));
        assert!(!feed, "a close never returns a running feed");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000e"),
            "the confirmation found the feed closed"
        );
        assert!(
            mirrored(&processes).is_empty(),
            "a close after a closed list confirmation takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a close after a closed list confirmation names the holder absent"
        );
    }

    /// A lag notice after a closed list confirmation keeps the rows, and
    /// the call waits through one more connect.
    ///
    /// After a feed break the mirror holds session 1. Each confirmation of
    /// this test then meets a broken pipe, as on a connection that the
    /// holder closed. The next feed sends a complete list with session 2
    /// and one end record, then the lag notice. The holder then closes
    /// the feed. The feed reads on after the closed confirmation and
    /// finds the notice. The mirror keeps session 2 and the holder state
    /// `running`.
    /// It connects again at once, and the ID of the end record waits for
    /// its confirmation. The call gives no answer before the new list: it
    /// waits through the second connect. The new list then runs the feed,
    /// and the call answers true.
    ///
    /// Falsification: in the closed arm of `follow_holder`, read the lag
    /// notice as the close of the holder. The mirror then empties, and the
    /// assertion of the rows goes RED.
    #[tokio::test]
    async fn a_lag_notice_after_a_closed_list_confirmation_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        a_broken_feed(&mirror, &processes, &mut scripts).await;

        CONFIRM_FAULT.with(|fault| fault.set(Some(std::io::ErrorKind::BrokenPipe)));
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: vec![feed_child("0000000e", "p", None, Some(ChildEnd::Code(3)))],
            more: false,
        }));
        let _ = script.send(Some(SessionMsg::Error {
            code: ERR_WATCH_LAGGED.to_string(),
            id: None,
        }));
        let _ = script.send(None);
        let next = tokio::time::timeout(Duration::from_secs(5), scripts.recv()).await;
        CONFIRM_FAULT.with(|fault| fault.set(None));
        assert_eq!(
            mirrored(&processes),
            ["00000002"],
            "a lag notice after a closed list confirmation keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a lag notice after a closed list confirmation keeps the holder running"
        );
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains("0000000e"),
            "the confirmation found the feed closed"
        );
        let script = next
            .expect("the mirror must read the list again at once")
            .expect("the holder must run");
        assert!(
            !ensure.is_finished(),
            "the call waits through the second connect"
        );
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000002")],
            children: Vec::new(),
            more: false,
        }));
        let feed = tokio::time::timeout(Duration::from_secs(5), ensure)
            .await
            .expect("the call must end with the new list")
            .expect("the task must end");
        assert!(feed, "the new list runs the feed");
        assert_eq!(
            mirrored(&processes),
            ["00000002"],
            "the rows of the new list"
        );
    }

    /// Run a holder that serves each connection with one function.
    ///
    /// The function gets each accepted connection before any `hello`.
    fn bare_holder<F, Fut>(data_dir: &std::path::Path, serve: F)
    where
        F: Fn(tokio::net::UnixStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        tokio::spawn(async move {
            let _lock = lock;
            while let Ok((connection, _)) = listener.accept().await {
                tokio::spawn(serve(connection));
            }
        });
    }

    /// Give the mirror the row of session A and the holder state `running`,
    /// as an earlier feed leaves them.
    fn earlier_feed(processes: &ProcessRegistry) {
        processes.mirror_add(session_entry(&summary("0000000a")));
        processes.set_holder_state(HolderState::Running);
    }

    /// A holder that closes a connection right after the accept ended.
    ///
    /// The mirror holds session A, and the holder state reads `running`. The
    /// holder accepts each connection and closes it before its `hello`. The
    /// connect of the mirror finds the close. The call answers that no feed
    /// runs. The mirror names the holder absent and empties.
    ///
    /// Falsification: let `open_feed` give a close in the connect as a
    /// failure of the feed. The mirror then keeps its row, and the assertion
    /// of the rows goes RED.
    #[tokio::test]
    async fn a_close_after_the_accept_ends_the_holder() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = HolderMirror::new(Arc::clone(&processes), data_dir.clone());
        earlier_feed(&processes);
        bare_holder(&data_dir, |connection| async move { drop(connection) });

        let feed = tokio::time::timeout(Duration::from_secs(10), mirror.ensure())
            .await
            .expect("the call must end");
        assert!(!feed, "no feed runs");
        assert!(
            mirrored(&processes).is_empty(),
            "a close after the accept takes the rows: {:?}",
            mirrored(&processes)
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Absent,
            "a close after the accept names the holder absent"
        );
    }

    /// The own hello bound of the Service keeps the rows.
    ///
    /// The mirror holds session A, and the holder state reads `running`. The
    /// holder accepts each connection, keeps it open, and never sends its
    /// `hello`. The connect of the mirror passes its hello bound. The call
    /// answers within that bound and 3 seconds that no feed runs. The mirror
    /// keeps its row, and the holder state stays `running`.
    ///
    /// Falsification: let `follow_holder` read the hello timeout as the end
    /// of the holder. The mirror then empties, and the assertion of the rows
    /// goes RED.
    #[tokio::test]
    async fn a_holder_with_no_hello_keeps_the_rows() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = HolderMirror::new(Arc::clone(&processes), data_dir.clone());
        earlier_feed(&processes);
        bare_holder(&data_dir, |connection| async move {
            let _open = connection;
            std::future::pending::<()>().await;
        });

        let bound = socket::HELLO_TIMEOUT + Duration::from_secs(3);
        let feed = tokio::time::timeout(bound, mirror.ensure())
            .await
            .expect("the call must end within the hello bound");
        assert!(!feed, "no feed runs");
        assert_eq!(
            mirrored(&processes),
            ["0000000a"],
            "the own hello timeout keeps the rows"
        );
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "the own hello timeout keeps the holder state"
        );
    }

    /// A holder of a range that does not meet needs a restart.
    ///
    /// The mirror holds session A, and the holder state reads `running`. The
    /// holder answers the `hello` with the range 5..=5 and keeps the
    /// connection open. The connect of the mirror fails on the version. The
    /// call answers that no feed runs. The holder state reads
    /// `needs_restart`, and the mirror keeps its row.
    ///
    /// Falsification: let `follow_holder` drop the state of a range that
    /// does not meet. The holder state then stays `running`, and its
    /// assertion goes RED.
    #[tokio::test]
    async fn a_holder_of_another_range_needs_a_restart() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = HolderMirror::new(Arc::clone(&processes), data_dir.clone());
        earlier_feed(&processes);
        bare_holder(&data_dir, |mut connection| async move {
            let range = socket::VersionRange { min: 5, max: 5 };
            let _ = socket::exchange_hello(&mut connection, range).await;
            std::future::pending::<()>().await;
        });

        let feed = tokio::time::timeout(Duration::from_secs(10), mirror.ensure())
            .await
            .expect("the call must end");
        assert!(!feed, "no feed runs");
        assert_eq!(
            processes.holder_state(),
            HolderState::NeedsRestart,
            "a range that does not meet needs a restart"
        );
        assert_eq!(
            mirrored(&processes),
            ["0000000a"],
            "a range that does not meet keeps the rows"
        );
    }

    /// Only a broken pipe, a reset, and a close read as the end of the
    /// holder. Every other read or write error is a failure of the feed.
    ///
    /// Falsification: let `closed_by_holder` answer true for every error.
    /// The assertion of the other errors goes RED.
    #[test]
    fn only_a_closed_connection_reads_as_the_holder_end() {
        use std::io::{Error, ErrorKind};
        let frame = |kind| HolderError::Frame(lptr_ipc::CodecError::Io(Error::from(kind)));
        let io = |kind| HolderError::Io {
            context: "write".to_string(),
            source: Error::from(kind),
        };
        for closed in [
            HolderError::Closed,
            frame(ErrorKind::BrokenPipe),
            frame(ErrorKind::ConnectionReset),
            io(ErrorKind::BrokenPipe),
            io(ErrorKind::ConnectionReset),
        ] {
            assert!(closed_by_holder(&closed), "a closed connection: {closed:?}");
        }
        for other in [
            frame(ErrorKind::TimedOut),
            frame(ErrorKind::Other),
            io(ErrorKind::PermissionDenied),
            HolderError::Frame(lptr_ipc::CodecError::MessageTooLarge { size: 2, limit: 1 }),
            HolderError::Timeout {
                waited: Duration::from_secs(1),
            },
        ] {
            assert!(!closed_by_holder(&other), "a feed failure: {other:?}");
        }
    }

    /// A line that the Service wrote and could not confirm comes once.
    ///
    /// The list of a feed holds an end record, and the holder closes the
    /// feed right after the list. The Service writes the end line, and its
    /// confirmation fails. The next list holds the record again: the
    /// Service confirms it with no second line. A record of a new ID in
    /// that list gets its line.
    ///
    /// Falsification: let `end_listed` pass over the IDs that wait for a
    /// confirmation. The record then gets a second line, and the count of
    /// its lines goes RED.
    #[tokio::test]
    async fn an_unconfirmed_end_line_comes_once() {
        let sink = LogSink::default();
        let writer = sink.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish(),
        );
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let list = |children: Vec<ChildSummary>| SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children,
            more: false,
        };
        let record = feed_child("0000000e", "p", None, Some(ChildEnd::Code(3)));

        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(list(vec![record.clone()])));
        let _ = script.send(None);
        let _ = ensure.await;
        assert!(wait_feed_ended(&mirror).await, "the confirmation failed");
        assert_eq!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1,
            "the ID waits for its confirmation"
        );

        let other = feed_child("0000000f", "p", None, Some(ChildEnd::Code(4)));
        let (ensure, _script) = start_feed(&mirror, &mut scripts).await;
        let _ = _script.send(Some(list(vec![record, other])));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "the new feed confirmed the ID"
        );
        assert_eq!(
            sink.lines("process=0000000e"),
            vec!["status=code 3"],
            "one line of the record"
        );
        assert_eq!(
            sink.lines("process=0000000f"),
            vec!["status=code 4"],
            "one line of the new record"
        );
    }

    /// A holder that reads no confirmation holds `ensure` for one bound at
    /// most. The list and the confirmations share that bound.
    ///
    /// The list of a feed holds session 1 and many end records. The holder
    /// sends the last part of the list 4 seconds after the start. It reads
    /// nothing after `watch`, so the confirmations fill the socket and a
    /// write stalls. The work of a registry list ends within `LIST_BOUND`
    /// and 3 seconds from its start. It gives no feed and the rows of the
    /// list. The ID of the last line waits for its confirmation. A new list
    /// holds that record again. The Service confirms it with no second
    /// line, and the feed runs.
    ///
    /// Falsification: drop the bound of the confirmations in
    /// `follow_holder`. The call then waits with no end, and its bound goes
    /// RED. Start a new `LIST_BOUND` for the confirmations after the list.
    /// The call then ends 4 seconds after the bound, and its bound goes RED.
    /// Let `end_listed` keep the ID only after a failed confirmation. The
    /// bound then loses the ID, and the assertion of the waiting ID goes
    /// RED.
    #[tokio::test]
    async fn a_holder_that_reads_no_confirmation_holds_ensure_one_bound() {
        const SLACK: Duration = Duration::from_secs(3);
        // The last part of the list comes after the slack. A second bound
        // from the end of the list then passes the bound of this test.
        const LAST_PART_DELAY: Duration = Duration::from_secs(4);
        // The confirmations pass any default socket buffer many times.
        const RECORDS: usize = 16_384;
        let sink = LogSink::default();
        let writer = sink.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish(),
        );
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let mut scripts = scripted_holder(&data_dir);
        let records: Vec<ChildSummary> = (0..RECORDS)
            .map(|index| feed_child(&format!("{index:08x}"), "p", None, Some(ChildEnd::Code(3))))
            .collect();
        let mut parts =
            split_watch_list(vec![summary("00000001")], records).expect("the list must split");
        let last_part = parts.pop().expect("the list has a part");
        assert!(!parts.is_empty(), "the list has two parts at least");

        let start = tokio::time::Instant::now();
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        for part in parts {
            let _ = script.send(Some(part));
        }
        tokio::time::sleep_until(start + LAST_PART_DELAY).await;
        assert!(!ensure.is_finished(), "the list waits for its last part");
        let _ = script.send(Some(last_part));
        // The work of a registry list: bring the mirror up to date, then
        // read the rows.
        let feed = tokio::time::timeout_at(start + LIST_BOUND + SLACK, ensure)
            .await
            .unwrap_or_else(|_| panic!("ensure must end within its bound: {:?}", start.elapsed()))
            .expect("the task must end");
        assert!(!feed, "a holder that reads no confirmation gives no feed");
        assert_eq!(mirrored(&processes), ["00000001"], "the rows of the list");
        let waiting: Vec<String> = mirror
            .unconfirmed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        assert_eq!(
            waiting.len(),
            1,
            "the ID of the last line waits for its confirmation: {waiting:?}"
        );
        let last = waiting[0].clone();
        let pattern = format!("process={last}");
        assert_eq!(sink.lines(&pattern), vec!["status=code 3"], "one line");

        drop(script);
        assert!(wait_feed_ended(&mirror).await, "the feed attempt ended");
        let (ensure, script) = start_feed(&mirror, &mut scripts).await;
        let _ = script.send(Some(SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary("00000001")],
            children: vec![feed_child(&last, "p", None, Some(ChildEnd::Code(3)))],
            more: false,
        }));
        assert!(ensure.await.expect("the task must end"), "a new feed runs");
        assert!(
            mirror
                .unconfirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "the new feed confirmed the ID"
        );
        assert_eq!(
            sink.lines(&pattern),
            vec!["status=code 3"],
            "no second line of the record"
        );
    }

    /// A log sink in memory for the debug lines of one test.
    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogSink {
        /// The number of lines that hold a text.
        fn count(&self, text: &str) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .lines()
                .filter(|line| line.contains(text))
                .count()
        }

        /// The status of each `exec end` line that holds a text.
        fn lines(&self, text: &str) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .lines()
                .filter(|line| line.contains("exec end") && line.contains(text))
                .filter_map(|line| line.split_once("status=").map(|(_, rest)| rest))
                .map(|rest| {
                    format!(
                        "status={}",
                        rest.split(" process").next().unwrap_or(rest).trim()
                    )
                })
                .collect()
        }
    }

    /// Run a holder that stalls on each feed until the test lets it answer.
    ///
    /// Each connection runs the `hello` exchange and reads `watch`. While
    /// the switch is off, the connection gets no list, and the holder
    /// keeps it open. A connection after the switch turns on reads a list
    /// of one session. The answer holds the count of the feed connections
    /// and the switch.
    fn stalled_holder(data_dir: &std::path::Path) -> (Arc<AtomicUsize>, Arc<AtomicBool>) {
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        let count = Arc::new(AtomicUsize::new(0));
        let answer = Arc::new(AtomicBool::new(false));
        let accepted = Arc::clone(&count);
        let switch = Arc::clone(&answer);
        tokio::spawn(async move {
            let _lock = lock;
            while let Ok((mut connection, _)) = listener.accept().await {
                let accepted = Arc::clone(&accepted);
                let answers = switch.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    socket::exchange_hello(&mut connection, socket::HOLDER_PROTOCOL)
                        .await
                        .expect("the hello must pass");
                    let watch = socket::read_msg(&mut connection).await;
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

    /// Callers that find a connect in progress join it, and a list timeout
    /// keeps the rows.
    ///
    /// The mirror holds session A from an earlier feed, and the holder state
    /// reads `running`. The holder answers `hello`, reads `watch`, and sends
    /// no list. Three callers of a registry list start at once, and a
    /// fourth 4 seconds later. The holder sees one connection. Each caller
    /// ends with no feed and the row of session A within 3 seconds after
    /// `LIST_BOUND` from the start. The late caller thus waits less than one
    /// connect of its own. The holder state still reads `running`. The
    /// holder then answers. The next call connects again and fills the
    /// mirror, so a restart of the Service still rebuilds it.
    ///
    /// Falsification: hold one lock across the connect, as the earlier
    /// form of `ensure` did. The second caller then waits for two
    /// connects, and its bound goes RED. Let `join_or_start` start a task
    /// on each call: the holder sees four connections, and the late
    /// caller passes its bound. Let a list timeout name the holder absent.
    /// The mirror then empties, and the assertion of the rows goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_holder_holds_each_caller_one_connect_at_most() {
        const SLACK: Duration = Duration::from_secs(3);
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let processes = Arc::new(ProcessRegistry::new());
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        let (connections, answer) = stalled_holder(&data_dir);
        processes.mirror_add(session_entry(&summary("0000000a")));
        processes.set_holder_state(HolderState::Running);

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
            assert_eq!(rows, ["0000000a"], "a list timeout keeps the rows");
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
        assert_eq!(
            processes.holder_state(),
            HolderState::Running,
            "a list timeout keeps the holder state"
        );

        answer.store(true, Ordering::SeqCst);
        assert!(mirror.ensure().await, "the next call reads the list");
        assert_eq!(mirrored(&processes), ["00000007"], "the mirror is back");
        assert_eq!(connections.load(Ordering::SeqCst), 2, "one more connect");
    }
}
