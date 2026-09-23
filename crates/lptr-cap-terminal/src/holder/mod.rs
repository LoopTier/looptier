//! The session holder.
//!
//! The holder is one process per data directory, apart from the Service.
//! It owns the terminal sessions of the Point, so it outlives a detach, a
//! lost Session, and a restart of the Service. The `lptr` binary runs it
//! as the hidden subcommand `holder`. The Service starts it through
//! [`crate::client::connect_or_start`] and never stops it.
//!
//! The holder answers on [`socket::SOCKET_NAME`] in the data directory.
//! Each connection starts with the user check and the `hello` exchange of
//! [`socket`]. One request follows:
//!
//! - `session_new` starts a shell in a new pty, and with `attach` the
//!   attach flow follows;
//! - `session_attach` joins a running terminal session;
//! - `session_list` answers the list of the terminal sessions.
//!
//! A request that this holder does not serve closes the connection. The
//! attach flow carries keys, sizes, and the end of the session. The pane
//! grid adds the screen output and the snapshot in a later step. The
//! holder stays resident with zero terminal sessions. It ends on SIGTERM
//! or SIGINT: it closes every pty first. No state of the holder is
//! written to a file.

pub mod pane;
pub mod pty;
pub mod socket;
pub mod table;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::session_msg::{
    ControllerInfo, ERR_CONTROL_CLIENT, ERR_HOLDER_VERSION, ERR_RESOURCE_EXHAUSTED,
    ERR_SESSION_NOT_FOUND, HolderState, SessionMsg, SessionMsgError, SessionSummary,
    check_pane_size, split_sessions,
};
use crate::spawn::{LoginShell, SpawnError, check_cwd, login_shell, service_uid};
use pane::{Pane, PaneCmd, PaneEnd};
use socket::{HolderLock, VersionRange};
use table::{SessionEntry, SessionTable};

/// The bound for the first request after the `hello` exchange.
///
/// The value equals the pre-request bound of the IPC socket of the
/// Service. The Service sends its request at once, so a connection
/// without a request is a stalled peer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The bound of one answer write.
///
/// A peer that reads nothing loses the connection after this time. The
/// other connections of the holder do not wait for it.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause after a failed accept.
///
/// A full descriptor table fails every accept. The pause keeps the loop
/// from a busy spin until a descriptor is free again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The bound for the tasks of the runtime at the end of the holder.
const SHUTDOWN_BOUND: Duration = Duration::from_secs(1);

/// The bound for the close of every pty at the end of the holder.
const CLOSE_BOUND: Duration = Duration::from_secs(2);

/// The state word of a running terminal session.
pub const STATE_RUNNING: &str = "running";

/// The reason word of a shell that ended.
pub const REASON_SHELL_EXIT: &str = "shell_exit";

/// The reason word of a pty that the holder closed.
pub const REASON_STOPPED: &str = "stopped";

/// The reason word of a client that asked to leave.
pub const REASON_DETACH: &str = "detach";

/// The depth of the message channel of one attached client.
const CLIENT_DEPTH: usize = 8;

/// The variable that adds synthetic sessions to a list answer.
///
/// A test build reads it. A test then reaches a list answer larger than
/// one frame body without thousands of shells. A release build never
/// reads it.
#[cfg(feature = "test-util")]
pub const PADDING_SESSIONS_VAR: &str = "LPTR_TEST_HOLDER_PADDING_SESSIONS";

/// The state of one session holder.
#[derive(Debug)]
pub struct Holder {
    /// The terminal sessions.
    table: Mutex<SessionTable>,
    /// The login shell and the home of the holder user.
    user: LoginShell,
    /// The last client ID that the holder gave.
    last_client: AtomicU32,
}

/// What a new terminal session needs.
#[derive(Debug, Clone)]
pub(crate) struct NewSession {
    /// The requested name.
    pub name: Option<String>,
    /// The requested start directory.
    pub cwd: Option<String>,
    /// The requested shell.
    pub shell: Option<String>,
    /// The first number of columns.
    pub cols: u16,
    /// The first number of rows.
    pub rows: u16,
    /// The Controller that asked for the session.
    pub creator: ControllerInfo,
}

#[cfg(test)]
impl NewSession {
    /// A request with the first size and no Controller, for a test.
    pub(crate) fn for_tests(name: Option<&str>) -> Self {
        Self {
            name: name.map(str::to_string),
            cwd: Some(std::env::temp_dir().display().to_string()),
            shell: Some("/bin/sh".to_string()),
            cols: pty::DEFAULT_COLS,
            rows: pty::DEFAULT_ROWS,
            creator: unknown_controller(),
        }
    }
}

/// A terminal session that started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Started {
    /// The session ID.
    pub session: String,
    /// The session name.
    pub name: String,
    /// The pane ID.
    pub pane: u32,
}

impl Holder {
    /// Build the state of a holder for one user.
    pub fn new(user: LoginShell) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::new(SessionTable::new()),
            user,
            last_client: AtomicU32::new(0),
        })
    }

    /// Build the state of a holder for the user of this process.
    pub fn for_this_user() -> Arc<Self> {
        Self::new(login_shell(service_uid()))
    }

    /// Build the state of a holder for a test.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Arc<Self> {
        Self::for_this_user()
    }

    /// Take the lock of the table.
    ///
    /// A poisoned lock means a panic while a call held it. The table
    /// stays usable, so the recovery keeps it.
    fn table(&self) -> MutexGuard<'_, SessionTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of terminal sessions.
    pub fn session_count(&self) -> usize {
        self.table().len()
    }

    /// Start a terminal session.
    ///
    /// The checks run in this order: the size, the name, the start
    /// directory, the shell, the pty, the fork. A failure gives the error
    /// code of the session protocol, starts no process, and leaves no
    /// entry. The caller runs inside a runtime: the pane gets its own
    /// task.
    pub(crate) fn create_session(
        self: &Arc<Self>,
        request: NewSession,
    ) -> Result<Started, &'static str> {
        check_pane_size(request.cols, request.rows).map_err(|refused| refused.code())?;
        let mut table = self.table();
        let name = table.pick_name(request.name.as_deref())?;
        let cwd = match &request.cwd {
            Some(cwd) => check_cwd(cwd).map_err(|error| error.code())?,
            None => check_cwd(&self.user.home.to_string_lossy()).map_err(|error| error.code())?,
        };
        let shell = request
            .shell
            .as_ref()
            .map_or_else(|| self.user.shell.clone(), PathBuf::from);
        let id = table.free_id().ok_or(ERR_RESOURCE_EXHAUSTED)?;
        let pane =
            Pane::start(&shell, &cwd, request.cols, request.rows).map_err(|error| error.code())?;
        let pane_id = table.next_pane_id();
        let summary = SessionSummary {
            id: id.clone(),
            name: name.clone(),
            shell: shell.display().to_string(),
            start_dir: cwd.display().to_string(),
            created: now_millis(),
            creator: request.creator,
            shell_pid: pane.shell_pid(),
            attached: 0,
            state: STATE_RUNNING.to_string(),
        };
        let (commands_tx, commands_rx) = mpsc::channel(pane::COMMAND_DEPTH);
        let (ended_tx, ended_rx) = watch::channel(None);
        table.insert(SessionEntry {
            summary,
            pane_id,
            pane: commands_tx,
            ended: ended_rx,
        });
        drop(table);
        let holder = Arc::downgrade(self);
        let leaving = id.clone();
        tokio::spawn(pane::run(pane, commands_rx, ended_tx, move || {
            remove_session(&holder, &leaving);
        }));
        Ok(Started {
            session: id,
            name,
            pane: pane_id,
        })
    }

    /// The summaries of every terminal session, in the order of creation.
    pub(crate) fn list(&self) -> Vec<SessionSummary> {
        #[allow(unused_mut)]
        let mut list = self.table().summaries();
        #[cfg(feature = "test-util")]
        add_padding(&mut list);
        list
    }

    /// Close every pty and wait for the panes, with a bound.
    ///
    /// The kernel hangs up each pty, so each shell gets SIGHUP. The holder
    /// sends no other signal. A shell that ignores SIGHUP runs on.
    pub(crate) async fn close_all(&self) {
        let channels = self.table().pane_channels();
        let mut waits = Vec::with_capacity(channels.len());
        for channel in channels {
            let (done_tx, done_rx) = oneshot::channel();
            if channel.send(PaneCmd::Close { done: done_tx }).await.is_ok() {
                waits.push(done_rx);
            }
        }
        let _ = tokio::time::timeout(CLOSE_BOUND, async {
            for wait in waits {
                let _ = wait.await;
            }
        })
        .await;
    }

    /// Give the next client ID.
    fn next_client(&self) -> u32 {
        self.last_client
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }
}

/// Remove one session from the table of a holder that still stands.
fn remove_session(holder: &Weak<Holder>, id: &str) {
    if let Some(holder) = holder.upgrade() {
        holder.table().remove(id);
    }
}

/// Add the synthetic sessions of the test variable to a list.
#[cfg(feature = "test-util")]
fn add_padding(list: &mut Vec<SessionSummary>) {
    let count: usize = std::env::var(PADDING_SESSIONS_VAR)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    for index in 0..count {
        list.push(SessionSummary {
            id: format!("{index:08x}"),
            name: format!("padding-{index}"),
            shell: "/bin/sh".to_string(),
            start_dir: "/".to_string(),
            created: 0,
            creator: unknown_controller(),
            shell_pid: 0,
            attached: 0,
            state: STATE_RUNNING.to_string(),
        });
    }
}

/// The creator of a request that names no Controller.
///
/// The Service always names one. A local test of the holder socket may
/// not.
fn unknown_controller() -> ControllerInfo {
    ControllerInfo {
        id: String::new(),
        short_id: String::new(),
        name: String::new(),
    }
}

/// The time now, in milliseconds since the Unix epoch.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Run the session holder of one data directory.
///
/// The call takes the holder lock first. When another holder holds it,
/// the call returns at once without an error. The lock decides a race of
/// two starts, and the loser exits quietly. The winner binds the socket
/// and serves until SIGTERM or SIGINT. At the end it closes every pty,
/// then removes the socket file while it still holds the lock.
///
/// The call builds its own runtime, so the caller runs it outside one.
pub fn run(data_dir: &Path) -> Result<(), HolderError> {
    socket::ensure_data_dir(data_dir)?;
    let Some(lock) = socket::take_lock(data_dir)? else {
        return Ok(());
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| HolderError::Io {
            context: "build the holder runtime".to_string(),
            source,
        })?;
    let holder = Holder::for_this_user();
    let result = runtime.block_on(serve(data_dir, &lock, Arc::clone(&holder), service_uid()));
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    socket::remove_socket(data_dir);
    drop(lock);
    result
}

/// Accept connections until SIGTERM or SIGINT, then close every pty.
///
/// The signal handlers exist before the socket. A signal that comes
/// after the bind therefore always ends the loop in order.
async fn serve(
    data_dir: &Path,
    lock: &HolderLock,
    holder: Arc<Holder>,
    expected_uid: u32,
) -> Result<(), HolderError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|source| HolderError::Io {
        context: "listen for SIGTERM".to_string(),
        source,
    })?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| HolderError::Io {
        context: "listen for SIGINT".to_string(),
        source,
    })?;
    let listener = socket::bind(data_dir, lock)?;
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve_connection(Arc::clone(&holder), stream, expected_uid));
                }
                Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            },
            // Collect the tasks that ended, so the set stays small.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    // The stop rule of a terminal session: close the pty, send no signal.
    holder.close_all().await;
    connections.shutdown().await;
    Ok(())
}

/// Serve one connection of the holder socket.
///
/// The user check runs before any read. A peer of another user loses the
/// connection at once: this end reads no byte and sends no byte. The
/// `hello` exchange follows, then one request. Every message that this
/// holder does not serve closes the connection.
///
/// `expected_uid` is the user of the holder. A test passes another value
/// to reach the refusal.
pub(crate) async fn serve_connection(holder: Arc<Holder>, stream: UnixStream, expected_uid: u32) {
    if socket::check_peer(&stream, expected_uid).is_err() {
        return;
    }
    let mut stream = stream;
    if socket::exchange_hello(&mut stream, socket::HOLDER_PROTOCOL)
        .await
        .is_err()
    {
        return;
    }
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, socket::read_msg(&mut stream)).await {
        Ok(Ok(request)) => request,
        _ => return,
    };
    match request {
        SessionMsg::SessionList { .. } => {
            let Ok(parts) = split_sessions(HolderState::Running, holder.list()) else {
                return;
            };
            for part in parts {
                if !send(&mut stream, &part).await {
                    return;
                }
            }
        }
        SessionMsg::SessionNew {
            name,
            cwd,
            shell,
            cols,
            rows,
            attach,
            controller,
        } => {
            let request = NewSession {
                name,
                cwd,
                shell,
                cols,
                rows,
                creator: controller.unwrap_or_else(unknown_controller),
            };
            let started = match holder.create_session(request) {
                Ok(started) => started,
                Err(code) => {
                    send(&mut stream, &error(code)).await;
                    return;
                }
            };
            let answer = SessionMsg::SessionStarted {
                session: started.session.clone(),
                name: started.name,
                pane: started.pane,
            };
            if send(&mut stream, &answer).await && attach {
                attach_client(&holder, stream, &started.session, false, None).await;
            }
        }
        SessionMsg::SessionAttach {
            session,
            cols,
            rows,
            control,
            ..
        } => {
            let size = cols.zip(rows);
            if let Some((cols, rows)) = size
                && let Err(refused) = check_pane_size(cols, rows)
            {
                send(&mut stream, &error(refused.code())).await;
                return;
            }
            let id = holder
                .table()
                .find(&session)
                .map(|entry| entry.summary.id.clone());
            match id {
                Some(id) => attach_client(&holder, stream, &id, control, size).await,
                None => {
                    send(&mut stream, &error(ERR_SESSION_NOT_FOUND)).await;
                }
            }
        }
        _ => {}
    }
}

/// Serve one attached client until it leaves or the session ends.
///
/// The client gets `attached` first. Keys go to the pane, and a control
/// client gets `control_client` for keys. A resize of an interactive
/// client reaches the pty, or the refusal `size_too_large` keeps the old
/// size. At the end of the session the client gets `pane_exit` for a
/// shell that ended, then `session_exit`. A `detach` gives `detached`.
///
/// The output events and the snapshot come with the pane grid.
async fn attach_client(
    holder: &Arc<Holder>,
    stream: UnixStream,
    id: &str,
    control: bool,
    size: Option<(u16, u16)>,
) {
    let registered = holder.table().get_mut(id).map(|entry| {
        entry.summary.attached = entry.summary.attached.saturating_add(1);
        (
            entry.pane.clone(),
            entry.ended.clone(),
            entry.summary.name.clone(),
            entry.pane_id,
        )
    });
    let (reader, mut writer) = stream.into_split();
    let Some((pane, mut ended, name, pane_id)) = registered else {
        write(&mut writer, &error(ERR_SESSION_NOT_FOUND)).await;
        return;
    };
    // An interactive client sets the size of the pane at its attach.
    if !control && let Some((cols, rows)) = size {
        let _ = resize(&pane, cols, rows).await;
    }
    let attached = SessionMsg::Attached {
        session: id.to_string(),
        name,
        pane: pane_id,
        client: holder.next_client(),
    };
    if write(&mut writer, &attached).await {
        client_loop(&pane, &mut ended, reader, &mut writer, id, pane_id, control).await;
    }
    if let Some(entry) = holder.table().get_mut(id) {
        entry.summary.attached = entry.summary.attached.saturating_sub(1);
    }
}

/// The message loop of one attached client.
async fn client_loop(
    pane: &mpsc::Sender<PaneCmd>,
    ended: &mut watch::Receiver<Option<PaneEnd>>,
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    id: &str,
    pane_id: u32,
    control: bool,
) {
    // The reader task keeps every frame whole: a read never stops in the
    // middle of a frame for another event.
    let (messages_tx, mut messages) = mpsc::channel(CLIENT_DEPTH);
    let reader_task = tokio::spawn(async move {
        let mut reader = reader;
        while let Ok(message) = socket::read_msg(&mut reader).await {
            if messages_tx.send(message).await.is_err() {
                return;
            }
        }
    });
    loop {
        tokio::select! {
            // The guard of the watch value ends inside this future, so no
            // guard lives across an await of the loop.
            end = async { ended.wait_for(Option::is_some).await.ok().and_then(|end| *end) } => {
                session_end(writer, id, pane_id, end).await;
                break;
            }
            message = messages.recv() => {
                let Some(message) = message else { break };
                if !client_message(pane, writer, pane_id, control, message).await {
                    break;
                }
            }
        }
    }
    reader_task.abort();
}

/// Act on one message of an attached client.
///
/// The answer is false when the attach ends.
async fn client_message(
    pane: &mpsc::Sender<PaneCmd>,
    writer: &mut OwnedWriteHalf,
    pane_id: u32,
    control: bool,
    message: SessionMsg,
) -> bool {
    match message {
        SessionMsg::Input { data, .. } => {
            if control {
                return write(writer, &error(ERR_CONTROL_CLIENT)).await;
            }
            pane.send(PaneCmd::Input(data)).await.is_ok()
        }
        SessionMsg::Resize { cols, rows } => {
            // A control client never sets the size.
            if control {
                return true;
            }
            match resize(pane, cols, rows).await {
                Some(Ok(())) => {
                    write(
                        writer,
                        &SessionMsg::Resized {
                            pane: pane_id,
                            cols,
                            rows,
                        },
                    )
                    .await
                }
                Some(Err(code)) => write(writer, &error(code)).await,
                None => false,
            }
        }
        SessionMsg::Scrollback { id, .. } => {
            // The pane keeps no history before the pane grid joins it.
            let answer = SessionMsg::ScrollbackLines {
                id,
                pane: pane_id,
                lines: Vec::new(),
                more: false,
            };
            write(writer, &answer).await
        }
        // No client is paused before the pane grid joins the pane.
        SessionMsg::Continue {} => true,
        SessionMsg::Detach {} => {
            let answer = SessionMsg::Detached {
                reason: REASON_DETACH.to_string(),
            };
            write(writer, &answer).await;
            false
        }
        // Every other message is out of order. The connection closes.
        _ => false,
    }
}

/// Ask the pane for a new size.
///
/// The answer is nothing when the pane task is gone.
async fn resize(
    pane: &mpsc::Sender<PaneCmd>,
    cols: u16,
    rows: u16,
) -> Option<Result<(), &'static str>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    pane.send(PaneCmd::Resize {
        cols,
        rows,
        reply: reply_tx,
    })
    .await
    .ok()?;
    let answer = reply_rx.await.ok()?;
    Some(answer.map_err(|refused| refused.code()))
}

/// Tell an attached client that its session ended.
async fn session_end(writer: &mut OwnedWriteHalf, id: &str, pane_id: u32, end: Option<PaneEnd>) {
    let (exit, reason) = match end {
        Some(PaneEnd::Code(code)) => (Some((Some(code), None)), REASON_SHELL_EXIT),
        Some(PaneEnd::Signal(signal)) => (Some((None, Some(signal))), REASON_SHELL_EXIT),
        Some(PaneEnd::Closed) | None => (None, REASON_STOPPED),
    };
    if let Some((code, signal)) = exit
        && !write(
            writer,
            &SessionMsg::PaneExit {
                pane: pane_id,
                code,
                signal,
            },
        )
        .await
    {
        return;
    }
    let exit = SessionMsg::SessionExit {
        session: id.to_string(),
        reason: reason.to_string(),
    };
    write(writer, &exit).await;
}

/// Build an error message of one code.
fn error(code: &str) -> SessionMsg {
    SessionMsg::Error {
        code: code.to_string(),
        id: None,
    }
}

/// Send one message on a whole connection, with the write bound.
///
/// The answer is false when the write failed or passed the bound.
async fn send(stream: &mut UnixStream, msg: &SessionMsg) -> bool {
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, socket::write_msg(stream, msg)).await,
        Ok(Ok(()))
    )
}

/// Send one message on the write half of a connection, with the bound.
async fn write(writer: &mut OwnedWriteHalf, msg: &SessionMsg) -> bool {
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, socket::write_msg(writer, msg)).await,
        Ok(Ok(()))
    )
}

/// Why the holder or its client failed.
#[derive(Debug, thiserror::Error)]
pub enum HolderError {
    /// An operation of the operating system failed.
    #[error("{context}: {source}")]
    Io {
        /// What the holder or the client did.
        context: String,
        /// The error of the operating system.
        #[source]
        source: io::Error,
    },

    /// No holder answers on the socket of the data directory.
    #[error("no session holder answers at {}", path.display())]
    NotRunning {
        /// The path of the holder socket.
        path: PathBuf,
    },

    /// A started holder did not answer inside the bound.
    #[error("no session holder answered within {} ms of the start", waited.as_millis())]
    StartTimeout {
        /// The bound of the wait.
        waited: Duration,
    },

    /// The two holder protocol ranges do not meet.
    #[error("the holder protocol ranges do not meet: this end {ours}, the peer {peer}")]
    Version {
        /// The range of this end.
        ours: VersionRange,
        /// The range of the peer.
        peer: VersionRange,
    },

    /// The peer runs as another user.
    #[error("the peer runs as user {uid}, not as the user of this process")]
    ForeignPeer {
        /// The user ID of the peer.
        uid: u32,
    },

    /// The peer closed the connection.
    #[error("the peer closed the connection")]
    Closed,

    /// The peer did not answer inside the bound.
    #[error("the peer did not answer within {} ms", waited.as_millis())]
    Timeout {
        /// The bound of the wait.
        waited: Duration,
    },

    /// The peer sent a message out of order.
    #[error("the peer sent {got} where {expected} belongs")]
    Unexpected {
        /// The type word of the message that came.
        got: &'static str,
        /// The type word of the message that belongs there.
        expected: &'static str,
    },

    /// A frame of the connection failed.
    #[error("the holder frame failed: {0}")]
    Frame(#[source] lptr_ipc::CodecError),

    /// A message failed the codec of the session protocol.
    #[error(transparent)]
    Message(#[from] SessionMsgError),

    /// The start of a holder could not plan the close of the inherited
    /// descriptors.
    #[error("the holder start cannot close the inherited descriptors: {0}")]
    Descriptors(#[source] SpawnError),
}

impl HolderError {
    /// The error code of the session protocol for this error.
    ///
    /// Only the version refusal has a code of its own. The caller maps
    /// every other error by its own rule.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Version { .. } => Some(ERR_HOLDER_VERSION),
            _ => None,
        }
    }
}
