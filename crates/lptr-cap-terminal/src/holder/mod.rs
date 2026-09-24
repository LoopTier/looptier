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
//! attach flow carries keys, sizes, the screen output, the snapshots, and
//! the end of the session. The pane task in [`pane`] owns the screen. The
//! holder stays resident with zero terminal sessions. It ends on SIGTERM
//! or SIGINT: it closes every pty first. No state of the holder is
//! written to a file.

pub mod pane;
pub mod pty;
pub mod socket;
pub mod table;

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::config::TerminalConfig;
use crate::session_msg::{
    ControllerInfo, ERR_CONTROL_CLIENT, ERR_HOLDER_VERSION, ERR_RESOURCE_EXHAUSTED,
    ERR_SESSION_NOT_FOUND, HolderState, SessionMsg, SessionMsgError, SessionSummary,
    check_pane_size, split_sessions,
};
use crate::spawn::{LoginShell, SpawnError, check_cwd, login_shell, service_uid};
use pane::{ClientQueue, Pane, PaneCmd, PaneFacts, PaneHandle};
use socket::{HolderLock, VersionRange};
use table::{SessionEntry, SessionTable};

/// The bound for the first request after the `hello` exchange.
///
/// The value equals the pre-request bound of the IPC socket of the
/// Service. The Service sends its request at once, so a connection
/// without a request is a stalled peer.
///
/// This bound stays because nothing waits for the holder before the
/// request. No Controller can hold the request back with its credit. The
/// bound thus frees only the task of a stalled peer. After the request,
/// no wait of a connection has a time bound. An answer write waits as long
/// as the peer takes the bytes, and a gone peer fails it.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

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

/// The variable that adds synthetic sessions to a list answer.
///
/// A test build reads it. A test then reaches a list answer larger than
/// one frame body without thousands of shells. A release build never
/// reads it.
#[cfg(feature = "test-util")]
pub const PADDING_SESSIONS_VAR: &str = "LPTR_TEST_HOLDER_PADDING_SESSIONS";

/// The variable that sets the protocol range of the holder, as `min-max`.
///
/// A test build reads it. A test then runs a holder of another protocol
/// range against the Service. A release build never reads it.
#[cfg(feature = "test-util")]
pub const PROTOCOL_RANGE_VAR: &str = "LPTR_TEST_HOLDER_PROTOCOL_RANGE";

/// The state of one session holder.
#[derive(Debug)]
pub struct Holder {
    /// The terminal sessions.
    table: Mutex<SessionTable>,
    /// The login shell and the home of the holder user.
    user: LoginShell,
    /// The data directory, whose config file sets the scrollback cap.
    data_dir: Option<PathBuf>,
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

/// One client that counts in the `attached` field of its session.
///
/// The count goes up in the same lock of the table that finds or inserts
/// the session. The client then holds the channels of the pane. The pane
/// task thus serves its attach also after the end of the shell. The drop
/// takes the count down again on every path. A session that left the
/// table keeps no count.
#[derive(Debug)]
struct Registration {
    /// The holder of the session.
    holder: Arc<Holder>,
    /// The session ID.
    session: String,
    /// The session name.
    name: String,
    /// The pane ID. No other session ever gets it, so the drop never
    /// changes a later session of the same ID.
    pane_id: u32,
    /// The channels of the pane task.
    pane: PaneHandle,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(entry) = self.holder.table().get_mut(&self.session)
            && entry.pane_id == self.pane_id
        {
            entry.summary.attached = entry.summary.attached.saturating_sub(1);
        }
    }
}

impl Holder {
    /// Build the state of a holder for one user.
    ///
    /// Without a data directory every pane gets the default scrollback
    /// cap.
    pub fn new(user: LoginShell, data_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::new(SessionTable::new()),
            user,
            data_dir,
            last_client: AtomicU32::new(0),
        })
    }

    /// Build the state of a holder of one data directory for the user of
    /// this process.
    pub fn for_this_user(data_dir: &Path) -> Arc<Self> {
        Self::new(login_shell(service_uid()), Some(data_dir.to_path_buf()))
    }

    /// Build the state of a holder for a test.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Arc<Self> {
        Self::new(login_shell(service_uid()), None)
    }

    /// The scrollback cap of a new pane.
    ///
    /// The config file of the data directory sets it. A file that does
    /// not load gives the default: the holder has no terminal to report
    /// it on.
    fn scrollback_lines(&self) -> usize {
        self.data_dir
            .as_deref()
            .and_then(|dir| TerminalConfig::load(dir).ok())
            .unwrap_or_default()
            .scrollback_lines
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

    /// Start a terminal session without an attach, for a test.
    #[cfg(test)]
    pub(crate) fn create_session(
        self: &Arc<Self>,
        request: NewSession,
    ) -> Result<Started, &'static str> {
        self.start_session(request, false)
            .map(|(started, _)| started)
    }

    /// Start a terminal session, and register its creator when it
    /// attaches.
    ///
    /// The checks run in this order: the size, the name, the start
    /// directory, the shell, the pty, the fork. A failure gives the error
    /// code of the session protocol, starts no process, and leaves no
    /// entry. The caller runs inside a runtime: the pane gets its own
    /// task. With `attach`, the entry goes into the table with one
    /// attached client, in the same lock. The creator then holds the
    /// channels of the pane before any answer goes out.
    fn start_session(
        self: &Arc<Self>,
        request: NewSession,
        attach: bool,
    ) -> Result<(Started, Option<Registration>), &'static str> {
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
            attached: u32::from(attach),
            state: STATE_RUNNING.to_string(),
        };
        let (handle, inbox) = pane::channels();
        let creator = attach.then(|| handle.clone());
        table.insert(SessionEntry {
            summary,
            pane_id,
            pane: handle,
        });
        drop(table);
        // The count of the creator went into the entry above. The guard
        // takes it down again, so it comes after the lock.
        let registration = creator.map(|pane| Registration {
            holder: Arc::clone(self),
            session: id.clone(),
            name: name.clone(),
            pane_id,
            pane,
        });
        let holder = Arc::downgrade(self);
        let leaving = id.clone();
        let facts = PaneFacts {
            session: id.clone(),
            pane: pane_id,
            scrollback_lines: self.scrollback_lines(),
        };
        tokio::spawn(pane::run(pane, facts, inbox, move || {
            remove_session(&holder, &leaving);
        }));
        let started = Started {
            session: id,
            name,
            pane: pane_id,
        };
        Ok((started, registration))
    }

    /// Register one client of the session that a selector names.
    ///
    /// The selector is an ID or a name. One lock of the table finds the
    /// session and counts the client. A shell that ends in between thus
    /// cannot take the session away. The answer is nothing when no
    /// session matches.
    fn register(self: &Arc<Self>, selector: &str) -> Option<Registration> {
        let mut table = self.table();
        let entry = table.find_mut(selector)?;
        entry.summary.attached = entry.summary.attached.saturating_add(1);
        let registration = Registration {
            holder: Arc::clone(self),
            session: entry.summary.id.clone(),
            name: entry.summary.name.clone(),
            pane_id: entry.pane_id,
            pane: entry.pane.clone(),
        };
        // The lock ends before the guard can drop.
        drop(table);
        Some(registration)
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

/// The protocol range that this holder offers in the `hello` exchange.
///
/// A test build takes the range of the test variable when it holds one.
fn holder_protocol() -> VersionRange {
    #[cfg(feature = "test-util")]
    if let Some((min, max)) = std::env::var(PROTOCOL_RANGE_VAR).ok().and_then(|value| {
        let (min, max) = value.split_once('-')?;
        Some((min.parse().ok()?, max.parse().ok()?))
    }) {
        return VersionRange { min, max };
    }
    socket::HOLDER_PROTOCOL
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
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| HolderError::Io {
            context: "build the holder runtime".to_string(),
            source,
        })?;
    let result = runtime.block_on(async {
        // The signal handlers exist before the socket. A signal that
        // comes after the bind therefore always ends the holder in order.
        let mut terminate = signal(SignalKind::terminate()).map_err(|source| HolderError::Io {
            context: "listen for SIGTERM".to_string(),
            source,
        })?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| HolderError::Io {
            context: "listen for SIGINT".to_string(),
            source,
        })?;
        let stop = async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        serve_until(data_dir, stop).await
    });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    result
}

/// Serve the holder of one data directory inside the running runtime.
///
/// The call takes the holder lock, binds the socket, and serves until
/// `stop` ends. It then closes every pty and removes the socket file. A
/// held lock makes the call return at once without an error. A test runs
/// a holder in its own process this way.
pub async fn serve_until(
    data_dir: &Path,
    stop: impl Future<Output = ()>,
) -> Result<(), HolderError> {
    socket::ensure_data_dir(data_dir)?;
    let Some(lock) = socket::take_lock(data_dir)? else {
        return Ok(());
    };
    let holder = Holder::for_this_user(data_dir);
    let result = serve(data_dir, &lock, holder, service_uid(), stop).await;
    socket::remove_socket(data_dir);
    drop(lock);
    result
}

/// Accept connections until `stop` ends, then close every pty.
async fn serve(
    data_dir: &Path,
    lock: &HolderLock,
    holder: Arc<Holder>,
    expected_uid: u32,
    stop: impl Future<Output = ()>,
) -> Result<(), HolderError> {
    let listener = socket::bind(data_dir, lock)?;
    let mut connections = JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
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
    if socket::exchange_hello(&mut stream, holder_protocol())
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
            // The creator counts from the insert of the session on. A
            // shell that ends at once thus still gives it the end.
            let (started, creator) = match holder.start_session(request, attach) {
                Ok(started) => started,
                Err(code) => {
                    send(&mut stream, &error(code)).await;
                    return;
                }
            };
            let answer = SessionMsg::SessionStarted {
                session: started.session,
                name: started.name,
                pane: started.pane,
            };
            let answered = send(&mut stream, &answer).await;
            #[cfg(test)]
            tests::pause_after_answer(&holder, &answer).await;
            // The creator joins with the size of its request, so that size
            // comes back when a later client leaves.
            if answered && let Some(creator) = creator {
                attach_client(creator, stream, false, Some((cols, rows))).await;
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
            match holder.register(&session) {
                Some(client) => attach_client(client, stream, control, size).await,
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
/// The client counts in `attached` from its registration on, and the
/// registration drops with this call. The pane task puts `attached` in the
/// queue of the client when it takes the client. The events of the pane
/// follow. The events are a snapshot, output, sizes, and the end of the
/// session. A pane that ended gives the end of the session at once. A
/// writer task sends the events in order, and it never holds the pane.
/// The keys of an interactive client go to the key channel of the pane.
/// The other messages become commands of the pane task. A message out of
/// order, and the end of the connection, end the attach. The end of the
/// connection also ends it while keys wait for room in the key channel.
async fn attach_client(
    registration: Registration,
    stream: UnixStream,
    control: bool,
    size: Option<(u16, u16)>,
) {
    let pane = &registration.pane;
    let (mut reader, writer) = stream.into_split();
    let client = registration.holder.next_client();
    let queue = ClientQueue::new();
    let (ack, taken) = oneshot::channel();
    let attach = PaneCmd::Attach {
        id: client,
        control,
        size,
        queue: Arc::clone(&queue),
        attached: Box::new(SessionMsg::Attached {
            session: registration.session.clone(),
            name: registration.name.clone(),
            pane: registration.pane_id,
            client,
        }),
        ack,
    };
    let accepted = pane.commands.send(attach).await.is_ok() && taken.await.is_ok();
    if !accepted {
        // The pane task is gone. The client gets the end of the session.
        queue.push_msg(&SessionMsg::SessionExit {
            session: registration.session.clone(),
            reason: REASON_STOPPED.to_string(),
        });
        queue.close();
    }
    let mut writer_task = tokio::spawn(write_queue(Arc::clone(&queue), writer));
    loop {
        tokio::select! {
            // The pane closed the queue, and the writer sent the last
            // event. A frame that the reader held is no longer needed.
            _ = &mut writer_task => break,
            message = socket::read_msg(&mut reader) => {
                let command = match message {
                    Ok(SessionMsg::Input { data, .. }) => {
                        if control {
                            queue.push_msg(&error(ERR_CONTROL_CLIENT));
                            continue;
                        }
                        if offer_keys(&pane.keys, data, reader.as_ref()).await {
                            continue;
                        }
                        // The client closed its connection while its keys
                        // waited. It leaves without an answer.
                        PaneCmd::Leave { id: client, reason: None }
                    }
                    Ok(SessionMsg::Resize { cols, rows }) => PaneCmd::Resize { id: client, cols, rows },
                    Ok(SessionMsg::Scrollback { id: request, start, count, .. }) => {
                        PaneCmd::Scrollback { id: client, request, start, count }
                    }
                    Ok(SessionMsg::Continue {}) => PaneCmd::Continue { id: client },
                    Ok(SessionMsg::Detach {}) => PaneCmd::Leave {
                        id: client,
                        reason: Some(REASON_DETACH),
                    },
                    // A message out of order, and the end of the
                    // connection, end the attach without an answer.
                    _ => PaneCmd::Leave { id: client, reason: None },
                };
                let silent_leave = matches!(command, PaneCmd::Leave { reason: None, .. });
                if pane.commands.send(command).await.is_err() {
                    // The pane task is gone. Its last events are in the
                    // queue, and the writer sends them.
                    queue.close();
                }
                if silent_leave {
                    writer_task.abort();
                    break;
                }
            }
        }
    }
}

/// Put the keys of one message in the key channel of a pane.
///
/// A full channel holds the client until the shell reads. The holder
/// reads no message of this client in that time, and the wait has no
/// time bound. The Service writes to the holder without a time bound
/// too. The credit of the stream thus carries this back pressure to the
/// Controller.
///
/// The wait also watches the connection of the client. When the client
/// closes it, the wait ends, and the keys of this message go nowhere.
/// The pane never took them. Keys that the channel took stay in it for
/// the shell. A pane that ended takes no keys, and its writer then ends
/// the attach.
///
/// The answer is false when the client closed its connection.
async fn offer_keys(
    keys: &tokio::sync::mpsc::Sender<Vec<u8>>,
    data: Vec<u8>,
    connection: &UnixStream,
) -> bool {
    tokio::select! {
        // The send comes first, so a channel with room never sets up the
        // watch of the connection.
        biased;
        _ = keys.send(data) => true,
        () = socket::peer_closed(connection) => false,
    }
}

/// Send the events of one client queue on its connection, in order.
///
/// The write carries no bound. A slow client meets the pause rule of the
/// pane, and no client leaves for slowness.
async fn write_queue(queue: Arc<ClientQueue>, mut writer: OwnedWriteHalf) {
    use tokio::io::AsyncWriteExt;
    while let Some(body) = queue.next().await {
        if lptr_ipc::write_frame(&mut writer, &body).await.is_err() || writer.flush().await.is_err()
        {
            return;
        }
    }
}

/// Build an error message of one code.
fn error(code: &str) -> SessionMsg {
    SessionMsg::Error {
        code: code.to_string(),
        id: None,
    }
}

/// Send one answer on a whole connection.
///
/// The write has no time bound. A Service reads the answer only while its
/// stream holds credit. A Controller that holds back its credit on a long
/// list thus holds the write. A bound would close the connection of a live
/// holder, and the Service would report `holder_lost`.
///
/// A peer that reads slowly holds only the task of its own connection.
/// The other connections go on, and the write holds no lock of the table.
/// A gone peer ends the write. The kernel fails a write to a closed
/// connection with a broken pipe or a reset. This also holds for a write
/// that waits for room. The write-closed state wakes such a write: `EPOLLHUP` or
/// `EPOLLERR` on Linux, and `EV_EOF` of the write filter on macOS. The
/// task of the connection then ends.
///
/// The answer is false when the write failed.
async fn send(stream: &mut UnixStream, msg: &SessionMsg) -> bool {
    socket::write_msg(stream, msg).await.is_ok()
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

    /// The started process ended, and no holder answered inside the bound.
    #[error(
        "the started session holder ended ({status}), and no holder answered within {} ms",
        waited.as_millis()
    )]
    StartExited {
        /// The exit status of the started process.
        status: std::process::ExitStatus,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::ERR_CONTROL_CLIENT;
    use std::time::Duration;
    use tokio::net::UnixListener;

    /// One attached client of a test, on a local connection.
    struct TestClient {
        /// The connection.
        stream: UnixStream,
    }

    impl TestClient {
        /// Attach one client to the session `id` of a holder.
        async fn attach(
            holder: &Arc<Holder>,
            session: &str,
            control: bool,
            size: (u16, u16),
        ) -> Self {
            let mut stream = Self::connect(holder).await;
            let request = SessionMsg::SessionAttach {
                session: session.to_string(),
                cols: Some(size.0),
                rows: Some(size.1),
                control,
                controller: None,
            };
            socket::write_msg(&mut stream, &request)
                .await
                .expect("the request must go out");
            let mut client = Self { stream };
            assert!(matches!(client.next().await, SessionMsg::Attached { .. }));
            client
        }

        /// Open one connection to a holder, after the `hello` exchange.
        async fn connect(holder: &Arc<Holder>) -> UnixStream {
            Self::connect_task(holder).await.0
        }

        /// Open one connection to a holder, after the `hello` exchange.
        ///
        /// The answer also holds the task that serves the holder end.
        async fn connect_task(holder: &Arc<Holder>) -> (UnixStream, tokio::task::JoinHandle<()>) {
            let dir = tempfile::tempdir().expect("the directory must open");
            let path = dir.path().join("client.sock");
            let listener = UnixListener::bind(&path).expect("the socket must bind");
            let (client, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
            let (server, _) = accepted.expect("the accept must pass");
            let task = tokio::spawn(serve_connection(Arc::clone(holder), server, service_uid()));
            let mut stream = client.expect("the connect must pass");
            socket::exchange_hello(&mut stream, socket::HOLDER_PROTOCOL)
                .await
                .expect("the hello must pass");
            (stream, task)
        }

        /// Create a session of `/bin/sh` and attach to it as its creator.
        async fn create(holder: &Arc<Holder>, name: &str, size: (u16, u16)) -> Self {
            let mut stream = Self::connect(holder).await;
            let request = SessionMsg::SessionNew {
                name: Some(name.to_string()),
                cwd: Some(std::env::temp_dir().display().to_string()),
                shell: Some("/bin/sh".to_string()),
                cols: size.0,
                rows: size.1,
                attach: true,
                controller: None,
            };
            socket::write_msg(&mut stream, &request)
                .await
                .expect("the request must go out");
            let mut client = Self { stream };
            assert!(matches!(
                client.next().await,
                SessionMsg::SessionStarted { .. }
            ));
            assert!(matches!(client.next().await, SessionMsg::Attached { .. }));
            client
        }

        /// Read the next message, with a bound.
        async fn next(&mut self) -> SessionMsg {
            tokio::time::timeout(Duration::from_secs(20), socket::read_msg(&mut self.stream))
                .await
                .expect("a message must come")
                .expect("the connection must stay open")
        }

        /// Read messages until one of a kind, and return it.
        ///
        /// The whole search has one bound. A flood of other messages thus
        /// fails the test and never stops it.
        async fn until(&mut self, kind: &str) -> SessionMsg {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let message = tokio::time::timeout_at(deadline, socket::read_msg(&mut self.stream))
                    .await
                    .unwrap_or_else(|_| panic!("a {kind} message must come"))
                    .expect("the connection must stay open");
                if message.kind() == kind {
                    return message;
                }
            }
        }

        /// Send one message.
        async fn send(&mut self, msg: &SessionMsg) {
            socket::write_msg(&mut self.stream, msg)
                .await
                .expect("the message must go out");
        }
    }

    /// The name prefix of the sessions whose answer the holder holds back.
    ///
    /// Each test runs in a process of its own under the test runner. A
    /// run of every test in one process only slows the sessions of the
    /// prefix.
    static ANSWER_PAUSE: Mutex<Option<String>> = Mutex::new(None);

    /// Hold the holder back after one `session_started` answer.
    ///
    /// The pause applies to a session name with the prefix of
    /// [`ANSWER_PAUSE`]. The call then waits, with a bound, until the
    /// session left the table. The shell of such a session ends at once.
    /// The attach of the creator thus comes after the end of the pane in
    /// every run.
    pub(super) async fn pause_after_answer(holder: &Holder, answer: &SessionMsg) {
        let SessionMsg::SessionStarted { session, name, .. } = answer else {
            return;
        };
        let armed = ANSWER_PAUSE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !armed.is_some_and(|prefix| name.starts_with(&prefix)) {
            return;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while holder.table().get_mut(session).is_some() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The number of attached clients of one session in the list.
    fn attached(holder: &Holder, name: &str) -> Option<u32> {
        holder
            .list()
            .into_iter()
            .find(|summary| summary.name == name)
            .map(|summary| summary.attached)
    }

    /// Wait until a test holds, with a bound, and report whether it held.
    async fn wait_until(bound: Duration, mut ready: impl FnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        while !ready() {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    /// A client that got `session_started` always gets the end of the
    /// session, and every client leaves `attached` at zero.
    ///
    /// The shell of each session exits at once. The test hook holds the
    /// holder after the answer until the session left the table. The
    /// attach of the creator thus comes after the end of the pane. The
    /// test runs 50 rounds. In each, the creator gets `session_started`,
    /// `attached`, `pane_exit` with code 0, and `session_exit`, in this
    /// order. It never gets an error.
    /// The holder then closes the connection, and the table is empty. An
    /// attach with a selector that names nothing gets `session_not_found`.
    /// Ten clients of a live session and one creator close their
    /// connections at once, and `attached` returns to zero.
    ///
    /// Falsification: count the creator only after the answer, with a
    /// second lookup of the table. The session is then gone, the creator
    /// gets `session_not_found`, and the order assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn creator_always_gets_the_end() {
        let holder = Holder::for_tests();
        *ANSWER_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = Some("gone-".to_string());
        for round in 0..50 {
            let mut stream = TestClient::connect(&holder).await;
            let request = SessionMsg::SessionNew {
                name: Some(format!("gone-{round}")),
                cwd: Some(std::env::temp_dir().display().to_string()),
                shell: Some("/usr/bin/true".to_string()),
                cols: 80,
                rows: 24,
                attach: true,
                controller: None,
            };
            socket::write_msg(&mut stream, &request)
                .await
                .expect("the request must go out");
            let mut kinds = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            // The holder closes the connection after the end.
            while let Ok(message) = tokio::time::timeout_at(deadline, socket::read_msg(&mut stream))
                .await
                .unwrap_or_else(|_| panic!("round {round}: the holder must end the flow"))
            {
                match &message {
                    SessionMsg::Error { code, .. } => {
                        panic!("round {round}: an error after the start: {code} ({kinds:?})")
                    }
                    SessionMsg::PaneExit { code, signal, .. } => {
                        assert_eq!((*code, *signal), (Some(0), None), "round {round}");
                    }
                    _ => {}
                }
                kinds.push(message.kind());
            }
            assert_eq!(
                kinds,
                ["session_started", "attached", "pane_exit", "session_exit"],
                "round {round}"
            );
            assert!(
                wait_until(Duration::from_secs(5), || holder.session_count() == 0).await,
                "round {round}: the session left the table"
            );
        }

        let mut stream = TestClient::connect(&holder).await;
        let request = SessionMsg::SessionAttach {
            session: "no-such".to_string(),
            cols: None,
            rows: None,
            control: false,
            controller: None,
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        let answer = socket::read_msg(&mut stream)
            .await
            .expect("an answer must come");
        assert!(
            matches!(&answer, SessionMsg::Error { code, .. } if code == ERR_SESSION_NOT_FOUND),
            "a selector that names nothing: {answer:?}"
        );

        let id = start(&holder, "live");
        let one = TestClient::attach(&holder, &id, false, (80, 24)).await;
        assert_eq!(attached(&holder, "live"), Some(1), "one client counts");
        drop(one);
        for _ in 0..10 {
            let mut stream = TestClient::connect(&holder).await;
            let request = SessionMsg::SessionAttach {
                session: "live".to_string(),
                cols: Some(80),
                rows: Some(24),
                control: false,
                controller: None,
            };
            socket::write_msg(&mut stream, &request)
                .await
                .expect("the request must go out");
        }
        let mut stream = TestClient::connect(&holder).await;
        let request = SessionMsg::SessionNew {
            name: Some("closed".to_string()),
            cwd: Some(std::env::temp_dir().display().to_string()),
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            attach: true,
            controller: None,
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        drop(stream);
        assert!(
            wait_until(Duration::from_secs(5), || {
                holder.session_count() == 2
                    && attached(&holder, "live") == Some(0)
                    && attached(&holder, "closed") == Some(0)
            })
            .await,
            "every client left: {:?}",
            holder.list()
        );
        holder.close_all().await;
    }

    /// A client whose connection ends leaves the pane at once, also while
    /// its keys wait for room.
    ///
    /// The shell puts the pty in raw mode and runs `sleep`, so nothing
    /// reads the keys. The client sends keys until the holder reads no
    /// more. The key channel of the pane is then full, and the holder waits
    /// for room. The client then closes its connection. Within one second the
    /// list shows no attached client. The shell still runs, and a new
    /// client attaches and gets its snapshot.
    ///
    /// Falsification: let `offer_keys` wait for room alone, without the
    /// watch of the connection. The client then stays attached, and the
    /// one-second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_client_leaves_while_keys_wait() {
        let holder = Holder::for_tests();
        let id = start(&holder, "stuck");
        let mut client = TestClient::attach(&holder, &id, false, (80, 24)).await;
        client.until("snapshot").await;
        client
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"stty raw -echo; printf 'stuck-%d' $((6*7)); exec sleep 1000\r".to_vec(),
            })
            .await;
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("stuck-42") {
            if let SessionMsg::Output { data, .. } = client.next().await {
                seen.extend_from_slice(&data);
            }
        }

        let keys = SessionMsg::Input {
            pane: 1,
            data: vec![b'k'; crate::session_msg::MAX_DATA_BYTES],
        };
        let mut full = false;
        for _ in 0..1024 {
            let sent = tokio::time::timeout(
                Duration::from_millis(500),
                socket::write_msg(&mut client.stream, &keys),
            )
            .await;
            match sent {
                Ok(written) => written.expect("the connection must stay open"),
                Err(_) => {
                    full = true;
                    break;
                }
            }
        }
        assert!(full, "the holder must stop reading the keys");
        assert_eq!(attached(&holder, "stuck"), Some(1));
        let shell = holder.list()[0].shell_pid;

        drop(client);
        let closed = tokio::time::Instant::now();
        let left = wait_until(Duration::from_secs(5), || {
            attached(&holder, "stuck") == Some(0)
        })
        .await;
        let took = closed.elapsed();
        assert!(left, "the client must leave");
        assert!(
            took < Duration::from_secs(1),
            "the client left after {took:?}"
        );

        let shell = i32::try_from(shell).expect("the shell ID fits");
        // SAFETY: `kill` with signal 0 takes two numbers and sends nothing.
        let alive = unsafe { libc::kill(shell, 0) } == 0;
        assert!(alive, "the shell runs on");
        let mut second = TestClient::attach(&holder, &id, false, (80, 24)).await;
        second.until("snapshot").await;
        drop(second);
        holder.close_all().await;
        assert!(
            wait_until(Duration::from_secs(5), || holder.session_count() == 0).await,
            "the close ends the pane"
        );
    }

    /// The number of sessions of a long list.
    ///
    /// Their list takes many messages and far more than the buffer of a
    /// local socket. The write of the answer thus waits for the reader.
    const LISTED: usize = 12_000;

    /// Add sessions whose pane is no process, for a list.
    ///
    /// The sessions get the names `listed-0` and up, in order.
    fn add_listed(holder: &Holder, count: usize) {
        let mut table = holder.table();
        for index in 0..count {
            let pane_id = table.next_pane_id();
            let (pane, _) = pane::channels();
            table.insert(SessionEntry {
                summary: SessionSummary {
                    id: format!("{index:08x}"),
                    name: format!("listed-{index}"),
                    shell: "/bin/sh".to_string(),
                    start_dir: "/".to_string(),
                    created: 0,
                    creator: unknown_controller(),
                    shell_pid: 1,
                    attached: 0,
                    state: STATE_RUNNING.to_string(),
                },
                pane_id,
                pane,
            });
        }
    }

    /// Ask for the list on a connection and read every part of it.
    ///
    /// The answer is the names of the sessions and the number of messages.
    /// A message out of place fails the test.
    async fn read_list(stream: &mut UnixStream) -> (Vec<String>, usize) {
        let mut names = Vec::new();
        let mut messages = 0usize;
        loop {
            let message = tokio::time::timeout(Duration::from_secs(20), socket::read_msg(stream))
                .await
                .expect("the next part must come")
                .expect("the connection must stay open until the last part");
            messages += 1;
            let (list, more) = match message {
                SessionMsg::Sessions { holder, list, more } if messages == 1 => {
                    assert_eq!(holder, HolderState::Running);
                    (list, more)
                }
                SessionMsg::SessionsMore { list, more } if messages > 1 => (list, more),
                other => panic!("part {messages} of the list: {}", other.kind()),
            };
            names.extend(list.into_iter().map(|summary| summary.name));
            if !more {
                return (names, messages);
            }
        }
    }

    /// A long list waits for a reader that reads late, with no time bound.
    ///
    /// The table holds [`LISTED`] sessions, so the list takes many
    /// messages and more than the buffer of the socket. A slow reader asks
    /// for the list and reads nothing for 12 seconds. That is longer than
    /// the earlier answer bound of 10 seconds. In that time a second reader
    /// gets the whole list: the slow reader holds no other connection. At
    /// 12 seconds the write to the slow reader still waits. The slow reader
    /// then reads on and gets every part, and the last part ends the list.
    /// The list holds every session once, in order. The holder then closes
    /// the connection. The Service thus reads no early end, and it reports
    /// no `holder_lost`.
    ///
    /// The test takes about 12 seconds.
    ///
    /// Falsification: give the answer write a bound of 10 seconds again.
    /// The task of the slow reader then ends before 12 seconds. The
    /// assertion that the write still waits goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_waits_for_a_late_reader() {
        let holder = Holder::for_tests();
        add_listed(&holder, LISTED);
        let parts = split_sessions(HolderState::Running, holder.list())
            .expect("the list must split")
            .len();
        assert!(parts > 1, "the list takes more than one message");
        let expected: Vec<String> = (0..LISTED).map(|index| format!("listed-{index}")).collect();

        let (mut slow, task) = TestClient::connect_task(&holder).await;
        let request = SessionMsg::SessionList { controller: None };
        socket::write_msg(&mut slow, &request)
            .await
            .expect("the request must go out");
        let asked = tokio::time::Instant::now();

        let mut quick = TestClient::connect(&holder).await;
        socket::write_msg(&mut quick, &request)
            .await
            .expect("the request must go out");
        let (names, _) = read_list(&mut quick).await;
        assert!(names == expected, "a second reader gets the whole list");

        tokio::time::sleep_until(asked + Duration::from_secs(12)).await;
        assert!(
            !task.is_finished(),
            "the write to the slow reader still waits"
        );
        let (names, messages) = read_list(&mut slow).await;
        assert_eq!(messages, parts, "every part comes");
        assert_eq!(names.len(), LISTED);
        assert!(
            names == expected,
            "the list holds every session once, in order"
        );
        let end = tokio::time::timeout(Duration::from_secs(5), socket::read_msg(&mut slow))
            .await
            .expect("the holder must close the connection after the list");
        assert!(
            matches!(end, Err(HolderError::Closed)),
            "the connection ends after the last part: {end:?}"
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task must end after the list")
            .expect("the task must end in order");
    }

    /// The task of a connection ends when its reader leaves during a
    /// waiting answer.
    ///
    /// The table holds [`LISTED`] sessions. The reader asks for the list
    /// and reads nothing, so the write of the holder waits. The reader then
    /// closes its connection. The write fails, and the task of the
    /// connection ends within one second. No task of a gone peer stays.
    /// The holder then serves a new reader.
    ///
    /// Falsification: let `send` wait without end after a failed write.
    /// The task then stays, and the one-second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn answer_ends_when_the_reader_leaves() {
        let holder = Holder::for_tests();
        add_listed(&holder, LISTED);
        let (mut stream, task) = TestClient::connect_task(&holder).await;
        let request = SessionMsg::SessionList { controller: None };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        tokio::time::timeout(Duration::from_secs(5), stream.readable())
            .await
            .expect("the holder must start the answer")
            .expect("the connection must stay open");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!task.is_finished(), "the write of the holder waits");

        drop(stream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the task must end within one second of the close")
            .expect("the task must end in order");

        let mut again = TestClient::connect(&holder).await;
        socket::write_msg(&mut again, &request)
            .await
            .expect("the request must go out");
        let (names, _) = read_list(&mut again).await;
        assert_eq!(names.len(), LISTED, "the holder serves a new reader");
    }

    /// Start one session of `/bin/sh` for a test.
    fn start(holder: &Arc<Holder>, name: &str) -> String {
        holder
            .create_session(NewSession::for_tests(Some(name)))
            .expect("the session must start")
            .session
    }

    /// The most recent interactive client sets the size.
    ///
    /// Client A attaches at 80 by 24, then B at 100 by 30. A then gets
    /// `resized` to 100 by 30 and a snapshot. A control client never sets
    /// the size, and its keys give `control_client`. When B leaves, A sets
    /// the size again. A resize of A reaches the pty.
    ///
    /// Falsification: let `apply_size` pick the oldest client. The attach
    /// of B then changes nothing. The snapshot of B shows 80 by 24, and
    /// its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn latest_interactive_client_sets_the_size() {
        let holder = Holder::for_tests();
        let id = start(&holder, "sized");
        let mut first = TestClient::attach(&holder, &id, false, (80, 24)).await;
        assert!(matches!(
            first.until("snapshot").await,
            SessionMsg::Snapshot {
                cols: 80,
                rows: 24,
                ..
            }
        ));

        let mut second = TestClient::attach(&holder, &id, false, (100, 30)).await;
        assert!(matches!(
            second.until("snapshot").await,
            SessionMsg::Snapshot {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        assert!(matches!(
            first.until("resized").await,
            SessionMsg::Resized {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        assert!(matches!(
            first.until("snapshot").await,
            SessionMsg::Snapshot {
                cols: 100,
                rows: 30,
                ..
            }
        ));

        let mut control = TestClient::attach(&holder, &id, true, (50, 10)).await;
        assert!(matches!(
            control.until("snapshot").await,
            SessionMsg::Snapshot {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        control
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"x".to_vec(),
            })
            .await;
        match control.until("error").await {
            SessionMsg::Error { code, .. } => assert_eq!(code, ERR_CONTROL_CLIENT),
            other => panic!("expected the refusal, got {other:?}"),
        }

        second.send(&SessionMsg::Detach {}).await;
        assert!(matches!(
            second.until("detached").await,
            SessionMsg::Detached { .. }
        ));
        assert!(matches!(
            first.until("resized").await,
            SessionMsg::Resized {
                cols: 80,
                rows: 24,
                ..
            }
        ));
        assert!(
            matches!(
                control.until("resized").await,
                SessionMsg::Resized {
                    cols: 80,
                    rows: 24,
                    ..
                }
            ),
            "every client gets the size change"
        );

        first
            .send(&SessionMsg::Resize {
                cols: 120,
                rows: 40,
            })
            .await;
        assert!(matches!(
            first.until("resized").await,
            SessionMsg::Resized {
                cols: 120,
                rows: 40,
                ..
            }
        ));
        assert!(matches!(
            control.until("resized").await,
            SessionMsg::Resized {
                cols: 120,
                rows: 40,
                ..
            }
        ));
        holder.close_all().await;
    }

    /// A client that reads nothing is paused, and the pane goes on.
    ///
    /// A stalled client meets a pane that writes without end. After the
    /// pause bound it gets `pause` and no more output. A second client
    /// reads output all the time. After `continue` the stalled client
    /// gets a snapshot.
    ///
    /// Falsification: drop the check of `check_backlogs`. The stalled
    /// client then never gets `pause`, and the bounded wait for it goes
    /// RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_client_is_paused() {
        let holder = Holder::for_tests();
        let id = start(&holder, "flood");
        let mut reading = TestClient::attach(&holder, &id, false, (80, 24)).await;
        let mut stalled = TestClient::attach(&holder, &id, true, (80, 24)).await;
        reading.until("snapshot").await;
        reading
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"yes flood\r".to_vec(),
            })
            .await;
        // The reading client keeps reading while the other one stalls.
        let stall = tokio::time::Instant::now() + pane::PAUSE_AFTER + Duration::from_secs(2);
        let mut read_bytes = 0usize;
        while tokio::time::Instant::now() < stall {
            if let SessionMsg::Output { data, .. } = reading.next().await {
                read_bytes += data.len();
            }
        }
        assert!(
            read_bytes > 1_000_000,
            "the pane goes on: {read_bytes} bytes"
        );
        match stalled.until("pause").await {
            SessionMsg::Pause { pane } => assert_eq!(pane, 1),
            other => panic!("expected the pause, got {other:?}"),
        }
        let quiet = tokio::time::timeout(
            Duration::from_millis(500),
            socket::read_msg(&mut stalled.stream),
        )
        .await;
        assert!(quiet.is_err(), "a paused client gets nothing: {quiet:?}");
        stalled.send(&SessionMsg::Continue {}).await;
        assert!(
            matches!(stalled.next().await, SessionMsg::Snapshot { .. }),
            "the snapshot comes first after continue"
        );
        reading
            .send(&SessionMsg::Input {
                pane: 1,
                data: vec![0x03],
            })
            .await;
        holder.close_all().await;
    }

    /// The creator of a session keeps its size.
    ///
    /// The creator attaches at 80 by 24 with its `session_new`. Client B
    /// then attaches at 100 by 30 and sets the size. When B leaves, the
    /// size of the creator comes back: the creator gets `resized` to 80 by
    /// 24.
    ///
    /// Falsification: let the creator join without its size. The pane then
    /// keeps 100 by 30 after B leaves, and the wait for `resized` goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn creator_size_returns() {
        let holder = Holder::for_tests();
        let mut creator = TestClient::create(&holder, "made", (80, 24)).await;
        assert!(matches!(
            creator.until("snapshot").await,
            SessionMsg::Snapshot {
                cols: 80,
                rows: 24,
                ..
            }
        ));
        let id = holder.list()[0].id.clone();
        let mut second = TestClient::attach(&holder, &id, false, (100, 30)).await;
        second.until("snapshot").await;
        assert!(matches!(
            creator.until("resized").await,
            SessionMsg::Resized {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        second.send(&SessionMsg::Detach {}).await;
        second.until("detached").await;
        assert!(matches!(
            creator.until("resized").await,
            SessionMsg::Resized {
                cols: 80,
                rows: 24,
                ..
            }
        ));
        holder.close_all().await;
    }

    /// A program that sends queries and reads no keys never stops the
    /// commands of the pane.
    ///
    /// The shell puts the pty in raw mode, sends DA1 queries without end,
    /// and reads nothing. In raw mode a full pty input takes no more bytes,
    /// so the answers wait in the pane. That store reaches its bound and
    /// stays within the bound and the answers of one read. A second client still attaches and gets
    /// its snapshot. The first client still detaches, and the close of the
    /// holder still ends the pane.
    ///
    /// Falsification: poll the commands only below the bound of the pty
    /// input again. The attach of the second client then gets no snapshot,
    /// and its wait goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn query_flood_keeps_commands() {
        let holder = Holder::for_tests();
        let id = start(&holder, "queries");
        let mut first = TestClient::attach(&holder, &id, false, (80, 24)).await;
        first.until("snapshot").await;
        first
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"stty raw -echo; while :; do printf '\\033[c'; done\r".to_vec(),
            })
            .await;
        // The answers fill the pty input, and then the store of the pane.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let peak = pane::INPUT_PEAK.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            peak >= pane::INPUT_QUEUE_LIMIT,
            "the answers reach the bound: {peak}"
        );
        assert!(
            peak <= pane::INPUT_QUEUE_LIMIT + 4 * crate::session_msg::MAX_DATA_BYTES,
            "the store holds the bound and the answers of one read: {peak}"
        );
        let mut second = TestClient::attach(&holder, &id, false, (80, 24)).await;
        second.until("snapshot").await;
        first.send(&SessionMsg::Detach {}).await;
        first.until("detached").await;
        tokio::time::timeout(Duration::from_secs(10), holder.close_all())
            .await
            .expect("the close must end");
        assert_eq!(holder.session_count(), 0, "the pane ended");
    }
}
