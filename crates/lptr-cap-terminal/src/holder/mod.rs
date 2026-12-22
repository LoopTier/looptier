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
//! - `session_attach` joins a running terminal session; with `rejoin` the
//!   client takes back its slot of a restart in place;
//! - `session_list` answers the list of the terminal sessions;
//! - `session_show` answers one terminal session with its clients;
//! - `session_stop` closes the pty of one terminal session and reports
//!   how its shell ended;
//! - `exec_start` with a session runs one command as a child of the
//!   holder, in the directory of the pane shell (see [`job`]); without a
//!   session the child runs in an ephemeral terminal session that ends
//!   with it;
//! - `exec_result` reads the result of an asynchronous child once;
//! - `watch` gives the list and then every start and end of a session
//!   and of an exec child, for the registry mirror of the Service; on
//!   that connection `child_end_seen` confirms one end record;
//! - `child_stop` ends one running exec child by its ID, for `process
//!   stop` of the Service;
//! - `session_input` writes keys to the pane of one session with no
//!   client, for the Service; more of them may follow on the connection.
//!
//! From holder protocol version 3 on, `session_new` takes the start form:
//! a `program` runs in the pane through the login shell, in place of the
//! shell alone. The session then carries the kind `agent`, the opaque
//! Agent ID, and the command text of the program.
//!
//! A request that this holder does not serve closes the connection. The
//! attach flow carries keys, sizes, the screen output, the snapshots, and
//! the end of the session. The pane task in [`pane`] owns the screen. The
//! holder stays resident with zero terminal sessions. It ends on SIGTERM
//! or SIGINT: it closes every pty first. No state of the holder is
//! written to a file.

pub mod activation;
pub mod adopt;
pub mod inherit;
pub mod job;
pub mod pane;
pub mod procinfo;
pub mod pty;
pub mod restart;
pub mod socket;
pub mod state;
pub mod table;

use std::future::Future;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::config::TerminalConfig;
use crate::session_msg::{
    ChildEnd, ChildSummary, ClientInfo, ClientKind, ControllerInfo, ERR_CONTROL_CLIENT,
    ERR_CWD_UNREADABLE, ERR_HOLDER_LOST, ERR_HOLDER_VERSION, ERR_INPUT_STALLED,
    ERR_PROCESS_NOT_FOUND, ERR_RESOURCE_EXHAUSTED, ERR_RESTART_FAILED, ERR_RESTART_RUNNING,
    ERR_SESSION_NOT_FOUND, ERR_WATCH_FAILED, HolderState, KIND_TERMINAL, PaneProgram, SessionMsg,
    SessionMsgError, SessionSummary, ShellEnd, check_pane_size, split_session_info, split_sessions,
};
use crate::spawn::{
    END_BOUND, LoginShell, SpawnError, check_cwd, check_dir, join_words, login_shell, service_uid,
};
use job::{ChildRequest, EndCell, Job, JobEnv, ResultCell, StartedChild, StopSignal};
use pane::{AdoptedEnd, ClientQueue, Pane, PaneCmd, PaneFacts, PaneHandle};
use socket::VersionRange;
use state::{ChildState, SessionState, StateDocument};
use table::{ChildEntry, SessionEntry, SessionTable};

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

/// The wait of a stop for the end of the shell, after the pty closed.
///
/// A shell that ends within this time gives its code or its signal. A
/// shell that runs on, because it ignores SIGHUP, gives its process ID.
/// The holder sends no signal in that time.
pub const STOP_WAIT: Duration = Duration::from_secs(5);

/// The state word of a running terminal session.
pub const STATE_RUNNING: &str = "running";

/// The bound of one key-sequence input for room in the pane.
///
/// A pane whose program reads no keys holds the input. At this bound the
/// holder answers [`ERR_INPUT_STALLED`]. The bytes of earlier messages
/// stay in the pane.
pub const INPUT_BOUND: Duration = Duration::from_secs(5);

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

/// The variable that names the marker file of a late `child_stop`.
///
/// A test build reads it. While the file exists, a `child_stop` waits for
/// the own end of the child before it asks for the end. A test then meets
/// a child that exits by itself at the instant of its stop. A release
/// build never reads it.
#[cfg(feature = "test-util")]
pub const CHILD_STOP_LATE_VAR: &str = "LPTR_TEST_HOLDER_CHILD_STOP_LATE";

/// The variable that names the marker file of a late reap notice.
///
/// A test build reads it. While the file exists, a pane task learns the
/// end of its shell 20 ms after the reap. The task takes and writes keys
/// in that time. A test then meets a pane between the hangup of its pty
/// and the reap notice. A release build never reads it.
#[cfg(feature = "test-util")]
pub const REAP_LATE_VAR: &str = "LPTR_TEST_HOLDER_REAP_LATE";

/// The bound of the wait of a new watch for the earlier watch feeds.
///
/// A feed that ended can still hold confirmations that the holder did not
/// read. The list of a new feed waits for them, so it holds no record that
/// the Service confirmed. The Service keeps one feed and closes it before
/// the next, so the wait is short. The bound stays inside the list bound
/// of the Service.
const WATCH_TURN_BOUND: Duration = Duration::from_secs(5);

/// The bound of the read of the last confirmations after the holder ended
/// a feed.
const DRAIN_BOUND: Duration = Duration::from_secs(5);

/// The bound of a `child_stop` for the end of its child.
///
/// The group rule ends a child within [`END_BOUND`]. The grace covers the
/// reap and the record of the end after it.
const CHILD_STOP_BOUND: Duration = END_BOUND.saturating_add(Duration::from_secs(2));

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
    /// The number of open watch connections. A new watch waits until the
    /// earlier ones ended (see [`WATCH_TURN_BOUND`]).
    watch_open: tokio::sync::watch::Sender<usize>,
    /// The stop that a `holder_stop` decided. The serve loop ends at it.
    stop: tokio::sync::Notify,
    /// The restart flag: a restart in place runs. A second restart gets
    /// `restart_running`. The new image starts with the flag clear.
    restarting: AtomicBool,
    /// The way to the serve loop for a restart that passed its checks.
    restarts: Mutex<Option<mpsc::Sender<RestartRequest>>>,
    /// The gate of the one-shot requests and of the ends of exec children
    /// (see [`restart::Gate`]).
    gate: Arc<restart::Gate>,
    /// The shells of stopped sessions, each with the watch of its end. A
    /// shell that runs on goes into the holder state document.
    stopped: Mutex<Vec<(u32, StoppedShell)>>,
    /// The number of attach connections: each live [`Registration`]. The
    /// quiesce of a restart waits until each one read its connection to
    /// the end.
    attaches: tokio::sync::watch::Sender<usize>,
    /// Whether the holder sent the restart event of a restart in place.
    /// It changes only under the lock of the table. A new attach then
    /// gets `restart_running` in place of a pane. A new watch gets the
    /// restart event alone. A second reader of a result gets
    /// `restart_running`.
    restart_notice: tokio::sync::watch::Sender<bool>,
}

/// The end of the shell of a stopped session.
#[derive(Debug)]
enum StoppedShell {
    /// A shell that this image started or adopted with its pane.
    Pane(pane::ShellWatch),
    /// A shell that the holder state document named, through the reaper.
    Adopted(AdoptedEnd),
}

impl StoppedShell {
    /// Whether the shell still runs.
    ///
    /// A watch whose sender is gone gets no status: no reap reports that
    /// shell. It thus counts as ended.
    fn runs(&self) -> bool {
        match self {
            Self::Pane(watch) => watch.borrow().is_none() && watch.has_changed().is_ok(),
            Self::Adopted(watch) => watch.borrow().is_none() && watch.has_changed().is_ok(),
        }
    }
}

/// One restart in place that passed its checks, for the serve loop.
#[derive(Debug)]
struct RestartRequest {
    /// The connection of the request. The new image answers on it.
    stream: UnixStream,
    /// The absolute path of the new binary.
    exe: PathBuf,
    /// Whether a failed step stops the old holder.
    force: bool,
}

/// The parts of a serving holder that a restart in place keeps beside
/// the listener.
#[derive(Debug, Clone, Copy)]
struct KeptHolder {
    /// The descriptor of the holder lock.
    lock_fd: RawFd,
    /// Whether the listening socket came from systemd.
    activated: bool,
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
    /// The kind word of the session; [`KIND_TERMINAL`] when absent.
    pub kind: Option<String>,
    /// The Agent ID of an Agent session, as opaque text.
    pub agent: Option<String>,
    /// The program of the pane. Without one the pane runs the shell.
    pub program: Option<PaneProgram>,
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
            kind: None,
            agent: None,
            program: None,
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

/// Where an exec child runs.
#[derive(Debug)]
enum Place {
    /// A terminal session: its ID and its shell.
    Session {
        /// The session ID.
        id: String,
        /// The shell of the session, which reads the command.
        shell: PathBuf,
    },
    /// A new ephemeral terminal session, with the login shell of the
    /// holder user.
    Ephemeral,
}

/// A place of the table that a start holds while its child starts.
///
/// The start reserves its IDs and its name under the table lock. It
/// starts the child with no lock, and registers the entry under the
/// lock again. The guard keeps the IDs and the name from every other
/// start in between. An asynchronous child also holds the place of its
/// session name in the table of the handle counters. A drop of the
/// guard before the registration gives every place back. That drop
/// takes the table lock, so a start never drops the guard while it
/// holds the lock.
struct Reserved<'a> {
    /// The holder whose table holds the reservation.
    holder: &'a Holder,
    /// The reserved IDs.
    ids: Vec<String>,
    /// The reserved name.
    name: Option<String>,
    /// The session name whose handle place the start holds.
    handle: Option<String>,
    /// Whether the entry registered. The drop then gives nothing back.
    registered: bool,
}

impl<'a> Reserved<'a> {
    /// Hold IDs and a name that the table reserved.
    fn hold(holder: &'a Holder, ids: Vec<String>, name: Option<String>) -> Self {
        Self {
            holder,
            ids,
            name,
            handle: None,
            registered: false,
        }
    }

    /// Give every reserved place back.
    fn give_back(&self, table: &mut SessionTable) {
        table.release(&self.ids, self.name.as_deref());
        if let Some(name) = &self.handle {
            table.release_handle_room(name);
        }
    }

    /// End the reservation under the lock that registered the entry.
    fn registered(mut self, table: &mut SessionTable) {
        self.give_back(table);
        self.registered = true;
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.registered {
            self.give_back(&mut self.holder.table());
        }
    }
}

/// An exec child that passed its first checks and waits for its admission.
#[derive(Debug)]
struct PreparedChild {
    /// Where the child runs.
    place: Place,
    /// Whether the child runs on after the answer.
    run_async: bool,
    /// The working directory, after its check.
    cwd: PathBuf,
    /// The command text.
    command: String,
    /// The Controller that asked.
    controller: ControllerInfo,
}

/// One client that counts in the `attached` field of its session.
///
/// The count goes up in the same lock of the table that finds or inserts
/// the session. The client then holds the channels of the pane. The pane
/// task thus serves its attach also after the end of the shell. The drop
/// takes the count down again on every path. A session that left the
/// table keeps no count. Each change of the count gives `session_changed`
/// to the watch feeds that know it. The value also counts in the attach
/// connections of the holder (see [`Registration::new`]).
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
    /// The client ID. The holder never gives it twice while it runs.
    client: u32,
}

impl Registration {
    /// Build the registration of one client, and count its connection.
    ///
    /// The caller holds the lock of the table, so the count goes up
    /// before a restart can send its event.
    fn new(
        holder: &Arc<Holder>,
        session: String,
        name: String,
        pane_id: u32,
        pane: PaneHandle,
        client: u32,
    ) -> Self {
        holder
            .attaches
            .send_modify(|count| *count = count.saturating_add(1));
        Self {
            holder: Arc::clone(holder),
            session,
            name,
            pane_id,
            pane,
            client,
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut table = self.holder.table();
        if let Some(entry) = table.get_mut(&self.session)
            && entry.pane_id == self.pane_id
        {
            entry.leave(self.client);
            table.announce_changed(&self.session);
        }
        drop(table);
        self.holder
            .attaches
            .send_modify(|count| *count = count.saturating_sub(1));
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
            watch_open: tokio::sync::watch::channel(0).0,
            stop: tokio::sync::Notify::new(),
            restarting: AtomicBool::new(false),
            restarts: Mutex::new(None),
            gate: restart::Gate::new(),
            stopped: Mutex::new(Vec::new()),
            attaches: tokio::sync::watch::channel(0).0,
            restart_notice: tokio::sync::watch::channel(false).0,
        })
    }

    /// Read whether the holder sent the restart event, from now on.
    pub(crate) fn restart_notice(&self) -> tokio::sync::watch::Receiver<bool> {
        self.restart_notice.subscribe()
    }

    /// The gate of the one-shot requests and of the reaps. The reaps are
    /// the ends of exec children and the reaps of stopped shells. The passes
    /// of the reaper of adopted processes are reaps too.
    pub(crate) fn gate(&self) -> &Arc<restart::Gate> {
        &self.gate
    }

    /// Keep a copy of the connection of one child across a restart in
    /// place (see [`SessionTable::keep_exec_fd`]).
    pub(crate) fn keep_exec_fd(&self, session: &str, child: &str, fd: BorrowedFd<'_>) -> bool {
        self.table().keep_exec_fd(session, child, fd)
    }

    /// Close the kept copy of the connection of one child (see
    /// [`SessionTable::drop_exec_fd`]).
    pub(crate) fn drop_exec_fd(&self, session: &str, child: &str) {
        self.table().drop_exec_fd(session, child);
    }

    /// The process IDs of the shells of stopped sessions that run on.
    ///
    /// The call forgets each shell that ended.
    fn stopped_shells(&self) -> Vec<u32> {
        let mut stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        stopped.retain(|(_, shell)| shell.runs());
        stopped.iter().map(|(pid, _)| *pid).collect()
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
    ///
    /// The name check runs under a short table lock. The directory
    /// check then reads the file system with no lock, so a hung file
    /// system holds this start alone. The start then reserves the name
    /// and the ID under the lock again. A name taken in between gives
    /// `name_in_use` there. The shell starts with no lock, so a slow
    /// fork or exec holds no other request of the holder. The entry
    /// registers under the lock again, and the reservation ends in that
    /// same lock.
    fn start_session(
        self: &Arc<Self>,
        request: NewSession,
        attach: bool,
    ) -> Result<(Started, Option<Registration>), &'static str> {
        check_pane_size(request.cols, request.rows).map_err(|refused| refused.code())?;
        // The name check comes before the directory check. A taken name
        // thus fails before any read of the file system.
        self.table().pick_name(request.name.as_deref())?;
        // A test holds the directory check here, with no lock of the
        // table.
        #[cfg(test)]
        tests::pause_before_dir_check_blocking(request.cwd.as_deref());
        let cwd = match &request.cwd {
            Some(cwd) => check_cwd(cwd).map_err(|error| error.code())?,
            None => check_cwd(&self.user.home.to_string_lossy()).map_err(|error| error.code())?,
        };
        let (name, ids, pane_id) = {
            let mut table = self.table();
            // The reservation comes after both checks. A failed check
            // thus leaves nothing to give back.
            let name = table.reserve_name(request.name.as_deref())?;
            let ids = match table.reserve_ids(1) {
                Ok(ids) => ids,
                Err(code) => {
                    table.release(&[], Some(&name));
                    return Err(code);
                }
            };
            let pane_id = table.next_pane_id();
            (name, ids, pane_id)
        };
        let reserved = Reserved::hold(self, ids, Some(name.clone()));
        let id = reserved.ids[0].clone();
        let shell = request
            .shell
            .as_ref()
            .map_or_else(|| self.user.shell.clone(), PathBuf::from);
        // A test holds the start here, with no lock of the table.
        #[cfg(test)]
        tests::pause_before_start_blocking(&name);
        // The clock read comes before the start. The program can write a
        // time during the start call. That time is then never before the
        // start time of the session.
        let created = now_millis();
        let pane = match &request.program {
            Some(program) => Pane::start_program(&shell, program, &cwd, request.cols, request.rows),
            None => Pane::start(&shell, &cwd, request.cols, request.rows),
        }
        .map_err(|error| error.code())?;
        let summary = SessionSummary {
            id: id.clone(),
            name: name.clone(),
            shell: shell.display().to_string(),
            start_dir: cwd.display().to_string(),
            created,
            creator: request.creator.clone(),
            shell_pid: pane.shell_pid(),
            attached: 0,
            state: STATE_RUNNING.to_string(),
            kind: request.kind.unwrap_or_else(|| KIND_TERMINAL.to_string()),
            agent: request.agent,
            command: request.program.as_ref().map(PaneProgram::command_text),
        };
        let (handle, inbox) = pane::channels();
        let mut entry = SessionEntry {
            summary,
            pane_id,
            pane: handle,
            clients: Vec::new(),
            children: std::collections::BTreeMap::new(),
        };
        // The creator attaches as an interactive client.
        let creator = attach.then(|| {
            let client = self.next_client();
            entry.join(ClientInfo {
                client,
                controller: request.creator,
                attached: created,
                kind: ClientKind::Interactive,
            });
            (client, entry.pane.clone())
        });
        let mut table = self.table();
        // A stop that came after the reservation decided without this
        // session. The session thus never starts: the drop of the pane
        // closes its pty, and the reservation goes back.
        if table.stopping() {
            drop(table);
            return Err(ERR_HOLDER_LOST);
        }
        table.insert(entry);
        reserved.registered(&mut table);
        // The creator counts in the entry above. The guard takes it out
        // again, so its drop comes after the lock.
        let registration = creator.map(|(client, pane)| {
            Registration::new(self, id.clone(), name.clone(), pane_id, pane, client)
        });
        drop(table);
        let holder = Arc::downgrade(self);
        let leaving = id.clone();
        let facts = PaneFacts {
            session: id.clone(),
            pane: pane_id,
            scrollback_lines: self.scrollback_lines(),
            gate: Arc::clone(&self.gate),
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
    /// The selector is a name, or `$` and an ID. One lock of the table
    /// finds the session and counts the client with its Controller and its
    /// kind. A shell that ends in between thus cannot take the session away.
    ///
    /// `rejoin` names the client ID of an attach before a restart. The
    /// client keeps that ID when the holder gave it. An ID that the holder
    /// never gave gets a new ID.
    ///
    /// No session gives [`ERR_SESSION_NOT_FOUND`]. After the restart event
    /// the answer is [`ERR_RESTART_RUNNING`]: the quiesce counts no later
    /// attach, so the relay tries again. A rejoin whose ID an attached
    /// client of the session holds gets the same answer. After a failed
    /// restart, the old attach of that ID can still wait for room for its
    /// keys. The relay then tries again, and its old writer sends every
    /// body that it holds first.
    fn register(
        self: &Arc<Self>,
        selector: &str,
        controller: ControllerInfo,
        kind: ClientKind,
        rejoin: Option<u32>,
    ) -> Result<Registration, &'static str> {
        let mut table = self.table();
        if *self.restart_notice.borrow() {
            return Err(ERR_RESTART_RUNNING);
        }
        let last = self.last_client.load(Ordering::Relaxed);
        let entry = table.find_mut(selector).ok_or(ERR_SESSION_NOT_FOUND)?;
        if let Some(id) = rejoin
            && entry.clients.iter().any(|info| info.client == id)
        {
            return Err(ERR_RESTART_RUNNING);
        }
        let client = rejoin
            .filter(|id| *id != 0 && *id <= last)
            .unwrap_or_else(|| self.next_client());
        entry.join(ClientInfo {
            client,
            controller,
            attached: now_millis(),
            kind,
        });
        let registration = Registration::new(
            self,
            entry.summary.id.clone(),
            entry.summary.name.clone(),
            entry.pane_id,
            entry.pane.clone(),
            client,
        );
        table.announce_changed(&registration.session);
        // The lock ends before the guard can drop.
        drop(table);
        Ok(registration)
    }

    /// List the sessions of both kinds and decide a holder stop, in one
    /// lock of the table.
    ///
    /// With `dry_run` nothing stops. Else the holder stops with `force`,
    /// and also when no session runs. A decided stop refuses every later
    /// start of a session (see [`SessionTable::mark_stopping`]). No session
    /// thus starts between the list and the stop. The answer is the list
    /// and the decision. The caller ends the serve loop with
    /// [`Holder::request_stop`].
    pub(crate) fn decide_stop(&self, force: bool, dry_run: bool) -> (Vec<SessionSummary>, bool) {
        let mut table = self.table();
        #[allow(unused_mut)]
        let mut list = table.summaries();
        let stop = !dry_run && (force || list.is_empty());
        if stop {
            table.mark_stopping();
        }
        drop(table);
        #[cfg(feature = "test-util")]
        add_padding(&mut list);
        (list, stop)
    }

    /// End the serve loop of this holder. The loop then closes every pty.
    pub(crate) fn request_stop(&self) {
        // The permit stays when the loop does not wait at this moment.
        self.stop.notify_one();
    }

    /// The summaries of every terminal session, in the order of creation.
    pub(crate) fn list(&self) -> Vec<SessionSummary> {
        #[allow(unused_mut)]
        let mut list = self.table().summaries();
        #[cfg(feature = "test-util")]
        add_padding(&mut list);
        list
    }

    /// The session that a selector names, with its clients and children.
    ///
    /// The selector is a name, or `$` and an ID. One lock of the table
    /// reads all three, so the clients match the `attached` count of the
    /// summary. The children come in the order of their start.
    pub(crate) fn show(
        &self,
        selector: &str,
    ) -> Option<(SessionSummary, Vec<ClientInfo>, Vec<ChildSummary>)> {
        let mut table = self.table();
        let entry = table.find_mut(selector)?;
        let mut children: Vec<ChildSummary> = entry
            .children
            .values()
            .map(|child| child.summary.clone())
            .collect();
        children.sort_by_key(|child| child.created);
        Some((entry.summary.clone(), entry.clients.clone(), children))
    }

    /// Start one exec child in the session that a selector names.
    ///
    /// The first checks run in this order: the bound of the end records,
    /// the session, the directory. The directory is the one that the
    /// Controller named, else the current directory of the pane shell at
    /// this call. The directory check runs outside the lock of the table,
    /// so a slow directory holds no other session. The admission then
    /// starts the child (see [`Holder::admit`]). An asynchronous child also
    /// gets the next handle number of the session name. At the bound of
    /// the handle names, an asynchronous child of a new name gets
    /// `resource_exhausted` (see [`table::HANDLE_NAME_LIMIT`]).
    ///
    /// The child runs `<shell> -c <command>` with the shell of its session.
    /// That is the shell that the start named, else the login shell of the
    /// holder user. The command thus means what it means as keys in the
    /// pane.
    ///
    /// Without a selector the child runs in an ephemeral terminal session
    /// (see [`Holder::start_ephemeral`]).
    ///
    /// A failure gives the error code of the session protocol and leaves
    /// no child.
    pub(crate) async fn start_child(
        &self,
        request: ChildRequest,
    ) -> Result<StartedChild, &'static str> {
        let Some(selector) = request.selector.as_deref() else {
            return self.start_ephemeral(request).await;
        };
        let (session, shell_pid, shell) = {
            let mut table = self.table();
            // At the bound no child starts, and no end record goes.
            if table.end_records_full() {
                return Err(ERR_RESOURCE_EXHAUSTED);
            }
            let entry = table.find_mut(selector).ok_or(ERR_SESSION_NOT_FOUND)?;
            (
                entry.summary.id.clone(),
                entry.summary.shell_pid,
                PathBuf::from(&entry.summary.shell),
            )
        };
        let cwd = match &request.cwd {
            Some(cwd) => check_cwd(cwd).map_err(|error| error.code())?,
            None => {
                let current = procinfo::current_dir(shell_pid).map_err(|_| ERR_CWD_UNREADABLE)?;
                check_dir(&current).map_err(|error| error.code())?
            }
        };
        self.admit(PreparedChild {
            place: Place::Session { id: session, shell },
            run_async: request.run_async,
            cwd,
            command: join_words(&request.words),
            controller: request.controller,
        })
        .await
    }

    /// Start one exec child in a new ephemeral terminal session.
    ///
    /// The child is the only process of the session. It runs in the
    /// directory that the Controller named, else in the home of the holder
    /// user. It runs in the login shell of that user, with the environment
    /// that the login shell builds (see [`JobEnv::Login`]). The session has
    /// no name and no pane, and no selector reaches it. It leaves the table
    /// with the end of its child. An asynchronous child needs a named
    /// session for its result, so it gets `session_not_found`. The codec
    /// refuses that request before it reaches this call. At the bound of
    /// the end records no child starts. The admission then starts the
    /// child (see [`Holder::admit`]).
    async fn start_ephemeral(&self, request: ChildRequest) -> Result<StartedChild, &'static str> {
        if request.run_async {
            return Err(ERR_SESSION_NOT_FOUND);
        }
        if self.table().end_records_full() {
            return Err(ERR_RESOURCE_EXHAUSTED);
        }
        let cwd = match &request.cwd {
            Some(cwd) => check_cwd(cwd),
            None => check_cwd(&self.user.home.to_string_lossy()),
        }
        .map_err(|error| error.code())?;
        self.admit(PreparedChild {
            place: Place::Ephemeral,
            run_async: false,
            cwd,
            command: join_words(&request.words),
            controller: request.controller,
        })
        .await
    }

    /// Admit one exec child that passed its first checks.
    ///
    /// The admission takes three steps. The first step runs under one
    /// lock of the table. It checks the bound of the end records again
    /// and finds the session again. It reserves the place of the session
    /// name among the handle counters. It also reserves the ID of the
    /// child and the ID of the session. The second step starts the child
    /// with no lock.
    /// The spawn of the standard library reads the exec result through
    /// a close-on-exec pipe. A shell or a directory on a hung file
    /// system thus holds that one start alone. The third step runs under
    /// the lock again. It finds the session again and takes the handle
    /// number. It registers the child and ends the reservation. The
    /// start of a pane shell reserves and registers in the same way.
    /// Its directory check runs with no lock before the reservation.
    ///
    /// The reservations of the first step hold the bounds for the second
    /// step. Two starts of new names at the bound of the handle counters
    /// thus never both start a process. The second one gets
    /// `resource_exhausted` at the first step. Each start holds the ID of
    /// its session, and the table counts the holds of each ID. A session
    /// that ends during the second step thus keeps its ID out of the
    /// draws of a new session. The ID stays held until the last start
    /// that holds it registers or fails. The third step of each start
    /// thus never finds a new session under the selected ID.
    ///
    /// An end record can come between the first step and the third. The
    /// bound of the end records holds at the first step, as it holds for
    /// a child that already runs. A session that ended between the steps
    /// gives `session_not_found`; the drop of the job then ends its
    /// group. The child enters its session, or a new ephemeral session,
    /// with a new ID.
    async fn admit(&self, prepared: PreparedChild) -> Result<StartedChild, &'static str> {
        // A test holds the start here, after its first check.
        #[cfg(test)]
        tests::pause_after_check(&prepared.command).await;
        let PreparedChild {
            place,
            run_async,
            cwd,
            command,
            controller,
        } = prepared;
        // The first step: the checks, then the reservation, under one
        // lock. A failed check leaves nothing to give back.
        let (reserved, session, shell, name, ephemeral) = {
            let mut table = self.table();
            // An end can fill the bound after the first check. At the
            // bound no child starts, and no end record goes.
            if table.end_records_full() {
                return Err(ERR_RESOURCE_EXHAUSTED);
            }
            match place {
                Place::Session { id: session, shell } => {
                    let name = table
                        .get_mut(&session)
                        .map(|entry| entry.summary.name.clone())
                        .ok_or(ERR_SESSION_NOT_FOUND)?;
                    // A new name needs a place in the table of the handle
                    // counters. At its bound no child starts, and every
                    // counter stays. The place stays reserved until the
                    // child registers.
                    let handle = if run_async {
                        if !table.reserve_handle_room(&name) {
                            return Err(ERR_RESOURCE_EXHAUSTED);
                        }
                        Some(name.clone())
                    } else {
                        None
                    };
                    let mut ids = match table.reserve_ids(1) {
                        Ok(ids) => ids,
                        Err(code) => {
                            if let Some(name) = &handle {
                                table.release_handle_room(name);
                            }
                            return Err(code);
                        }
                    };
                    // The child ID, then the ID of the selected session.
                    table.hold_id(&session);
                    ids.push(session.clone());
                    let mut reserved = Reserved::hold(self, ids, None);
                    reserved.handle = handle;
                    (reserved, session, shell, Some(name), false)
                }
                Place::Ephemeral => {
                    // The child ID, then the session ID.
                    let ids = table.reserve_ids(2)?;
                    let session = ids[1].clone();
                    let reserved = Reserved::hold(self, ids, None);
                    (reserved, session, self.user.shell.clone(), None, true)
                }
            }
        };
        let id = reserved.ids[0].clone();
        // A test holds the start here, with no lock of the table.
        #[cfg(test)]
        tests::pause_before_start(&command).await;
        // The second step. The shell of a session reads the command, as
        // it reads the keys of the pane. It is the `--shell` of the
        // session, or else the login shell. An ephemeral child runs in
        // the login shell of the holder user.
        let env = if ephemeral {
            JobEnv::Login(&self.user)
        } else {
            JobEnv::Pane
        };
        let job = Job::start(&shell, &cwd, &command, env).map_err(|error| error.code())?;
        // The third step. A refusal here drops the job, and the drop ends
        // its group.
        let mut table = self.table();
        let handle = match &name {
            Some(name) => {
                if table.get_mut(&session).is_none() {
                    return Err(ERR_SESSION_NOT_FOUND);
                }
                // Only a child that started takes a handle number.
                if run_async {
                    let number = table.next_handle(name).ok_or(ERR_RESOURCE_EXHAUSTED)?;
                    Some(format!("{name}:{number}"))
                } else {
                    None
                }
            }
            None => None,
        };
        let stop = StopSignal::new();
        let pause = job::PauseSignal::with_gate(Arc::clone(&self.gate));
        let ended = EndCell::new();
        let result = run_async.then(ResultCell::new);
        let summary = ChildSummary {
            id: id.clone(),
            session: session.clone(),
            handle: handle.clone(),
            controller,
            command,
            cwd: cwd.display().to_string(),
            pid: job.pid(),
            created: now_millis(),
            end: None,
            ephemeral,
        };
        let child = ChildEntry {
            summary,
            stop: stop.clone(),
            result: result.clone(),
            ended: ended.clone(),
            pause: pause.clone(),
            running: Some(job.running_state()),
            exec_keep: None,
        };
        if ephemeral {
            table.add_ephemeral(session.clone(), child);
        } else if !table.add_child(&session, child) {
            // The session stands under this lock, so this path does not
            // run. The drop of the job would end its group.
            return Err(ERR_SESSION_NOT_FOUND);
        }
        reserved.registered(&mut table);
        drop(table);
        Ok(StartedChild {
            session,
            id,
            handle,
            job,
            stop,
            pause,
            result,
            ended,
        })
    }

    /// End one running exec child by its ID, and report how it ended.
    ///
    /// The child runs in a terminal session or in an ephemeral one. The
    /// call asks for its end. The job then ends its group by the group
    /// rule: SIGTERM, then SIGKILL after the grace. The answer is the end
    /// that the job recorded. A child that exited by itself at the instant
    /// of the ask thus gives its own code. An ID that names no running
    /// child gives `process_not_found`. That is an unknown ID, the ID of
    /// a session, or a child whose end is known.
    pub(crate) async fn stop_child(&self, id: &str) -> Result<ChildEnd, &'static str> {
        let (stop, ended) = self
            .table()
            .running_child(id)
            .ok_or(ERR_PROCESS_NOT_FOUND)?;
        // The hook lets the child reach its own end before the ask.
        #[cfg(feature = "test-util")]
        if std::env::var_os(CHILD_STOP_LATE_VAR).is_some_and(|marker| Path::new(&marker).exists()) {
            let _ = tokio::time::timeout(CHILD_STOP_BOUND, ended.wait()).await;
        }
        stop.ask();
        match tokio::time::timeout(CHILD_STOP_BOUND, ended.wait()).await {
            Ok(Some(end)) => Ok(end),
            // The job keeps the bound of the group rule, so this path
            // means that the job task is gone.
            _ => Err(ERR_HOLDER_LOST),
        }
    }

    /// Record the end of one exec child.
    ///
    /// The end record goes in under the lock of the table, as the admission
    /// of a child does (see [`Holder::admit`]). An end record thus never
    /// falls inside an admission.
    pub(crate) fn child_ended(&self, session: &str, child: &str, end: ChildEnd) {
        self.table().child_ended(session, child, end);
    }

    /// Find the result of an asynchronous child by its handle.
    pub(crate) fn find_result(&self, handle: &str) -> Option<(String, String, Arc<ResultCell>)> {
        self.table().find_result(handle)
    }

    /// Take one exec child out of its session, for the read of its result.
    pub(crate) fn take_child(&self, session: &str, child: &str) -> Option<ChildEntry> {
        self.table().take_child(session, child)
    }

    /// Put a child back after a read of its result failed.
    pub(crate) fn restore_child(&self, session: &str, child: ChildEntry) {
        self.table().restore_child(session, child);
    }

    /// Stop the session that a selector names, as tmux does.
    ///
    /// The pane closes the master end of its pty and nothing more. The
    /// kernel then sends SIGHUP to the shell. The holder sends no signal.
    /// The session leaves the table before the answer. The call then
    /// waits up to [`STOP_WAIT`] for the shell. A shell that ended gives
    /// its code or its signal, and a shell that runs on gives its process
    /// ID. A session whose shell had ended before the stop gives the end
    /// of that shell.
    ///
    /// The answer is the session ID and the shell end, or the error code
    /// `session_not_found`.
    pub(crate) async fn stop_session(
        &self,
        selector: &str,
    ) -> Result<(String, ShellEnd), &'static str> {
        let (id, shell_pid, commands) = {
            let mut table = self.table();
            let entry = table.find_mut(selector).ok_or(ERR_SESSION_NOT_FOUND)?;
            (
                entry.summary.id.clone(),
                entry.summary.shell_pid,
                entry.pane.commands.clone(),
            )
        };
        let (done, closed) = oneshot::channel();
        // A pane task that is gone took its session away with it.
        if commands
            .send(PaneCmd::Close { done, lost: false })
            .await
            .is_err()
        {
            return Err(ERR_SESSION_NOT_FOUND);
        }
        let Ok(mut shell) = closed.await else {
            return Err(ERR_SESSION_NOT_FOUND);
        };
        let ended = tokio::time::timeout(STOP_WAIT, shell.wait_for(Option::is_some))
            .await
            .ok()
            .and_then(|seen| seen.ok().and_then(|end| *end));
        if ended.is_none() {
            // The shell runs on. A restart in place gives it to the
            // reaper of the new image.
            self.stopped
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((shell_pid, StoppedShell::Pane(shell)));
        }
        Ok((id, ended.unwrap_or(ShellEnd::RunningPid(shell_pid))))
    }

    /// Close every pty and wait for the panes, with a bound.
    ///
    /// The kernel hangs up each pty, so each shell gets SIGHUP. The holder
    /// sends no other signal. A shell that ignores SIGHUP runs on. Each
    /// attached client gets the end of its session.
    pub(crate) async fn close_all(&self) {
        self.close_panes(false).await;
    }

    /// Close every pty as [`Holder::close_all`] does, for the end of the
    /// holder by `holder_stop`. Each attached client gets `holder_lost`.
    pub(crate) async fn close_all_lost(&self) {
        self.close_panes(true).await;
    }

    /// Close every pty and wait for the panes, with a bound. `lost` gives
    /// each attached client `holder_lost`.
    async fn close_panes(&self, lost: bool) {
        let channels = self.table().pane_channels();
        let mut waits = Vec::with_capacity(channels.len());
        for channel in channels {
            let (done_tx, done_rx) = oneshot::channel();
            if channel
                .send(PaneCmd::Close {
                    done: done_tx,
                    lost,
                })
                .await
                .is_ok()
            {
                waits.push(done_rx);
            }
        }
        // The holder ends after the close alone. It waits for no shell.
        let _ = tokio::time::timeout(CLOSE_BOUND, async {
            for wait in waits {
                let _ = wait.await;
            }
        })
        .await;
    }

    /// Quiesce every pane and every exec child for a restart in place.
    ///
    /// The gate of the holder closes first, so no new one-shot request
    /// starts. Each one-shot request in flight ends with its answer, and
    /// each exec child that ends records its end. The gate is then sealed,
    /// and the table changes no more. A request that starts a session or
    /// a child thus ends before the panes and the children are read.
    ///
    /// The restart event follows, under one lock of the table. Each watch
    /// feed gets it and closes. Each pane gets [`PaneCmd::Restarting`], so
    /// each attached client gets it too. A later attach gets
    /// `restart_running` in place of a pane. A later watch gets the event
    /// alone. A second reader of a result gets `restart_running`. The
    /// holder then reads each
    /// attach connection and each watch connection to its end. The keys
    /// and the sizes of a client reach its pane, and each confirmation of
    /// a feed reaches the table.
    ///
    /// Each pane then gets [`PaneCmd::Quiesce`]: the keys that wait reach
    /// its pty. Each running exec child parks its pipe readers, and a
    /// synchronous child writes its last message. One bound of
    /// [`restart::QUIESCE_BOUND`] covers every step. A pane whose keys do
    /// not drain gives `input_stalled`. A connection that does not end at
    /// the bound gives the panes [`restart::STALL_PROBE`] more for their
    /// drain. Keys that wait thus still give `input_stalled`. Every other
    /// step at the bound gives `restart_failed`. The caller
    /// opens the gate again after a failure (see
    /// [`Holder::resume_after_failure`]).
    async fn quiesce(&self) -> Result<(), &'static str> {
        let deadline = tokio::time::Instant::now() + restart::QUIESCE_BOUND;
        self.gate.close();
        let settled = tokio::time::timeout_at(deadline, async {
            self.gate.idle().await;
            self.gate.seal();
            self.gate.idle().await;
        })
        .await;
        if settled.is_err() {
            return Err(ERR_RESTART_FAILED);
        }
        let (panes, pauses) = {
            let mut table = self.table();
            self.restart_notice.send_replace(true);
            table.end_watchers_for_restart();
            (table.pane_channels(), table.pause_signals())
        };
        let ended = tokio::time::timeout_at(deadline, async {
            for pane in &panes {
                let _ = pane.send(PaneCmd::Restarting).await;
            }
            let mut attaches = self.attaches.subscribe();
            let mut watches = self.watch_open.subscribe();
            let _ = attaches.wait_for(|count| *count == 0).await;
            let _ = watches.wait_for(|count| *count == 0).await;
        })
        .await;
        for pause in &pauses {
            pause.ask();
        }
        // A connection that did not end at the bound fails the restart.
        // Keys that wait in a pane then tell the stall: the panes get a
        // short probe of their drain.
        let drain_by = if ended.is_ok() {
            deadline
        } else {
            tokio::time::Instant::now() + restart::STALL_PROBE
        };
        let drained = tokio::time::timeout_at(drain_by, async {
            let mut waits = Vec::with_capacity(panes.len());
            for pane in panes {
                let (done, answer) = oneshot::channel();
                if pane.send(PaneCmd::Quiesce { done }).await.is_ok() {
                    waits.push(answer);
                }
            }
            // A pane that ended in between answers with the drop.
            for wait in waits {
                let _ = wait.await;
            }
        })
        .await;
        if drained.is_err() {
            return Err(ERR_INPUT_STALLED);
        }
        if ended.is_err() {
            return Err(ERR_RESTART_FAILED);
        }
        let parked = tokio::time::timeout_at(deadline, async {
            for pause in &pauses {
                pause.wait_parked().await;
            }
        })
        .await;
        if parked.is_err() {
            return Err(ERR_RESTART_FAILED);
        }
        Ok(())
    }

    /// The count of the open attach connections and watch connections.
    fn open_connections(&self) -> usize {
        let attaches = *self.attaches.borrow();
        attaches.saturating_add(*self.watch_open.borrow())
    }

    /// End the quiesce after a restart that failed. Each pane reads its
    /// pty again, and each exec child reads its pipes again. The gate
    /// opens, so the work that waited goes on.
    async fn resume_after_failure(&self) {
        self.gate.open();
        let (panes, pauses) = {
            let table = self.table();
            self.restart_notice.send_replace(false);
            (table.pane_channels(), table.pause_signals())
        };
        for pane in panes {
            let _ = pane.send(PaneCmd::Resume).await;
        }
        for pause in pauses {
            pause.release();
        }
    }

    /// Run the steps of a restart in place after the checks. They are the
    /// quiesce, the state keeper, the kept descriptors, the signal block,
    /// and the exec of `exe`.
    ///
    /// The exec of the new image never returns. Every other path undoes
    /// its steps and answers the failed step with its error code. The old
    /// holder then serves on with every session.
    ///
    /// `stopped` reads whether a stop signal came since the quiesce began.
    /// The call reads it right before the signal block. A signal that came
    /// fails the restart, so the caller can end the old holder by the stop
    /// rule. The new image would not see that signal.
    async fn restart_in_place(
        &self,
        listener: &tokio::net::UnixListener,
        kept: KeptHolder,
        stream: &mut UnixStream,
        exe: &Path,
        stopped: &mut impl FnMut() -> bool,
    ) -> RestartFailure {
        use std::os::fd::AsRawFd;
        if let Err(code) = self.quiesce().await {
            self.resume_after_failure().await;
            return RestartFailure::new(STEP_QUIESCE, code);
        }
        let descriptors = KeptDescriptors {
            activated: kept.activated,
            listener_fd: listener.as_raw_fd(),
            lock_fd: kept.lock_fd,
            request_fd: stream.as_raw_fd(),
            quiesced_millis: now_millis(),
        };
        let document = self.export_state(&descriptors).await;
        let mut fds = document.descriptors();
        let encoded = document.encode();
        drop(document);
        let data_dir = self
            .data_dir
            .as_deref()
            .and_then(|dir| std::path::absolute(dir).ok())
            .unwrap_or_default();
        let started = encoded
            .ok()
            .and_then(|bytes| restart::Keeper::start(&bytes).ok());
        let Some(keeper) = started else {
            self.resume_after_failure().await;
            return RestartFailure::new(STEP_STATE_KEEPER, ERR_RESTART_FAILED);
        };
        let Ok(args) =
            restart::ExecArgs::new(exe, &data_dir, keeper.read_end.as_raw_fd(), keeper.pid)
        else {
            keeper.end();
            self.resume_after_failure().await;
            return RestartFailure::new(STEP_EXEC, ERR_RESTART_FAILED);
        };
        fds.push(keeper.read_end.as_raw_fd());
        #[cfg(feature = "test-util")]
        exec_hold().await;
        let step = if stopped() {
            STEP_STOP_SIGNAL
        } else if restart::set_cloexec(&fds, false).is_err()
            || restart::block_stop_signals(true).is_err()
        {
            STEP_DESCRIPTORS
        } else {
            // The exec returns only when it failed.
            let _ = args.exec();
            STEP_EXEC
        };
        // The undo runs both parts, also after a failure of one. A failed
        // part leaves a flag or the signal mask wrong. The answer then names
        // the step of the descriptors.
        let unblocked = restart::block_stop_signals(false);
        let restored = restart::restore_cloexec(&fds);
        let step = if unblocked.is_err() || restored.is_err() {
            STEP_DESCRIPTORS
        } else {
            step
        };
        keeper.end();
        self.resume_after_failure().await;
        RestartFailure::new(step, ERR_RESTART_FAILED)
    }

    /// Copy the state of this holder into one holder state document.
    ///
    /// The table gives its counters, its end records, its sessions, and
    /// their children under one lock. Each pane task then gives the state
    /// of its pane. That is the grid, the scrollback, the waiting output
    /// and keys, and the client slots. A pane that ended in between leaves its
    /// session out. `kept` names the descriptors of the holder itself. The
    /// holder goes on unchanged, so a restart that fails keeps every
    /// session.
    pub async fn export_state(&self, kept: &KeptDescriptors) -> StateDocument {
        let export = self.table().export();
        let mut sessions = Vec::with_capacity(export.sessions.len());
        for session in export.sessions {
            let (done, answer) = oneshot::channel();
            if session
                .pane
                .commands
                .send(PaneCmd::Export { done })
                .await
                .is_err()
            {
                continue;
            }
            let Ok(pane) = answer.await else {
                continue;
            };
            sessions.push(SessionState {
                summary: session.summary,
                clients: session.clients,
                pane,
                children: session.children,
            });
        }
        StateDocument {
            writer_build: holder_build(),
            data_dir: self.data_dir.clone().unwrap_or_default(),
            activated: kept.activated,
            listener_fd: kept.listener_fd,
            lock_fd: kept.lock_fd,
            request_fd: kept.request_fd,
            table: export.table,
            last_client: self.last_client.load(Ordering::Relaxed),
            sessions,
            ephemeral: export.ephemeral,
            orphans: export.orphans,
            stopped_shells: self.stopped_shells(),
            quiesced_millis: kept.quiesced_millis,
        }
    }

    /// Rebuild every session and every exec child from one holder state
    /// document, after a restart in place.
    ///
    /// The table takes the counters and the end records first. No ID,
    /// handle number, pane ID, or client ID of the old image thus comes
    /// again.
    /// Each pane then takes its master end, its shell, and its saved grid
    /// (see [`pane::run_restored`]). `shell_end` gives the end of each
    /// adopted shell by its process ID: the reaper of the restart reports
    /// it there. Each running exec child takes its pipes and runs on in a
    /// task of its own. A synchronous child takes its kept connection and
    /// streams on (see [`job::stream_child`]). A kept reader of a result
    /// waits on for that result (see [`job::serve_result`]). The shells of
    /// stopped sessions join the stopped shells of this image. The
    /// descriptors of the holder itself (`listener_fd`, `lock_fd`,
    /// `request_fd`) stay with the caller.
    ///
    /// Each descriptor of a pane or a child comes out of `descriptors`, the
    /// owned set of the document (see [`inherit::Inherited`]). A number that
    /// the set does not hold fails the import. The call never takes a raw
    /// number as an owner.
    pub fn import_state(
        self: &Arc<Self>,
        document: StateDocument,
        descriptors: &mut inherit::Inherited,
        mut shell_end: impl FnMut(u32) -> AdoptedEnd,
    ) -> Result<(), HolderError> {
        let StateDocument {
            table,
            last_client,
            sessions,
            ephemeral,
            orphans,
            stopped_shells,
            ..
        } = document;
        {
            let mut stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
            for pid in stopped_shells {
                stopped.push((pid, StoppedShell::Adopted(shell_end(pid))));
            }
        }
        self.table().import(table);
        self.last_client.fetch_max(last_client, Ordering::Relaxed);
        let scrollback_lines = self.scrollback_lines();
        for mut session in sessions {
            let master = descriptors.remove(session.pane.master_fd)?;
            let saved = &session.pane;
            let pane = Pane::adopt(
                master,
                saved.cols,
                saved.rows,
                saved.shell_pid,
                shell_end(saved.shell_pid),
            )
            .map_err(|error| HolderError::Restore {
                reason: format!("the pane of session {}: {error}", session.summary.id),
            })?;
            let id = session.summary.id.clone();
            let mut children = std::collections::BTreeMap::new();
            let mut jobs = Vec::new();
            for saved in &mut session.children {
                let child = ChildEntry::import(saved, &self.gate);
                let adopted = Self::adopt_child(saved, descriptors)?;
                jobs.push((adopted, child.summary.clone(), child.task_parts()));
                children.insert(child.summary.id.clone(), child);
            }
            let (handle, inbox) = pane::channels();
            let pane_id = session.pane.pane;
            self.table().insert(SessionEntry {
                summary: session.summary,
                pane_id,
                pane: handle,
                clients: session.clients,
                children,
            });
            // Each job starts after its entry is in the table. Its end then
            // always finds the entry.
            for (adopted, child, parts) in jobs {
                self.start_adopted(&child, adopted, parts);
            }
            let holder = Arc::downgrade(self);
            let leaving = id.clone();
            let facts = PaneFacts {
                session: id,
                pane: pane_id,
                scrollback_lines,
                gate: Arc::clone(&self.gate),
            };
            let mut saved = session.pane;
            tokio::spawn(async move {
                pane::run_restored(pane, facts, inbox, &mut saved, move || {
                    remove_session(&holder, &leaving);
                })
                .await;
            });
        }
        for mut saved in ephemeral {
            let child = ChildEntry::import(&mut saved.child, &self.gate);
            let adopted = Self::adopt_child(&saved.child, descriptors)?;
            let (summary, parts) = (child.summary.clone(), child.task_parts());
            self.table().add_ephemeral(saved.session.clone(), child);
            self.start_adopted(&summary, adopted, parts);
        }
        for mut saved in orphans {
            let child = ChildEntry::import(&mut saved, &self.gate);
            // Only the end of its session makes an orphan, and that end
            // asked the child to stop. The new ask starts the group rule
            // again, so a child that ignores SIGTERM still ends.
            child.stop.ask();
            let adopted = Self::adopt_child(&saved, descriptors)?;
            let (summary, parts) = (child.summary.clone(), child.task_parts());
            self.table().add_orphan(child);
            self.start_adopted(&summary, adopted, parts);
        }
        Ok(())
    }

    /// Run the tasks of one adopted child. The entry of the child is in the
    /// table already.
    ///
    /// A running synchronous child with its kept connection streams on. A
    /// running child without a connection keeps its output in its result,
    /// or the group rule ends it. A kept reader of a result waits on for
    /// that result in a task of its own.
    fn start_adopted(
        self: &Arc<Self>,
        summary: &ChildSummary,
        adopted: AdoptedChild,
        parts: ChildParts,
    ) {
        let AdoptedChild { job, connection } = adopted;
        let session = summary.session.clone();
        let id = summary.id.clone();
        match (job, connection) {
            (Some(job), Some(stream)) if parts.result.is_none() => {
                // The entry keeps a copy of the stream again, so a second
                // restart keeps it too.
                self.keep_exec_fd(&session, &id, stream.as_fd());
                let holder = Arc::clone(self);
                tokio::spawn(async move {
                    job::stream_child(holder, stream, session, id, job, parts, None).await;
                });
            }
            (job, connection) => {
                if let Some(job) = job {
                    job::spawn_job(Arc::clone(self), session, id, job, parts);
                }
                // A connection that no task takes closes at its drop.
                if let (Some(stream), Some(handle)) = (connection, summary.handle.clone()) {
                    let holder = Arc::clone(self);
                    tokio::spawn(async move {
                        job::serve_result(holder, stream, &handle).await;
                    });
                }
            }
        }
    }

    /// Take the pipes and the kept connection of one exec child of a holder
    /// state document.
    ///
    /// The job takes the two pipes of a running child and reaps the shell
    /// itself. A child whose end is known gives no job. The kept
    /// connection becomes a stream of the runtime. Each descriptor comes out
    /// of `descriptors`, as for [`Holder::import_state`].
    fn adopt_child(
        saved: &ChildState,
        descriptors: &mut inherit::Inherited,
    ) -> Result<AdoptedChild, HolderError> {
        let connection = match saved.exec_fd {
            Some(fd) => {
                let fd = descriptors.remove(fd)?;
                let stream = std::os::unix::net::UnixStream::from(fd);
                let stream = stream
                    .set_nonblocking(true)
                    .and_then(|()| UnixStream::from_std(stream))
                    .map_err(|error| HolderError::Restore {
                        reason: format!(
                            "the connection of exec child {}: {error}",
                            saved.summary.id
                        ),
                    })?;
                Some(stream)
            }
            None => None,
        };
        let Some(running) = saved.running.filter(|_| saved.summary.end.is_none()) else {
            return Ok(AdoptedChild {
                job: None,
                connection,
            });
        };
        let stdout = descriptors.remove(running.stdout_fd)?;
        let stderr = descriptors.remove(running.stderr_fd)?;
        let job = Job::adopt(saved.summary.pid, running.pgid, stdout, stderr).map_err(|error| {
            HolderError::Restore {
                reason: format!("the exec child {}: {error}", saved.summary.id),
            }
        })?;
        Ok(AdoptedChild {
            job: Some(job),
            connection,
        })
    }

    /// Write keys to the pane of the session that a selector names.
    ///
    /// The bytes go to the pane unchanged, behind the keys that wait
    /// there. The answer is the session ID. No session gives
    /// [`ERR_SESSION_NOT_FOUND`]. So does a pane whose pty hung up: its
    /// key channel is closed. A pane that takes no keys within
    /// [`INPUT_BOUND`] gives [`ERR_INPUT_STALLED`], and the bytes do not
    /// go.
    pub(crate) async fn input(
        &self,
        selector: &str,
        data: Vec<u8>,
    ) -> Result<String, &'static str> {
        let (session, keys) = {
            let mut table = self.table();
            let entry = table.find_mut(selector).ok_or(ERR_SESSION_NOT_FOUND)?;
            (entry.summary.id.clone(), entry.pane.keys.clone())
        };
        match tokio::time::timeout(INPUT_BOUND, keys.send(data)).await {
            Ok(Ok(())) => Ok(session),
            // The pty of the pane hung up, or the pane ended and the
            // session leaves the table.
            Ok(Err(_)) => Err(ERR_SESSION_NOT_FOUND),
            Err(_) => Err(ERR_INPUT_STALLED),
        }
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
pub(crate) fn holder_protocol() -> VersionRange {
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
            kind: KIND_TERMINAL.to_string(),
            agent: None,
            command: None,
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

/// The variable that sets the build text of a holder image.
///
/// A test build reads it. One test binary thus plays build A and build
/// B. A release build never reads it.
#[cfg(feature = "test-util")]
pub const BUILD_VAR: &str = "LPTR_TEST_HOLDER_BUILD";

/// The variable that makes the new image of a restart fail its load.
///
/// A test build reads it. A test then meets a new image that fails after
/// the exec. A release build never reads it.
#[cfg(feature = "test-util")]
pub const RESUME_FAIL_VAR: &str = "LPTR_TEST_HOLDER_RESUME_FAIL";

/// The variable that names the file of the descriptor list of a new image.
///
/// A test build reads it. At the start of the load, the new image writes
/// four lines into the file. The line `open` names every open descriptor.
/// The line `kept` names the descriptors of the holder state document and
/// the state pipe. The line `resume` names the state pipe. The line
/// `links` names the target and the close-on-exec flag (`c` or `n`) of
/// each open descriptor.
/// A release build never reads it.
#[cfg(feature = "test-util")]
pub const FD_LIST_VAR: &str = "LPTR_TEST_HOLDER_FD_LIST";

/// The variable that names the file of the descriptor list at the entry of
/// a new image.
///
/// A test build reads it. [`write_entry_descriptor_list`] writes the four
/// lines of [`FD_LIST_VAR`] into the file, before the call of [`resume`].
/// The line `kept` is empty. A test thus reads the open descriptors that a
/// new image holds before its load starts. A release build never reads it.
#[cfg(feature = "test-util")]
pub const ENTRY_FD_LIST_VAR: &str = "LPTR_TEST_HOLDER_ENTRY_FD_LIST";

/// The variable that makes the new image of a restart open one descriptor
/// of its own, with close-on-exec.
///
/// A test build reads it. The value is a descriptor number of 3 or more.
/// The new image opens `/dev/null` at that number with close-on-exec. It
/// does this at the start of the load, before the take of the state pipe.
/// A test thus meets a descriptor of the new image at a known number. The
/// Go runtime of the embedded overlay can be there or not. The image opens
/// nothing when the number is open already. A release build never reads
/// it.
#[cfg(feature = "test-util")]
pub const CLOEXEC_FD_VAR: &str = "LPTR_TEST_HOLDER_CLOEXEC_FD";

/// Open the descriptor of [`CLOEXEC_FD_VAR`] in the new image of a
/// restart.
///
/// No value owns the descriptor. It stays open until the process ends, as
/// a descriptor of the Go runtime does.
#[cfg(feature = "test-util")]
fn open_cloexec_hook() {
    let Some(target) = std::env::var(CLOEXEC_FD_VAR)
        .ok()
        .and_then(|value| value.parse::<RawFd>().ok())
        .filter(|target| *target >= 3)
    else {
        return;
    };
    open_cloexec_at(target);
}

/// Open `/dev/null` at the number `target`, with close-on-exec.
///
/// The call opens nothing when `target` is open already. No value owns
/// the new descriptor. It stays open until the process ends.
#[cfg(feature = "test-util")]
fn open_cloexec_at(target: RawFd) {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let Ok(null) = std::fs::File::open("/dev/null") else {
        return;
    };
    if null.as_raw_fd() == target {
        // The open itself took the lowest closed number, and that number
        // is `target`. The standard library opens each file with
        // close-on-exec. The file therefore stays open as it is.
        let _ = null.into_raw_fd();
        return;
    }
    // SAFETY: `fcntl` takes plain numbers and touches no memory of this
    // process. `F_DUPFD_CLOEXEC` gives the lowest closed number from
    // `target` up, so it closes no descriptor of another owner. The copy
    // has close-on-exec.
    let copy = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, target) };
    if copy != -1 && copy != target {
        // SAFETY: the number `target` was open, so the call gave a higher
        // number. This function opened that copy and closes it once.
        unsafe {
            libc::close(copy);
        }
    }
}

/// The variable that sends SIGTERM to the new image at the start of its
/// load.
///
/// A test build reads it. The signal waits, blocked, until the new image
/// has its handlers. A release build never reads it.
#[cfg(feature = "test-util")]
pub const RESUME_SIGTERM_VAR: &str = "LPTR_TEST_HOLDER_RESUME_SIGTERM";

/// The variable that names the hold file of the old image of a restart.
///
/// A test build reads it. After the start of the state keeper, the old
/// image writes the file. It then waits until the file is gone, at most
/// [`EXEC_HOLD_BOUND`], and goes on to the exec. A test thus acts between
/// the export and the exec. A release build never reads it.
#[cfg(feature = "test-util")]
pub const EXEC_HOLD_VAR: &str = "LPTR_TEST_HOLDER_EXEC_HOLD";

/// The longest wait of the hold of [`EXEC_HOLD_VAR`].
#[cfg(feature = "test-util")]
const EXEC_HOLD_BOUND: Duration = Duration::from_secs(10);

/// Run the hold of [`EXEC_HOLD_VAR`] in the old image of a restart.
#[cfg(feature = "test-util")]
async fn exec_hold() {
    let Some(path) = std::env::var_os(EXEC_HOLD_VAR).map(PathBuf::from) else {
        return;
    };
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let deadline = tokio::time::Instant::now() + EXEC_HOLD_BOUND;
    while path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The variable that names the folder of the attach holds.
///
/// A test build reads it. A test arms the hold of a session with an empty
/// file of the session name in that folder. At the start of that session,
/// the holder writes the ID selector of the session into the file. Before
/// an attach of that selector looks its session up, the holder writes
/// `held` into the file. It then waits until the file is gone, at most
/// [`ATTACH_HOLD_BOUND`], and goes on to the lookup. A test thus ends a
/// session between the attach request and its lookup. The hold also runs
/// when the session ended before the attach came. An attach of a session
/// with no file runs with no hold. A release build never reads it.
#[cfg(feature = "test-util")]
pub const ATTACH_HOLD_VAR: &str = "LPTR_TEST_HOLDER_ATTACH_HOLD";

/// The longest wait of the hold of [`ATTACH_HOLD_VAR`].
///
/// The bound is longer than the waits of a test that holds an attach.
/// The test thus meets its own bound first.
#[cfg(feature = "test-util")]
const ATTACH_HOLD_BOUND: Duration = Duration::from_secs(30);

/// Arm the hold of the new session `session` of the name `name`.
///
/// When a test armed the hold file of `name`, write the ID selector of
/// `session` into it.
#[cfg(feature = "test-util")]
fn note_attach_hold(name: &str, session: &str) {
    let Some(folder) = std::env::var_os(ATTACH_HOLD_VAR).map(PathBuf::from) else {
        return;
    };
    let path = folder.join(name);
    if path.is_file() {
        let _ = std::fs::write(&path, crate::session_msg::id_selector(session));
    }
}

/// Run the hold of [`ATTACH_HOLD_VAR`] for the attach of `selector`.
#[cfg(feature = "test-util")]
async fn attach_hold(selector: &str) {
    let Some(folder) = std::env::var_os(ATTACH_HOLD_VAR).map(PathBuf::from) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&folder) else {
        return;
    };
    let Some(path) = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| std::fs::read(path).is_ok_and(|text| text == selector.as_bytes()))
    else {
        return;
    };
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let deadline = tokio::time::Instant::now() + ATTACH_HOLD_BOUND;
    while path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Run the test hooks of a new image at the start of its load.
#[cfg(feature = "test-util")]
fn resume_hooks(document: &StateDocument, resume_fd: RawFd) {
    let mut kept = document.descriptors();
    kept.push(resume_fd);
    list_descriptors(&kept, resume_fd);
    if std::env::var_os(RESUME_SIGTERM_VAR).is_some() {
        // SAFETY: `kill` and `getpid` take plain numbers and touch no
        // memory of this process.
        unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM);
        }
    }
}

/// Write the descriptor list of [`FD_LIST_VAR`], with the kept numbers
/// `kept` and the state pipe `resume_fd`.
///
/// The resume writes it at the start of its load. A refused take of the
/// state pipe writes it too, with no kept number.
#[cfg(feature = "test-util")]
fn list_descriptors(kept: &[RawFd], resume_fd: RawFd) {
    write_descriptor_list(FD_LIST_VAR, kept, resume_fd);
}

/// Write the open descriptors of a new image at its entry, for a test.
///
/// The command that starts a new image calls this before [`resume`]. A
/// descriptor that the resume opens too early is thus not in the list.
/// `resume_fd` is the number of the state pipe. The call writes nothing
/// when [`ENTRY_FD_LIST_VAR`] is not set.
#[cfg(feature = "test-util")]
pub fn write_entry_descriptor_list(resume_fd: RawFd) {
    write_descriptor_list(ENTRY_FD_LIST_VAR, &[], resume_fd);
}

/// Write the descriptor list into the file that the variable `var` names.
/// The list holds the kept numbers `kept` and the state pipe `resume_fd`.
///
/// The call writes nothing when the variable is not set.
#[cfg(feature = "test-util")]
fn write_descriptor_list(var: &str, kept: &[RawFd], resume_fd: RawFd) {
    if let Some(path) = std::env::var_os(var) {
        let words = |fds: &[i32]| fds.iter().map(i32::to_string).collect::<Vec<_>>().join(" ");
        let mut kept = kept.to_vec();
        kept.sort_unstable();
        let open = open_descriptors();
        // The third line names the target of each open descriptor, for the
        // record of a failed case.
        let links: Vec<String> = open
            .iter()
            .map(|fd| {
                let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                let flag = if restart::cloexec(*fd).unwrap_or(false) {
                    "c"
                } else {
                    "n"
                };
                format!("{fd}={target}:{flag}")
            })
            .collect();
        let text = format!(
            "open {}\nkept {}\nresume {resume_fd}\nlinks {}\n",
            words(&open),
            words(&kept),
            links.join(" ")
        );
        let _ = std::fs::write(path, text);
    }
}

/// The open descriptors of this process, for a test hook.
///
/// The list leaves out the descriptor of the read of the list itself.
#[cfg(feature = "test-util")]
fn open_descriptors() -> Vec<i32> {
    let folder = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    // The read of the folder ends before the check, so its own descriptor
    // is closed then.
    let names: Vec<i32> = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let mut fds: Vec<i32> = names
        .into_iter()
        .filter(|fd| {
            // SAFETY: `fcntl` takes plain numbers and touches no memory. A
            // closed descriptor gives an error.
            unsafe { libc::fcntl(*fd, libc::F_GETFD) != -1 }
        })
        .collect();
    fds.sort_unstable();
    fds
}

/// The build text that this holder image names. It goes in the `hello`,
/// in the state document, and in the answer of a restart.
///
/// A test build takes the text of [`BUILD_VAR`] when it holds one.
pub fn holder_build() -> String {
    #[cfg(feature = "test-util")]
    if let Some(build) = std::env::var(BUILD_VAR)
        .ok()
        .filter(|build| !build.is_empty())
    {
        return build;
    }
    socket::BUILD.to_string()
}

/// The step word of the binary check in the log line of a failed
/// restart.
const STEP_BINARY_CHECK: &str = "binary_check";
/// The step word of the state check.
const STEP_STATE_CHECK: &str = "state_check";
/// The step word of the quiesce.
const STEP_QUIESCE: &str = "quiesce";
/// The step word of the start of the state keeper.
const STEP_STATE_KEEPER: &str = "state_keeper";
/// The step word of the kept descriptors and the signal block.
const STEP_DESCRIPTORS: &str = "descriptors";
/// The step word of the exec of the new image.
const STEP_EXEC: &str = "exec";
/// The step word of a stop signal that came during the restart.
const STEP_STOP_SIGNAL: &str = "stop_signal";

/// One step of a restart in place that failed, with its error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RestartFailure {
    /// The step word.
    step: &'static str,
    /// The error code of the session protocol.
    code: &'static str,
}

impl RestartFailure {
    /// Name one failed step and its code.
    fn new(step: &'static str, code: &'static str) -> Self {
        Self { step, code }
    }

    /// Write the one `warn` line of the failed restart. It names the step,
    /// the code, and the count of the open `connections`. These are the
    /// attach connections and the watch connections.
    fn log(self, connections: usize) {
        lptr_log::emit!(
            lptr_log::catalog::HOLDER_RESTART_FAILED,
            step = self.step,
            code = self.code,
            connections = connections
        );
    }
}

/// Run the binary check and the state check of a restart in place.
async fn restart_checks(holder: &Holder, exe: &Path) -> Result<(), RestartFailure> {
    let data_dir = holder
        .data_dir
        .as_deref()
        .and_then(|dir| std::path::absolute(dir).ok())
        .unwrap_or_default();
    restart::check_binary(exe).map_err(|code| RestartFailure::new(STEP_BINARY_CHECK, code))?;
    restart::check_state(exe, &data_dir)
        .await
        .map_err(|error| RestartFailure::new(STEP_STATE_CHECK, error.code()))
}

/// Serve the dry run of one `holder_restart`: the checks alone.
///
/// The call sets no restart flag, sends no restart event, and runs no
/// quiesce. While a restart runs, it answers `restart_running`. Else it
/// answers `holder_restart_checked` with the result, then the sessions of
/// both kinds in the split form.
async fn serve_restart_check(holder: &Arc<Holder>, mut stream: UnixStream, exe: PathBuf) {
    if holder.restarting.load(Ordering::SeqCst) {
        send(&mut stream, &error(ERR_RESTART_RUNNING)).await;
        return;
    }
    let checked = restart_checks(holder, &exe).await;
    let answer = SessionMsg::HolderRestartChecked {
        passed: checked.is_ok(),
        code: checked.err().map(|failure| failure.code.to_string()),
        running: None,
        before: None,
        after: None,
        sessions: Vec::new(),
        more: false,
    };
    if !send(&mut stream, &answer).await {
        return;
    }
    if let Ok(parts) = split_sessions(HolderState::Running, holder.list()) {
        for part in parts {
            if !send(&mut stream, &part).await {
                return;
            }
        }
    }
}

/// Serve one `holder_restart`. The call runs steps 1 to 3 of the restart in
/// place. They are the restart flag, the binary check, and the state check.
///
/// A second restart while the flag is set gets `restart_running`. A
/// failed check answers its code, and the old holder serves on. With
/// `force`, a failed check stops the holder by the stop rule instead. The
/// answer is then `holder_stopped`, and every session ends. A passing check
/// hands the connection to the serve loop for the rest of the steps.
async fn serve_restart(holder: &Arc<Holder>, mut stream: UnixStream, exe: PathBuf, force: bool) {
    if holder.restarting.swap(true, Ordering::SeqCst) {
        send(&mut stream, &error(ERR_RESTART_RUNNING)).await;
        return;
    }
    if let Err(failure) = restart_checks(holder, &exe).await {
        failure.log(holder.open_connections());
        let code = failure.code;
        if force {
            holder.decide_stop(true, false);
            let answer = SessionMsg::HolderStopped {
                stopped: true,
                running: None,
                sessions: Vec::new(),
                more: false,
            };
            send(&mut stream, &answer).await;
            holder.request_stop();
            return;
        }
        holder.restarting.store(false, Ordering::SeqCst);
        send(&mut stream, &error(code)).await;
        return;
    }
    let sender = holder
        .restarts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let handed = match sender {
        Some(sender) => sender
            .send(RestartRequest { stream, exe, force })
            .await
            .map_err(|refused| refused.0.stream),
        None => Err(stream),
    };
    if let Err(mut stream) = handed {
        holder.restarting.store(false, Ordering::SeqCst);
        send(&mut stream, &error(ERR_RESTART_FAILED)).await;
    }
}

/// Run the new image of a restart in place.
///
/// The call takes `resume_fd`, the read end of the pipe of the state
/// keeper, as [`inherit::Inherited::take`] takes each document number. A
/// closed number or a number with close-on-exec refuses the load. It then
/// reads the holder state document from the pipe. It refuses a document
/// that names `resume_fd`. It then takes every descriptor of the document
/// as an owned value (see [`inherit::Inherited`]), with the same refusals. It then checks the kind of each descriptor (see
/// [`inherit::check_descriptors`]), and it sets close-on-exec on each one
/// again. It proves each process of the document and the state keeper a
/// child of this process (see [`inherit::check_processes`]). A failed check
/// or flag refuses the load too. It then reaps the state keeper within
/// [`restart::KEEPER_REAP_BOUND`]. Only then does it build its runtime and
/// its signal handlers. It unblocks SIGTERM and SIGINT, which the old image
/// blocked. It rebuilds every session from the owned descriptors, reaps
/// the adopted processes, and answers `holder_restarted` on the request
/// connection. It then serves as [`run`] does.
///
/// A failure of the load ends the call with [`HolderError::Restore`]. Its
/// text names the code of the refusal. The caller then ends the process
/// with one error line and exit code 1.
///
/// # Safety
///
/// The call runs on the main thread before this program starts a thread
/// of its own. The Go runtime of the embedded overlay may run threads
/// already. Each descriptor of such a thread, and each descriptor that
/// this process opened before the call, has close-on-exec set. No value of
/// this process owns `resume_fd` or an open document number without
/// close-on-exec. The exec of a restart gives exactly that. The take refuses
/// `resume_fd` and each document number with the flag (see
/// [`inherit::Inherited::take`]).
pub unsafe fn resume(
    data_dir: &Path,
    resume_fd: RawFd,
    keeper_pid: i32,
) -> Result<(), HolderError> {
    #[cfg(feature = "test-util")]
    open_cloexec_hook();
    // The state pipe goes through the take as each descriptor of the
    // document does. A number with close-on-exec belongs to this image,
    // such as a descriptor of the Go runtime, and keeps its owner.
    // SAFETY: the take owns `resume_fd` only when it is open without
    // close-on-exec. The contract of this call gives such a number no other
    // owner.
    let taken = unsafe { inherit::Inherited::take(&[resume_fd]) };
    let mut pipe = match taken {
        Ok(mut taken) => std::fs::File::from(taken.remove(resume_fd)?),
        Err(refused) => {
            #[cfg(feature = "test-util")]
            list_descriptors(&[], resume_fd);
            return Err(refused);
        }
    };
    let document = StateDocument::read(&mut pipe)
        .and_then(|document| {
            document.refuse_descriptor(resume_fd)?;
            Ok(document)
        })
        .map_err(|refused| HolderError::Restore {
            reason: format!("{refused} ({})", refused.code()),
        })?;
    #[cfg(feature = "test-util")]
    resume_hooks(&document, resume_fd);
    // Each descriptor of the document becomes an owned value before the
    // runtime opens a descriptor of its own. A closed number thus refuses
    // the load, and it never reaches a descriptor of the runtime.
    // SAFETY: the decode refused a number below 3, a number that two
    // entries name, and the number of the pipe. The take refuses a number
    // with close-on-exec. The contract of this call gives each other open
    // number no other owner.
    let mut inherited = unsafe { inherit::Inherited::take(&document.descriptors())? };
    inherit::check_descriptors(&document, &inherited, data_dir)?;
    inherit::check_processes(&document, keeper_pid)?;
    // The flag stays on each descriptor through the import, so every
    // descriptor that stays open after it has close-on-exec.
    inherited.set_cloexec()?;
    // The keeper of this restart wrote its last byte. The image reaps it
    // now, with no gate, so no later restart can leave it behind.
    restart::reap_keeper(keeper_pid);
    let lock = socket::HolderLock::from_fd(inherited.remove(document.lock_fd)?);
    let listener = inherited.remove(document.listener_fd)?;
    let request = inherited.remove(document.request_fd)?;
    drop(pipe);
    #[cfg(feature = "test-util")]
    if std::env::var_os(RESUME_FAIL_VAR).is_some() {
        return Err(HolderError::Restore {
            reason: format!("the test variable fails the load ({ERR_RESTART_FAILED})"),
        });
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| HolderError::Io {
            context: "build the holder runtime".to_string(),
            source,
        })?;
    let result = runtime.block_on(async {
        let mut terminate = signal(SignalKind::terminate()).map_err(|source| HolderError::Io {
            context: "listen for SIGTERM".to_string(),
            source,
        })?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| HolderError::Io {
            context: "listen for SIGINT".to_string(),
            source,
        })?;
        // The handlers exist, so a signal now ends the new image in order.
        restart::block_stop_signals(false).map_err(|source| HolderError::Io {
            context: "unblock SIGTERM and SIGINT".to_string(),
            source,
        })?;
        let stop = async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        let listener = socket::inherited_listener(listener, &lock)?;
        let request = std::os::unix::net::UnixStream::from(request);
        let mut request = request
            .set_nonblocking(true)
            .and_then(|()| UnixStream::from_std(request))
            .map_err(|source| HolderError::Io {
                context: "take the connection of the restart".to_string(),
                source,
            })?;
        let activated = document.activated;
        let before = document.writer_build.clone();
        let quiesced = document.quiesced_millis;
        let sessions = u32::try_from(document.sessions.len()).unwrap_or(u32::MAX);
        let holder = Holder::for_this_user(data_dir);
        let reaper = Arc::new(adopt::Reaper::new());
        for pid in &document.stopped_shells {
            let _ = reaper.adopt(*pid);
        }
        holder.import_state(document, &mut inherited, |pid| reaper.adopt(pid))?;
        // A descriptor that no part of the import took closes here.
        drop(inherited);
        tokio::spawn({
            let reaper = Arc::clone(&reaper);
            let gate = Arc::clone(holder.gate());
            async move { reaper.run(gate).await }
        });
        let after = holder_build();
        let millis = now_millis().saturating_sub(quiesced);
        let answer = SessionMsg::HolderRestarted {
            before: before.clone(),
            after: after.clone(),
            sessions,
            millis,
            running: None,
            forced: None,
        };
        send(&mut request, &answer).await;
        drop(request);
        lptr_log::emit!(
            lptr_log::catalog::HOLDER_RESTARTED,
            before = before,
            after = after,
            sessions = sessions,
            millis = millis
        );
        let kept = KeptHolder {
            lock_fd: lock.raw_fd(),
            activated,
        };
        let result = serve_with(listener, holder, service_uid(), stop, Some(kept)).await;
        if !activated {
            socket::remove_socket(data_dir);
        }
        drop(lock);
        result
    });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    result
}

/// Run the session holder of one data directory.
///
/// The call first takes the socket that systemd passed, if any (see
/// [`activation`]). It removes the activation variables of systemd from
/// the environment, so no shell inherits them. A passed socket that fails
/// its check ends the call with [`HolderError::Activation`].
///
/// The call then takes the holder lock. When another holder holds it,
/// the call returns at once without an error. The lock decides a race of
/// two starts, and the loser exits quietly. The winner binds the socket,
/// or takes the socket of systemd, and serves until SIGTERM or SIGINT. At
/// the end it closes every pty. A holder that bound its socket then
/// removes the socket file while it still holds the lock. An activated
/// holder keeps the file: the socket unit owns it.
///
/// The call builds its own runtime, so the caller runs it outside one.
///
/// # Safety
///
/// The call changes the environment of the process before it starts the
/// runtime. No other thread of the process may read or write the
/// environment during the call. The holder command calls it on the main
/// thread, before this program starts a thread of its own. The Go runtime
/// of the embedded overlay may run threads already. The caller first waits
/// for its package init, which writes the environment, with one exported
/// Go call. After that init, no Go code of the holder writes it.
pub unsafe fn run(data_dir: &Path) -> Result<(), HolderError> {
    // SAFETY: the caller guarantees that no other thread reads or writes
    // the environment. The runtime and its threads start after this.
    let inherited = unsafe { activation::take(data_dir)? };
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
        serve_user_until(data_dir, None, inherited, stop).await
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
    serve_user_until(data_dir, None, None, stop).await
}

/// Serve the holder of one data directory for a chosen user. Test use
/// only.
///
/// The call works as [`serve_until`] does. The holder starts every shell
/// and every exec child with the login shell, the home, and the name of
/// `user`. A case thus gives its children a home of its own. `None`
/// takes the passwd entry of this process, as [`serve_until`] does.
#[cfg(any(test, feature = "test-util"))]
pub async fn serve_as_until(
    data_dir: &Path,
    user: LoginShell,
    stop: impl Future<Output = ()>,
) -> Result<(), HolderError> {
    serve_user_until(data_dir, Some(user), None, stop).await
}

/// Take the lock, serve until `stop` ends, and remove the socket.
///
/// `inherited` is the listening socket of systemd. With it, the holder
/// binds no socket and removes no socket file.
async fn serve_user_until(
    data_dir: &Path,
    user: Option<LoginShell>,
    inherited: Option<OwnedFd>,
    stop: impl Future<Output = ()>,
) -> Result<(), HolderError> {
    socket::ensure_data_dir(data_dir)?;
    let Some(lock) = socket::take_lock(data_dir)? else {
        return Ok(());
    };
    let holder = match user {
        Some(user) => Holder::new(user, Some(data_dir.to_path_buf())),
        None => Holder::for_this_user(data_dir),
    };
    let activated = inherited.is_some();
    let listener = match inherited {
        Some(fd) => socket::inherited_listener(fd, &lock),
        None => socket::bind(data_dir, &lock),
    };
    let kept = KeptHolder {
        lock_fd: lock.raw_fd(),
        activated,
    };
    let result = match listener {
        Ok(listener) => serve_with(listener, holder, service_uid(), stop, Some(kept)).await,
        Err(error) => Err(error),
    };
    // The socket unit owns the file of an activated holder
    // (systemd.socket(5), `Accept=`).
    if !activated {
        socket::remove_socket(data_dir);
    }
    drop(lock);
    result
}

/// Accept connections until `stop` ends, then close the listener and
/// every pty.
///
/// A decided `holder_stop` ends the loop too (see
/// [`Holder::request_stop`]). Each attached client then gets
/// `holder_lost`.
///
/// The drop of the listener closes the descriptor only. The holder never
/// calls `shutdown(2)` on it, so the copy of systemd stays usable.
#[cfg(test)]
async fn serve(
    listener: tokio::net::UnixListener,
    holder: Arc<Holder>,
    expected_uid: u32,
    stop: impl Future<Output = ()>,
) -> Result<(), HolderError> {
    serve_with(listener, holder, expected_uid, stop, None).await
}

/// Serve as [`serve`] does, with the restart in place.
///
/// A restart that passed its checks reaches this loop. The loop then
/// accepts no connection until the restart ends. A restart that execs
/// the new image never returns. A restart that fails answers its error,
/// clears the restart flag, and the loop accepts again. Without `kept`,
/// every restart fails with `restart_failed`.
async fn serve_with(
    listener: tokio::net::UnixListener,
    holder: Arc<Holder>,
    expected_uid: u32,
    stop: impl Future<Output = ()>,
    kept: Option<KeptHolder>,
) -> Result<(), HolderError> {
    let mut connections = JoinSet::new();
    let (restart_tx, mut restart_rx) = mpsc::channel(1);
    *holder
        .restarts
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(restart_tx);
    tokio::pin!(stop);
    let requested = loop {
        tokio::select! {
            _ = &mut stop => break false,
            () = holder.stop.notified() => break true,
            Some(request) = restart_rx.recv() => {
                let RestartRequest { mut stream, exe, force } = request;
                // A stop signal of the restart time ends the old holder
                // after the undo. The poll reads it once and never again.
                let mut signalled = false;
                let mut stopped = || {
                    if !signalled {
                        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                        signalled = stop.as_mut().poll(&mut context).is_ready();
                    }
                    signalled
                };
                let failure = match kept {
                    Some(kept) => {
                        holder
                            .restart_in_place(&listener, kept, &mut stream, &exe, &mut stopped)
                            .await
                    }
                    None => RestartFailure::new(STEP_EXEC, ERR_RESTART_FAILED),
                };
                let signalled = stopped();
                failure.log(holder.open_connections());
                if force && !signalled {
                    // With `force`, a failed step stops the old holder by the
                    // stop rule, as a failed check does.
                    holder.decide_stop(true, false);
                    let answer = SessionMsg::HolderStopped {
                        stopped: true,
                        running: None,
                        sessions: Vec::new(),
                        more: false,
                    };
                    send(&mut stream, &answer).await;
                    break true;
                }
                send(&mut stream, &error(failure.code)).await;
                holder.restarting.store(false, Ordering::SeqCst);
                if signalled {
                    break false;
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve_connection(Arc::clone(&holder), stream, expected_uid));
                }
                Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            },
            // Collect the tasks that ended, so the set stays small.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    };
    // No connect waits for an answer while the panes close. Under the
    // socket unit this closes the descriptor of the holder alone.
    drop(listener);
    // The stop rule of a terminal session: close the pty, send no signal.
    // After a `holder_stop` each attached client reads `holder_lost`, not
    // the end of its session.
    if requested {
        holder.close_all_lost().await;
    } else {
        holder.close_all().await;
    }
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
    let Ok(agreed) =
        socket::exchange_hello_as(&mut stream, holder_protocol(), &holder_build()).await
    else {
        return;
    };
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, socket::read_msg(&mut stream)).await {
        Ok(Ok(request)) => request,
        _ => return,
    };
    // A one-shot request passes the gate of the holder. During the quiesce
    // of a restart it gets `restart_running` and does not run.
    let pass = if one_shot(&request) {
        match holder.gate.try_request() {
            Some(pass) => Some(pass),
            None => {
                send(&mut stream, &error(ERR_RESTART_RUNNING)).await;
                return;
            }
        }
    } else {
        None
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
        // A message of a later version than the connection never runs.
        // A Service of this build refuses it before the send, so only
        // another client reaches this answer.
        ref request if request.needs_version() > agreed.version => {
            send(&mut stream, &error(ERR_HOLDER_VERSION)).await;
        }
        SessionMsg::SessionNew {
            name,
            cwd,
            shell,
            cols,
            rows,
            attach,
            controller,
            kind,
            agent,
            program,
        } => {
            let request = NewSession {
                name,
                cwd,
                shell,
                cols,
                rows,
                creator: controller.unwrap_or_else(unknown_controller),
                kind,
                agent,
                program,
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
            #[cfg(feature = "test-util")]
            note_attach_hold(&started.name, &started.session);
            let answer = SessionMsg::SessionStarted {
                session: started.session,
                name: started.name,
                pane: started.pane,
            };
            let answered = send(&mut stream, &answer).await;
            // The start ends with its answer. The attach that follows is
            // no one-shot request.
            drop(pass);
            #[cfg(test)]
            tests::pause_after_answer(&holder, &answer).await;
            // The creator joins with the size of its request, so that size
            // comes back when a later client leaves.
            if answered && let Some(creator) = creator {
                attach_client(creator, stream, false, false, Some((cols, rows))).await;
            }
        }
        // An attach with `rejoin` takes back the client slot of a restart
        // (see `Holder::register` and `PaneCmd::Attach`).
        SessionMsg::SessionAttach {
            session,
            cols,
            rows,
            control,
            controller,
            rejoin,
        } => {
            let size = cols.zip(rows);
            if let Some((cols, rows)) = size
                && let Err(refused) = check_pane_size(cols, rows)
            {
                send(&mut stream, &error(refused.code())).await;
                return;
            }
            let kind = if control {
                ClientKind::Control
            } else {
                ClientKind::Interactive
            };
            let controller = controller.unwrap_or_else(unknown_controller);
            #[cfg(feature = "test-util")]
            attach_hold(&session).await;
            match holder.register(&session, controller, kind, rejoin) {
                Ok(client) => attach_client(client, stream, control, rejoin.is_some(), size).await,
                Err(code) => {
                    send(&mut stream, &error(code)).await;
                }
            }
        }
        SessionMsg::SessionShow { session, .. } => {
            let Some((summary, clients, children)) = holder.show(&session) else {
                send(&mut stream, &error(ERR_SESSION_NOT_FOUND)).await;
                return;
            };
            let Ok(parts) = split_session_info(summary, clients, children) else {
                return;
            };
            for part in parts {
                if !send(&mut stream, &part).await {
                    return;
                }
            }
        }
        SessionMsg::HolderRestart {
            exe, dry_run: true, ..
        } => {
            serve_restart_check(&holder, stream, PathBuf::from(exe)).await;
        }
        SessionMsg::HolderRestart { exe, force, .. } => {
            serve_restart(&holder, stream, PathBuf::from(exe), force).await;
        }
        SessionMsg::HolderStop { force, dry_run } => {
            let (list, stop) = holder.decide_stop(force, dry_run);
            // The decision stands also when the list does not reach the
            // client. The stop runs after the answer in each case.
            if let Ok(parts) = split_sessions(HolderState::Running, list) {
                for part in parts {
                    if !send(&mut stream, &part).await {
                        break;
                    }
                }
            }
            let answer = SessionMsg::HolderStopped {
                stopped: stop,
                running: None,
                sessions: Vec::new(),
                more: false,
            };
            send(&mut stream, &answer).await;
            if stop {
                holder.request_stop();
            }
        }
        SessionMsg::SessionStop { session, .. } => {
            let answer = match holder.stop_session(&session).await {
                Ok((session, shell_end)) => SessionMsg::SessionStopped { session, shell_end },
                Err(code) => error(code),
            };
            send(&mut stream, &answer).await;
        }
        SessionMsg::ExecStart {
            session,
            run_async,
            words,
            cwd,
            controller,
        } => {
            let request = ChildRequest {
                selector: session,
                run_async,
                words,
                cwd,
                controller: controller.unwrap_or_else(unknown_controller),
            };
            // A start request always passes the gate (see `one_shot`).
            if let Some(pass) = pass {
                job::serve_exec(holder, stream, request, pass).await;
            }
        }
        SessionMsg::ExecResult { handle, .. } => job::serve_result(holder, stream, &handle).await,
        SessionMsg::Watch {} => serve_watch(&holder, stream, agreed.version).await,
        SessionMsg::ChildStop { id } => {
            let answer = match holder.stop_child(&id).await {
                Ok(end) => SessionMsg::ChildStopped { id, end },
                Err(code) => error(code),
            };
            send(&mut stream, &answer).await;
        }
        first @ SessionMsg::SessionInput { .. } => {
            serve_input(&holder, stream, first, pass).await;
        }
        _ => {}
    }
}

/// Whether a request is a one-shot request: it ends with its answer.
///
/// The quiesce of a restart in place waits for each one-shot request in
/// flight. A start of a session or an exec child ends with its answer
/// too. An attach, a watch feed, and a restart are no one-shot request.
/// A read of a result passes the gate only when its result is there (see
/// [`job::serve_result`]).
fn one_shot(request: &SessionMsg) -> bool {
    matches!(
        request,
        SessionMsg::SessionList { .. }
            | SessionMsg::SessionNew { .. }
            | SessionMsg::SessionShow { .. }
            | SessionMsg::SessionStop { .. }
            | SessionMsg::ExecStart { .. }
            | SessionMsg::ChildStop { .. }
            | SessionMsg::SessionInput { .. }
            | SessionMsg::HolderStop { .. }
    )
}

/// Serve the key-sequence inputs of one connection, in order.
///
/// Each `session_input` gets its answer before the holder reads the next
/// message. The answer is `session_input_done`, or an `error` with
/// [`ERR_INPUT_STALLED`] or [`ERR_SESSION_NOT_FOUND`]. The connection
/// ends at any other message, at its close, and when no next message
/// comes within [`REQUEST_TIMEOUT`]. The input needs no client, so no
/// attach, no size change, and no `session_changed` event comes from it.
async fn serve_input(
    holder: &Arc<Holder>,
    mut stream: UnixStream,
    first: SessionMsg,
    pass: Option<restart::GatePass>,
) {
    let mut next = Some(first);
    let mut pass = pass;
    while let Some(SessionMsg::SessionInput { session, data }) = next.take() {
        // Each input is a one-shot request of its own.
        let Some(running) = pass.take().or_else(|| holder.gate.try_request()) else {
            send(&mut stream, &error(ERR_RESTART_RUNNING)).await;
            return;
        };
        let answer = match holder.input(&session, data).await {
            Ok(session) => SessionMsg::SessionInputDone { session },
            Err(code) => error(code),
        };
        let answered = send(&mut stream, &answer).await;
        // The input ends with its answer. The wait for the next message
        // holds no restart.
        drop(running);
        if !answered {
            return;
        }
        next = match tokio::time::timeout(REQUEST_TIMEOUT, socket::read_msg(&mut stream)).await {
            Ok(Ok(message)) => Some(message),
            _ => None,
        };
    }
}

/// Serve the watch feed of the registry mirror on one connection.
///
/// The feed starts with the list, split as a list answer. The list holds
/// every session, every running exec child, and every end record. An event then
/// follows each change of the table, in order. The peer sends only
/// `child_end_seen` after its `watch`. Each one confirms one end record.
/// Any other message, and the end of the connection, end the feed. A peer
/// that falls behind by [`table::WATCH_BACKLOG`] events loses the feed
/// after the events that wait. A feed of
/// [`socket::WATCH_LAGGED_VERSION`] or later then gets one notice before
/// the close: `error` with the code
/// [`ERR_WATCH_LAGGED`](crate::session_msg::ERR_WATCH_LAGGED). The Service thus
/// tells a lag close from the end of the holder. It keeps its rows and
/// opens a new feed at once. A holder that cannot set up the feed also
/// closes it. A feed of [`socket::WATCH_FAILED_VERSION`] or later first
/// gets `error` with the code [`ERR_WATCH_FAILED`] in place of the list.
/// A live holder thus closes a feed only with a notice.
///
/// The peer confirms each end that it read, also after the holder ended
/// the feed. The read of those confirmations thus goes on until the peer
/// closes, within [`DRAIN_BOUND`]. A new watch waits until the earlier
/// connections ended, within [`WATCH_TURN_BOUND`]. Its list then holds no
/// record that the peer confirmed on an earlier feed.
///
/// `version` is the holder protocol version of the connection. A feed of
/// [`socket::SESSION_CHANGED_VERSION`] or later also gets
/// `session_changed` at each attach and each detach.
async fn serve_watch(holder: &Arc<Holder>, mut stream: UnixStream, version: u32) {
    let mut open = holder.watch_open.subscribe();
    let _ = tokio::time::timeout(WATCH_TURN_BOUND, open.wait_for(|count| *count == 0)).await;
    let _open = WatchOpen::start(&holder.watch_open);
    let queue = ClientQueue::new();
    let watched = {
        let mut table = holder.table();
        if *holder.restart_notice.borrow() {
            None
        } else {
            Some(table.watch(Arc::clone(&queue), version))
        }
    };
    // A watch after the restart event gets the event alone. The Service
    // then opens its feed on the new image.
    let Some(watched) = watched else {
        if version >= socket::RESTART_VERSION {
            send(&mut stream, &SessionMsg::HolderRestarting { client: None }).await;
        }
        return;
    };
    let Ok(watcher) = watched else {
        if version >= socket::WATCH_FAILED_VERSION {
            send(&mut stream, &error(ERR_WATCH_FAILED)).await;
        }
        return;
    };
    let (mut reader, writer) = stream.into_split();
    let mut writer_task = tokio::spawn(write_queue(Arc::clone(&queue), writer));
    let confirming = Arc::clone(holder);
    let mut reader_task = tokio::spawn(async move {
        while let Ok(SessionMsg::ChildEndSeen { id }) = socket::read_msg(&mut reader).await {
            confirming.table().confirm_end(&id);
        }
    });
    tokio::select! {
        _ = &mut writer_task => {
            // The holder ended the feed. The peer still confirms the ends
            // that it read before the end of the feed.
            holder.table().unwatch(watcher);
            let _ = tokio::time::timeout(DRAIN_BOUND, &mut reader_task).await;
        }
        _ = &mut reader_task => writer_task.abort(),
    }
    reader_task.abort();
    holder.table().unwatch(watcher);
    queue.close();
}

/// One open watch connection in the count of the holder.
///
/// The count goes up at the start and down at the drop, on every path.
struct WatchOpen<'a>(&'a tokio::sync::watch::Sender<usize>);

impl<'a> WatchOpen<'a> {
    /// Count one open watch connection.
    fn start(count: &'a tokio::sync::watch::Sender<usize>) -> Self {
        count.send_modify(|open| *open = open.saturating_add(1));
        Self(count)
    }
}

impl Drop for WatchOpen<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|open| *open = open.saturating_sub(1));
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
/// The other messages become commands of the pane task. After a
/// scrollback fetch, the next message waits until the answer left the
/// queue. A message out of order, and the end of the connection, end the
/// attach. Before the restart event, the end of the connection ends the
/// attach even while keys wait for room.
///
/// `rejoin` takes back the slot of the client ID after a restart (see
/// [`PaneCmd::Attach`]). The restart event is the last event of a queue
/// that the pane closed for a restart. When the writer task ends first, the
/// attach then reads the connection to its end (see [`drain_attach`]). When
/// the reader sees a silent end first, the attach ends there, with no
/// drain. In both orders the slot stays.
async fn attach_client(
    registration: Registration,
    stream: UnixStream,
    control: bool,
    rejoin: bool,
    size: Option<(u16, u16)>,
) {
    let pane = &registration.pane;
    let (mut reader, writer) = stream.into_split();
    let client = registration.client;
    let queue = ClientQueue::new();
    let (ack, taken) = oneshot::channel();
    let attach = PaneCmd::Attach {
        id: client,
        control,
        rejoin,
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
            // The end of the writer comes first. When the relay closes its
            // write half after the restart event, both arms can be ready.
            // The drain then reads the end, and the slot stays.
            biased;
            // The pane closed the queue, and the writer sent the last
            // event. A frame that the reader held is no longer needed.
            // After the restart event the reader takes the rest.
            _ = &mut writer_task => {
                if queue.closed_for_restart() {
                    drain_attach(&registration, &mut reader, control, &queue).await;
                } else {
                    // The writer ended before any restart: a write failed,
                    // so the client is gone. Its slot leaves. A leave of a
                    // slot that is gone already does nothing.
                    let _ = pane.commands.send(PaneCmd::Leave { id: client, reason: None }).await;
                }
                break;
            }
            message = socket::read_msg(&mut reader) => {
                let mut fetched = None;
                let command = match message {
                    Ok(SessionMsg::Input { data, .. }) => {
                        if control {
                            queue.push_msg(&error(ERR_CONTROL_CLIENT));
                            continue;
                        }
                        if offer_keys(&pane.keys, data, reader.as_ref(), &queue).await {
                            continue;
                        }
                        // The client closed its connection while its keys
                        // waited. It leaves without an answer.
                        PaneCmd::Leave { id: client, reason: None }
                    }
                    Ok(SessionMsg::Resize { cols, rows }) => PaneCmd::Resize { id: client, cols, rows },
                    Ok(SessionMsg::Scrollback { id: request, start, count, .. }) => {
                        let (done, mark) = oneshot::channel();
                        fetched = Some(mark);
                        PaneCmd::Scrollback { id: client, request, start, count, done }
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
                // After the restart event the relay closes its write half
                // on purpose. The writer task can still run, so the end of
                // the connection can come first here. A silent end then
                // sends no leave, and the slot waits for its rejoin. The
                // writer task ends here too, so it holds no write half of
                // the connection. A relay closes its write half only after
                // it read the restart event, the last item of the queue. So
                // the writer has nothing more to send to such a relay.
                if silent_leave && queue.closed_for_restart() {
                    writer_task.abort();
                    break;
                }
                if pane.commands.send(command).await.is_err() {
                    // The pane task is gone. Its last events are in the
                    // queue, and the writer sends them.
                    queue.close();
                }
                if silent_leave {
                    writer_task.abort();
                    break;
                }
                // The next message of the client waits until the answer
                // of its fetch left the queue. A client thus holds at most
                // one answer in the holder, and a flood of fetches waits
                // in the connection.
                if let Some(mark) = fetched
                    && let Ok(mark) = mark.await
                {
                    tokio::select! {
                        _ = &mut writer_task => {
                            if queue.closed_for_restart() {
                                drain_attach(&registration, &mut reader, control, &queue).await;
                            } else {
                                // As above: the client is gone, and its slot
                                // leaves.
                                let _ = pane.commands.send(PaneCmd::Leave { id: client, reason: None }).await;
                            }
                            break;
                        }
                        () = queue.wait_taken(mark) => {}
                    }
                }
            }
        }
    }
}

/// Read an attach connection to its end after the restart event.
///
/// The relay of the Service sends the bodies that it holds and then
/// closes its write half. The keys and the sizes still reach the pane, in
/// order. A detach makes the slot leave, so no rejoin takes it. A
/// `continue` ends the pause of the slot. A scrollback fetch gets no
/// answer here: the queue is closed. The relay of the Service answers
/// such a fetch with `restart_running` at the event. Any other message, and the end of the
/// connection, end the read. The slot of the client stays for its
/// rejoin.
async fn drain_attach(
    registration: &Registration,
    reader: &mut tokio::net::unix::OwnedReadHalf,
    control: bool,
    queue: &ClientQueue,
) {
    let pane = &registration.pane;
    let client = registration.client;
    loop {
        let command = match socket::read_msg(reader).await {
            Ok(SessionMsg::Input { data, .. }) => {
                if !control && !offer_keys(&pane.keys, data, reader.as_ref(), queue).await {
                    return;
                }
                continue;
            }
            Ok(SessionMsg::Resize { cols, rows }) => PaneCmd::Resize {
                id: client,
                cols,
                rows,
            },
            Ok(SessionMsg::Continue {}) => PaneCmd::Continue { id: client },
            Ok(SessionMsg::Detach {}) => PaneCmd::Leave {
                id: client,
                reason: None,
            },
            Ok(SessionMsg::Scrollback { .. }) => continue,
            _ => return,
        };
        let leaves = matches!(command, PaneCmd::Leave { .. });
        if pane.commands.send(command).await.is_err() || leaves {
            return;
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
/// After the restart event the relay closes its write half on purpose.
/// The keys of this message then still belong to the pane, so the wait
/// for room goes on. The quiesce bound still applies to the restart: a
/// pane that does not drain fails it with `input_stalled`.
///
/// The answer is false when the client closed its connection before the
/// restart event.
async fn offer_keys(
    keys: &tokio::sync::mpsc::Sender<Vec<u8>>,
    data: Vec<u8>,
    connection: &UnixStream,
    queue: &ClientQueue,
) -> bool {
    let permit = tokio::select! {
        // The send comes first, so a channel with room never sets up the
        // watch of the connection.
        biased;
        permit = keys.reserve() => permit,
        () = socket::peer_closed(connection) => {
            if !queue.closed_for_restart() {
                return false;
            }
            keys.reserve().await
        }
    };
    // A pane that ended gives an error. Its writer then ends the attach.
    if let Ok(permit) = permit {
        permit.send(data);
    }
    true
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
        #[cfg(test)]
        if queue.closed_for_restart() && queue.len() == 0 {
            tests::writer_lag().await;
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

    /// The message needs a later holder protocol version than the
    /// connection agreed. The holder runs an older build, and a restart
    /// of the holder gives the later version.
    #[error("the message needs holder protocol version {needed}, the connection agreed {agreed}")]
    NeedsVersion {
        /// The version that the message needs.
        needed: u32,
        /// The version of the connection.
        agreed: u32,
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

    /// Under the socket unit, no socket answers at the holder path. The
    /// Service starts no holder in that form, so the unit must run.
    #[error(
        "no socket of the unit {} answers at {}",
        activation::SOCKET_UNIT,
        path.display()
    )]
    UnitSocketMissing {
        /// The path of the holder socket.
        path: PathBuf,
    },

    /// The socket that systemd passed fails a check of the intake.
    #[error("the socket of systemd fails its check: {reason}")]
    Activation {
        /// What the check found.
        reason: String,
    },

    /// The start of a holder could not plan the close of the inherited
    /// descriptors.
    #[error("the holder start cannot close the inherited descriptors: {0}")]
    Descriptors(#[source] SpawnError),

    /// A part of the holder state document does not load.
    #[error("the holder state does not load: {reason}")]
    Restore {
        /// The part and the cause. It names IDs alone, and no screen
        /// content.
        reason: String,
    },
}

/// The parts of a child entry that its job task holds.
type ChildParts = job::JobParts;

/// The parts of one exec child that the new image of a restart takes.
#[derive(Debug)]
struct AdoptedChild {
    /// The job of a running child.
    job: Option<Job>,
    /// The kept connection of the child.
    connection: Option<UnixStream>,
}

/// The descriptors of the holder itself, for the holder state document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptDescriptors {
    /// Whether the listening socket came from systemd.
    pub activated: bool,
    /// The listening socket.
    pub listener_fd: RawFd,
    /// The holder lock.
    pub lock_fd: RawFd,
    /// The connection of the restart request.
    pub request_fd: RawFd,
    /// The end of the quiesce, in milliseconds since the Unix epoch.
    pub quiesced_millis: u64,
}

impl HolderError {
    /// The error code of the session protocol for this error.
    ///
    /// Only the version refusal has a code of its own. The caller maps
    /// every other error by its own rule.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Version { .. } | Self::NeedsVersion { .. } => Some(ERR_HOLDER_VERSION),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::{ERR_CONTROL_CLIENT, Joined, id_selector};
    use std::os::fd::FromRawFd;
    use std::time::Duration;
    use tokio::net::UnixListener;

    /// One attached client of a test, on a local connection.
    struct TestClient {
        /// The connection.
        stream: UnixStream,
    }

    impl TestClient {
        /// Attach one client to the session of one selector of a holder.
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
                rejoin: None,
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
            Self::connect_range(holder, socket::HOLDER_PROTOCOL).await
        }

        /// Open one connection to a holder with a `hello` range.
        ///
        /// The answer also holds the task that serves the holder end.
        async fn connect_range(
            holder: &Arc<Holder>,
            range: VersionRange,
        ) -> (UnixStream, tokio::task::JoinHandle<()>) {
            let dir = tempfile::tempdir().expect("the directory must open");
            let path = dir.path().join("client.sock");
            let listener = UnixListener::bind(&path).expect("the socket must bind");
            let (client, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
            let (server, _) = accepted.expect("the accept must pass");
            let task = tokio::spawn(serve_connection(Arc::clone(holder), server, service_uid()));
            let mut stream = client.expect("the connect must pass");
            socket::exchange_hello(&mut stream, range)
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
                kind: None,
                agent: None,
                program: None,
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

        /// Read until the restart event, as the relay of the Service does.
        ///
        /// The client then sends `held`, closes its write half, and reads
        /// the connection to its end. The answer is the client ID of the
        /// event.
        async fn follow_restart(mut self, held: &[SessionMsg]) -> u32 {
            use tokio::io::AsyncWriteExt;
            let client = match self.until("holder_restarting").await {
                SessionMsg::HolderRestarting {
                    client: Some(client),
                } => client,
                other => panic!("the event names the client: {other:?}"),
            };
            for message in held {
                self.send(message).await;
            }
            self.stream
                .shutdown()
                .await
                .expect("the write half must close");
            match tokio::time::timeout(Duration::from_secs(20), socket::read_msg(&mut self.stream))
                .await
            {
                Ok(Ok(message)) => panic!("no message after the event: {message:?}"),
                Ok(Err(_)) => client,
                Err(_) => panic!("the old connection must end"),
            }
        }

        /// Attach again with the client ID of a restart, and read
        /// `attached`. The answer holds the client ID of `attached`.
        async fn rejoin(
            holder: &Arc<Holder>,
            session: &str,
            size: (u16, u16),
            id: u32,
        ) -> (Self, u32) {
            let mut stream = Self::connect(holder).await;
            let request = SessionMsg::SessionAttach {
                session: session.to_string(),
                cols: Some(size.0),
                rows: Some(size.1),
                control: false,
                controller: None,
                rejoin: Some(id),
            };
            socket::write_msg(&mut stream, &request)
                .await
                .expect("the request must go out");
            let mut client = Self { stream };
            match client.next().await {
                SessionMsg::Attached { client: got, .. } => (client, got),
                other => panic!("the rejoin must attach: {other:?}"),
            }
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

    /// The exec starts that wait after their first check.
    ///
    /// Each test runs in a process of its own under the test runner. A
    /// run of every test in one process only holds the starts of the
    /// command text of [`CheckPause`].
    static CHECK_PAUSE: Mutex<Option<CheckPause>> = Mutex::new(None);

    /// A hold of the exec starts of one command text, for a test.
    #[derive(Debug, Clone)]
    struct CheckPause {
        /// The command text of the starts that wait.
        command: String,
        /// The number of starts that wait.
        waiting: Arc<tokio::sync::watch::Sender<usize>>,
        /// Whether the starts go on.
        open: Arc<tokio::sync::watch::Sender<bool>>,
    }

    /// Hold one exec start after its first check, until the test opens
    /// the hold.
    ///
    /// The hold applies to the command text of [`CHECK_PAUSE`]. The wait
    /// has a bound, so a test that fails never stops the start.
    pub(super) async fn pause_after_check(command: &str) {
        let armed = CHECK_PAUSE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(pause) = armed.filter(|pause| pause.command == command) else {
            return;
        };
        let mut open = pause.open.subscribe();
        pause.waiting.send_modify(|count| *count += 1);
        let _ = tokio::time::timeout(Duration::from_secs(30), open.wait_for(|open| *open)).await;
    }

    /// The starts that wait before their child starts, with no lock.
    ///
    /// Each test runs in a process of its own under the test runner. A
    /// run of every test in one process only holds the starts of the key
    /// of [`CheckPause`]. The key is the name of a session, or the
    /// command text of an exec child.
    static START_PAUSE: Mutex<Option<CheckPause>> = Mutex::new(None);

    /// Arm the hold of the starts of one key.
    ///
    /// The answer is the count of the starts that wait and the switch
    /// that lets them go on.
    fn arm_start_pause(
        key: &str,
    ) -> (
        Arc<tokio::sync::watch::Sender<usize>>,
        Arc<tokio::sync::watch::Sender<bool>>,
    ) {
        let waiting = Arc::new(tokio::sync::watch::channel(0usize).0);
        let open = Arc::new(tokio::sync::watch::channel(false).0);
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = Some(CheckPause {
            command: key.to_string(),
            waiting: Arc::clone(&waiting),
            open: Arc::clone(&open),
        });
        (waiting, open)
    }

    /// The armed hold of one key, when a test armed it.
    fn start_pause_of(key: &str) -> Option<CheckPause> {
        START_PAUSE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|pause| pause.command == key)
    }

    /// The command text of an exec start that panics after its first step.
    ///
    /// A start of this command reserves its IDs and then panics in place
    /// of its child start. The drop of its reservation runs on the unwind.
    /// No other test uses the text, and each test runs in a process of
    /// its own.
    const PANIC_AFTER_RESERVE: &str = "panic after the reservation";

    /// Hold one exec start before its child starts, until the test opens
    /// the hold. The wait has a bound, so a test that fails never stops
    /// the start. A start of [`PANIC_AFTER_RESERVE`] panics here.
    pub(super) async fn pause_before_start(command: &str) {
        if command == PANIC_AFTER_RESERVE {
            panic!("the start panics after its first step, as the test asks");
        }
        let Some(pause) = start_pause_of(command) else {
            return;
        };
        let mut open = pause.open.subscribe();
        pause.waiting.send_modify(|count| *count += 1);
        let _ = tokio::time::timeout(Duration::from_secs(30), open.wait_for(|open| *open)).await;
    }

    /// Hold one session start before its shell starts, until the test
    /// opens the hold. The wait blocks the thread, as a slow fork does,
    /// and it has a bound.
    pub(super) fn pause_before_start_blocking(name: &str) {
        block_at_pause(name);
    }

    /// Hold one session start before its directory check, until the
    /// test opens the hold. The key is the requested directory. The wait
    /// blocks the thread, as a hung file system does, and it has a
    /// bound.
    pub(super) fn pause_before_dir_check_blocking(cwd: Option<&str>) {
        if let Some(cwd) = cwd {
            block_at_pause(cwd);
        }
    }

    /// Block the thread at the armed hold of one key, with a bound.
    fn block_at_pause(key: &str) {
        let Some(pause) = start_pause_of(key) else {
            return;
        };
        pause.waiting.send_modify(|count| *count += 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !*pause.open.borrow() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Wait until one start waits at its hold.
    async fn wait_for_a_held_start(waiting: &tokio::sync::watch::Sender<usize>) {
        let mut waiting = waiting.subscribe();
        tokio::time::timeout(
            Duration::from_secs(10),
            waiting.wait_for(|count| *count == 1),
        )
        .await
        .expect("the held start must reach its hold")
        .expect("the hold must stay armed");
    }

    /// A decided holder stop refuses every start that did not register.
    ///
    /// The case holds one start at its shell start, after the reservation
    /// of its name and ID. A stop then decides with no session in the
    /// table. The held start fails with `holder_lost` at its release, and
    /// so does a new start. The table holds no session, so no session
    /// started between the list and the stop.
    ///
    /// Falsification: drop the stop check before the insert of
    /// `start_session`. The held start then registers, and the case goes
    /// RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_decided_stop_refuses_a_start_in_flight() {
        let holder = Holder::for_tests();
        let (waiting, open) = arm_start_pause("late");
        let late = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("late")))
        });
        wait_for_a_held_start(&waiting).await;
        let (list, stop) = holder.decide_stop(false, false);
        assert!(list.is_empty(), "no session registered yet: {list:?}");
        assert!(stop, "a holder with no session stops without force");
        open.send_replace(true);
        let late = late.await.expect("the held start must run");
        assert_eq!(late.err(), Some(ERR_HOLDER_LOST), "the held start fails");
        let next = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("next")))
        })
        .await
        .expect("the new start must run");
        assert_eq!(next.err(), Some(ERR_HOLDER_LOST), "a new start fails");
        assert_eq!(holder.session_count(), 0, "no session started");
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// A slow start of a pane shell holds no other session start.
    ///
    /// The start of a session reserves its name and its ID under the
    /// table lock. It starts the shell with no lock. It then registers
    /// the session under the lock again. The case holds the first start at
    /// its shell start. A second `terminal new` passes in that time. A
    /// third start with the held name gets `name_in_use`, because the
    /// reservation holds the name. The first start passes after its
    /// release with its own name, and the holder lists both sessions.
    ///
    /// Falsification: in `start_session`, take the table lock before the
    /// hold and keep it over `Pane::start`. The second start then waits
    /// for the hold, the bound of the case passes, and the case goes RED.
    /// Let `name_in_use` read the sessions alone, not the reserved
    /// names. The third start then passes, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_shell_start_holds_no_other_session_start() {
        let holder = Holder::for_tests();
        let (waiting, open) = arm_start_pause("slow");
        let slow = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("slow")))
        });
        wait_for_a_held_start(&waiting).await;
        let quick = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("quick")))
        });
        let quick = tokio::time::timeout(Duration::from_secs(2), quick)
            .await
            .expect("the second start passes while the first one starts its shell")
            .expect("the second start must run")
            .expect("the second session must start");
        assert_eq!(quick.name, "quick");
        assert!(
            holder.table().find_mut("slow").is_none(),
            "the held start has no entry before its shell started"
        );
        let taken = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("slow")))
        })
        .await
        .expect("the third start must run");
        assert_eq!(
            taken.err(),
            Some(crate::session_msg::ERR_NAME_IN_USE),
            "a reserved name refuses a third start"
        );
        open.send_replace(true);
        let slow = slow
            .await
            .expect("the first start must run")
            .expect("the first session must start");
        assert_eq!(slow.name, "slow");
        assert_ne!(slow.session, quick.session, "each session has its own ID");
        assert_eq!(holder.session_count(), 2, "the holder lists both sessions");
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// A slow directory check of a session start holds no other start.
    ///
    /// The start of a session reads its directory with no table lock.
    /// The case holds the first start at that check, as a hung file
    /// system does. A second `terminal new` passes in that time. The
    /// first start passes after its release.
    ///
    /// Falsification: in `start_session`, run `check_cwd` under the
    /// table lock, as before. The second start then waits for the hold,
    /// the bound of the case passes, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_directory_check_holds_no_other_session_start() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        let slow_dir = dir.path().display().to_string();
        let (waiting, open) = arm_start_pause(&slow_dir);
        let slow = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            let slow_dir = slow_dir.clone();
            move || {
                let mut request = NewSession::for_tests(Some("slow"));
                request.cwd = Some(slow_dir);
                holder.create_session(request)
            }
        });
        wait_for_a_held_start(&waiting).await;
        let quick = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("quick")))
        });
        let quick = tokio::time::timeout(Duration::from_secs(2), quick)
            .await
            .expect("the second start passes while the first one reads its directory")
            .expect("the second start must run")
            .expect("the second session must start");
        assert_eq!(quick.name, "quick");
        open.send_replace(true);
        let slow = slow
            .await
            .expect("the first start must run")
            .expect("the first session must start");
        assert_eq!(slow.name, "slow");
        assert_eq!(holder.session_count(), 2, "the holder lists both sessions");
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// A slow start of an exec child holds no session start.
    ///
    /// The admission of a child reserves its ID under the table lock. It
    /// starts the child with no lock. It then registers the child under
    /// the lock again. The case holds one exec start at its child start. A
    /// `terminal new` passes in that time. The child passes after its
    /// release, with its output and its exit.
    ///
    /// Falsification: in `admit`, take the table lock before the hold and
    /// keep it over `Job::start`. The session start then waits for the
    /// hold, the bound of the case passes, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_child_start_holds_no_session_start() {
        const HELD: &str = "echo held";
        let holder = Holder::for_tests();
        start(&holder, "work");
        let (waiting, open) = arm_start_pause(HELD);
        let child = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "work", false, HELD).await }
        });
        wait_for_a_held_start(&waiting).await;
        let quick = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("quick")))
        });
        let quick = tokio::time::timeout(Duration::from_secs(2), quick)
            .await
            .expect("the session start passes while the child starts")
            .expect("the session start must run")
            .expect("the session must start");
        assert_eq!(quick.name, "quick");
        assert!(
            children_of(&holder, "work").await.is_empty(),
            "the held child has no entry before it started"
        );
        open.send_replace(true);
        let answers = child.await.expect("the exec must run");
        let (out, _) = outputs(&answers);
        assert_eq!(out, b"held\n", "the child passes after the release");
        assert!(
            answers
                .iter()
                .any(|answer| matches!(answer, SessionMsg::ExecExit { code: Some(0), .. })),
            "the child exits with 0: {answers:?}"
        );
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Two starts of new names at the bound of the handle counters never
    /// both start a process.
    ///
    /// The table holds all but one of its handle counters. A start of a
    /// new name reserves the last place and waits before its child
    /// starts. A start of another new name then gets `resource_exhausted`
    /// at once and forks no process. The held start passes after its
    /// release with the first handle of its name, and the table is full.
    ///
    /// Falsification: in `admit`, check `handle_room` without a
    /// reservation, as before. The second start then passes the check
    /// and queues its child, and the assertion on its answer goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_start_keeps_the_last_handle_place() {
        const HELD: &str = "true";
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        start(&holder, "first");
        start(&holder, "second");
        for index in 1..table::HANDLE_NAME_LIMIT {
            let number = holder.table().next_handle(&format!("gone-{index}"));
            assert_eq!(number, Some(1), "the ended name {index} takes a counter");
        }
        let (waiting, open) = arm_start_pause(HELD);
        let held = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "first", true, HELD).await }
        });
        wait_for_a_held_start(&waiting).await;
        let marker = dir.path().join("second-ran");
        let refused = format!("touch {}", marker.display());
        assert_eq!(
            exec(&holder, "second", true, &refused).await,
            vec![error(ERR_RESOURCE_EXHAUSTED)],
            "the second new name is refused while the held start keeps the last place"
        );
        assert_eq!(
            job::tests::start_count(&refused),
            0,
            "the refused start forks no process"
        );
        open.send_replace(true);
        let answers = held.await.expect("the exec must run");
        match answers.first() {
            Some(SessionMsg::ExecQueued { handle, .. }) => {
                assert_eq!(handle, "first:1", "the held start takes the last place");
            }
            other => panic!("the held child must queue: {other:?}"),
        }
        assert_eq!(
            holder.table().handle_name_count(),
            table::HANDLE_NAME_LIMIT,
            "the table is full"
        );
        assert!(!marker.exists(), "the refused command never runs");
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
        holder.close_all().await;
    }

    /// A session that ends during a child start keeps its ID.
    ///
    /// A child start selects its session and waits before its child
    /// starts. The session ends in that time. A new session then draws
    /// its ID, and the table offers it the ID of the ended session first.
    /// The new session gets another ID, because the held start keeps the
    /// selected one. The held start passes after its release and gets
    /// `session_not_found`. No child enters the new session.
    ///
    /// Falsification: in `admit`, drop the `hold_id` of the selected
    /// session. The new session then takes the ID, and the assertion on
    /// its ID goes RED. The child would enter the wrong session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_start_keeps_the_id_of_its_ended_session() {
        const HELD: &str = "echo held";
        let holder = Holder::for_tests();
        let gone = start(&holder, "gone");
        let (waiting, open) = arm_start_pause(HELD);
        let held = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "gone", false, HELD).await }
        });
        wait_for_a_held_start(&waiting).await;
        holder
            .stop_session("gone")
            .await
            .expect("the session must stop");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while holder.table().find_mut("gone").is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the ended session must leave the table"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        holder.table().set_id_hint(&gone);
        let again = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("again")))
        })
        .await
        .expect("the session start must run")
        .expect("the new session must start");
        assert_ne!(
            again.session, gone,
            "a new session never takes the ID of an ended session while a start holds it"
        );
        open.send_replace(true);
        let answers = held.await.expect("the exec must run");
        assert_eq!(
            answers,
            vec![error(ERR_SESSION_NOT_FOUND)],
            "the held start finds its session gone"
        );
        assert!(
            children_of(&holder, "again").await.is_empty(),
            "no child enters the new session"
        );
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
        holder.close_all().await;
    }

    /// Two child starts on one session hold its ID twice.
    ///
    /// One child start selects its session and waits before its child
    /// starts. A second start on the same session passes and registers,
    /// so it gives its hold of the session ID back. The session then
    /// ends, and a new session draws its ID with the ID of the ended
    /// session offered first. The new session gets another ID, because
    /// the held start still holds the selected one. The held start then
    /// passes and gets `session_not_found`. Its command never runs in
    /// the new session.
    ///
    /// Falsification: in `SessionTable`, hold the IDs in a set with no
    /// count. The second start then gives the ID back for both starts.
    /// The new session takes it, and the assertion on its ID goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_starts_on_one_session_each_hold_its_id() {
        const HELD: &str = "echo held";
        let holder = Holder::for_tests();
        let gone = start(&holder, "gone");
        let (waiting, open) = arm_start_pause(HELD);
        let held = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "gone", false, HELD).await }
        });
        wait_for_a_held_start(&waiting).await;
        let passed = exec(&holder, "gone", false, "echo passed").await;
        assert!(
            matches!(passed.first(), Some(SessionMsg::ExecStarted { .. })),
            "the second start passes while the first one waits: {passed:?}"
        );
        holder
            .stop_session("gone")
            .await
            .expect("the session must stop");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while holder.table().find_mut("gone").is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the ended session must leave the table"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        holder.table().set_id_hint(&gone);
        let again = tokio::task::spawn_blocking({
            let holder = Arc::clone(&holder);
            move || holder.create_session(NewSession::for_tests(Some("again")))
        })
        .await
        .expect("the session start must run")
        .expect("the new session must start");
        assert_ne!(
            again.session, gone,
            "a new session never takes the ID while the first start still holds it"
        );
        open.send_replace(true);
        let answers = held.await.expect("the exec must run");
        assert_eq!(
            answers,
            vec![error(ERR_SESSION_NOT_FOUND)],
            "the held start finds its session gone and sends no output"
        );
        assert!(
            children_of(&holder, "again").await.is_empty(),
            "no child enters the new session"
        );
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
        holder.close_all().await;
    }

    /// A start that panics after its first step gives back its one hold
    /// of the session ID.
    ///
    /// The case holds a first start of session `gone` at its child start.
    /// A second start of the same session reserves its IDs and panics in
    /// place of its child start. The session then stops and leaves the
    /// table. The first start still holds the ID. A draw of the table
    /// with the ID as its hint gives another ID. The first start passes
    /// after its release and finds its session gone. No hold of the ID
    /// stays after both starts ended: the draw with the hint then gives
    /// the ID.
    ///
    /// Falsification: in the drop of the reservation, give nothing back.
    /// The hold of the panicked start then stays, and the assertion on
    /// the last draw goes RED. Give the places back on the drop of a
    /// registered entry too. The held start then gives its hold back
    /// twice. The count of the ID goes to zero early. The assertion on
    /// the draw under the hold goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panicked_start_gives_back_one_hold() {
        const HELD: &str = "echo held";
        let holder = Holder::for_tests();
        let gone = start(&holder, "gone");
        let (waiting, open) = arm_start_pause(HELD);
        let held = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "gone", false, HELD).await }
        });
        wait_for_a_held_start(&waiting).await;
        let prepared = PreparedChild {
            place: Place::Session {
                id: gone.clone(),
                shell: holder.user.shell.clone(),
            },
            run_async: false,
            cwd: PathBuf::from("/"),
            command: PANIC_AFTER_RESERVE.to_string(),
            controller: controller("desk"),
        };
        let panicked = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { holder.admit(prepared).await.map(|started| started.id) }
        })
        .await;
        assert!(
            panicked.as_ref().is_err_and(|error| error.is_panic()),
            "the second start panics: {panicked:?}"
        );
        holder
            .stop_session("gone")
            .await
            .expect("the session must stop");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while holder.table().find_mut("gone").is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the ended session must leave the table"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        holder.table().set_id_hint(&gone);
        let drawn_while_held = holder.table().free_id();
        open.send_replace(true);
        let answers = held.await.expect("the exec must run");
        holder.table().set_id_hint(&gone);
        let drawn_after = holder.table().free_id();
        *START_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
        holder.close_all().await;
        assert_ne!(
            drawn_while_held.as_deref(),
            Some(gone.as_str()),
            "the held start keeps its hold after the panic of the other start"
        );
        assert_eq!(
            answers,
            vec![error(ERR_SESSION_NOT_FOUND)],
            "the held start finds its session gone"
        );
        assert_eq!(
            drawn_after.as_deref(),
            Some(gone.as_str()),
            "no hold of the ID stays after both starts ended"
        );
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
                kind: None,
                agent: None,
                program: None,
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
            rejoin: None,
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
        let one = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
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
                rejoin: None,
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
            kind: None,
            agent: None,
            program: None,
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
        let mut client = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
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
        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
        second.until("snapshot").await;
        drop(second);
        holder.close_all().await;
        assert!(
            wait_until(Duration::from_secs(5), || holder.session_count() == 0).await,
            "the close ends the pane"
        );
    }

    /// A stopped holder closes its listener before its panes.
    ///
    /// The holder serves one session whose pane takes the close and never
    /// answers it. The close of the panes then waits its bound. A stop
    /// ends the loop. A connect in that wait meets a refused connection,
    /// not a backlog with no answer. The loop then ends within the bound.
    ///
    /// Falsification: drop the listener after the close of the panes. The
    /// connect then passes, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_holder_refuses_a_connect_while_its_panes_close() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let path = dir.path().join(socket::SOCKET_NAME);
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket must bind");
        let holder = Holder::for_tests();
        let (pane, inbox) = pane::channels();
        {
            let mut table = holder.table();
            let pane_id = table.next_pane_id();
            table.insert(SessionEntry {
                summary: SessionSummary {
                    id: "0a1b2c3d".to_string(),
                    name: "slow".to_string(),
                    shell: "/bin/sh".to_string(),
                    start_dir: "/".to_string(),
                    created: 0,
                    creator: unknown_controller(),
                    shell_pid: 1,
                    attached: 0,
                    state: STATE_RUNNING.to_string(),
                    kind: "terminal".to_string(),
                    agent: None,
                    command: None,
                },
                pane_id,
                pane,
                clients: Vec::new(),
                children: std::collections::BTreeMap::new(),
            });
        }
        let serving = tokio::spawn(serve(
            listener,
            Arc::clone(&holder),
            service_uid(),
            std::future::pending::<()>(),
        ));
        holder.request_stop();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let connect = std::os::unix::net::UnixStream::connect(&path);
        assert_eq!(
            connect.as_ref().err().map(std::io::Error::kind),
            Some(std::io::ErrorKind::ConnectionRefused),
            "a connect while the panes close is refused: {connect:?}"
        );
        assert!(!serving.is_finished(), "the close of the panes still waits");
        tokio::time::timeout(CLOSE_BOUND + Duration::from_secs(3), serving)
            .await
            .expect("the loop ends within the bound")
            .expect("the loop task ends")
            .expect("the loop ends in order");
        drop(inbox);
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
                    kind: "terminal".to_string(),
                    agent: None,
                    command: None,
                },
                pane_id,
                pane,
                clients: Vec::new(),
                children: std::collections::BTreeMap::new(),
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
                SessionMsg::Sessions {
                    holder, list, more, ..
                } if messages == 1 => {
                    assert_eq!(holder, HolderState::Running);
                    (list, more)
                }
                SessionMsg::SessionsMore { list, more, .. } if messages > 1 => (list, more),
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
    /// Client A attaches at 80 by 24, the size of the pane: `attached`,
    /// then a snapshot, and no `resized`. B then attaches at 100 by 30. B
    /// gets `attached`, `resized` to 100 by 30, and a snapshot, in that
    /// order. A gets `resized` and a snapshot too. A control client never
    /// sets the size, and its keys give `control_client`. When B leaves, A
    /// sets the size again. A resize of A reaches the pty.
    ///
    /// Falsification: let `apply_size` pick the oldest client. The attach
    /// of B then changes nothing, and the `resized` of B goes RED. Let the
    /// attach skip the `resized` of its own client: the same check goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn latest_interactive_client_sets_the_size() {
        let holder = Holder::for_tests();
        let id = start(&holder, "sized");
        let mut first = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
        assert!(
            matches!(
                first.next().await,
                SessionMsg::Snapshot {
                    cols: 80,
                    rows: 24,
                    ..
                }
            ),
            "an attach without a size change gets its snapshot at once"
        );

        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (100, 30)).await;
        assert!(
            matches!(
                second.next().await,
                SessionMsg::Resized {
                    cols: 100,
                    rows: 30,
                    ..
                }
            ),
            "the attach that changes the size gets resized first"
        );
        assert!(matches!(
            second.next().await,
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

        let mut control = TestClient::attach(&holder, &id_selector(&id), true, (50, 10)).await;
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
        let mut reading = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
        let mut stalled = TestClient::attach(&holder, &id_selector(&id), true, (80, 24)).await;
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

    /// Read the whole answer of one scrollback fetch.
    ///
    /// Output may come before the answer. The parts of the answer follow
    /// one another, with no other message between them. The join fails on
    /// any other message. The result holds the lines, the number of
    /// parts, and the bytes of their bodies.
    async fn read_answer(client: &mut TestClient, id: u32) -> (Vec<Vec<u8>>, usize, usize) {
        let mut join = crate::session_msg::ScrollbackJoin::new();
        let (mut parts, mut bytes) = (0, 0);
        loop {
            let message = client.next().await;
            let joined = join
                .take(&message)
                .unwrap_or_else(|error| panic!("the answer {id} must join: {error}"));
            match joined {
                Joined::Other if matches!(message, SessionMsg::Output { .. }) => continue,
                Joined::Other => panic!("the answer {id} must come, got {message:?}"),
                Joined::Waiting | Joined::Done(_) => {}
            }
            parts += 1;
            bytes += crate::session_msg::encode(&message)
                .expect("an answer must encode")
                .len();
            if let Joined::Done(answer) = joined {
                assert_eq!(
                    answer.id, id,
                    "the answers come in the order of the fetches"
                );
                assert_eq!(answer.pane, 1);
                return (answer.lines, parts, bytes);
            }
        }
    }

    /// A flood of scrollback fetches holds at most one answer per client.
    ///
    /// Session `fetch` prints 3000 lines of 70 characters. A control
    /// client fetches the whole scrollback with the largest count. The
    /// answer is cut to the scrollback and takes more than one body. The
    /// client then sends 40 fetches at once and reads nothing for one
    /// second. Every fifth fetch starts at the largest start, and every
    /// fifth one right past the last line. The client then reads 40
    /// answers in order. A fetch past the end gives no lines; the others
    /// give the whole scrollback again. During the flood the queues of the
    /// holder never held more than two answers.
    ///
    /// Falsification: let `attach_client` take the next message without
    /// the wait for the answer. The answers then wait in the queue at once,
    /// and the peak assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scrollback_flood_holds_one_answer() {
        const TEXT: &str = "0123456789012345678901234567890123456789012345678901234567890123456789";
        let holder = Holder::for_tests();
        let id = start(&holder, "fetch");
        let selector = id_selector(&id);
        let mut typist = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        typist.until("snapshot").await;
        typist
            .send(&SessionMsg::Input {
                pane: 1,
                data: format!("yes {TEXT} | head -n 3000; echo fin-$((6*7))\r").into_bytes(),
            })
            .await;
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("fin-42") {
            if let SessionMsg::Output { data, .. } = typist.next().await {
                seen.extend_from_slice(&data);
            }
        }

        let mut control = TestClient::attach(&holder, &selector, true, (80, 24)).await;
        control.until("snapshot").await;
        control
            .send(&SessionMsg::Scrollback {
                id: 1,
                pane: 1,
                start: 0,
                count: u32::MAX,
            })
            .await;
        let (whole, parts, bytes) = read_answer(&mut control, 1).await;
        assert!(parts > 1, "the answer takes {parts} bodies");
        let printed = whole
            .iter()
            .filter(|line| line.as_slice() == TEXT.as_bytes())
            .count();
        // The prompt and the typed command take the first lines.
        assert!(
            printed >= 3000 - 24 && whole.len() <= printed + 4,
            "the answer holds the scrollback: {printed} of {} lines",
            whole.len()
        );
        assert_eq!(whole.last().map(Vec::as_slice), Some(TEXT.as_bytes()));

        pane::QUEUE_PEAK.store(0, std::sync::atomic::Ordering::Relaxed);
        let past = u32::try_from(whole.len()).expect("the line count fits");
        for n in 0..40u32 {
            let start = match n % 5 {
                0 => u32::MAX,
                1 => past,
                _ => 0,
            };
            control
                .send(&SessionMsg::Scrollback {
                    id: 100 + n,
                    pane: 1,
                    start,
                    count: u32::MAX,
                })
                .await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let peak = pane::QUEUE_PEAK.load(std::sync::atomic::Ordering::Relaxed);
        for n in 0..40u32 {
            let (lines, _, _) = read_answer(&mut control, 100 + n).await;
            if n % 5 < 2 {
                assert!(lines.is_empty(), "fetch {n} starts past the end");
            } else {
                assert_eq!(lines, whole, "fetch {n} gives the whole scrollback");
            }
        }
        assert!(
            peak < 2 * bytes,
            "at most one answer waits: a peak of {peak} bytes for an answer of {bytes}"
        );
        assert_eq!(attached(&holder, "fetch"), Some(2), "both clients stay");
        holder.close_all().await;
    }

    /// Build one line with a new direct color in every cell.
    ///
    /// The answer holds the bytes for the pane and the colored text that
    /// the scrollback gives back for the line. With `background` each cell
    /// also sets a new direct background color.
    fn colored_line(cols: u16, background: bool) -> (Vec<u8>, Vec<u8>) {
        let mut input = Vec::new();
        let mut text = Vec::new();
        for i in 0..u32::from(cols) {
            let (a, b) = (100 + i % 150, 100 + (i / 150) % 150);
            let mut codes = format!("38;2;{a};{b};200");
            if background {
                codes.push_str(&format!(";48;2;200;{a};{b}"));
            }
            let letter = char::from(b'a' + u8::try_from(i % 26).unwrap_or(0));
            input.extend_from_slice(format!("\x1b[{codes}m{letter}").as_bytes());
            text.extend_from_slice(format!("\x1b[0;{codes}m{letter}").as_bytes());
        }
        input.extend_from_slice(b"\x1b[0m\r\n");
        text.extend_from_slice(b"\x1b[0m");
        (input, text)
    }

    /// A scrollback line larger than one body comes back whole and equal.
    ///
    /// A pane of 2000 columns prints one full line with a new direct text
    /// and background color in every cell. A pane of 10 000 by 300 is the
    /// widest pane. It prints one full line with a new direct text color
    /// in every cell. More lines then push each line into the scrollback. The
    /// colored text of each line is larger than one body. A fetch of the
    /// whole scrollback takes several parts, and its join holds the line
    /// unchanged.
    ///
    /// Falsification: let `split_scrollback` cut at line edges only and
    /// drop a line that fits in no body. The line then takes no second
    /// part and does not come back, and the assertions go RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scrollback_keeps_a_line_larger_than_a_body() {
        let dir = tempfile::tempdir().expect("the directory must open");
        for (cols, rows, background) in [(2000u16, 24u16, true), (10_000, 300, false)] {
            let (input, expected) = colored_line(cols, background);
            assert!(expected.len() > crate::session_msg::MAX_BODY_BYTES);
            let path = dir.path().join(format!("line-{cols}.txt"));
            // The shell may print its first prompt after the typed command
            // and before the output. The file thus starts on a new row, so
            // the line fills one row from the first column.
            let file = [b"\r\n".as_slice(), &input].concat();
            std::fs::write(&path, file).expect("the line file must write");
            let holder = Holder::for_tests();
            let mut client = TestClient::create(&holder, "wide", (cols, rows)).await;
            let command = format!(
                "cat '{}'; seq 1 {}; echo fin-$((6*7))\r",
                path.display(),
                rows + 10
            );
            client
                .send(&SessionMsg::Input {
                    pane: 1,
                    data: command.into_bytes(),
                })
                .await;
            let mut tail = Vec::new();
            while !String::from_utf8_lossy(&tail).contains("fin-42") {
                if let SessionMsg::Output { data, .. } = client.next().await {
                    tail.extend_from_slice(&data);
                    let keep = tail.len().saturating_sub(64);
                    tail.drain(..keep);
                }
            }
            client
                .send(&SessionMsg::Scrollback {
                    id: 1,
                    pane: 1,
                    start: 0,
                    count: u32::MAX,
                })
                .await;
            let (lines, parts, _) = read_answer(&mut client, 1).await;
            assert!(parts > 1, "{cols} columns: {parts} parts");
            assert!(
                lines.contains(&expected),
                "the line of {cols} columns comes back whole: {} lines, longest {}",
                lines.len(),
                lines.iter().map(Vec::len).max().unwrap_or(0)
            );
            holder.close_all().await;
        }
    }

    /// Read the messages of a client for a time, and return their kinds.
    ///
    /// The pane may send output at any time, so the call reads until the
    /// time passes and keeps every kind.
    async fn kinds_for(client: &mut TestClient, time: Duration) -> Vec<&'static str> {
        let deadline = tokio::time::Instant::now() + time;
        let mut kinds = Vec::new();
        while let Ok(read) =
            tokio::time::timeout_at(deadline, socket::read_msg(&mut client.stream)).await
        {
            kinds.push(read.expect("the connection must stay open").kind());
        }
        kinds
    }

    /// A `continue` from a client that is not paused, and a resize from a
    /// control client, change nothing.
    ///
    /// Client A is interactive at 80 by 24, and client C is a control
    /// client. Neither is paused. A and C each send `continue`. No client
    /// gets a snapshot: tmux ignores a continue for a pane that is not
    /// paused. C then sends a resize of 0 by 0 and one of 100 by 30. No
    /// client gets `resized` or an error. The pty keeps 24 rows by 80
    /// columns. Both clients stay attached, and A still reaches the shell.
    ///
    /// Falsification: let `PaneCmd::Continue` send a snapshot to a client
    /// that is not paused. The first assertion then goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hostile_continue_and_control_resize_change_nothing() {
        let holder = Holder::for_tests();
        let id = start(&holder, "calm");
        let mut first = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
        first.until("snapshot").await;
        let mut control = TestClient::attach(&holder, &id_selector(&id), true, (80, 24)).await;
        control.until("snapshot").await;

        first.send(&SessionMsg::Continue {}).await;
        control.send(&SessionMsg::Continue {}).await;
        let (seen_first, seen_control) = tokio::join!(
            kinds_for(&mut first, Duration::from_millis(500)),
            kinds_for(&mut control, Duration::from_millis(500)),
        );
        assert!(
            !seen_first.contains(&"snapshot") && !seen_control.contains(&"snapshot"),
            "a continue without a pause gives no snapshot: {seen_first:?} {seen_control:?}"
        );

        for (cols, rows) in [(0, 0), (100, 30)] {
            control.send(&SessionMsg::Resize { cols, rows }).await;
        }
        let (seen_first, seen_control) = tokio::join!(
            kinds_for(&mut first, Duration::from_millis(500)),
            kinds_for(&mut control, Duration::from_millis(500)),
        );
        for kinds in [&seen_first, &seen_control] {
            assert!(
                !kinds.contains(&"resized") && !kinds.contains(&"error"),
                "a control client never sets the size: {kinds:?}"
            );
        }

        first
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"stty size; echo calm-$((6*7))\r".to_vec(),
            })
            .await;
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("calm-42") {
            if let SessionMsg::Output { data, .. } = first.next().await {
                seen.extend_from_slice(&data);
            }
        }
        assert!(
            String::from_utf8_lossy(&seen).contains("24 80"),
            "the pty keeps its size: {}",
            String::from_utf8_lossy(&seen)
        );
        assert_eq!(attached(&holder, "calm"), Some(2), "both clients stay");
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
        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (100, 30)).await;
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

    /// A client whose writes fail gives its size back.
    ///
    /// The creator attaches at 80 by 24. Client B then attaches at 100 by
    /// 30 and sets the size. B then shuts down only its read half and keeps
    /// its write half open. The creator then makes output, so the writer of
    /// B fails first, and the reader of B sees no end. The slot of B
    /// leaves, and the creator gets `resized` to 80 by 24 within 5 s.
    ///
    /// The case runs on Linux alone. Linux fails a write to a peer that shut
    /// down its read half. macOS takes such a write and gives no error, so
    /// the writer of B never fails there.
    ///
    /// Falsification: let the writer-first arm of the attach send no leave
    /// (`attach_client`). The slot of B then pins the size, and the wait for
    /// `resized` goes RED.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_whose_writes_fail_gives_its_size_back() {
        let holder = Holder::for_tests();
        let mut creator = TestClient::create(&holder, "made", (80, 24)).await;
        creator.until("snapshot").await;
        let id = holder.list()[0].id.clone();
        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (100, 30)).await;
        second.until("snapshot").await;
        assert!(matches!(
            creator.until("resized").await,
            SessionMsg::Resized {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        let kept = second.stream.into_std().expect("the stream must convert");
        kept.shutdown(std::net::Shutdown::Read)
            .expect("the read half must close");
        creator
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"echo hi\r".to_vec(),
            })
            .await;
        let back = tokio::time::timeout(Duration::from_secs(5), creator.until("resized"))
            .await
            .expect("the size returns within 5 s");
        assert!(
            matches!(
                back,
                SessionMsg::Resized {
                    cols: 80,
                    rows: 24,
                    ..
                }
            ),
            "{back:?}"
        );
        drop(kept);
        holder.close_all().await;
    }

    /// A client whose connection ends with no detach gives its size back.
    ///
    /// The creator attaches at 80 by 24. Client B then attaches at 100 by
    /// 30 and sets the size. B then drops its connection before any
    /// restart. Its slot leaves, and the creator gets `resized` to 80 by 24.
    ///
    /// Falsification: let each silent end of an attach keep its slot
    /// (`attach_client`). The slot of B then pins the size, and the wait
    /// for `resized` goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_connection_gives_its_size_back() {
        let holder = Holder::for_tests();
        let mut creator = TestClient::create(&holder, "made", (80, 24)).await;
        creator.until("snapshot").await;
        let id = holder.list()[0].id.clone();
        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (100, 30)).await;
        second.until("snapshot").await;
        assert!(matches!(
            creator.until("resized").await,
            SessionMsg::Resized {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        drop(second);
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
        let mut first = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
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
        let mut second = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
        second.until("snapshot").await;
        first.send(&SessionMsg::Detach {}).await;
        first.until("detached").await;
        tokio::time::timeout(Duration::from_secs(10), holder.close_all())
            .await
            .expect("the close must end");
        assert_eq!(holder.session_count(), 0, "the pane ended");
    }

    /// A Controller of a test, with a name of its own.
    fn controller(name: &str) -> ControllerInfo {
        ControllerInfo {
            id: format!("{name}-full-id"),
            short_id: format!("{name}-short"),
            name: name.to_string(),
        }
    }

    /// Attach one client with a Controller and a kind, and read `attached`.
    async fn attach_as(
        holder: &Arc<Holder>,
        session: &str,
        control: bool,
        who: ControllerInfo,
    ) -> TestClient {
        let mut stream = TestClient::connect(holder).await;
        let request = SessionMsg::SessionAttach {
            session: session.to_string(),
            cols: Some(80),
            rows: Some(24),
            control,
            controller: Some(who),
            rejoin: None,
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        let mut client = TestClient { stream };
        assert!(matches!(client.next().await, SessionMsg::Attached { .. }));
        client
    }

    /// Send one request on a new connection and read every answer up to
    /// the close of the connection.
    async fn ask(holder: &Arc<Holder>, request: &SessionMsg) -> Vec<SessionMsg> {
        let mut stream = TestClient::connect(holder).await;
        socket::write_msg(&mut stream, request)
            .await
            .expect("the request must go out");
        let mut answers = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while let Ok(answer) = tokio::time::timeout_at(deadline, socket::read_msg(&mut stream))
            .await
            .expect("the holder must close the connection after its answer")
        {
            answers.push(answer);
        }
        answers
    }

    /// Show one session and return its summary and its clients.
    async fn show(holder: &Arc<Holder>, selector: &str) -> (SessionSummary, Vec<ClientInfo>) {
        let request = SessionMsg::SessionShow {
            session: selector.to_string(),
            controller: None,
        };
        match ask(holder, &request).await.as_slice() {
            [
                SessionMsg::SessionInfo {
                    session,
                    clients,
                    children,
                    more: false,
                },
            ] => {
                assert!(children.is_empty(), "no session holds an exec child yet");
                (session.clone(), clients.clone())
            }
            other => panic!("the show must answer one part: {other:?}"),
        }
    }

    /// Show names the session, its creator, and each attached client with
    /// its Controller and its kind.
    ///
    /// The session starts with the Controller `maker`. Client A attaches as
    /// an interactive client of `alice`, and client B as a control client of
    /// `bob`. The show by name and the show by ID both list the two clients
    /// in the order of their attach. `attached` is 2. The client IDs are the
    /// IDs of the `attached` answers. After A detaches, the show lists B
    /// alone. A selector that names nothing gives `session_not_found` and
    /// nothing else.
    ///
    /// Falsification: let `register` drop the Controller of the request
    /// and keep the unknown one. The Controller assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn show_lists_the_clients() {
        let holder = Holder::for_tests();
        let mut request = NewSession::for_tests(Some("shown"));
        request.creator = controller("maker");
        let id = holder
            .create_session(request)
            .expect("the session must start")
            .session;
        let mut first = attach_as(&holder, "shown", false, controller("alice")).await;
        let second = attach_as(&holder, &id_selector(&id), true, controller("bob")).await;

        let by_id = id_selector(&id);
        for selector in ["shown", by_id.as_str()] {
            let (summary, clients) = show(&holder, selector).await;
            assert_eq!(summary.id, id);
            assert_eq!(summary.name, "shown");
            assert_eq!(
                summary.creator,
                controller("maker"),
                "the show names the creator"
            );
            assert!(summary.shell_pid > 0, "the show names the shell PID");
            assert_eq!(summary.attached, 2, "two clients count");
            let seen: Vec<(ControllerInfo, ClientKind)> = clients
                .iter()
                .map(|client| (client.controller.clone(), client.kind))
                .collect();
            assert_eq!(
                seen,
                vec![
                    (controller("alice"), ClientKind::Interactive),
                    (controller("bob"), ClientKind::Control),
                ],
                "each client with its Controller and its kind"
            );
            assert!(
                clients[0].client < clients[1].client,
                "client IDs follow the attach"
            );
            assert!(
                clients
                    .iter()
                    .all(|client| client.attached >= summary.created)
            );
        }

        first.send(&SessionMsg::Detach {}).await;
        first.until("detached").await;
        drop(first);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (summary, clients) = show(&holder, "shown").await;
            if summary.attached == 1 {
                assert_eq!(clients.len(), 1);
                assert_eq!(clients[0].controller, controller("bob"));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "client A must leave"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(second);

        let request = SessionMsg::SessionShow {
            session: "nothing".to_string(),
            controller: None,
        };
        let answers = ask(&holder, &request).await;
        assert!(
            matches!(
                answers.as_slice(),
                [SessionMsg::Error { code, .. }] if code == ERR_SESSION_NOT_FOUND
            ),
            "an unknown selector: {answers:?}"
        );
        holder.close_all().await;
    }

    /// Write a shell script for a pane of a test and return its path.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must be written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the script must run");
        path
    }

    /// Start one session of a shell script and wait for its ready mark.
    async fn start_script(
        holder: &Arc<Holder>,
        dir: &Path,
        name: &str,
        body: &str,
    ) -> (String, u32) {
        let ready = dir.join(format!("{name}.ready"));
        let body = format!(
            "{body}\necho ready > '{}'\nwhile :; do sleep 1; done",
            ready.display()
        );
        let mut request = NewSession::for_tests(Some(name));
        request.shell = Some(script(dir, name, &body).display().to_string());
        let id = holder
            .create_session(request)
            .expect("the session must start")
            .session;
        assert!(
            wait_until(Duration::from_secs(10), || ready.exists()).await,
            "the shell {name} must start"
        );
        let (summary, _) = show(holder, &id_selector(&id)).await;
        (id, summary.shell_pid)
    }

    /// Ends the process group of a shell that a case leaves behind.
    ///
    /// The drop runs on every path, also after a failed assertion. Each
    /// shell of a pane leads its own session, so its group is its own.
    struct GroupGuard(u32);

    impl Drop for GroupGuard {
        fn drop(&mut self) {
            if let Ok(group) = i32::try_from(self.0) {
                let _ = crate::spawn::signal_group(group, libc::SIGKILL);
            }
        }
    }

    /// Report whether one process runs, and is no zombie.
    fn runs(pid: u32) -> bool {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
        match state {
            // On Linux the third field of the stat line is the state.
            Some(stat) => stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| state != "Z"),
            // SAFETY: `kill` with signal 0 takes two numbers and sends
            // nothing.
            None => (unsafe { libc::kill(pid, 0) }) == 0,
        }
    }

    /// A stop closes the pty only and reports how each shell ended.
    ///
    /// Three sessions run a shell script each. The first keeps the default
    /// action of SIGHUP. The second exits with code 7 on SIGHUP. The third
    /// ignores SIGHUP. Each script writes a line to a log when SIGTERM comes.
    /// A client is attached to the first session. The three stops run at
    /// once. The first gives signal 1, and the second gives code 7. The third
    /// gives its own process ID after the wait of [`STOP_WAIT`]. That shell
    /// still runs. The attached client gets `session_exit` with the reason
    /// `stopped`. No session stays in the list, and the log holds no SIGTERM
    /// line.
    ///
    /// Falsification: let the close branch of `pane::run` send SIGTERM to
    /// the shell before it drops the master end. Each script then writes
    /// its line, and the log assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_reports_the_shell_end() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        let log = dir.path().join("signals.log");
        let term = format!("trap 'echo TERM $$ >> \"{}\"' TERM", log.display());
        let (plain, _) = start_script(&holder, dir.path(), "plain", &term).await;
        let (coded, _) = start_script(
            &holder,
            dir.path(),
            "coded",
            &format!("{term}\ntrap 'exit 7' HUP"),
        )
        .await;
        let (deaf, deaf_pid) =
            start_script(&holder, dir.path(), "deaf", &format!("{term}\ntrap '' HUP")).await;
        let _left = GroupGuard(deaf_pid);
        let mut client = TestClient::attach(&holder, &id_selector(&plain), false, (80, 24)).await;

        let coded_selector = id_selector(&coded);
        let started = tokio::time::Instant::now();
        let (first, second, third) = tokio::join!(
            holder.stop_session("plain"),
            holder.stop_session(&coded_selector),
            holder.stop_session("deaf"),
        );
        let took = started.elapsed();
        assert_eq!(first, Ok((plain.clone(), ShellEnd::Signal(libc::SIGHUP))));
        assert_eq!(second, Ok((coded, ShellEnd::Code(7))));
        assert_eq!(third, Ok((deaf, ShellEnd::RunningPid(deaf_pid))));
        assert!(took >= STOP_WAIT, "the stop waits for a shell that runs on");
        assert!(runs(deaf_pid), "the shell that ignores SIGHUP runs on");
        match client.until("session_exit").await {
            SessionMsg::SessionExit { session, reason } => {
                assert_eq!(session, plain);
                assert_eq!(reason, REASON_STOPPED);
            }
            other => panic!("the client must get the end: {other:?}"),
        }
        assert_eq!(holder.session_count(), 0, "every stopped session left");
        assert!(
            std::fs::read_to_string(&log).unwrap_or_default().is_empty(),
            "the holder sent no SIGTERM"
        );
        let request = SessionMsg::SessionStop {
            session: "plain".to_string(),
            controller: None,
        };
        let answers = ask(&holder, &request).await;
        assert!(
            matches!(
                answers.as_slice(),
                [SessionMsg::Error { code, .. }] if code == ERR_SESSION_NOT_FOUND
            ),
            "a second stop names no session: {answers:?}"
        );
        // The case ends the shell that it left behind, with its group.
        drop(_left);
        assert!(
            wait_until(Duration::from_secs(5), || !runs(deaf_pid)).await,
            "the case leaves no shell behind"
        );
    }

    /// A stop of a session whose shell ended reports that end, or names
    /// no session. It never reports a running shell.
    ///
    /// The shell exits with code 3 at once. A stop can still come before
    /// that exit. The close then hangs up the shell, and SIGHUP ends it. The
    /// stop meets the session in one of two states. Either the session left
    /// the table, or the pane still ends its clients. The first gives
    /// `session_not_found`. The second gives code 3 or signal 1 at once. The
    /// case runs 20 rounds, and each stop answers within one second.
    ///
    /// Falsification: let the task that reaps the shell after a close
    /// keep the watch and send no end (`pane::run`). A round that closes
    /// the pane of a session then reports the shell PID, and it goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_after_the_shell_end() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        let shell = script(dir.path(), "quick", "exit 3");
        for round in 0..20u64 {
            let name = format!("quick-{round}");
            let mut request = NewSession::for_tests(Some(name.as_str()));
            request.shell = Some(shell.display().to_string());
            let id = holder
                .create_session(request)
                .expect("the session must start")
                .session;
            tokio::time::sleep(Duration::from_millis(round % 5 * 20)).await;
            let started = tokio::time::Instant::now();
            let stopped = holder.stop_session(&id_selector(&id)).await;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "round {round}: the stop answers at once"
            );
            match stopped {
                Ok((stopped_id, end)) => {
                    assert_eq!(stopped_id, id);
                    assert!(
                        matches!(end, ShellEnd::Code(3) | ShellEnd::Signal(libc::SIGHUP)),
                        "round {round}: the end of the shell: {end:?}"
                    );
                }
                Err(code) => assert_eq!(code, ERR_SESSION_NOT_FOUND, "round {round}"),
            }
        }
        assert!(
            wait_until(Duration::from_secs(5), || holder.session_count() == 0).await,
            "no session stays"
        );
    }

    /// Read the next message of a watch feed, or nothing within a pause.
    async fn feed_next(stream: &mut UnixStream, pause: Duration) -> Option<SessionMsg> {
        match tokio::time::timeout(pause, socket::read_msg(stream)).await {
            Ok(Ok(message)) => Some(message),
            Ok(Err(error)) => panic!("the feed must stay open: {error}"),
            Err(_) => None,
        }
    }

    /// The watch feed gives the list, then each start and end in order.
    ///
    /// Session `early` runs before the watch. The feed starts with a list
    /// that holds it. The start of `late` gives `session_added` with the
    /// whole summary. The stop of `early` gives `session_removed`, and the
    /// shell end of `late` gives the next one. An attach gives
    /// `session_changed` with the new count.
    /// A second watcher that starts later waits for the first up to the
    /// turn bound. It then gets a list of the sessions at its start.
    /// The close of a feed takes its watcher out of the table.
    ///
    /// Falsification: let `SessionTable::remove` skip the announce. The
    /// feed then gets no `session_removed`, and its wait goes RED. Drop the
    /// wait of `serve_watch` for the earlier feeds. The second list then
    /// comes at once, and the wait assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_feeds_every_change() {
        let holder = Holder::for_tests();
        let early = start(&holder, "early");
        let mut feed = TestClient::connect(&holder).await;
        socket::write_msg(&mut feed, &SessionMsg::Watch {})
            .await
            .expect("the watch must go out");
        let pause = Duration::from_secs(10);
        match feed_next(&mut feed, pause).await {
            Some(SessionMsg::Sessions {
                holder: HolderState::Running,
                list,
                more: false,
                ..
            }) => {
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].id, early);
            }
            other => panic!("the feed starts with the list: {other:?}"),
        }

        let late = start(&holder, "late");
        match feed_next(&mut feed, pause).await {
            Some(SessionMsg::SessionAdded { session }) => {
                assert_eq!(session.id, late);
                assert_eq!(session.name, "late");
                assert!(session.shell_pid > 0);
            }
            other => panic!("the start gives session_added: {other:?}"),
        }
        let mut client = TestClient::attach(&holder, &id_selector(&late), false, (80, 24)).await;
        client.until("snapshot").await;
        match feed_next(&mut feed, pause).await {
            Some(SessionMsg::SessionChanged { session }) => {
                assert_eq!((session.id.as_str(), session.attached), (late.as_str(), 1));
            }
            other => panic!("the attach gives session_changed: {other:?}"),
        }

        let mut second = TestClient::connect(&holder).await;
        let asked = tokio::time::Instant::now();
        socket::write_msg(&mut second, &SessionMsg::Watch {})
            .await
            .expect("the watch must go out");
        let listed = feed_next(&mut second, pause).await;
        assert!(
            asked.elapsed() >= WATCH_TURN_BOUND,
            "the second watcher waits for the first: {:?}",
            asked.elapsed()
        );
        match listed {
            Some(SessionMsg::Sessions { list, .. }) => {
                let ids: Vec<&str> = list.iter().map(|summary| summary.id.as_str()).collect();
                assert_eq!(ids, vec![early.as_str(), late.as_str()]);
            }
            other => panic!("a later watcher gets the list: {other:?}"),
        }
        drop(second);

        holder
            .stop_session(&id_selector(&early))
            .await
            .expect("the stop must pass");
        assert_eq!(
            feed_next(&mut feed, pause).await,
            Some(SessionMsg::SessionRemoved {
                session: early.clone()
            }),
            "the stop gives session_removed"
        );
        client
            .send(&SessionMsg::Input {
                pane: 2,
                data: b"exit 5\r".to_vec(),
            })
            .await;
        // The client can leave just before the session leaves the table.
        let mut ended = feed_next(&mut feed, pause).await;
        if matches!(ended, Some(SessionMsg::SessionChanged { .. })) {
            ended = feed_next(&mut feed, pause).await;
        }
        assert_eq!(
            ended,
            Some(SessionMsg::SessionRemoved { session: late }),
            "the shell end gives session_removed"
        );
        assert!(
            wait_until(Duration::from_secs(5), || holder.table().watcher_count()
                == 1)
            .await,
            "the closed feed left the table"
        );
        drop(feed);
        assert!(
            wait_until(Duration::from_secs(5), || holder.table().watcher_count()
                == 0)
            .await,
            "the last feed left the table"
        );
    }

    /// A feed of version 2 gets `session_changed` at each attach and each
    /// detach. A feed of version 1 gets none.
    ///
    /// The first feed sends the `hello` range 1..=1, as a Service of
    /// version 1 does. A client attaches and leaves, and the feed stays
    /// silent. The second feed sends the range of this build. It gets
    /// `session_changed` with the count 1 at the attach and 0 at the
    /// detach. Each event carries the whole summary of the session.
    ///
    /// Falsification: drop the version check of `announce_from`. The first
    /// feed then gets the event, and its silence assertion goes RED. Let
    /// `register` skip `announce_changed`. The second feed then gets no
    /// event at the attach, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_events_follow_the_version() {
        let holder = Holder::for_tests();
        let id = start(&holder, "seen");
        let silent = Duration::from_millis(300);
        let pause = Duration::from_secs(10);
        for (range, events) in [
            (VersionRange { min: 1, max: 1 }, false),
            (socket::HOLDER_PROTOCOL, true),
        ] {
            let (mut feed, _task) = TestClient::connect_range(&holder, range).await;
            socket::write_msg(&mut feed, &SessionMsg::Watch {})
                .await
                .expect("the watch must go out");
            match feed_next(&mut feed, pause).await {
                Some(SessionMsg::Sessions { list, .. }) => {
                    assert_eq!(list.len(), 1, "{range}: the list holds the session");
                    assert_eq!(list[0].attached, 0, "{range}: no client yet");
                }
                other => panic!("{range}: the feed starts with the list: {other:?}"),
            }
            let mut client = TestClient::attach(&holder, &id_selector(&id), false, (80, 24)).await;
            client.until("snapshot").await;
            let attach = feed_next(&mut feed, if events { pause } else { silent }).await;
            drop(client);
            assert!(
                wait_until(pause, || attached(&holder, "seen") == Some(0)).await,
                "{range}: the client leaves"
            );
            let detach = feed_next(&mut feed, if events { pause } else { silent }).await;
            if events {
                for (event, count) in [(attach, 1), (detach, 0)] {
                    match event {
                        Some(SessionMsg::SessionChanged { session }) => {
                            assert_eq!(session.id, id, "{range}: the session");
                            assert_eq!(session.name, "seen", "{range}: the whole summary");
                            assert_eq!(session.attached, count, "{range}: the new count");
                        }
                        other => panic!("{range}: session_changed with {count}: {other:?}"),
                    }
                }
            } else {
                assert_eq!(attach, None, "{range}: the attach gives no event");
                assert_eq!(detach, None, "{range}: the detach gives no event");
            }
            drop(feed);
            assert!(
                wait_until(pause, || holder.table().watcher_count() == 0).await,
                "{range}: the feed left the table"
            );
        }
        holder.close_all().await;
    }

    /// A feed of version 2 whose setup fails gets the notice before the
    /// close. A feed of version 1 gets the close alone.
    ///
    /// The table holds one end record with a command longer than one
    /// frame body. The list of a feed thus cannot split, and the setup of
    /// each feed fails. The first feed sends the `hello` range 1..=1, as a
    /// Service of version 1 does. Its first read finds the close. The second
    /// feed sends the range of this build. It reads `error` with the code
    /// `watch_failed`, and the next read finds the close.
    ///
    /// Falsification: let `serve_watch` send no notice when the setup
    /// fails. The second feed then reads the close first, and its assertion
    /// goes RED. Drop the version check of that notice. The first feed then
    /// reads the notice, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_watch_setup_gives_the_notice_by_version() {
        let holder = Holder::for_tests();
        let mut record = synthetic_record(0);
        record.command = "x".repeat(crate::session_msg::MAX_BODY_BYTES);
        holder.table().add_end_record(record);
        let pause = Duration::from_secs(10);
        for (range, notice) in [
            (VersionRange { min: 1, max: 1 }, false),
            (socket::HOLDER_PROTOCOL, true),
        ] {
            let (mut feed, task) = TestClient::connect_range(&holder, range).await;
            socket::write_msg(&mut feed, &SessionMsg::Watch {})
                .await
                .expect("the watch must go out");
            let first = tokio::time::timeout(pause, socket::read_msg(&mut feed))
                .await
                .expect("the holder must answer the watch");
            if notice {
                assert!(
                    matches!(
                        &first,
                        Ok(SessionMsg::Error { code, id: None }) if code == ERR_WATCH_FAILED
                    ),
                    "{range}: the notice comes before the close: {first:?}"
                );
                let next = tokio::time::timeout(pause, socket::read_msg(&mut feed))
                    .await
                    .expect("the holder must close the feed");
                assert!(
                    matches!(next, Err(HolderError::Closed)),
                    "{range}: the close follows the notice: {next:?}"
                );
            } else {
                assert!(
                    matches!(first, Err(HolderError::Closed)),
                    "{range}: a feed of version 1 gets the close alone: {first:?}"
                );
            }
            tokio::time::timeout(pause, task)
                .await
                .expect("the connection must end")
                .expect("the connection task must not panic");
        }
        assert_eq!(holder.table().watcher_count(), 0, "no feed stays");
    }

    /// Start one exec child of a session through the socket.
    async fn exec(
        holder: &Arc<Holder>,
        selector: &str,
        run_async: bool,
        command: &str,
    ) -> Vec<SessionMsg> {
        let request = SessionMsg::ExecStart {
            session: Some(selector.to_string()),
            run_async,
            words: vec![command.to_string()],
            cwd: None,
            controller: Some(controller("desk")),
        };
        ask(holder, &request).await
    }

    /// The bytes of the output messages of an answer, by descriptor.
    fn outputs(answers: &[SessionMsg]) -> (Vec<u8>, Vec<u8>) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        for answer in answers {
            if let SessionMsg::ExecOutput { fd, data } = answer {
                if *fd == crate::session_msg::FD_STDOUT {
                    out.extend_from_slice(data);
                } else {
                    err.extend_from_slice(data);
                }
            }
        }
        (out, err)
    }

    /// The children of one session, from a show answer.
    async fn children_of(holder: &Arc<Holder>, selector: &str) -> Vec<ChildSummary> {
        let answers = ask(
            holder,
            &SessionMsg::SessionShow {
                session: selector.to_string(),
                controller: None,
            },
        )
        .await;
        match answers.first() {
            Some(SessionMsg::SessionInfo { children, .. }) => children.clone(),
            other => panic!("a show answer must come: {other:?}"),
        }
    }

    /// Exec children and their results over the holder socket, with a
    /// hostile Controller.
    ///
    /// A synchronous child gives `exec_started`, its output, and
    /// `exec_exit` with its code. It leaves the show at its end, and the
    /// watch feed gets `child_added` and `child_removed`. The `$` selector
    /// of the session ID runs a child too. An asynchronous child gets the
    /// handle `work:1`, and the show lists it. Two readers wait for it at
    /// once: one gets the output and the code, the other
    /// `result_not_found`. A third read, a handle of another number, and a
    /// handle of a session that does not exist give `result_not_found`.
    /// `exec_stop` ends a running child with SIGTERM, and an `exec_stop`
    /// after `exec_exit` changes nothing. The next handle is `work:2`. The
    /// stop of the session ends its running child, and its handle then
    /// gives `result_not_found`. The feed names the real end of that
    /// child: SIGTERM of the group rule.
    ///
    /// Falsification: let `SessionTable::take_child` leave the child in
    /// its session. Both readers then get the result, and the reader
    /// assertion goes RED. Let `SessionTable::remove` drop the running
    /// children of a session. The end of the stopped child then never
    /// comes, and its wait goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exec_children_over_the_socket() {
        let holder = Holder::for_tests();
        let id = start(&holder, "work");
        let feed = ClientQueue::new();
        holder
            .table()
            .watch(Arc::clone(&feed), socket::HOLDER_PROTOCOL.max)
            .expect("the feed must start");
        let _ = feed.next().await;

        let answers = exec(&holder, "work", false, "printf out; printf err >&2; exit 3").await;
        let Some(SessionMsg::ExecStarted {
            id: child,
            handle: None,
        }) = answers.first()
        else {
            panic!("exec_started must come first: {answers:?}");
        };
        assert_eq!(
            answers.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(3),
                signal: None
            })
        );
        assert_eq!(outputs(&answers), (b"out".to_vec(), b"err".to_vec()));
        assert!(
            children_of(&holder, "work").await.is_empty(),
            "the child left"
        );
        let mut events = Vec::new();
        while feed.len() > 0 {
            let body = feed.next().await.expect("the feed stays open");
            events.push(crate::session_msg::decode(&body).expect("an event decodes"));
        }
        assert!(
            matches!(&events[..], [SessionMsg::ChildAdded { child: added }, SessionMsg::ChildRemoved { id: removed, end: Some(crate::session_msg::ChildEnd::Code(3)) }]
                if &added.id == child && removed == child && added.session == id && added.handle.is_none()
                    && !added.ephemeral),
            "the feed names the child: {events:?}"
        );

        let by_id = exec(
            &holder,
            &crate::session_msg::id_selector(&id),
            false,
            "true",
        )
        .await;
        assert!(matches!(
            by_id.last(),
            Some(SessionMsg::ExecExit { code: Some(0), .. })
        ));

        let queued = exec(&holder, "work", true, "sleep 1; echo done; exit 4").await;
        let Some(SessionMsg::ExecQueued {
            id: first_async,
            handle,
        }) = queued.first()
        else {
            panic!("exec_queued must come: {queued:?}");
        };
        assert_eq!(handle, "work:1", "{queued:?}");
        let first_async = first_async.clone();
        let listed = children_of(&holder, "work").await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].handle.as_deref(), Some("work:1"));
        assert_eq!(listed[0].end, None, "the child runs");

        let read = |handle: &'static str| {
            let holder = Arc::clone(&holder);
            tokio::spawn(async move {
                ask(
                    &holder,
                    &SessionMsg::ExecResult {
                        handle: handle.to_string(),
                        controller: None,
                    },
                )
                .await
            })
        };
        let (first, second) = (read("work:1"), read("work:1"));
        let mut reads = [
            first.await.expect("the read must end"),
            second.await.expect("the read must end"),
        ];
        reads.sort_by_key(Vec::len);
        let not_found = SessionMsg::Error {
            code: crate::session_msg::ERR_RESULT_NOT_FOUND.to_string(),
            id: None,
        };
        assert_eq!(reads[0], vec![not_found.clone()], "one reader loses");
        assert_eq!(outputs(&reads[1]).0, b"done\n".to_vec(), "one reader wins");
        assert_eq!(
            reads[1].last(),
            Some(&SessionMsg::ExecExit {
                code: Some(4),
                signal: None
            })
        );
        for handle in ["work:1", "work:7", "other:1"] {
            assert_eq!(
                read(handle).await.expect("the read must end"),
                vec![not_found.clone()],
                "{handle}"
            );
        }
        assert!(
            children_of(&holder, "work").await.is_empty(),
            "the result left"
        );

        let mut stream = TestClient::connect(&holder).await;
        let request = SessionMsg::ExecStart {
            session: Some("work".to_string()),
            run_async: false,
            words: vec!["exec sleep 30".to_string()],
            cwd: None,
            controller: None,
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        let started = socket::read_msg(&mut stream)
            .await
            .expect("the start must come");
        assert!(
            matches!(started, SessionMsg::ExecStarted { .. }),
            "{started:?}"
        );
        socket::write_msg(&mut stream, &SessionMsg::ExecStop {})
            .await
            .expect("the stop must go out");
        let ended = tokio::time::timeout(Duration::from_secs(5), socket::read_msg(&mut stream))
            .await
            .expect("the end must come within the grace")
            .expect("the end must come");
        assert_eq!(
            ended,
            SessionMsg::ExecExit {
                code: None,
                signal: Some(libc::SIGTERM)
            }
        );
        // A stop after the end reaches a closed flow and changes nothing.
        let _ = socket::write_msg(&mut stream, &SessionMsg::ExecStop {}).await;
        assert!(
            socket::read_msg(&mut stream).await.is_err(),
            "the flow ended"
        );

        let queued = exec(&holder, "work", true, "exec sleep 30").await;
        let Some(SessionMsg::ExecQueued {
            id: second_async,
            handle,
        }) = queued.first()
        else {
            panic!("exec_queued must come: {queued:?}");
        };
        assert_eq!(handle, "work:2", "a handle never comes twice");
        let second_async = second_async.clone();
        let sleeper = children_of(&holder, "work").await[0].pid;
        assert!(runs(sleeper), "the child runs");
        holder
            .stop_session("work")
            .await
            .expect("the stop must pass");
        assert!(
            wait_until(Duration::from_secs(7), || !runs(sleeper)).await,
            "the end of the session ends the child"
        );
        assert_eq!(
            read("work:2").await.expect("the read must end"),
            vec![not_found]
        );
        // The feed names the end of each asynchronous child. The child of
        // the stopped session carries its real end: the group rule ends it
        // with SIGTERM.
        let mut removed = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !removed.iter().any(|(id, _)| *id == second_async) {
            let body = tokio::time::timeout_at(deadline, feed.next())
                .await
                .expect("the end of the stopped child must come")
                .expect("the feed stays open");
            if let Ok(SessionMsg::ChildRemoved { id, end }) = crate::session_msg::decode(&body) {
                removed.push((id, end));
            }
        }
        let end_of = |child: &str| {
            let ends: Vec<_> = removed.iter().filter(|(id, _)| id == child).collect();
            assert_eq!(ends.len(), 1, "one removal of {child}: {removed:?}");
            ends[0].1
        };
        assert_eq!(
            end_of(&first_async),
            Some(crate::session_msg::ChildEnd::Code(4)),
            "the read child carries its code"
        );
        assert_eq!(
            end_of(&second_async),
            Some(crate::session_msg::ChildEnd::Signal(libc::SIGTERM)),
            "the stopped child carries its real end"
        );
    }

    /// Start one exec child without a session through the socket.
    async fn exec_ephemeral(holder: &Arc<Holder>, command: &str) -> Vec<SessionMsg> {
        let request = SessionMsg::ExecStart {
            session: None,
            run_async: false,
            words: vec![command.to_string()],
            cwd: None,
            controller: Some(controller("desk")),
        };
        ask(holder, &request).await
    }

    /// Ask the holder to stop one child by its ID.
    async fn child_stop(holder: &Arc<Holder>, id: &str) -> Vec<SessionMsg> {
        ask(holder, &SessionMsg::ChildStop { id: id.to_string() }).await
    }

    /// Handle numbers count per session name and never come twice while
    /// the holder runs.
    ///
    /// Session `build` runs an asynchronous child: `build:1`. The session
    /// stops, and a new session takes the name `build`. The old handle
    /// `build:1` gives `result_not_found`: it never reaches the new
    /// session. The first child of the new session gets `build:2`, a
    /// number above the old one. Session `other` counts from 1 on its own.
    /// The read of `build:2` gives the output of the new child.
    ///
    /// Falsification: keep the counter in the session entry, so that a new
    /// session of the name counts from 1 again. The new child then gets
    /// `build:1`, the old handle reaches it, and both assertions go RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handle_numbers_never_come_twice_for_a_name() {
        let holder = Holder::for_tests();
        start(&holder, "build");
        let first = exec(&holder, "build", true, "exec sleep 30").await;
        assert!(
            matches!(&first[..], [SessionMsg::ExecQueued { handle, .. }] if handle == "build:1"),
            "{first:?}"
        );
        holder
            .stop_session("build")
            .await
            .expect("the stop must pass");
        start(&holder, "build");
        let not_found = vec![SessionMsg::Error {
            code: crate::session_msg::ERR_RESULT_NOT_FOUND.to_string(),
            id: None,
        }];
        let old = ask(
            &holder,
            &SessionMsg::ExecResult {
                handle: "build:1".to_string(),
                controller: None,
            },
        )
        .await;
        assert_eq!(old, not_found, "the old handle names no result");
        let second = exec(&holder, "build", true, "echo new; exit 2").await;
        let Some(SessionMsg::ExecQueued { handle, .. }) = second.first() else {
            panic!("the child must be queued: {second:?}");
        };
        let (_, number) =
            crate::session_msg::split_handle(handle).expect("the handle must have its form");
        assert!(number > 1, "the number is above the old one: {handle}");
        assert_eq!(handle, "build:2");
        start(&holder, "other");
        let other = exec(&holder, "other", true, "true").await;
        assert!(
            matches!(&other[..], [SessionMsg::ExecQueued { handle, .. }] if handle == "other:1"),
            "each name counts on its own: {other:?}"
        );
        let read = ask(
            &holder,
            &SessionMsg::ExecResult {
                handle: "build:2".to_string(),
                controller: None,
            },
        )
        .await;
        assert_eq!(outputs(&read).0, b"new\n".to_vec(), "the new child");
        assert_eq!(
            read.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(2),
                signal: None
            })
        );
        holder.close_all().await;
    }

    /// `child_stop` ends a running child by its ID and names its end.
    ///
    /// A synchronous child of session `work` sleeps. `child_stop` of its
    /// ID answers `child_stopped` with SIGTERM, and the stream of the child
    /// gets `exec_exit` with SIGTERM. An asynchronous child keeps SIGTERM
    /// and exits with 9 on it: the answer names the own code 9. A child that
    /// ignores SIGTERM meets SIGKILL after the grace: the answer names
    /// signal 9. An ephemeral child ends the same way. Some IDs name no
    /// running child, and each one gives `process_not_found`. They are an
    /// unknown ID and a session ID. They are also the IDs of the ended
    /// children, one with a result that waits. The result of the stopped
    /// asynchronous child stays readable once.
    ///
    /// Falsification: let `SessionTable::running_child` skip the check of
    /// the end. The ended asynchronous child then takes a second stop, and
    /// the not-found assertion of its ID goes RED. Let `stop_child` answer
    /// before the end of the job. The answer then carries no end, and the
    /// first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn child_stop_names_the_end_of_a_child() {
        let holder = Holder::for_tests();
        let session = start(&holder, "work");
        let mut stream = TestClient::connect(&holder).await;
        let request = SessionMsg::ExecStart {
            session: Some("work".to_string()),
            run_async: false,
            words: vec!["exec sleep 30".to_string()],
            cwd: None,
            controller: None,
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        let Ok(SessionMsg::ExecStarted { id: sync_id, .. }) = socket::read_msg(&mut stream).await
        else {
            panic!("the start must come");
        };
        let stopped = child_stop(&holder, &sync_id).await;
        assert_eq!(
            stopped,
            vec![SessionMsg::ChildStopped {
                id: sync_id.clone(),
                end: ChildEnd::Signal(libc::SIGTERM),
            }],
            "the stop names the signal"
        );
        let ended = tokio::time::timeout(Duration::from_secs(5), socket::read_msg(&mut stream))
            .await
            .expect("the end must come")
            .expect("the end must come");
        assert_eq!(
            ended,
            SessionMsg::ExecExit {
                code: None,
                signal: Some(libc::SIGTERM)
            },
            "the Controller of the child reads the same end"
        );

        let queued = exec(
            &holder,
            "work",
            true,
            "trap 'exit 9' TERM; while :; do sleep 0.1; done",
        )
        .await;
        let Some(SessionMsg::ExecQueued { id: async_id, .. }) = queued.first() else {
            panic!("the child must be queued: {queued:?}");
        };
        // The shell sets its trap before the stop.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            child_stop(&holder, async_id).await,
            vec![SessionMsg::ChildStopped {
                id: async_id.clone(),
                end: ChildEnd::Code(9),
            }],
            "the stop names the own code"
        );

        let deaf = exec(&holder, "work", true, "trap '' TERM; exec sleep 30").await;
        let Some(SessionMsg::ExecQueued { id: deaf_id, .. }) = deaf.first() else {
            panic!("the child must be queued: {deaf:?}");
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let asked = tokio::time::Instant::now();
        assert_eq!(
            child_stop(&holder, deaf_id).await,
            vec![SessionMsg::ChildStopped {
                id: deaf_id.clone(),
                end: ChildEnd::Signal(libc::SIGKILL),
            }],
            "the stop names the second signal"
        );
        assert!(
            asked.elapsed() >= Duration::from_secs(4),
            "SIGKILL comes after the grace: {:?}",
            asked.elapsed()
        );

        let ephemeral = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec_ephemeral(&holder, "exec sleep 30").await }
        });
        let mut ephemeral_id = None;
        for _ in 0..100 {
            ephemeral_id = holder
                .table()
                .ephemeral_children()
                .first()
                .map(|child| child.id.clone());
            if ephemeral_id.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ephemeral_id = ephemeral_id.expect("the ephemeral child must start");
        assert_eq!(
            child_stop(&holder, &ephemeral_id).await,
            vec![SessionMsg::ChildStopped {
                id: ephemeral_id.clone(),
                end: ChildEnd::Signal(libc::SIGTERM),
            }],
            "an ephemeral child stops by its ID"
        );
        let answers = ephemeral.await.expect("the exec must end");
        assert_eq!(
            answers.last(),
            Some(&SessionMsg::ExecExit {
                code: None,
                signal: Some(libc::SIGTERM)
            })
        );

        let process_not_found = vec![SessionMsg::Error {
            code: ERR_PROCESS_NOT_FOUND.to_string(),
            id: None,
        }];
        for id in [
            "00000000",
            session.as_str(),
            async_id.as_str(),
            sync_id.as_str(),
            ephemeral_id.as_str(),
        ] {
            assert_eq!(
                child_stop(&holder, id).await,
                process_not_found,
                "{id} names no running child"
            );
        }
        let read = ask(
            &holder,
            &SessionMsg::ExecResult {
                handle: "work:1".to_string(),
                controller: None,
            },
        )
        .await;
        assert_eq!(
            read.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(9),
                signal: None
            }),
            "the result of the stopped child stays"
        );
        holder.close_all().await;
    }

    /// An exec without a session runs in an ephemeral terminal session. No
    /// selector reaches that session, and it ends with its child.
    ///
    /// The child prints `hi` and `oops` and exits with 3. A second child
    /// then runs. The list of sessions is empty. The watch feed names the
    /// child with its ephemeral session ID, and no session event comes. A
    /// hostile Controller names that session ID in each request with a
    /// selector: `session_attach`, `session_show`, `session_stop`, and
    /// `exec_start`. Each gets `session_not_found`. A session may take the
    /// name `0`, the first default name. After the end, the table holds no
    /// ephemeral session, and the feed names the end of the child.
    ///
    /// Falsification: let `child_ended` keep the ephemeral session. The
    /// count after the end then stays 1, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ephemeral_session_is_hidden_and_ends_with_its_child() {
        let holder = Holder::for_tests();
        let answers = exec_ephemeral(&holder, "printf hi; printf oops >&2; exit 3").await;
        assert!(
            matches!(
                answers.first(),
                Some(SessionMsg::ExecStarted { handle: None, .. })
            ),
            "{answers:?}"
        );
        assert_eq!(outputs(&answers), (b"hi".to_vec(), b"oops".to_vec()));
        assert_eq!(
            answers.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(3),
                signal: None
            })
        );
        assert_eq!(holder.table().ephemeral_len(), 0, "the session ended");

        let feed = ClientQueue::new();
        holder
            .table()
            .watch(Arc::clone(&feed), socket::HOLDER_PROTOCOL.max)
            .expect("the feed must start");
        let _ = feed.next().await;
        let running = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec_ephemeral(&holder, "exec sleep 30").await }
        });
        let added = feed.next().await.expect("the feed names the child");
        let Ok(SessionMsg::ChildAdded { child }) = crate::session_msg::decode(&added) else {
            panic!("the feed must name the child first");
        };
        assert_eq!(holder.table().ephemeral_len(), 1);
        assert!(child.ephemeral, "the feed marks the ephemeral child");
        assert!(holder.list().is_empty(), "the list shows no session");
        assert_eq!(child.handle, None);
        assert_eq!(child.command, "exec sleep 30");
        let hidden = crate::session_msg::id_selector(&child.session);
        let not_found = SessionMsg::Error {
            code: ERR_SESSION_NOT_FOUND.to_string(),
            id: None,
        };
        let attach = ask(
            &holder,
            &SessionMsg::SessionAttach {
                session: hidden.clone(),
                cols: Some(80),
                rows: Some(24),
                control: false,
                controller: None,
                rejoin: None,
            },
        )
        .await;
        assert_eq!(attach, vec![not_found.clone()], "no attach");
        let shown = ask(
            &holder,
            &SessionMsg::SessionShow {
                session: hidden.clone(),
                controller: None,
            },
        )
        .await;
        assert_eq!(shown, vec![not_found.clone()], "no show");
        let stopped = ask(
            &holder,
            &SessionMsg::SessionStop {
                session: hidden.clone(),
                controller: None,
            },
        )
        .await;
        assert_eq!(stopped, vec![not_found.clone()], "no stop");
        let inside = exec(&holder, &hidden, false, "true").await;
        assert_eq!(inside, vec![not_found], "no child in it");
        start(&holder, "0");
        assert_eq!(holder.list().len(), 1, "the name 0 is free");

        assert_eq!(
            child_stop(&holder, &child.id).await.len(),
            1,
            "the stop answers"
        );
        let answers = running.await.expect("the exec must end");
        assert!(matches!(answers.last(), Some(SessionMsg::ExecExit { .. })));
        assert_eq!(holder.table().ephemeral_len(), 0, "the session ended");
        let mut events = Vec::new();
        while feed.len() > 0 {
            let body = feed.next().await.expect("the feed stays open");
            events.push(crate::session_msg::decode(&body).expect("an event decodes"));
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, SessionMsg::ChildRemoved { id, end: Some(_) } if *id == child.id)),
            "the feed names the end: {events:?}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                SessionMsg::SessionAdded { session } if session.id == child.session
            ) || matches!(
                event,
                SessionMsg::SessionRemoved { session } if *session == child.session
            )),
            "the feed names no ephemeral session: {events:?}"
        );
        holder.close_all().await;
    }

    /// Open a watch feed over the socket and read its list.
    ///
    /// The answer is the connection, the sessions, and the children of
    /// the list. A message out of place fails the test.
    async fn watch_list(
        holder: &Arc<Holder>,
    ) -> (UnixStream, Vec<SessionSummary>, Vec<ChildSummary>) {
        let mut stream = TestClient::connect(holder).await;
        socket::write_msg(&mut stream, &SessionMsg::Watch {})
            .await
            .expect("the watch must go out");
        let mut sessions = Vec::new();
        let mut children = Vec::new();
        loop {
            let part = tokio::time::timeout(Duration::from_secs(20), socket::read_msg(&mut stream))
                .await
                .expect("the list must come")
                .expect("the feed must stay open");
            let more = match part {
                SessionMsg::Sessions {
                    list,
                    children: part,
                    more,
                    ..
                }
                | SessionMsg::SessionsMore {
                    list,
                    children: part,
                    more,
                } => {
                    sessions.extend(list);
                    children.extend(part);
                    more
                }
                other => panic!("the list must come first: {other:?}"),
            };
            if !more {
                return (stream, sessions, children);
            }
        }
    }

    /// Read a watch feed until `child_removed` of one child, and give its
    /// end.
    async fn removal_of(feed: &mut UnixStream, child: &str) -> Option<ChildEnd> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let message = tokio::time::timeout_at(deadline, socket::read_msg(feed))
                .await
                .unwrap_or_else(|_| panic!("the end of {child} must come"))
                .expect("the feed must stay open");
            if let SessionMsg::ChildRemoved { id, end } = message
                && id == child
            {
                return end;
            }
        }
    }

    /// The ID of the child of an `exec_started` or an `exec_queued`.
    fn started_id(answers: &[SessionMsg]) -> String {
        match answers.first() {
            Some(SessionMsg::ExecStarted { id, .. } | SessionMsg::ExecQueued { id, .. }) => {
                id.clone()
            }
            other => panic!("the child must start: {other:?}"),
        }
    }

    /// A shell word that waits until a file exists.
    fn wait_for_file(path: &Path) -> String {
        format!("while [ ! -e {} ]; do sleep 0.02; done", path.display())
    }

    /// Each exec child that ends leaves an end record until a confirmation
    /// names it.
    ///
    /// No feed runs. A synchronous child of `work` ends with 3, and an
    /// asynchronous one ends with 4. Session `gone` runs an asynchronous
    /// child that traps SIGTERM and then ends with 7. An ephemeral child
    /// runs. The stop of `gone` sends SIGTERM to its child. A feed that
    /// starts now lists the trapped child and the ephemeral child as
    /// running. It lists the two ended children with their codes. The
    /// trapped child then ends, and the feed names its code 7. The feed
    /// confirms the first record and an unknown ID, and it closes. A second
    /// feed lists the records of 4 and 7 alone. The result of 4 stays
    /// readable.
    ///
    /// Falsification: let `confirm_end` keep every record. The count of the
    /// records then stays 3, and its wait goes RED. Let
    /// `SessionTable::remove` drop the running children of a session. The
    /// first list then lacks the trapped child, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn end_records_stay_until_a_confirmation() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        start(&holder, "work");
        start(&holder, "gone");
        let sync_id = started_id(&exec(&holder, "work", false, "exit 3").await);
        let queued = exec(&holder, "work", true, "exit 4").await;
        let async_id = started_id(&queued);
        let Some(SessionMsg::ExecQueued { handle, .. }) = queued.first() else {
            panic!("exec_queued must come: {queued:?}");
        };
        let handle = handle.clone();
        assert!(
            wait_until(Duration::from_secs(10), || holder
                .table()
                .end_record_count()
                == 2)
            .await,
            "the two ends leave records"
        );
        let armed = dir.path().join("armed");
        let trapped_id = started_id(
            &exec(
                &holder,
                "gone",
                true,
                &format!(
                    "trap 'sleep 2; exit 7' TERM; : > {}; while :; do sleep 0.1; done",
                    armed.display()
                ),
            )
            .await,
        );
        assert!(
            wait_until(Duration::from_secs(10), || armed.exists()).await,
            "the trap is set"
        );
        let ephemeral = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec_ephemeral(&holder, "exec sleep 30").await }
        });
        assert!(
            wait_until(Duration::from_secs(10), || holder.table().ephemeral_len()
                == 1)
            .await,
            "the ephemeral child starts"
        );
        let ephemeral_id = holder.table().ephemeral_children()[0].id.clone();
        holder
            .stop_session("gone")
            .await
            .expect("the stop must pass");

        let (mut feed, _, children) = watch_list(&holder).await;
        let end_of = |children: &[ChildSummary], id: &str| {
            children
                .iter()
                .find(|child| child.id == id)
                .map(|child| child.end)
        };
        assert_eq!(
            end_of(&children, &trapped_id),
            Some(None),
            "the child of the stopped session runs: {children:?}"
        );
        assert!(
            children
                .iter()
                .any(|child| child.id == ephemeral_id && child.ephemeral && child.end.is_none()),
            "the ephemeral child runs: {children:?}"
        );
        assert_eq!(end_of(&children, &sync_id), Some(Some(ChildEnd::Code(3))));
        assert_eq!(end_of(&children, &async_id), Some(Some(ChildEnd::Code(4))));
        assert_eq!(children.len(), 4, "{children:?}");
        assert_eq!(
            removal_of(&mut feed, &trapped_id).await,
            Some(ChildEnd::Code(7)),
            "the trapped child gives its real end"
        );

        for id in [sync_id.as_str(), "ffffffff"] {
            socket::write_msg(&mut feed, &SessionMsg::ChildEndSeen { id: id.to_string() })
                .await
                .expect("the confirmation must go out");
        }
        assert!(
            wait_until(Duration::from_secs(10), || holder
                .table()
                .end_record_count()
                == 2)
            .await,
            "one record goes, and the unknown ID changes nothing"
        );
        drop(feed);
        let (_second, _, children) = watch_list(&holder).await;
        let mut records: Vec<(String, Option<ChildEnd>)> = children
            .iter()
            .filter(|child| child.end.is_some())
            .map(|child| (child.id.clone(), child.end))
            .collect();
        records.sort_by(|a, b| a.0.cmp(&b.0));
        let mut expected = vec![
            (async_id.clone(), Some(ChildEnd::Code(4))),
            (trapped_id.clone(), Some(ChildEnd::Code(7))),
        ];
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(records, expected, "the second list holds the rest");

        let result = ask(
            &holder,
            &SessionMsg::ExecResult {
                handle,
                controller: None,
            },
        )
        .await;
        assert_eq!(
            result.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(4),
                signal: None
            }),
            "the result stays readable"
        );
        assert_eq!(child_stop(&holder, &ephemeral_id).await.len(), 1);
        let _ = ephemeral.await;
        holder.close_all().await;
    }

    /// A child of a stopped session stops by its ID, and it gives its real
    /// end.
    ///
    /// Session `gone` runs an asynchronous child that traps SIGTERM. The
    /// trap waits for gate `release`, then ends the child with 7. The stop
    /// of `gone` sends SIGTERM to the child, and the trap starts. A feed
    /// that starts now lists the child as running. A `child_stop` of the
    /// child waits for its end. Its row stays in that time: the feed names
    /// no end. The gate opens. The stop answers the own code 7, and
    /// the feed names the same end. A hostile `child_stop` of the session
    /// ID gives `process_not_found`, and so does a second stop of the
    /// child.
    ///
    /// Falsification: let `SessionTable::running_child` skip the children
    /// whose session ended. The stop then answers `process_not_found` at
    /// once, and the assertion of its wait goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_child_of_a_stopped_session_stops_by_its_id() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        let session = start(&holder, "gone");
        let armed = dir.path().join("armed");
        let trapped = dir.path().join("trapped");
        let release = dir.path().join("release");
        let command = format!(
            "trap ': > {trapped}; {wait}; exit 7' TERM; : > {armed}; while :; do sleep 0.1; done",
            trapped = trapped.display(),
            wait = wait_for_file(&release),
            armed = armed.display(),
        );
        let child = started_id(&exec(&holder, "gone", true, &command).await);
        assert!(
            wait_until(Duration::from_secs(10), || armed.exists()).await,
            "the trap is set"
        );
        holder
            .stop_session("gone")
            .await
            .expect("the stop must pass");
        assert!(
            wait_until(Duration::from_secs(5), || trapped.exists()).await,
            "the stop of the session sends SIGTERM to the child"
        );

        let (mut feed, sessions, children) = watch_list(&holder).await;
        assert!(sessions.is_empty(), "the session left: {sessions:?}");
        assert!(
            children
                .iter()
                .any(|listed| listed.id == child && listed.end.is_none()),
            "the child of the stopped session runs: {children:?}"
        );
        let stop = tokio::spawn({
            let holder = Arc::clone(&holder);
            let child = child.clone();
            async move { child_stop(&holder, &child).await }
        });
        let early =
            tokio::time::timeout(Duration::from_millis(300), socket::read_msg(&mut feed)).await;
        assert!(
            early.is_err(),
            "the row stays while the child runs: {:?}",
            early.map(|read| read.map(|message| message.kind()))
        );
        if stop.is_finished() {
            let answer = stop.await.expect("the stop must end");
            panic!("the stop must wait for the end of the child: {answer:?}");
        }

        std::fs::write(&release, b"").expect("the gate must open");
        assert_eq!(
            stop.await.expect("the stop must end"),
            vec![SessionMsg::ChildStopped {
                id: child.clone(),
                end: ChildEnd::Code(7),
            }],
            "the stop names the real end of the child"
        );
        assert_eq!(
            removal_of(&mut feed, &child).await,
            Some(ChildEnd::Code(7)),
            "the feed names the same end"
        );
        let process_not_found = vec![SessionMsg::Error {
            code: ERR_PROCESS_NOT_FOUND.to_string(),
            id: None,
        }];
        for id in [session.as_str(), child.as_str()] {
            assert_eq!(
                child_stop(&holder, id).await,
                process_not_found,
                "{id} names no running child"
            );
        }
        holder.close_all().await;
    }

    /// One end record without a child, for a test of the bound.
    fn synthetic_record(index: usize) -> ChildSummary {
        ChildSummary {
            // The letter keeps each ID apart from the hex IDs of the table.
            id: format!("r{index:07}"),
            session: "00000000".to_string(),
            handle: None,
            controller: controller("desk"),
            command: "true".to_string(),
            cwd: "/".to_string(),
            pid: 1,
            created: 0,
            end: Some(ChildEnd::Code(0)),
            ephemeral: false,
        }
    }

    /// At the bound of the end records a new exec child gets
    /// `resource_exhausted`, and no record goes.
    ///
    /// No feed runs. A child of `work` waits for a gate. The table holds
    /// one record short of the bound, and a child that ends with 2 fills
    /// it. A synchronous, an asynchronous, and an ephemeral start then each
    /// get `resource_exhausted`, and no child starts. A start with a
    /// missing directory gets `resource_exhausted` too: the bound comes
    /// before the directory. The gate opens: the waiting child ends with 5,
    /// and its record passes the bound. A feed lists every record. Two
    /// confirmations free one place, and the next child starts.
    ///
    /// Falsification: drop the first bound check of `start_child`. The
    /// start with a missing directory then gets `cwd_missing`, and its
    /// assertion goes RED. Drop both bound checks of a start in a session.
    /// The synchronous start then passes, and its assertion goes RED. Let
    /// `child_ended` drop the oldest record at the bound. The count of the
    /// records then stays at the bound, and its wait goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_end_record_bound_refuses_a_new_child() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        start(&holder, "work");
        let gate = dir.path().join("gate");
        let command = format!("{}; exit 5", wait_for_file(&gate));
        let waiting_id = started_id(&exec(&holder, "work", true, &command).await);
        let synthetic = synthetic_record;
        for index in 0..table::END_RECORD_LIMIT - 1 {
            holder.table().add_end_record(synthetic(index));
        }
        let filling = exec(&holder, "work", false, "exit 2").await;
        let filled_id = started_id(&filling);
        assert_eq!(
            filling.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(2),
                signal: None
            })
        );
        assert_eq!(holder.table().end_record_count(), table::END_RECORD_LIMIT);

        let exhausted = vec![error(ERR_RESOURCE_EXHAUSTED)];
        assert_eq!(
            exec(&holder, "work", false, "true").await,
            exhausted,
            "a synchronous start at the bound"
        );
        assert_eq!(
            exec(&holder, "work", true, "true").await,
            exhausted,
            "an asynchronous start at the bound"
        );
        assert_eq!(
            exec_ephemeral(&holder, "true").await,
            exhausted,
            "an ephemeral start at the bound"
        );
        let missing = SessionMsg::ExecStart {
            session: Some("work".to_string()),
            run_async: false,
            words: vec!["true".to_string()],
            cwd: Some(dir.path().join("missing").display().to_string()),
            controller: Some(controller("desk")),
        };
        assert_eq!(
            ask(&holder, &missing).await,
            exhausted,
            "the bound comes before the directory"
        );
        let running: Vec<String> = children_of(&holder, "work")
            .await
            .into_iter()
            .map(|child| child.id)
            .collect();
        assert_eq!(running, vec![waiting_id.clone()], "no child started");

        std::fs::write(&gate, b"").expect("the gate must open");
        assert!(
            wait_until(Duration::from_secs(10), || {
                holder.table().end_record_count() == table::END_RECORD_LIMIT + 1
            })
            .await,
            "the running child leaves its record past the bound"
        );
        let (mut feed, _, children) = watch_list(&holder).await;
        let records: Vec<&ChildSummary> = children
            .iter()
            .filter(|child| child.end.is_some())
            .collect();
        assert_eq!(
            records.len(),
            table::END_RECORD_LIMIT + 1,
            "the list holds every record"
        );
        for (id, end) in [
            (synthetic(0).id, ChildEnd::Code(0)),
            (filled_id, ChildEnd::Code(2)),
            (waiting_id, ChildEnd::Code(5)),
        ] {
            assert!(
                records
                    .iter()
                    .any(|record| record.id == id && record.end == Some(end)),
                "the record of {id}"
            );
        }

        for index in 0..2 {
            socket::write_msg(
                &mut feed,
                &SessionMsg::ChildEndSeen {
                    id: synthetic(index).id,
                },
            )
            .await
            .expect("the confirmation must go out");
        }
        assert!(
            wait_until(Duration::from_secs(10), || {
                holder.table().end_record_count() == table::END_RECORD_LIMIT - 1
            })
            .await,
            "two records go"
        );
        let next = exec(&holder, "work", false, "exit 0").await;
        assert_eq!(
            next.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(0),
                signal: None
            }),
            "a free place lets the next child start"
        );
        holder.close_all().await;
    }

    /// At the bound of the handle names an asynchronous child of a new
    /// name gets `resource_exhausted`, and every counter stays.
    ///
    /// A hostile Controller starts asynchronous children in many new
    /// names. Session `kept` takes the first counter: its child gets
    /// `kept:1`. The test fills the rest of the table with the counters of
    /// names whose sessions ended. An asynchronous start in the new name
    /// `fresh` then gets `resource_exhausted`, and its command never forks.
    /// A second start in `kept` gets `kept:2`: its counter stays and counts
    /// on. A synchronous start in `fresh` takes no counter, so it runs. The
    /// table still holds the bound of names, and an old name counts on.
    ///
    /// Falsification: drop the room check of `admit`. The start in `fresh`
    /// then forks before its refusal, and the fork count goes RED. Let
    /// `handle_room` admit every name. The start in `fresh` then passes,
    /// and the refusal assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_handle_name_bound_refuses_a_new_name() {
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        start(&holder, "kept");
        start(&holder, "fresh");
        let handle_of = |answers: &[SessionMsg]| match answers.first() {
            Some(SessionMsg::ExecQueued { handle, .. }) => handle.clone(),
            other => panic!("the child must queue: {other:?}"),
        };
        assert_eq!(
            handle_of(&exec(&holder, "kept", true, "true").await),
            "kept:1",
            "the first name takes a counter"
        );
        for index in 1..table::HANDLE_NAME_LIMIT {
            let number = holder.table().next_handle(&format!("gone-{index}"));
            assert_eq!(number, Some(1), "the ended name {index} takes a counter");
        }
        assert_eq!(
            holder.table().handle_name_count(),
            table::HANDLE_NAME_LIMIT,
            "the table is full"
        );

        let marker = dir.path().join("fresh-ran");
        let refused = format!("touch {}", marker.display());
        assert_eq!(
            exec(&holder, "fresh", true, &refused).await,
            vec![error(ERR_RESOURCE_EXHAUSTED)],
            "an asynchronous start of a new name at the bound"
        );
        assert_eq!(
            job::tests::start_count(&refused),
            0,
            "the refused start forks no process"
        );
        assert!(
            children_of(&holder, "fresh").await.is_empty(),
            "no child enters the session"
        );

        assert_eq!(
            handle_of(&exec(&holder, "kept", true, "true").await),
            "kept:2",
            "the counter of a known name stays and counts on"
        );
        let ran = dir.path().join("sync-ran");
        let sync = exec(&holder, "fresh", false, &format!("touch {}", ran.display())).await;
        assert_eq!(
            sync.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(0),
                signal: None
            }),
            "a synchronous start takes no counter"
        );
        assert!(ran.exists(), "the synchronous child runs");
        assert!(!marker.exists(), "the refused command never runs");
        assert_eq!(
            holder.table().handle_name_count(),
            table::HANDLE_NAME_LIMIT,
            "the table keeps every counter and gets no new one"
        );
        assert_eq!(
            holder.table().next_handle("gone-1"),
            Some(2),
            "an ended name keeps its counter"
        );
        holder.close_all().await;
    }

    /// A start that passed its first check meets the bound again at its
    /// admission.
    ///
    /// No feed runs. Child A of `work` starts before the bound fills: it
    /// waits for gate `last`, then ends with 6. Child F waits for gate
    /// `fill`, then ends with 2. The table holds one record short of the
    /// bound. A hostile Controller sends four starts at once: two
    /// synchronous, one asynchronous, and one ephemeral. Each passes its
    /// first check, and the test hook holds it there. F then ends and
    /// fills the bound, and the hook lets the four starts go on. Each gets
    /// `resource_exhausted`, and no child starts. The fork count of the
    /// held command stays at zero after each answer. The count of the
    /// records stays at the bound. A then ends. A ran before the fill, so
    /// its record passes the bound by one, and by no more.
    ///
    /// Falsification: drop the bound check of `admit`. The held starts
    /// then run, and the assertion of their answers goes RED. Call
    /// `Job::start` before the bound check of `admit`. The fork count then
    /// grows, and its assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_held_start_meets_the_bound_again() {
        const HELD: &str = ": held";
        let holder = Holder::for_tests();
        let dir = tempfile::tempdir().expect("the directory must open");
        start(&holder, "work");
        let last = dir.path().join("last");
        let before = started_id(
            &exec(
                &holder,
                "work",
                true,
                &format!("{}; exit 6", wait_for_file(&last)),
            )
            .await,
        );
        let fill = dir.path().join("fill");
        let filling = tokio::spawn({
            let holder = Arc::clone(&holder);
            let command = format!("{}; exit 2", wait_for_file(&fill));
            async move { exec(&holder, "work", false, &command).await }
        });
        let mut filler = None;
        for _ in 0..500 {
            filler = children_of(&holder, "work")
                .await
                .into_iter()
                .find(|child| child.id != before)
                .map(|child| child.id);
            if filler.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let filler = filler.expect("the filling child must start");
        for index in 0..table::END_RECORD_LIMIT - 1 {
            holder.table().add_end_record(synthetic_record(index));
        }

        let waiting = Arc::new(tokio::sync::watch::channel(0usize).0);
        let open = Arc::new(tokio::sync::watch::channel(false).0);
        *CHECK_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = Some(CheckPause {
            command: HELD.to_string(),
            waiting: Arc::clone(&waiting),
            open: Arc::clone(&open),
        });
        let held: Vec<_> = [
            (Some("work"), false),
            (Some("work"), false),
            (Some("work"), true),
            (None, false),
        ]
        .into_iter()
        .map(|(session, run_async)| {
            let holder = Arc::clone(&holder);
            let request = SessionMsg::ExecStart {
                session: session.map(str::to_string),
                run_async,
                words: vec![HELD.to_string()],
                cwd: None,
                controller: Some(controller("mallory")),
            };
            tokio::spawn(async move { ask(&holder, &request).await })
        })
        .collect();
        let mut count = waiting.subscribe();
        assert!(
            tokio::time::timeout(Duration::from_secs(10), count.wait_for(|count| *count == 4))
                .await
                .is_ok(),
            "the four starts pass their first check"
        );

        std::fs::write(&fill, b"").expect("the gate must open");
        let filled = filling.await.expect("the filling exec must end");
        assert_eq!(
            filled.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(2),
                signal: None
            }),
            "F ends with 2: {filled:?}"
        );
        assert_eq!(started_id(&filled), filler);
        assert_eq!(
            holder.table().end_record_count(),
            table::END_RECORD_LIMIT,
            "F fills the bound"
        );

        assert_eq!(job::tests::start_count(HELD), 0, "no held start forked");
        open.send_replace(true);
        for start in held {
            assert_eq!(
                start.await.expect("the held start must end"),
                vec![error(ERR_RESOURCE_EXHAUSTED)],
                "a held start meets the bound at its admission"
            );
            assert_eq!(
                job::tests::start_count(HELD),
                0,
                "a refused start forks nothing"
            );
        }
        let running: Vec<String> = children_of(&holder, "work")
            .await
            .into_iter()
            .map(|child| child.id)
            .collect();
        assert_eq!(running, vec![before.clone()], "no held start runs");
        assert_eq!(holder.table().ephemeral_len(), 0, "no ephemeral child");
        assert_eq!(
            holder.table().end_record_count(),
            table::END_RECORD_LIMIT,
            "no held start leaves a record"
        );

        std::fs::write(&last, b"").expect("the gate must open");
        assert!(
            wait_until(Duration::from_secs(10), || {
                holder.table().end_record_count() == table::END_RECORD_LIMIT + 1
            })
            .await,
            "A ran before the fill and leaves its record past the bound"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            holder.table().end_record_count(),
            table::END_RECORD_LIMIT + 1,
            "the records pass the bound by the one child that ran"
        );
        *CHECK_PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = None;
        holder.close_all().await;
    }

    /// A new watch waits for an earlier feed that ended, and it reads the
    /// last confirmations of that feed first.
    ///
    /// Feed A reads its list. A child ends with 3, and the feed names it.
    /// A then reads nothing while the table changes many times, so the
    /// holder ends feed A at its backlog. A reads to the end of its feed
    /// and confirms the end of the child. Feed B asks for its list: no list
    /// comes while A stays open. A closes, and the list of B holds no
    /// record.
    ///
    /// Falsification: drop the wait of `serve_watch` for the earlier feeds.
    /// The list of B then comes while A stays open, and that assertion goes
    /// RED. Let `confirm_end` keep every record. The list of B then holds
    /// the record, and the record check goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_watch_reads_the_last_confirmations_first() {
        let holder = Holder::for_tests();
        start(&holder, "work");
        let (mut first, _, _) = watch_list(&holder).await;
        let child = started_id(&exec(&holder, "work", false, "exit 3").await);
        add_listed(&holder, LISTED);
        let mut ended = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            match tokio::time::timeout_at(deadline, socket::read_msg(&mut first))
                .await
                .expect("the feed must end at its backlog")
            {
                Ok(SessionMsg::ChildRemoved { id, end }) if id == child => {
                    assert_eq!(end, Some(ChildEnd::Code(3)));
                    ended = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(ended, "the feed named the end before its own end");
        socket::write_msg(&mut first, &SessionMsg::ChildEndSeen { id: child.clone() })
            .await
            .expect("the confirmation must go out");

        let mut second = TestClient::connect(&holder).await;
        socket::write_msg(&mut second, &SessionMsg::Watch {})
            .await
            .expect("the watch must go out");
        let early =
            tokio::time::timeout(Duration::from_millis(500), socket::read_msg(&mut second)).await;
        assert!(
            early.is_err(),
            "no list comes while the earlier feed stays open: {:?}",
            early.map(|read| read.map(|message| message.kind()))
        );
        drop(first);
        let mut children = Vec::new();
        loop {
            let part = tokio::time::timeout(Duration::from_secs(20), socket::read_msg(&mut second))
                .await
                .expect("the list must come")
                .expect("the feed must stay open");
            let more = match part {
                SessionMsg::Sessions {
                    children: part,
                    more,
                    ..
                }
                | SessionMsg::SessionsMore {
                    children: part,
                    more,
                    ..
                } => {
                    children.extend(part);
                    more
                }
                other => panic!("the list must come first: {other:?}"),
            };
            if !more {
                break;
            }
        }
        assert!(children.is_empty(), "the record is gone: {children:?}");
        assert_eq!(holder.table().end_record_count(), 0);
    }

    /// The state of a holder moves through the document to a new holder.
    ///
    /// The old holder runs two sessions. One has an attached creator, a
    /// screen with scrollback, and an asynchronous child that ended with
    /// code 7. Its result waits, and its end record waits for a
    /// confirmation. The export goes through the encode and the load. A
    /// copy of each master end then stands for the descriptors of the
    /// exec. The old holder closes its own ends. The new holder takes
    /// the document. It lists the same sessions, keeps the end record, and
    /// gives the kept result once. Its next handle, pane ID, and client ID
    /// come after those of the old holder. Its panes show the same screen
    /// and scrollback, and keys reach the same shell.
    ///
    /// Falsification: let `SessionTable::import` skip the handle counters.
    /// The next child of the session then gets `work:1` again, and that
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_holder_state_moves_to_a_new_holder() {
        use std::os::fd::AsRawFd;
        let old = Holder::for_tests();
        let mut creator = TestClient::create(&old, "work", (80, 24)).await;
        start(&old, "spare");
        creator
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"i=0; while [ $i -lt 30 ]; do echo row$i; i=$((i+1)); done; echo end-$((6*7))\r"
                    .to_vec(),
            })
            .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("end-42") {
            let message = tokio::time::timeout_at(deadline, socket::read_msg(&mut creator.stream))
                .await
                .expect("the output must come")
                .expect("the connection must stay open");
            if let SessionMsg::Output { data, .. } = message {
                seen.extend_from_slice(&data);
            }
        }
        let queued = exec(&old, "work", true, "printf kept; exit 7").await;
        assert!(
            matches!(&queued[..], [SessionMsg::ExecQueued { handle, .. }] if handle == "work:1"),
            "{queued:?}"
        );
        assert!(
            wait_until(Duration::from_secs(10), || {
                old.table().end_record_count() == 1
            })
            .await,
            "the child ends"
        );
        // The prompt follows the output. The shell then waits for keys.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let listed = old.list();
        let last_client = old.last_client.load(Ordering::Relaxed);

        let files: Vec<std::fs::File> = (0..3)
            .map(|_| std::fs::File::open("/dev/null").expect("the null device must open"))
            .collect();
        let kept = KeptDescriptors {
            activated: false,
            listener_fd: files[0].as_raw_fd(),
            lock_fd: files[1].as_raw_fd(),
            request_fd: files[2].as_raw_fd(),
            quiesced_millis: 0,
        };
        let document = old.export_state(&kept).await;
        assert_eq!(document.sessions.len(), 2);
        assert_eq!(document.table.handles.get("work"), Some(&1));
        assert_eq!(document.table.last_pane, 2);
        assert_eq!(document.table.ended.len(), 1);
        assert_eq!(document.last_client, last_client);
        let mut buffer = document
            .encode()
            .expect("the document must encode")
            .to_vec();
        let mut loaded = StateDocument::load(&mut buffer).expect("the document must load");
        assert_eq!(loaded, document);

        // The copies stand for the descriptors that the exec keeps. The
        // set owns them. The document names no running child.
        let mut copies = Vec::new();
        for session in &mut loaded.sessions {
            // SAFETY: the number names a live master end of the old
            // holder. `F_DUPFD_CLOEXEC` reads no memory of this process.
            let copy = unsafe { libc::fcntl(session.pane.master_fd, libc::F_DUPFD_CLOEXEC, 3) };
            assert!(copy >= 3, "the copy of the master end");
            // SAFETY: the copy is a new descriptor that nothing else owns.
            copies.push(unsafe { OwnedFd::from_raw_fd(copy) });
            session.pane.master_fd = copy;
        }
        let mut inherited = inherit::Inherited::from_owned(copies);
        let pids: Vec<u32> = loaded.sessions.iter().map(|s| s.pane.shell_pid).collect();
        old.close_all().await;

        let new = Holder::for_tests();
        let mut reapers = Vec::new();
        new.import_state(loaded, &mut inherited, |_| {
            let (sender, receiver) = tokio::sync::watch::channel(None);
            reapers.push(sender);
            receiver
        })
        .expect("the new holder must take the document");
        assert!(inherited.is_empty(), "the import took each master end");
        assert_eq!(reapers.len(), 2, "one reaper report per shell");
        assert_eq!(new.list(), listed, "the same sessions");
        assert_eq!(new.table().end_record_count(), 1, "the end record waits");

        let read = ask(
            &new,
            &SessionMsg::ExecResult {
                handle: "work:1".to_string(),
                controller: None,
            },
        )
        .await;
        assert_eq!(outputs(&read).0, b"kept".to_vec(), "the kept result");
        assert_eq!(
            read.last(),
            Some(&SessionMsg::ExecExit {
                code: Some(7),
                signal: None
            })
        );
        let next = exec(&new, "work", true, "true").await;
        assert!(
            matches!(&next[..], [SessionMsg::ExecQueued { handle, .. }] if handle == "work:2"),
            "no handle number comes twice: {next:?}"
        );
        let third = new
            .create_session(NewSession::for_tests(Some("third")))
            .expect("the session must start");
        assert_eq!(third.pane, 3, "no pane ID comes twice");
        assert!(new.next_client() > last_client, "no client ID comes twice");

        let again = new.export_state(&kept).await;
        assert_eq!(again.sessions.len(), 3);
        for before in &document.sessions {
            let after = again
                .sessions
                .iter()
                .find(|after| after.summary.id == before.summary.id)
                .expect("the session moved");
            assert_eq!(after.summary, before.summary);
            assert_eq!(after.pane.snapshot, before.pane.snapshot, "the same screen");
            assert_eq!(
                after.pane.history, before.pane.history,
                "the same scrollback"
            );
            assert_eq!(after.pane.scrolled, before.pane.scrolled);
            assert_eq!(after.pane.shell_pid, before.pane.shell_pid);
        }
        let work = document
            .sessions
            .iter()
            .find(|session| session.summary.name == "work")
            .expect("the work session");
        assert!(
            work.pane.history.len() >= 7,
            "{} lines",
            work.pane.history.len()
        );
        assert_eq!(work.clients.len(), 1, "the creator");
        assert_eq!(work.pane.slots.len(), 1, "the slot of the creator");

        let mut client = TestClient::attach(&new, "work", false, (80, 24)).await;
        client
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"echo moved-$((40+2))\r".to_vec(),
            })
            .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("moved-42") {
            let message = tokio::time::timeout_at(deadline, socket::read_msg(&mut client.stream))
                .await
                .expect("the output must come")
                .expect("the connection must stay open");
            if let SessionMsg::Output { data, .. } = message {
                seen.extend_from_slice(&data);
            }
        }
        new.close_all().await;
        drop(reapers);
        for pid in pids {
            let gone = wait_until(Duration::from_secs(10), || {
                let id = libc::pid_t::try_from(pid).unwrap_or(0);
                // SAFETY: `kill` with signal 0 sends nothing.
                unsafe { libc::kill(id, 0) != 0 }
            })
            .await;
            assert!(gone, "shell {pid} ends at the hang up");
        }
    }

    /// A pane whose program reads no keys fails the quiesce at its bound.
    ///
    /// The program of the pane sets the pty raw and never reads. A client
    /// sends 160 KiB of keys, more than the pty and the pane hold. The
    /// quiesce then answers `input_stalled` after the bound of 5 s, and the
    /// test allows 7 s. After the undo, the session still runs.
    ///
    /// Falsification: let `restart::QUIESCE_BOUND` be 60 s. The quiesce
    /// then passes the bound of the test, and that assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stalled_input_fails_the_quiesce_at_its_bound() {
        let holder = Holder::for_tests();
        let mut client = TestClient::create(&holder, "stall", (80, 24)).await;
        client
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"stty raw -echo; exec sleep 60\r".to_vec(),
            })
            .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let keys = vec![b'k'; 8 * 1024];
        let flood = tokio::spawn(async move {
            for _ in 0..20 {
                client
                    .send(&SessionMsg::Input {
                        pane: 1,
                        data: keys.clone(),
                    })
                    .await;
            }
            client
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = std::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(8), holder.quiesce())
            .await
            .expect("the quiesce must end within 8 s");
        let waited = started.elapsed();
        assert_eq!(answer, Err(ERR_INPUT_STALLED));
        assert!(
            waited >= restart::QUIESCE_BOUND,
            "the quiesce waited {waited:?}"
        );
        assert!(
            waited < Duration::from_secs(7),
            "the quiesce waited {waited:?}"
        );
        holder.resume_after_failure().await;
        assert_eq!(holder.session_count(), 1, "the session runs on");
        flood.abort();
        holder.close_all().await;
    }

    /// A one-shot request in flight holds the quiesce until its answer.
    ///
    /// A pass of the gate stands for a request in flight. The quiesce then
    /// waits. A new `session_list` in that time gets `restart_running`, and
    /// it does not run. The drop of the pass ends the wait, and the quiesce
    /// passes. After the undo, a list runs again.
    ///
    /// Falsification: let the quiesce skip its waits for the gate. It then
    /// passes at once, and the first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_in_flight_holds_the_quiesce() {
        let holder = Holder::for_tests();
        let list = SessionMsg::SessionList { controller: None };
        let pass = holder.gate.try_request().expect("the gate must be open");
        let quiesce = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { holder.quiesce().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !quiesce.is_finished(),
            "the quiesce waits for the request in flight"
        );
        let refused = ask(&holder, &list).await;
        assert_eq!(refused, vec![error(ERR_RESTART_RUNNING)]);
        drop(pass);
        let answer = tokio::time::timeout(Duration::from_secs(2), quiesce)
            .await
            .expect("the quiesce must end after the answer")
            .expect("the quiesce task must not panic");
        assert_eq!(answer, Ok(()));
        holder.resume_after_failure().await;
        let listed = ask(&holder, &list).await;
        assert!(
            matches!(listed.first(), Some(SessionMsg::Sessions { .. })),
            "{listed:?}"
        );
    }

    /// The end of an exec child waits while the gate is sealed.
    ///
    /// A child ends during a sealed gate. Its end record waits. The table
    /// thus still names it as a running child, with open pipes and an
    /// unreaped shell. After the gate opens, the end goes in.
    ///
    /// Falsification: let the job end skip the gate. The end record then
    /// goes in at once, and the first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_child_end_waits_for_a_sealed_gate() {
        let holder = Holder::for_tests();
        let _client = TestClient::create(&holder, "work", (80, 24)).await;
        holder.gate.close();
        holder.gate.seal();
        let answers = tokio::spawn({
            let holder = Arc::clone(&holder);
            async move { exec(&holder, "work", true, "exit 4").await }
        });
        // The start of an exec is a one-shot request: a sealed gate
        // refuses it.
        let refused = tokio::time::timeout(Duration::from_secs(5), answers)
            .await
            .expect("the refusal must come")
            .expect("the task must not panic");
        assert_eq!(refused, vec![error(ERR_RESTART_RUNNING)]);
        holder.gate.open();
        let started = exec(&holder, "work", true, "sleep 0.3; exit 4").await;
        let id = started_id(&started);
        holder.gate.close();
        holder.gate.seal();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // A show is a one-shot request too, so the test reads the table.
        let running = holder
            .show("work")
            .map(|(.., children)| children)
            .unwrap_or_default();
        assert!(
            running
                .iter()
                .any(|child| child.id == id && child.end.is_none()),
            "the end waits for the gate: {running:?}"
        );
        holder.gate.open();
        let mut ended = Vec::new();
        for _ in 0..100 {
            ended = children_of(&holder, "work").await;
            if ended
                .iter()
                .any(|child| child.id == id && child.end.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            ended
                .iter()
                .any(|child| child.id == id && child.end == Some(ChildEnd::Code(4))),
            "the end goes in after the gate opens: {ended:?}"
        );
        holder.close_all().await;
    }

    /// A child that ignores SIGTERM and prints until the bound of its end.
    const STUBBORN: &str = "trap '' TERM; while :; do echo tick; sleep 0.1; done";

    /// Start one synchronous child of [`STUBBORN`] on a new connection, and
    /// read `exec_started` and its first tick. No selector starts an
    /// ephemeral child.
    async fn start_streamed(holder: &Arc<Holder>, session: Option<&str>) -> UnixStream {
        let mut stream = TestClient::connect(holder).await;
        let request = SessionMsg::ExecStart {
            session: session.map(str::to_string),
            run_async: false,
            words: vec![STUBBORN.to_string()],
            cwd: None,
            controller: Some(controller("desk")),
        };
        socket::write_msg(&mut stream, &request)
            .await
            .expect("the request must go out");
        let started = tokio::time::timeout(Duration::from_secs(10), socket::read_msg(&mut stream))
            .await
            .expect("the start must come")
            .expect("the connection must stay open");
        assert!(
            matches!(started, SessionMsg::ExecStarted { .. }),
            "{started:?}"
        );
        // The start comes before the shell runs its trap. The first tick
        // comes after it, so a stop from now on meets a child that ignores
        // SIGTERM.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let message = tokio::time::timeout_at(deadline, socket::read_msg(&mut stream))
                .await
                .expect("the first tick must come")
                .expect("the connection must stay open");
            if let SessionMsg::ExecOutput { data, .. } = message
                && data.windows(4).any(|word| word == b"tick")
            {
                break;
            }
        }
        stream
    }

    /// Report whether a descriptor of this process is an open socket.
    fn is_socket(fd: RawFd) -> bool {
        // SAFETY: `libc::stat` holds plain numbers. A zeroed value of that
        // shape is valid.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `stat` is a live local of the shape that `fstat` writes.
        // A closed number gives -1 and writes nothing.
        let answer = unsafe { libc::fstat(fd, &mut stat) };
        answer == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK
    }

    /// The holder state document names an open copy of each kept
    /// connection.
    ///
    /// Four Controllers hold a connection that a restart keeps. The first
    /// streams a child of a session, and the second an ephemeral child. The
    /// third streams a child whose session stops, so the child becomes an
    /// orphan. The fourth waits for the result of an asynchronous child.
    /// The streamed children ignore SIGTERM, so they outlive their stop.
    /// The gate closes and seals, as in a quiesce, and every Controller
    /// leaves. The tasks then drop their connections, and new files can
    /// take the free numbers. The export still names an open socket for
    /// each child, and the four numbers differ. After the gate opens, the
    /// reader of the result drops its copy.
    ///
    /// Falsification: let `serve_exec` keep no copy of the stream. The
    /// export then names no connection of the session child, and the
    /// first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_export_names_an_open_copy_of_each_kept_connection() {
        use std::os::fd::AsRawFd;
        let holder = Holder::for_tests();
        let _work = TestClient::create(&holder, "work", (80, 24)).await;
        let _gone = TestClient::create(&holder, "gone", (80, 24)).await;
        let session_child = start_streamed(&holder, Some("work")).await;
        let ephemeral_child = start_streamed(&holder, None).await;
        let orphan_child = start_streamed(&holder, Some("gone")).await;
        let stopped = ask(
            &holder,
            &SessionMsg::SessionStop {
                session: "gone".to_string(),
                controller: None,
            },
        )
        .await;
        assert!(
            matches!(stopped.first(), Some(SessionMsg::SessionStopped { .. })),
            "{stopped:?}"
        );
        let queued = exec(&holder, "work", true, "sleep 4").await;
        assert!(
            matches!(&queued[..], [SessionMsg::ExecQueued { handle, .. }] if handle == "work:1"),
            "{queued:?}"
        );
        let mut reader = TestClient::connect(&holder).await;
        socket::write_msg(
            &mut reader,
            &SessionMsg::ExecResult {
                handle: "work:1".to_string(),
                controller: None,
            },
        )
        .await
        .expect("the read must go out");
        tokio::time::sleep(Duration::from_millis(300)).await;

        holder.gate.close();
        holder.gate.seal();
        drop((session_child, ephemeral_child, orphan_child, reader));
        tokio::time::sleep(Duration::from_millis(1000)).await;
        // New files take the numbers that the tasks gave back.
        let files: Vec<std::fs::File> = (0..8)
            .map(|_| std::fs::File::open("/dev/null").expect("the null device must open"))
            .collect();
        let kept = KeptDescriptors {
            activated: false,
            listener_fd: files[0].as_raw_fd(),
            lock_fd: files[1].as_raw_fd(),
            request_fd: files[2].as_raw_fd(),
            quiesced_millis: 0,
        };
        let document = holder.export_state(&kept).await;
        let work = document
            .sessions
            .iter()
            .find(|session| session.summary.name == "work")
            .expect("the session stays");
        let streamed = work
            .children
            .iter()
            .find(|child| child.summary.handle.is_none())
            .expect("the streamed child stays");
        let waited = work
            .children
            .iter()
            .find(|child| child.summary.handle.as_deref() == Some("work:1"))
            .expect("the asynchronous child stays");
        assert_eq!(document.ephemeral.len(), 1, "one ephemeral child");
        assert_eq!(document.orphans.len(), 1, "one orphan");
        let named = [
            ("session child", streamed.exec_fd),
            ("ephemeral child", document.ephemeral[0].child.exec_fd),
            ("orphan", document.orphans[0].exec_fd),
            ("reader of a result", waited.exec_fd),
        ];
        let mut numbers = Vec::new();
        for (what, fd) in named {
            let fd = fd.unwrap_or_else(|| panic!("the {what} names a connection"));
            assert!(is_socket(fd), "the {what} names an open socket: {fd}");
            numbers.push(fd);
        }
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), 4, "four copies: {numbers:?}");

        holder.gate.open();
        let mut dropped = false;
        for _ in 0..30 {
            let again = holder.export_state(&kept).await;
            dropped = again
                .sessions
                .iter()
                .flat_map(|session| &session.children)
                .any(|child| {
                    child.summary.handle.as_deref() == Some("work:1") && child.exec_fd.is_none()
                });
            if dropped {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(dropped, "the reader drops its copy after the gate opens");
        holder.close_all().await;
    }

    /// A quiesce that passes leaves the gate sealed.
    ///
    /// After the quiesce no one-shot request passes, and the end of an exec
    /// child waits. The export thus reads a still table. After the undo of
    /// a failed restart, the end of a child passes again.
    ///
    /// Falsification: let the quiesce skip `seal`. The end of a child then
    /// passes the closed gate, and the second assertion goes RED.
    #[tokio::test]
    async fn the_quiesce_seals_the_gate() {
        let holder = Holder::for_tests();
        let answer = tokio::time::timeout(Duration::from_secs(5), holder.quiesce())
            .await
            .expect("the quiesce must end");
        assert_eq!(answer, Ok(()));
        assert!(
            holder.gate.try_request().is_none(),
            "no one-shot request passes"
        );
        let end = tokio::time::timeout(Duration::from_millis(300), holder.gate.child_end()).await;
        assert!(end.is_err(), "the end of a child waits");
        holder.resume_after_failure().await;
        let pass = tokio::time::timeout(Duration::from_secs(1), holder.gate.child_end())
            .await
            .expect("after the undo the end of a child passes");
        drop(pass);
    }

    /// The pause of the writer of an attach after the restart event, in
    /// milliseconds. It applies after the last frame of a queue that the
    /// pane closed for a restart: the event itself. A test sets it.
    static WRITER_LAG_MILLIS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Wait for the pause of [`WRITER_LAG_MILLIS`].
    pub(super) async fn writer_lag() {
        let lag = WRITER_LAG_MILLIS.load(Ordering::Relaxed);
        if lag > 0 {
            tokio::time::sleep(Duration::from_millis(lag)).await;
        }
    }

    /// Run the quiesce of a restart in a task of its own.
    fn quiesce_task(holder: &Arc<Holder>) -> tokio::task::JoinHandle<Result<(), &'static str>> {
        let holder = Arc::clone(holder);
        tokio::spawn(async move { holder.quiesce().await })
    }

    /// The attached clients of a failed restart rejoin in their old order.
    ///
    /// Client A attaches at 100 by 30, then client B at 80 by 24. The pane
    /// is then 80 by 24. The quiesce gives each client the restart event
    /// with its client ID. A sends keys after the event and closes its
    /// write half, and so does B. The quiesce waits for both ends and
    /// passes. After the undo of the failed restart, A rejoins first with
    /// its ID. Its snapshot is 80 by 24: the waiting slot of B comes later
    /// in the order. The keys of A reach the shell, which writes a file. B
    /// rejoins with its ID at 80 by 24. When B detaches, A gets `resized`
    /// to 100 by 30.
    ///
    /// Falsification: let a rejoin take a new slot (`PaneCmd::Attach`).
    /// A then attaches last, and its snapshot of 100 by 30 goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn clients_rejoin_after_a_failed_restart_in_their_order() {
        rejoin_in_order_after_a_failed_restart().await;
    }

    /// The waiting slot stays when the end of the connection comes before
    /// the end of the writer.
    ///
    /// The writer of each attach pauses 500 ms after each frame once the
    /// pane closed its queue for the restart. The client thus reads the
    /// restart event and closes its write half while the writer still runs.
    /// The reader of the attach then sees the end of the connection first.
    /// The case of [`clients_rejoin_after_a_failed_restart_in_their_order`]
    /// then runs. The waiting slot of B keeps its order and its size.
    ///
    /// Falsification: let the attach send its silent leave after the
    /// restart event (`attach_client`). The slot of B then leaves. The
    /// snapshot of A is then 100 by 30, and that assertion goes RED in
    /// each run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_waiting_slot_stays_when_the_reader_sees_the_end_first() {
        WRITER_LAG_MILLIS.store(500, Ordering::Relaxed);
        rejoin_in_order_after_a_failed_restart().await;
    }

    /// A frame out of order after the restart event ends the writer of the
    /// attach too.
    ///
    /// The writer of the attach pauses 5 s after each frame once the pane
    /// closed its queue for the restart. The client reads the restart
    /// event, and then it sends a frame out of order. The attach ends, and
    /// the writer task with it. So the holder closes its side of the
    /// connection at once: the client reads the end within 1 s. The slot of
    /// the client still waits for its rejoin after the undo.
    ///
    /// Falsification: let the attach keep its writer task at that end
    /// (`attach_client`). The writer still holds the write half for 5 s,
    /// and the wait for the end goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_frame_out_of_order_after_the_restart_event_ends_the_writer() {
        WRITER_LAG_MILLIS.store(5_000, Ordering::Relaxed);
        let holder = Holder::for_tests();
        let id = start(&holder, "odd");
        let selector = id_selector(&id);
        let mut a = TestClient::attach(&holder, &selector, false, (100, 30)).await;
        a.until("snapshot").await;
        let quiesce = quiesce_task(&holder);
        let a_id = match a.until("holder_restarting").await {
            SessionMsg::HolderRestarting {
                client: Some(client),
            } => client,
            other => panic!("the restart event must name the client: {other:?}"),
        };
        a.send(&SessionMsg::Hello {
            min: 1,
            max: 4,
            build: "odd".to_string(),
        })
        .await;
        let ended = tokio::time::timeout(Duration::from_secs(1), socket::read_msg(&mut a.stream))
            .await
            .expect("the holder closes its side within 1 s");
        assert!(ended.is_err(), "the end of the connection: {ended:?}");
        let answer = tokio::time::timeout(Duration::from_secs(8), quiesce)
            .await
            .expect("the quiesce must end")
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()), "the quiesce waits for the end");
        holder.resume_after_failure().await;
        let (mut again, got) = TestClient::rejoin(&holder, &selector, (100, 30), a_id).await;
        assert_eq!(got, a_id, "the slot waits for its rejoin");
        again.until("snapshot").await;
        holder.close_all().await;
    }

    /// The case of [`clients_rejoin_after_a_failed_restart_in_their_order`].
    async fn rejoin_in_order_after_a_failed_restart() {
        let holder = Holder::for_tests();
        let id = start(&holder, "rejoin");
        let selector = id_selector(&id);
        let mut a = TestClient::attach(&holder, &selector, false, (100, 30)).await;
        a.until("snapshot").await;
        let mut b = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        b.until("snapshot").await;
        let quiesce = quiesce_task(&holder);
        let dir = tempfile::tempdir().expect("the directory must open");
        let drained = dir.path().join("drained");
        let keys = SessionMsg::Input {
            pane: 1,
            data: format!(": > {}\r", drained.display()).into_bytes(),
        };
        let held = [keys];
        let (a_id, b_id) = tokio::join!(a.follow_restart(&held), b.follow_restart(&[]));
        let answer = tokio::time::timeout(Duration::from_secs(8), quiesce)
            .await
            .expect("the quiesce must end")
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()), "the quiesce waits for both ends");
        holder.resume_after_failure().await;
        let (mut a, got) = TestClient::rejoin(&holder, &selector, (100, 30), a_id).await;
        assert_eq!(got, a_id, "A keeps its client ID");
        assert!(
            matches!(
                a.next().await,
                SessionMsg::Snapshot {
                    cols: 80,
                    rows: 24,
                    ..
                }
            ),
            "the waiting slot of B keeps the size"
        );
        assert!(
            wait_until(Duration::from_secs(10), || drained.exists()).await,
            "the keys after the event reach the shell"
        );
        let (mut b, got) = TestClient::rejoin(&holder, &selector, (80, 24), b_id).await;
        assert_eq!(got, b_id, "B keeps its client ID");
        b.until("snapshot").await;
        b.send(&SessionMsg::Detach {}).await;
        assert!(matches!(
            a.until("resized").await,
            SessionMsg::Resized {
                cols: 100,
                rows: 30,
                ..
            }
        ));
        holder.close_all().await;
    }

    /// A slot that no rejoin takes leaves after the rejoin bound.
    ///
    /// Client A attaches at 100 by 30, then client B at 80 by 24. After a
    /// failed restart only A rejoins. The pane stays 80 by 24 while the
    /// slot of B waits. At the bound of 15 s the slot leaves. A then gets
    /// `resized` to 100 by 30, not before 14 s.
    ///
    /// Falsification: let the pane task skip the end of the wait
    /// (`PaneTask::end_rejoin_wait`). The slot of B then stays, and the
    /// wait for `resized` goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slot_with_no_rejoin_leaves_at_the_bound() {
        let holder = Holder::for_tests();
        let id = start(&holder, "lapse");
        let selector = id_selector(&id);
        let mut a = TestClient::attach(&holder, &selector, false, (100, 30)).await;
        a.until("snapshot").await;
        let mut b = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        b.until("snapshot").await;
        let quiesce = quiesce_task(&holder);
        let (a_id, _) = tokio::join!(a.follow_restart(&[]), b.follow_restart(&[]));
        let answer = quiesce.await.expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()));
        holder.resume_after_failure().await;
        let undone = std::time::Instant::now();
        let (mut a, _) = TestClient::rejoin(&holder, &selector, (100, 30), a_id).await;
        assert!(matches!(
            a.next().await,
            SessionMsg::Snapshot {
                cols: 80,
                rows: 24,
                ..
            }
        ));
        let deadline = tokio::time::Instant::now() + pane::REJOIN_BOUND + Duration::from_secs(5);
        let resized = loop {
            match tokio::time::timeout_at(deadline, socket::read_msg(&mut a.stream)).await {
                Ok(Ok(SessionMsg::Resized { cols, rows, .. })) => break (cols, rows),
                Ok(Ok(_)) => {}
                other => panic!("the slot of B must leave: {other:?}"),
            }
        };
        assert_eq!(resized, (100, 30), "A sets the size again");
        assert!(
            undone.elapsed() >= pane::REJOIN_BOUND - Duration::from_secs(1),
            "the slot waits for the bound: {:?}",
            undone.elapsed()
        );
        holder.close_all().await;
    }

    /// An attach and a watch that come after the restart event get no
    /// pane and no feed.
    ///
    /// After the quiesce the attach gets `restart_running`, and its relay
    /// tries again. The watch gets the restart event alone, so the Service
    /// opens its feed on the new image. After the undo the attach passes
    /// again.
    ///
    /// Falsification: let `Holder::register` skip the restart event. The
    /// attach then joins the quiesced pane, and the first assertion goes
    /// RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_late_attach_and_a_late_watch_meet_the_restart() {
        let holder = Holder::for_tests();
        let id = start(&holder, "late");
        let selector = id_selector(&id);
        let answer = quiesce_task(&holder)
            .await
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()));
        let mut attach = TestClient {
            stream: TestClient::connect(&holder).await,
        };
        attach
            .send(&SessionMsg::SessionAttach {
                session: selector.clone(),
                cols: Some(80),
                rows: Some(24),
                control: false,
                controller: None,
                rejoin: None,
            })
            .await;
        assert_eq!(
            attach.next().await,
            error(ERR_RESTART_RUNNING),
            "the late attach is refused"
        );
        let mut watch = TestClient {
            stream: TestClient::connect(&holder).await,
        };
        watch.send(&SessionMsg::Watch {}).await;
        assert_eq!(
            watch.next().await,
            SessionMsg::HolderRestarting { client: None },
            "the late watch gets the event"
        );
        holder.resume_after_failure().await;
        let mut again = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        again.until("snapshot").await;
        holder.close_all().await;
    }

    /// A client that was paused before a restart stays paused after its
    /// rejoin.
    ///
    /// Client P sends `yes` to the shell and reads nothing. A control
    /// client reads all the time. After the pause bound P gets `pause`, and
    /// P then stops the flood. After a failed restart P rejoins with its
    /// ID. P gets no snapshot until its `continue`, and then a snapshot.
    ///
    /// Falsification: let the rejoin drop the pause of its slot
    /// (`PaneCmd::Attach`). P then gets a snapshot at once, and the quiet
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_paused_client_stays_paused_after_its_rejoin() {
        let holder = Holder::for_tests();
        let id = start(&holder, "paused");
        let selector = id_selector(&id);
        let mut paused = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        let mut reading = TestClient::attach(&holder, &selector, true, (80, 24)).await;
        reading.until("snapshot").await;
        paused
            .send(&SessionMsg::Input {
                pane: 1,
                data: b"yes flood\r".to_vec(),
            })
            .await;
        let stall = tokio::time::Instant::now() + pane::PAUSE_AFTER + Duration::from_secs(2);
        while tokio::time::Instant::now() < stall {
            reading.next().await;
        }
        assert!(
            matches!(paused.until("pause").await, SessionMsg::Pause { pane: 1 }),
            "the client that reads nothing is paused"
        );
        paused
            .send(&SessionMsg::Input {
                pane: 1,
                data: vec![0x03],
            })
            .await;
        let quiesce = quiesce_task(&holder);
        let (paused_id, _) = tokio::join!(paused.follow_restart(&[]), reading.follow_restart(&[]));
        let answer = tokio::time::timeout(Duration::from_secs(8), quiesce)
            .await
            .expect("the quiesce must end")
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()));
        holder.resume_after_failure().await;
        let (mut paused, got) = TestClient::rejoin(&holder, &selector, (80, 24), paused_id).await;
        assert_eq!(got, paused_id, "the client keeps its ID");
        let quiet = tokio::time::timeout(
            Duration::from_millis(800),
            socket::read_msg(&mut paused.stream),
        )
        .await;
        assert!(
            quiet.is_err(),
            "a paused client gets nothing after its rejoin: {quiet:?}"
        );
        paused.send(&SessionMsg::Continue {}).await;
        assert!(
            matches!(paused.next().await, SessionMsg::Snapshot { .. }),
            "the snapshot comes after continue"
        );
        holder.close_all().await;
    }

    /// A rejoin cannot take the ID of a client that is attached.
    ///
    /// Client A attaches at 100 by 30. After a failed restart A rejoins with
    /// its ID. Client C then names the ID of A as its rejoin, and it gets
    /// `restart_running`: a relay tries again. C then attaches at 80 by 24
    /// with no rejoin. C gets a new ID and the last slot, so A gets
    /// `resized` to 80 by 24. When C detaches, A gets `resized` to 100 by
    /// 30.
    ///
    /// Falsification: let `Holder::register` give a new ID to a rejoin whose
    /// ID an attached client holds. C then attaches, and the assertion on
    /// the refusal goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rejoin_cannot_take_the_id_of_an_attached_client() {
        let holder = Holder::for_tests();
        let id = start(&holder, "taken");
        let selector = id_selector(&id);
        let mut a = TestClient::attach(&holder, &selector, false, (100, 30)).await;
        a.until("snapshot").await;
        let quiesce = quiesce_task(&holder);
        let a_id = a.follow_restart(&[]).await;
        let answer = tokio::time::timeout(Duration::from_secs(8), quiesce)
            .await
            .expect("the quiesce must end")
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()));
        holder.resume_after_failure().await;
        let (mut a, got) = TestClient::rejoin(&holder, &selector, (100, 30), a_id).await;
        assert_eq!(got, a_id, "A keeps its client ID");
        a.until("snapshot").await;
        let mut refused = TestClient {
            stream: TestClient::connect(&holder).await,
        };
        refused
            .send(&SessionMsg::SessionAttach {
                session: selector.clone(),
                cols: Some(80),
                rows: Some(24),
                control: false,
                controller: None,
                rejoin: Some(a_id),
            })
            .await;
        assert_eq!(
            refused.next().await,
            error(ERR_RESTART_RUNNING),
            "a rejoin with the ID of an attached client is refused"
        );
        drop(refused);
        let mut c = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        assert!(matches!(
            a.until("resized").await,
            SessionMsg::Resized {
                cols: 80,
                rows: 24,
                ..
            }
        ));
        c.until("snapshot").await;
        c.send(&SessionMsg::Detach {}).await;
        assert!(
            matches!(
                a.until("resized").await,
                SessionMsg::Resized {
                    cols: 100,
                    rows: 30,
                    ..
                }
            ),
            "the slot of A stays after C leaves"
        );
        holder.close_all().await;
    }

    /// Keys that wait for room in a full key channel survive the restart
    /// event. The relay closes its write half at that event.
    ///
    /// The program reads nothing for 2 s, then it writes its input to a
    /// file. After the restart event a client sends about 300 000 bytes and
    /// closes its write half, as the relay does. The key channel and the
    /// pane input fill, so the attach waits for room when the close comes.
    /// The quiesce passes when the program reads again. The file then holds
    /// every byte once, in order.
    ///
    /// Falsification: let `offer_keys` give up at the close of the
    /// connection after the event too. The keys behind the full channel
    /// then go nowhere, and the length assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keys_behind_a_full_channel_survive_the_restart_event() {
        let holder = Holder::for_tests();
        let id = start(&holder, "full");
        let selector = id_selector(&id);
        let dir = tempfile::tempdir().expect("the directory must open");
        let out = dir.path().join("keys.out");
        let mut a = TestClient::attach(&holder, &selector, false, (80, 24)).await;
        a.until("snapshot").await;
        a.send(&SessionMsg::Input {
            pane: 1,
            data: format!("stty raw -echo; sleep 2; exec cat > {}\r", out.display()).into_bytes(),
        })
        .await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut sent = Vec::new();
        let mut held = Vec::new();
        for chunk in 0..37 {
            let mut data = Vec::new();
            for line in 0..80 {
                data.extend_from_slice(
                    format!("{chunk:03}-{line:03} {}\n", "x".repeat(92)).as_bytes(),
                );
            }
            sent.extend_from_slice(&data);
            held.push(SessionMsg::Input { pane: 1, data });
        }
        assert!(
            sent.len() > pane::INPUT_QUEUE_LIMIT + pane::KEY_DEPTH * 8_000,
            "the keys overfill the pane input and the key channel"
        );
        let quiesce = quiesce_task(&holder);
        let _ = a.follow_restart(&held).await;
        let answer = tokio::time::timeout(Duration::from_secs(10), quiesce)
            .await
            .expect("the quiesce must end")
            .expect("the quiesce must not panic");
        assert_eq!(answer, Ok(()), "the quiesce passes when the program reads");
        holder.resume_after_failure().await;
        let full = wait_until(Duration::from_secs(15), || {
            std::fs::metadata(&out).is_ok_and(|meta| meta.len() >= sent.len() as u64)
        })
        .await;
        let got = std::fs::read(&out).unwrap_or_default();
        assert!(
            full,
            "every key reaches the program: {} of {} bytes",
            got.len(),
            sent.len()
        );
        assert_eq!(got.len(), sent.len(), "every byte once");
        assert!(got == sent, "every byte in the order of the send");
        holder.close_all().await;
    }

    /// A stopped shell whose watch closed with no status counts as ended.
    ///
    /// The reaper drops the ID of a process that is no child. The watch of
    /// that shell then closes with no status. The shell of each form runs
    /// while its watch is open and empty. After the close it runs no more,
    /// and the list of the stopped shells for the state forgets it.
    ///
    /// Falsification: let `StoppedShell::runs` read the status alone, not
    /// the close of the watch. A closed watch then still runs, and the
    /// second assertion goes RED.
    #[tokio::test]
    async fn a_stopped_shell_with_a_closed_watch_has_ended() {
        let holder = Holder::for_tests();
        let (adopted_end, adopted) = tokio::sync::watch::channel(None);
        let (pane_end, pane) = tokio::sync::watch::channel(None);
        {
            let mut stopped = holder
                .stopped
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            stopped.push((101, StoppedShell::Adopted(adopted)));
            stopped.push((102, StoppedShell::Pane(pane)));
        }
        assert_eq!(holder.stopped_shells(), vec![101, 102], "both shells run");
        drop(adopted_end);
        assert_eq!(
            holder.stopped_shells(),
            vec![102],
            "the adopted shell with a closed watch has ended"
        );
        drop(pane_end);
        assert!(
            holder.stopped_shells().is_empty(),
            "the shell of a pane with a closed watch has ended"
        );
    }

    /// The lowest closed descriptor number of this process.
    #[cfg(feature = "test-util")]
    fn lowest_closed_fd() -> RawFd {
        use std::os::fd::AsRawFd;
        let probe = std::fs::File::open("/dev/null").expect("/dev/null must open");
        probe.as_raw_fd()
    }

    /// Whether `fd` is open with close-on-exec and names `/dev/null`.
    #[cfg(feature = "test-util")]
    fn names_dev_null_with_cloexec(fd: RawFd) -> bool {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `fcntl` with `F_GETFD` reads the flags of a number and
        // touches no memory of this process.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1 || flags & libc::FD_CLOEXEC == 0 {
            return false;
        }
        // SAFETY: the number is open (the call above read its flags), and
        // the borrow ends before the test closes it.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        let copy = std::fs::File::from(borrowed.try_clone_to_owned().expect("the copy"));
        let (open, null) = (
            copy.metadata().expect("the open file"),
            std::fs::metadata("/dev/null").expect("/dev/null"),
        );
        (open.dev(), open.ino(), open.rdev()) == (null.dev(), null.ino(), null.rdev())
    }

    /// The descriptor hook of a resume opens `/dev/null` at its number in
    /// each case. It leaves no other descriptor open.
    ///
    /// The first case asks for the lowest closed number. The open of
    /// `/dev/null` itself then takes that number. The second case asks for
    /// a number above it. In the third case the number is open already,
    /// and the hook keeps that file. After each case the lowest closed
    /// number is the same as before it.
    ///
    /// Falsification: drop the branch for an open that took the number in
    /// `open_cloexec_at`. The hook then closes its own file, and the
    /// first assertion goes RED.
    #[cfg(feature = "test-util")]
    #[test]
    fn the_descriptor_hook_opens_its_number_also_when_it_is_the_lowest() {
        use std::os::fd::IntoRawFd;
        // SAFETY: the test opened each number that it closes, and it
        // closes each one once.
        let close = |fd: RawFd| unsafe {
            libc::close(fd);
        };

        let lowest = lowest_closed_fd();
        open_cloexec_at(lowest);
        assert!(
            names_dev_null_with_cloexec(lowest),
            "the hook keeps /dev/null at the lowest closed number {lowest}"
        );
        let next = lowest_closed_fd();
        assert!(next > lowest, "the hook leaves no other descriptor open");
        close(lowest);

        let above = lowest_closed_fd() + 20;
        // SAFETY: `fcntl` with `F_GETFD` touches no memory of this process.
        assert_eq!(
            unsafe { libc::fcntl(above, libc::F_GETFD) },
            -1,
            "{above} is closed"
        );
        let before = lowest_closed_fd();
        open_cloexec_at(above);
        assert!(
            names_dev_null_with_cloexec(above),
            "the hook opens /dev/null at the higher number {above}"
        );
        assert_eq!(lowest_closed_fd(), before, "the hook closes its first file");
        close(above);

        let held = tempfile::tempfile()
            .expect("a temporary file")
            .into_raw_fd();
        let before = lowest_closed_fd();
        open_cloexec_at(held);
        assert!(
            !names_dev_null_with_cloexec(held),
            "the hook keeps the file that held the number {held}"
        );
        assert_eq!(lowest_closed_fd(), before, "the hook opens nothing");
        close(held);
    }
}
