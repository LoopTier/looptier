//! The table of the running processes of the Service.
//!
//! The Target registers one entry before it spawns a process. The entry
//! carries the state of that process and the signal that ends it. The
//! entry leaves the table after the exit status is known.
//!
//! One Controller can ask for many processes. The table therefore
//! carries a bound for the Service and a bound for one Controller.
//!
//! The table also mirrors the processes of the session holder: one entry
//! per terminal session and one per exec child. The holder owns them, so
//! no bound, no revoke, and no stop of the Service reaches them. Only
//! `process stop` does, through the holder.

use lptr_identity::DeviceId;
use lptr_ipc::{ProcessEnd, ProcessInfo};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;

/// The largest number of processes of the Service.
///
/// The value matches the stream cap of one Session. One Controller with
/// every stream open therefore meets a bound here.
pub const MAX_PROCESSES: usize = 256;

/// The largest number of processes of one Controller.
pub const MAX_PROCESSES_PER_CONTROLLER: usize = 64;

/// The length of a registry ID in characters.
///
/// The ID carries four random bytes as lowercase hex, the form of the
/// link request ID.
pub const PROCESS_ID_LEN: usize = 8;

/// How many times the registry tries a new ID.
///
/// Two entries never share an ID. A collision is improbable, and the
/// retry covers it.
const ID_ATTEMPTS: usize = 8;

/// The wait of a stop past the deadline of the end.
///
/// The owner of a process drops its entry at the deadline of the end at
/// the latest. Every step of the owner after the ask carries that
/// deadline. The grace covers the turn of the owner task after it.
const STOP_GRACE: Duration = Duration::from_secs(1);

/// What one registered process serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessKind {
    /// One command of the terminal capability.
    Terminal,
    /// One process of the agent capability.
    ///
    /// The value is reserved. No capability of this release registers
    /// an entry with it, so a filter on it gives the empty list.
    Agent,
}

impl ProcessKind {
    /// The stable word of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            ProcessKind::Terminal => "terminal",
            ProcessKind::Agent => "agent",
        }
    }

    /// Read one kind from its stable word.
    ///
    /// A word outside the table gives `None`. The caller then keeps
    /// the entries of no kind.
    pub(crate) fn from_word(word: &str) -> Option<Self> {
        match word {
            "terminal" => Some(ProcessKind::Terminal),
            "agent" => Some(ProcessKind::Agent),
            _ => None,
        }
    }
}

/// Where one registered process stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// The entry exists and the spawn did not run yet.
    Starting,
    /// The process runs. The entry carries its process ID.
    Running,
    /// The end of the process runs.
    Ending,
}

impl ProcessState {
    /// The stable word of this state.
    pub fn as_str(self) -> &'static str {
        match self {
            ProcessState::Starting => "starting",
            ProcessState::Running => "running",
            ProcessState::Ending => "ending",
        }
    }
}

/// The signal that ends one process.
///
/// The owner of the process waits on this signal. The Service raises it
/// at a revoke and at the end of a Session. It also raises it at a stop
/// of the Controller and at its own stop. The signal rises once and
/// stays up.
///
/// The first ask records the deadline of the end. Every caller that
/// waits for the same end reads that one deadline, so two waits never
/// add their bounds.
///
/// One lock holds the ask and its deadline together. The deadline is
/// the ask: a waiter that reads the ask therefore always reads the
/// deadline of that ask.
///
/// The value also carries the end of the process. The owner writes the
/// exit status into it: the signal, or the own exit code. A caller of the
/// stop reads that end after the entry left the table.
#[derive(Debug, Default)]
pub struct EndSignal {
    /// When the end of the process is due, after the ask.
    ///
    /// The value is nothing while no caller asked for the end.
    deadline: Mutex<Option<tokio::time::Instant>>,
    /// The wake-up of the waiting owner.
    notify: Notify,
    /// How the process ended.
    ///
    /// The owner writes it with the exit status. The value stays nothing
    /// for an entry that left without a process.
    ended: Mutex<Option<ProcessEnd>>,
}

impl EndSignal {
    /// Ask for the end of the process before one deadline.
    ///
    /// The call returns the deadline that stands after it. The first
    /// ask records the deadline, and a later ask keeps that one value.
    /// The call never blocks.
    pub(crate) fn ask_by(&self, deadline: tokio::time::Instant) -> tokio::time::Instant {
        let due = {
            let mut recorded = self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
            *recorded.get_or_insert(deadline)
        };
        self.notify.notify_waiters();
        due
    }

    /// Ask for the end of the process.
    ///
    /// The end takes the deadline of [`crate::process::PROCESS_END_DEADLINE`].
    /// The call returns the deadline that stands after it.
    pub fn ask(&self) -> tokio::time::Instant {
        self.ask_by(tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE)
    }

    /// When the end of this process is due.
    ///
    /// The answer is nothing while no caller asked for the end.
    pub(crate) fn deadline(&self) -> Option<tokio::time::Instant> {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the end was asked for.
    pub fn asked(&self) -> bool {
        self.deadline().is_some()
    }

    /// Record how the process ended.
    ///
    /// The owner calls it with the exit status of the process. `None`
    /// stands for an entry that leaves without a process.
    pub(crate) fn record_end(&self, end: Option<ProcessEnd>) {
        *self.ended.lock().unwrap_or_else(PoisonError::into_inner) = end;
    }

    /// How the process ended.
    ///
    /// The answer is `None` before the exit status, and for an entry
    /// that left without a process.
    pub(crate) fn ended(&self) -> Option<ProcessEnd> {
        *self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait until the end is asked for.
    ///
    /// The call returns the deadline of that end. It registers the
    /// wake-up before it reads the deadline, so an ask that rises in
    /// between reaches the waiter.
    pub async fn wait(&self) -> tokio::time::Instant {
        loop {
            let waiting = self.notify.notified();
            if let Some(due) = self.deadline() {
                return due;
            }
            waiting.await;
        }
    }
}

/// One registered process.
#[derive(Debug, Clone)]
pub struct ProcessEntry {
    /// The registry ID (8 hex characters).
    pub id: String,
    /// What the process serves.
    pub kind: ProcessKind,
    /// The Controller that asked for the process.
    pub controller: DeviceId,
    /// The start time in unix seconds.
    pub started_at: u64,
    /// The working directory of the process.
    pub cwd: PathBuf,
    /// The command text. No log line ever carries it.
    pub command: String,
    /// Where the process stands.
    pub state: ProcessState,
    /// The process ID, after the spawn.
    pub pid: Option<u32>,
    /// The process group ID, after the spawn.
    pub pgid: Option<i32>,
    /// The signal that ends the process.
    pub end: Arc<EndSignal>,
}

impl ProcessEntry {
    /// Build the reply form of this entry.
    ///
    /// `controller_name` is the display name of the record of the
    /// Controller. The caller reads it, because the registry holds no
    /// record. An unknown Controller takes the empty name.
    ///
    /// The command text crosses as data of the reply. It keeps every
    /// byte that the Target joined, and no catalog renders it.
    pub(crate) fn to_info(&self, controller_name: String) -> ProcessInfo {
        ProcessInfo {
            id: self.id.clone(),
            kind: self.kind.as_str().to_string(),
            controller_short_id: self.controller.short(),
            controller_name,
            started: crate::format_unix_time(self.started_at),
            state: self.state.as_str().to_string(),
            command: self.command.clone(),
            cwd: self.cwd.to_string_lossy().into_owned(),
            pid: self.pid,
            session: None,
        }
    }
}

/// One process that the session holder owns, as the registry mirrors it.
///
/// The Service reads these entries from the watch feed of the holder. The
/// holder, not the Service, owns such a process. A revoke, the end of a
/// Session, and the stop of the Service leave it alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderEntry {
    /// The registry ID: the session ID, or the ID of an exec child.
    pub id: String,
    /// The full Device ID of the Controller that started the process.
    pub controller_id: String,
    /// The short Device ID of that Controller.
    pub controller_short_id: String,
    /// The display name of that Controller at the start.
    pub controller_name: String,
    /// The start time in unix seconds.
    pub started_at: u64,
    /// The working directory: the start directory of a session.
    pub cwd: String,
    /// The command text: the shell of a session.
    pub command: String,
    /// The process ID: the shell of a session.
    pub pid: u32,
    /// The session ID of an exec child in a named terminal session. A
    /// session entry holds none, and neither does the child of an
    /// ephemeral session: that session is hidden.
    pub session: Option<String>,
    /// Whether the entry is an exec child, not a terminal session.
    pub child: bool,
}

impl HolderEntry {
    /// Build the reply form of this entry.
    ///
    /// The holder keeps no state word apart from `running`: an entry
    /// leaves the mirror when its process leaves the holder.
    pub fn to_info(&self) -> ProcessInfo {
        ProcessInfo {
            id: self.id.clone(),
            kind: ProcessKind::Terminal.as_str().to_string(),
            controller_short_id: self.controller_short_id.clone(),
            controller_name: self.controller_name.clone(),
            started: crate::format_unix_time(self.started_at),
            state: ProcessState::Running.as_str().to_string(),
            command: self.command.clone(),
            cwd: self.cwd.clone(),
            pid: Some(self.pid),
            session: self.session.clone(),
        }
    }
}

/// One row of the registry: a process of the Service or of the holder.
#[derive(Debug, Clone)]
pub enum ProcessRow {
    /// A process that the Service runs.
    Service(ProcessEntry),
    /// A process that the session holder runs.
    Holder(HolderEntry),
}

impl ProcessRow {
    /// The registry ID of the row.
    pub fn id(&self) -> &str {
        match self {
            ProcessRow::Service(entry) => &entry.id,
            ProcessRow::Holder(entry) => &entry.id,
        }
    }
}

/// The stop of a process that the session holder owns.
///
/// The terminal capability of the Service asks the holder. A unit case
/// answers for the holder.
pub(crate) trait HolderStop {
    /// Stop the terminal session of one ID and report how its shell
    /// ended.
    fn stop_session(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<ProcessEnd, ProcessStopError>> + Send;

    /// End the exec child of one ID and report how it ended. The end is a
    /// signal, or the own code of a child that exited by itself.
    fn stop_child(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<ProcessEnd, ProcessStopError>> + Send;
}

/// Why a stop gave no end.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessStopError {
    /// No process holds the identifier.
    #[error(transparent)]
    NotFound(#[from] ProcessNotFound),

    /// The session holder did not serve the stop.
    ///
    /// The code is an error code of the session protocol, such as
    /// `holder_lost`.
    #[error("the session holder did not serve the stop: {code}")]
    Holder {
        /// The error code of the session protocol.
        code: String,
    },

    /// The end of the process stayed unknown past the bound of its stop.
    ///
    /// The owner of a process drops its entry at the deadline of the
    /// end. This error means that the owner broke that rule.
    #[error("the end of the process {id} stayed unknown past its bound")]
    Unconfirmed {
        /// The identifier of the process.
        id: String,
    },
}

/// Why the registry refused a new entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessError {
    /// The Service runs the largest number of processes.
    #[error("the service runs {MAX_PROCESSES} processes")]
    ServiceFull,

    /// The Controller runs the largest number of processes.
    #[error("the controller runs {MAX_PROCESSES_PER_CONTROLLER} processes")]
    ControllerFull,

    /// The registry found no free identifier.
    #[error("the registry found no free identifier")]
    NoFreeId,

    /// The random source of the identifier failed.
    #[error("the random source failed: {detail}")]
    NoRandom {
        /// What the random source reported.
        detail: String,
    },
}

/// The registry holds no entry with that identifier.
///
/// An identifier that no entry ever held gives this error. An entry
/// that left the table after its exit status gives it too.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no process of this service holds the identifier {id}")]
pub struct ProcessNotFound {
    /// The identifier that the caller named.
    pub id: String,
}

/// One entry with the rank of its registration.
///
/// The rank rises with every registration. The list of the registry
/// follows it, so the rows come in start order. The start time of the
/// entry holds whole seconds only. Two processes of one second
/// therefore keep their order here.
#[derive(Debug, Clone)]
struct Ranked<T> {
    /// The rank of the registration.
    rank: u64,
    /// The entry itself.
    entry: T,
}

/// The table of the running processes of the Service.
///
/// The table holds plain data behind two locks. One lock covers the processes
/// of the Service, and one covers the mirror of the holder. Every call takes
/// a lock, changes one entry, and releases it. No call awaits while it holds
/// a lock. A call that takes both takes the lock of the Service entries
/// first.
#[derive(Debug, Default)]
pub struct ProcessRegistry {
    /// The entries, keyed by the registry ID.
    entries: Mutex<HashMap<String, Ranked<ProcessEntry>>>,
    /// The mirror of the session holder, keyed by the registry ID.
    mirrored: Mutex<HashMap<String, Ranked<HolderEntry>>>,
    /// The rank of the next registration, in both tables.
    next_rank: AtomicU64,
    /// The wake-up of a caller that waits for an entry to leave.
    left: Notify,
    /// The wake-up of a caller that waits for a change of the mirror.
    mirror_changed: Notify,
    /// The IDs of the mirror that a stop ends now.
    stopping: Mutex<HashSet<String>>,
}

/// The mark of one mirror row under a stop.
///
/// The drop removes the mark on every path, also at the drop of the stop.
struct StopMark<'a> {
    /// The registry that holds the mark.
    registry: &'a ProcessRegistry,
    /// The ID of the row.
    id: String,
}

impl Drop for StopMark<'_> {
    fn drop(&mut self) {
        self.registry
            .stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl ProcessRegistry {
    /// Build an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the table.
    ///
    /// A poisoned lock means a panic while a call held it. The table
    /// holds plain data, and every call writes one entry. The recovery
    /// therefore keeps the registry usable, so no process stays without
    /// an entry.
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<String, Ranked<ProcessEntry>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the mirror of the holder.
    ///
    /// A poisoned lock keeps the mirror, as [`ProcessRegistry::table`]
    /// does.
    fn mirror(&self) -> std::sync::MutexGuard<'_, HashMap<String, Ranked<HolderEntry>>> {
        self.mirrored.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register one process before its spawn.
    ///
    /// The entry starts in [`ProcessState::Starting`] with no process
    /// ID. The call returns the registry ID. A Service or a Controller
    /// at its bound gets an error, and the caller spawns nothing.
    pub fn register(
        &self,
        kind: ProcessKind,
        controller: &DeviceId,
        cwd: PathBuf,
        command: String,
        started_at: u64,
    ) -> Result<ProcessEntry, ProcessError> {
        let mut table = self.table();
        if table.len() >= MAX_PROCESSES {
            return Err(ProcessError::ServiceFull);
        }
        let for_controller = table
            .values()
            .filter(|ranked| &ranked.entry.controller == controller)
            .count();
        if for_controller >= MAX_PROCESSES_PER_CONTROLLER {
            return Err(ProcessError::ControllerFull);
        }
        // An ID of the mirror stays free too, so one ID names one row.
        let id = free_id(&table, &self.mirror())?;
        let entry = ProcessEntry {
            id: id.clone(),
            kind,
            controller: controller.clone(),
            started_at,
            cwd,
            command,
            state: ProcessState::Starting,
            pid: None,
            pgid: None,
            end: Arc::new(EndSignal::default()),
        };
        let rank = self.next_rank.fetch_add(1, Ordering::SeqCst);
        table.insert(
            id,
            Ranked {
                rank,
                entry: entry.clone(),
            },
        );
        Ok(entry)
    }

    /// Record the spawn of one process.
    ///
    /// The entry moves to [`ProcessState::Running`] and keeps the
    /// process ID and the process group ID. The call returns false when
    /// the entry is gone.
    pub fn mark_running(&self, id: &str, pid: u32, pgid: i32) -> bool {
        let mut table = self.table();
        match table.get_mut(id) {
            Some(ranked) => {
                ranked.entry.state = ProcessState::Running;
                ranked.entry.pid = Some(pid);
                ranked.entry.pgid = Some(pgid);
                true
            }
            None => false,
        }
    }

    /// Record the start of the end of one process.
    ///
    /// The entry moves to [`ProcessState::Ending`] and its end signal
    /// rises. The call returns the deadline of that end. The first ask
    /// records the deadline, so two asks never add their bounds.
    ///
    /// The answer is nothing when the entry is gone.
    pub fn finish(&self, id: &str) -> Option<tokio::time::Instant> {
        let mut table = self.table();
        let ranked = table.get_mut(id)?;
        ranked.entry.state = ProcessState::Ending;
        Some(ranked.entry.end.ask())
    }

    /// Drop one entry after the exit status is known.
    ///
    /// The call returns the entry when the table held it. The end
    /// signal rises, so an owner that still waits wakes up. The entry
    /// records no signal of an end; [`ProcessRegistry::remove_ended`]
    /// records one.
    pub fn remove(&self, id: &str) -> Option<ProcessEntry> {
        self.remove_ended(id, None)
    }

    /// Drop one entry and record the end of its process.
    ///
    /// `end` is the signal or the own exit code of the process. An entry
    /// that leaves without a process gives `None`. A caller of
    /// [`ProcessRegistry::stop`] reads that end.
    pub(crate) fn remove_ended(&self, id: &str, end: Option<ProcessEnd>) -> Option<ProcessEntry> {
        self.remove_ended_after(id, end, || {})
    }

    /// Drop one entry, record the end, and then run one call.
    ///
    /// `between` runs after the table lock and before the wake-up of
    /// the waiters. A caller of [`ProcessRegistry::stop`] reads the
    /// table and the end signal in that window. A unit case takes the
    /// window with this call and reads the two values there.
    fn remove_ended_after(
        &self,
        id: &str,
        end: Option<ProcessEnd>,
        between: impl FnOnce(),
    ) -> Option<ProcessEntry> {
        let entry = {
            let mut table = self.table();
            // The record of the end stands before the entry leaves the
            // table. Both steps hold one lock. A caller that misses
            // the entry therefore reads its end.
            if let Some(ranked) = table.get(id) {
                ranked.entry.end.record_end(end);
            }
            table.remove(id).map(|ranked| ranked.entry)
        };
        // The ask wakes the owner of the process. It runs outside the
        // table lock, so no waiter starts under that lock.
        if let Some(entry) = &entry {
            let _ = entry.end.ask();
        }
        between();
        // A caller that waits for the end of a process reads the table
        // again. The wake-up comes after the entry left it.
        self.left.notify_waiters();
        entry
    }

    /// Wait until no process of one Controller stands, to a deadline.
    ///
    /// The call returns true when the table holds no entry of that
    /// Controller, and false at the deadline. The caller asks for the
    /// end first; this call only waits.
    ///
    /// The deadline is the deadline of the end ask. Two callers that
    /// wait for one end therefore share one bound.
    pub(crate) async fn wait_gone_until(
        &self,
        controller: &DeviceId,
        deadline: tokio::time::Instant,
    ) -> bool {
        self.wait_while(deadline, || self.count_for(controller) > 0)
            .await
    }

    /// Wait until no process of the Service stands, to a deadline.
    ///
    /// The call returns true when the table is empty, and false at the
    /// deadline.
    pub(crate) async fn wait_empty_until(&self, deadline: tokio::time::Instant) -> bool {
        self.wait_while(deadline, || !self.is_empty()).await
    }

    /// End one process and wait for its end.
    ///
    /// A process of the Service ends through the ask of
    /// [`ProcessRegistry::finish`], the call of a revoke. The owner of
    /// the process then ends the process group: SIGTERM at the ask,
    /// SIGKILL one step before the deadline. This call adds no path of
    /// its own. The first ask of an end records its deadline. This call
    /// reads that deadline, so a stop behind another end adds no second
    /// bound. The entry stands while the process group of the command
    /// holds the output. A shell that already ended therefore keeps its
    /// entry, and this call waits for the group of that command.
    ///
    /// A terminal session of the mirror ends through `holder`: the holder
    /// closes its pty and reports how the shell ended. An exec child of
    /// the mirror ends through `holder` too. The holder ends its process
    /// group and reports how the child ended.
    ///
    /// The answer is one of three ends, and each one is true. The first is
    /// the signal that ended the process. The second is the own exit code of
    /// the process. The third is the process ID of a shell that still runs
    /// after the stop of its session. The call never puts one end in place of
    /// another.
    ///
    /// An identifier that no entry holds gives the not-found error, and
    /// the call then signals nothing. An entry that left without a
    /// process gives the same error. An entry of the Service that stays
    /// past its deadline and a grace gives [`ProcessStopError::Unconfirmed`].
    pub(crate) async fn stop<H: HolderStop>(
        &self,
        id: &str,
        holder: &H,
    ) -> Result<ProcessEnd, ProcessStopError> {
        if let Some(entry) = self.get(id) {
            return self.stop_owned(entry).await;
        }
        if let Some(entry) = self.mirror_get(id) {
            // The row shows the ending state while the stop runs.
            self.stopping
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id.to_string());
            let _mark = StopMark {
                registry: self,
                id: id.to_string(),
            };
            return if entry.child {
                holder.stop_child(id).await
            } else {
                holder.stop_session(id).await
            };
        }
        Err(ProcessNotFound { id: id.to_string() }.into())
    }

    /// End one process of the Service and read its end.
    async fn stop_owned(&self, entry: ProcessEntry) -> Result<ProcessEnd, ProcessStopError> {
        let id = entry.id.as_str();
        // An entry that left the table between the two calls needs no
        // wait. Its process ended, and its end stands.
        if let Some(deadline) = self.finish(id) {
            self.wait_while(deadline + STOP_GRACE, || self.table().contains_key(id))
                .await;
        }
        match entry.end.ended() {
            Some(end) => Ok(end),
            None if self.table().contains_key(id) => {
                Err(ProcessStopError::Unconfirmed { id: id.to_string() })
            }
            // The entry left without a process: nothing ran to stop.
            None => Err(ProcessNotFound { id: id.to_string() }.into()),
        }
    }

    /// Wait while a condition of the table holds.
    ///
    /// The call registers the wake-up before it reads the table. An
    /// entry that leaves in between therefore reaches the waiter.
    async fn wait_while(&self, deadline: tokio::time::Instant, holds: impl Fn() -> bool) -> bool {
        loop {
            let waiting = self.left.notified();
            if !holds() {
                return true;
            }
            if tokio::time::timeout_at(deadline, waiting).await.is_err() {
                return !holds();
            }
        }
    }

    /// Return one entry.
    ///
    /// An identifier that no entry holds gives `None`. An entry that
    /// left the table after its exit status gives `None` too.
    pub fn get(&self, id: &str) -> Option<ProcessEntry> {
        self.table().get(id).map(|ranked| ranked.entry.clone())
    }

    /// Return the entries of the Service of one kind, in start order.
    ///
    /// `kind` of `None` keeps every entry. The rows come in the order
    /// of the registrations, so the process that started first comes
    /// first. The mirror of the holder is not in this list;
    /// [`ProcessRegistry::rows`] holds both.
    pub fn list(&self, kind: Option<ProcessKind>) -> Vec<ProcessEntry> {
        let mut ranked: Vec<Ranked<ProcessEntry>> = self
            .table()
            .values()
            .filter(|ranked| kind.is_none_or(|wanted| ranked.entry.kind == wanted))
            .cloned()
            .collect();
        ranked.sort_by_key(|ranked| ranked.rank);
        ranked.into_iter().map(|ranked| ranked.entry).collect()
    }

    /// Return every row of one kind, in start order: the entries of the
    /// Service and the mirror of the holder.
    ///
    /// A process of the holder is of the terminal kind. `kind` of `None`
    /// keeps every row.
    pub fn rows(&self, kind: Option<ProcessKind>) -> Vec<ProcessRow> {
        let mut rows: Vec<(u64, ProcessRow)> = self
            .table()
            .values()
            .filter(|ranked| kind.is_none_or(|wanted| ranked.entry.kind == wanted))
            .map(|ranked| (ranked.rank, ProcessRow::Service(ranked.entry.clone())))
            .collect();
        if kind.is_none_or(|wanted| wanted == ProcessKind::Terminal) {
            rows.extend(
                self.mirror()
                    .values()
                    .map(|ranked| (ranked.rank, ProcessRow::Holder(ranked.entry.clone()))),
            );
        }
        rows.sort_by_key(|(rank, _)| *rank);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    /// Return the row of one ID: an entry of the Service, or of the
    /// mirror of the holder.
    pub fn row(&self, id: &str) -> Option<ProcessRow> {
        if let Some(entry) = self.get(id) {
            return Some(ProcessRow::Service(entry));
        }
        self.mirror_get(id).map(ProcessRow::Holder)
    }

    /// Replace the whole mirror of the holder.
    ///
    /// The Service calls this with the list at the start of a watch
    /// feed. An entry that stays keeps its rank. A new entry takes the
    /// next rank, in the order of the list.
    pub fn mirror_replace(&self, entries: Vec<HolderEntry>) {
        {
            let mut mirror = self.mirror();
            let mut next: HashMap<String, Ranked<HolderEntry>> = HashMap::new();
            for entry in entries {
                let rank = mirror
                    .get(&entry.id)
                    .map(|ranked| ranked.rank)
                    .unwrap_or_else(|| self.next_rank.fetch_add(1, Ordering::SeqCst));
                next.insert(entry.id.clone(), Ranked { rank, entry });
            }
            *mirror = next;
        }
        self.mirror_changed.notify_waiters();
    }

    /// Add one entry to the mirror of the holder.
    ///
    /// An entry of that ID keeps its rank and takes the new fields.
    pub fn mirror_add(&self, entry: HolderEntry) {
        {
            let mut mirror = self.mirror();
            let rank = mirror
                .get(&entry.id)
                .map(|ranked| ranked.rank)
                .unwrap_or_else(|| self.next_rank.fetch_add(1, Ordering::SeqCst));
            mirror.insert(entry.id.clone(), Ranked { rank, entry });
        }
        self.mirror_changed.notify_waiters();
    }

    /// Remove one entry from the mirror of the holder.
    ///
    /// The answer is true when the mirror held the entry.
    pub fn mirror_remove(&self, id: &str) -> bool {
        let removed = self.mirror().remove(id).is_some();
        self.mirror_changed.notify_waiters();
        removed
    }

    /// Empty the mirror of the holder.
    ///
    /// The Service calls this when no holder runs, and when its feed
    /// ends. A holder that ended took its sessions with it.
    pub fn mirror_clear(&self) {
        self.mirror().clear();
        self.mirror_changed.notify_waiters();
    }

    /// Return one entry of the mirror of the holder.
    pub fn mirror_get(&self, id: &str) -> Option<HolderEntry> {
        self.mirror().get(id).map(|ranked| ranked.entry.clone())
    }

    /// Report whether a stop ends the mirror row of one ID now.
    pub fn is_stopping(&self, id: &str) -> bool {
        self.stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
    }

    /// Wait until the mirror holds an ID, or no longer holds it.
    ///
    /// The call returns true when the mirror reached that state, and
    /// false at the deadline. It registers the wake-up before it reads
    /// the mirror, so a change in between reaches the waiter.
    pub(crate) async fn wait_mirror(
        &self,
        id: &str,
        present: bool,
        deadline: tokio::time::Instant,
    ) -> bool {
        loop {
            let waiting = self.mirror_changed.notified();
            if self.mirror().contains_key(id) == present {
                return true;
            }
            if tokio::time::timeout_at(deadline, waiting).await.is_err() {
                return self.mirror().contains_key(id) == present;
            }
        }
    }

    /// Return the number of processes of one Controller.
    ///
    /// The count covers the processes of the Service alone: a revoke and
    /// the end of a Session end them. The mirror of the holder stays.
    pub fn count_for(&self, controller: &DeviceId) -> usize {
        self.table()
            .values()
            .filter(|ranked| &ranked.entry.controller == controller)
            .count()
    }

    /// Return the registry IDs of one Controller.
    pub fn ids_for(&self, controller: &DeviceId) -> Vec<String> {
        let mut ids: Vec<String> = self
            .table()
            .values()
            .filter(|ranked| &ranked.entry.controller == controller)
            .map(|ranked| ranked.entry.id.clone())
            .collect();
        // One order serves a log line and a test.
        ids.sort();
        ids
    }

    /// Ask every process of one Controller to end.
    ///
    /// The call raises the end signal of each entry and moves it to
    /// [`ProcessState::Ending`]. The owner of the process ends the
    /// process group and drops the entry. The call returns the number
    /// of entries that it asked.
    pub fn end_for(&self, controller: &DeviceId) -> usize {
        self.end_for_by(
            controller,
            tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE,
        )
    }

    /// Ask every process of one Controller to end before one deadline.
    ///
    /// The deadline covers the whole end of each process. It covers
    /// the two signals, the last message, and the entry. A process
    /// that a first caller already asked to end keeps the deadline of
    /// that ask.
    pub(crate) fn end_for_by(
        &self,
        controller: &DeviceId,
        deadline: tokio::time::Instant,
    ) -> usize {
        let mut table = self.table();
        let mut asked = 0;
        for ranked in table.values_mut() {
            if &ranked.entry.controller == controller {
                ranked.entry.state = ProcessState::Ending;
                let _ = ranked.entry.end.ask_by(deadline);
                asked += 1;
            }
        }
        asked
    }

    /// When the end of the processes of one Controller is due.
    ///
    /// The answer is the last deadline of the entries of that
    /// Controller. It is nothing when no entry stands, and nothing
    /// while no caller asked for an end.
    pub(crate) fn end_deadline_for(&self, controller: &DeviceId) -> Option<tokio::time::Instant> {
        self.table()
            .values()
            .filter(|ranked| &ranked.entry.controller == controller)
            .filter_map(|ranked| ranked.entry.end.deadline())
            .max()
    }

    /// Ask every process of the Service to end.
    ///
    /// The Service stop calls this first, so no process survives it.
    pub fn end_all(&self) -> usize {
        self.end_all_by(tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE)
    }

    /// Ask every process of the Service to end before one deadline.
    pub(crate) fn end_all_by(&self, deadline: tokio::time::Instant) -> usize {
        let mut table = self.table();
        for ranked in table.values_mut() {
            ranked.entry.state = ProcessState::Ending;
            let _ = ranked.entry.end.ask_by(deadline);
        }
        table.len()
    }

    /// Return the number of rows of every kind: the entries of the Service
    /// and the mirror of the holder.
    ///
    /// The count equals the length of [`ProcessRegistry::rows`] without a
    /// kind. The call takes one lock after the other, never both at once.
    pub fn row_count(&self) -> usize {
        let service = self.table().len();
        service + self.mirror().len()
    }

    /// Return the number of entries of the Service.
    ///
    /// The count leaves the mirror of the holder out. The stop of the
    /// Service waits for these entries alone.
    pub fn len(&self) -> usize {
        self.table().len()
    }

    /// Return true when no process of the Service runs.
    ///
    /// The mirror of the holder does not count: the holder outlives the
    /// Service.
    pub fn is_empty(&self) -> bool {
        self.table().is_empty()
    }
}

/// Build one identifier that no entry holds.
///
/// The identifier carries four random bytes as lowercase hex. The form
/// is the form of the link request ID. No entry of the Service and no
/// entry of the mirror holds it.
fn free_id(
    table: &HashMap<String, Ranked<ProcessEntry>>,
    mirror: &HashMap<String, Ranked<HolderEntry>>,
) -> Result<String, ProcessError> {
    for _ in 0..ID_ATTEMPTS {
        let mut bytes = [0u8; PROCESS_ID_LEN / 2];
        getrandom::fill(&mut bytes).map_err(|error| ProcessError::NoRandom {
            detail: error.to_string(),
        })?;
        let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if !table.contains_key(&id) && !mirror.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(ProcessError::NoFreeId)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a Device ID from a seed byte.
    fn test_id(seed: u8) -> DeviceId {
        DeviceId::from_spki(&[seed; 91])
    }

    /// Register one entry for a Controller.
    fn register(registry: &ProcessRegistry, controller: &DeviceId) -> ProcessEntry {
        registry
            .register(
                ProcessKind::Terminal,
                controller,
                PathBuf::from("/tmp"),
                "echo hello".to_string(),
                1_700_000_000,
            )
            .expect("the registration must pass")
    }

    /// The wait for an end answers with the deadline of that ask.
    ///
    /// One lock holds the ask and its deadline. A waiter that reads
    /// the ask therefore always reads the deadline of that ask. A
    /// second ask keeps the first deadline, so two asks never add
    /// their bounds.
    ///
    /// Falsification: let `EndSignal::wait` answer with a deadline of
    /// its own. The owner of the process then holds a bound that no
    /// caller recorded, and the case goes RED.
    #[tokio::test]
    async fn the_wait_answers_with_the_deadline_of_the_ask() {
        let signal = Arc::new(EndSignal::default());
        let due = tokio::time::Instant::now() + std::time::Duration::from_millis(1234);
        assert!(!signal.asked(), "no caller asked for this end");

        // The waiter stands before the ask, as the owner of a process
        // does.
        let waiting = tokio::spawn({
            let signal = Arc::clone(&signal);
            async move { signal.wait().await }
        });
        tokio::task::yield_now().await;
        assert_eq!(signal.ask_by(due), due, "the first ask records its bound");
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the waiter must wake up")
            .expect("the waiting task must not panic");
        assert_eq!(read, due, "the waiter reads the deadline of the ask");

        let later = due + std::time::Duration::from_secs(60);
        assert_eq!(signal.ask_by(later), due, "a second ask keeps the bound");
        assert_eq!(signal.wait().await, due, "every waiter reads one bound");
    }

    /// Register one entry with its kind, command, and start time.
    fn register_one(
        registry: &ProcessRegistry,
        controller: &DeviceId,
        kind: ProcessKind,
        command: &str,
        started_at: u64,
    ) -> ProcessEntry {
        registry
            .register(
                kind,
                controller,
                PathBuf::from("/tmp"),
                command.to_string(),
                started_at,
            )
            .expect("the registration must pass")
    }

    /// The identifiers of one list, in the order of the list.
    fn listed_ids(registry: &ProcessRegistry, kind: Option<ProcessKind>) -> Vec<String> {
        registry
            .list(kind)
            .into_iter()
            .map(|entry| entry.id)
            .collect()
    }

    /// The stop of the Service reaches a command before its spawn.
    ///
    /// The Target registers the entry before it starts the process. A
    /// stop in that moment must reach the entry too. The owner reads
    /// the ask and ends the command with its group.
    ///
    /// Falsification: let `end_all_by` pass over an entry in
    /// `ProcessState::Starting`. The count and the signal then go RED.
    #[tokio::test]
    async fn the_stop_reaches_a_command_before_its_spawn() {
        let registry = ProcessRegistry::new();
        let controller = test_id(9);

        let entry = register(&registry, &controller);
        assert_eq!(
            registry.get(&entry.id).expect("the entry must stand").state,
            ProcessState::Starting,
            "the entry stands before the spawn"
        );

        assert_eq!(registry.end_all(), 1, "the stop asks every entry");
        assert!(
            entry.end.asked(),
            "the owner of the command must read the ask"
        );
        assert_eq!(
            registry.get(&entry.id).expect("the entry must stand").state,
            ProcessState::Ending,
            "the entry of the command ends"
        );
    }

    /// The entry stands before the spawn and leaves after the status.
    ///
    /// The Target registers the entry first, so a revoke or a Service
    /// stop reaches every process. The entry carries the process ID
    /// after the spawn, and it leaves the table after the exit status.
    ///
    /// Falsification: let `register` keep the entry out of the table
    /// and let `mark_running` insert it. The first two assertions then
    /// go RED.
    #[test]
    fn entry_before_spawn_gone_after_status() {
        let registry = ProcessRegistry::new();
        let controller = test_id(7);

        let entry = register(&registry, &controller);
        assert_eq!(entry.id.len(), PROCESS_ID_LEN, "the ID carries 8 hex");
        assert!(
            entry.id.chars().all(|c| c.is_ascii_hexdigit()),
            "the ID carries hex only: {}",
            entry.id
        );

        let stored = registry
            .get(&entry.id)
            .expect("the entry must stand before the spawn");
        assert_eq!(stored.state, ProcessState::Starting);
        assert_eq!(stored.pid, None, "no process ID before the spawn");
        assert_eq!(stored.kind, ProcessKind::Terminal);
        assert_eq!(stored.command, "echo hello");
        assert_eq!(registry.len(), 1);

        assert!(registry.mark_running(&entry.id, 4242, -4242));
        let running = registry.get(&entry.id).expect("the entry must stand");
        assert_eq!(running.state, ProcessState::Running);
        assert_eq!(running.pid, Some(4242));
        assert_eq!(running.pgid, Some(-4242));

        assert!(registry.finish(&entry.id).is_some());
        let ending = registry.get(&entry.id).expect("the entry must stand");
        assert_eq!(ending.state, ProcessState::Ending);
        assert!(ending.end.asked(), "the end signal must stand");

        let gone = registry.remove(&entry.id).expect("the remove must answer");
        assert_eq!(gone.id, entry.id);
        assert!(registry.get(&entry.id).is_none(), "the entry must leave");
        assert!(registry.is_empty(), "the table must be empty");
        assert!(!registry.mark_running(&entry.id, 1, -1), "no entry is left");
        assert!(registry.finish(&entry.id).is_none(), "no entry is left");
    }

    /// The counts follow the Controller of each entry.
    ///
    /// Falsification: drop the controller filter in `count_for`. The
    /// count of the second Controller then goes RED.
    #[test]
    fn count_for_and_ids_for() {
        let registry = ProcessRegistry::new();
        let first = test_id(11);
        let second = test_id(12);

        let a = register(&registry, &first);
        let b = register(&registry, &first);
        let c = register(&registry, &second);

        assert_eq!(registry.count_for(&first), 2);
        assert_eq!(registry.count_for(&second), 1);
        assert_eq!(registry.count_for(&test_id(13)), 0);
        assert_eq!(registry.len(), 3);

        let mut expected = vec![a.id.clone(), b.id.clone()];
        expected.sort();
        assert_eq!(registry.ids_for(&first), expected);
        assert_eq!(registry.ids_for(&second), vec![c.id.clone()]);
        assert!(registry.ids_for(&test_id(13)).is_empty());

        // Two entries never share an identifier.
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, c.id);

        registry.remove(&a.id);
        assert_eq!(registry.count_for(&first), 1);
    }

    /// The end of one Controller leaves the other Controller alone.
    ///
    /// Falsification: drop the controller filter in `end_for`. The
    /// assertion on the second Controller then goes RED.
    #[test]
    fn end_for_reaches_one_controller() {
        let registry = ProcessRegistry::new();
        let first = test_id(21);
        let second = test_id(22);
        let a = register(&registry, &first);
        let b = register(&registry, &second);

        assert_eq!(registry.end_for(&first), 1);
        let asked = registry.get(&a.id).expect("the entry must stand");
        assert!(asked.end.asked(), "the end signal of the first must stand");
        assert_eq!(asked.state, ProcessState::Ending);

        let other = registry.get(&b.id).expect("the entry must stand");
        assert!(!other.end.asked(), "the other controller keeps its process");
        assert_eq!(other.state, ProcessState::Starting);

        assert_eq!(registry.end_all(), 2, "the stop reaches every process");
        assert!(
            registry
                .get(&b.id)
                .expect("the entry must stand")
                .end
                .asked(),
            "the stop must reach the second controller"
        );
    }

    /// The table carries a bound for the Service and for one Controller.
    ///
    /// A peer that opens stream after stream meets the bound, and the
    /// table stops growing.
    ///
    /// Falsification: remove the `MAX_PROCESSES_PER_CONTROLLER` check
    /// in `register`. The first match then goes RED.
    #[test]
    fn the_table_carries_its_bounds() {
        let registry = ProcessRegistry::new();
        let controller = test_id(31);
        for _ in 0..MAX_PROCESSES_PER_CONTROLLER {
            register(&registry, &controller);
        }
        match registry.register(
            ProcessKind::Terminal,
            &controller,
            PathBuf::from("/tmp"),
            "echo".to_string(),
            1,
        ) {
            Err(ProcessError::ControllerFull) => {}
            other => panic!("expected the controller bound, got {other:?}"),
        }
        assert_eq!(
            registry.count_for(&controller),
            MAX_PROCESSES_PER_CONTROLLER
        );

        // Four Controllers fill the Service.
        let mut seed = 40u8;
        while registry.len() < MAX_PROCESSES {
            let next = test_id(seed);
            seed += 1;
            for _ in 0..MAX_PROCESSES_PER_CONTROLLER {
                if registry.len() == MAX_PROCESSES {
                    break;
                }
                register(&registry, &next);
            }
        }
        match registry.register(
            ProcessKind::Terminal,
            &test_id(200),
            PathBuf::from("/tmp"),
            "echo".to_string(),
            1,
        ) {
            Err(ProcessError::ServiceFull) => {}
            other => panic!("expected the service bound, got {other:?}"),
        }
        assert_eq!(registry.len(), MAX_PROCESSES);
    }

    /// The list answers the entries in start order.
    ///
    /// Two Controllers run one command each, and one Controller runs a
    /// second command. The row of the first registration comes first.
    /// The start time holds whole seconds, so two entries of one
    /// second keep the order of their registrations.
    ///
    /// An entry that leaves the table leaves the list with it.
    ///
    /// Falsification: sort the list by the reverse rank in `list`. The
    /// first order assertion then goes RED.
    #[test]
    fn list_in_start_order() {
        let registry = ProcessRegistry::new();
        let first = test_id(51);
        let second = test_id(52);

        let a = register_one(
            &registry,
            &first,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );
        let b = register_one(
            &registry,
            &second,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );
        let c = register_one(
            &registry,
            &first,
            ProcessKind::Terminal,
            "echo three",
            1_700_000_001,
        );

        assert_eq!(
            listed_ids(&registry, None),
            vec![a.id.clone(), b.id.clone(), c.id.clone()],
            "the rows follow the registrations"
        );

        let rows = registry.list(None);
        assert_eq!(
            rows[0].controller, first,
            "the first row keeps its Controller"
        );
        assert_eq!(
            rows[1].controller, second,
            "the second row keeps its Controller"
        );
        assert_eq!(
            rows[0].command, "sleep 600",
            "the row keeps the command text"
        );
        assert_eq!(
            rows[2].started_at, 1_700_000_001,
            "the row keeps the start time"
        );

        registry.remove(&b.id);
        assert_eq!(
            listed_ids(&registry, None),
            vec![a.id, c.id],
            "an entry that leaves the table leaves the list"
        );
    }

    /// The list of one kind holds the entries of that kind alone.
    ///
    /// Falsification: drop the kind filter of `list`. The count of the
    /// terminal list then goes RED.
    #[test]
    fn list_filters_by_kind() {
        let registry = ProcessRegistry::new();
        let controller = test_id(61);

        let command = register_one(
            &registry,
            &controller,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );
        let agent = register_one(
            &registry,
            &controller,
            ProcessKind::Agent,
            "agent run",
            1_700_000_001,
        );

        assert_eq!(
            listed_ids(&registry, Some(ProcessKind::Terminal)),
            vec![command.id.clone()],
            "the terminal list holds the command alone"
        );
        assert_eq!(
            listed_ids(&registry, Some(ProcessKind::Agent)),
            vec![agent.id.clone()],
            "the agent list holds the agent entry alone"
        );
        assert_eq!(
            listed_ids(&registry, None),
            vec![command.id, agent.id],
            "the list of every kind holds both entries"
        );
        assert_eq!(
            ProcessKind::from_word("terminal"),
            Some(ProcessKind::Terminal)
        );
        assert_eq!(ProcessKind::from_word("agent"), Some(ProcessKind::Agent));
        assert_eq!(
            ProcessKind::from_word("shell"),
            None,
            "no kind holds that word"
        );
    }

    /// The agent list of this release is empty.
    ///
    /// No capability registers an agent process yet. The filter
    /// therefore answers the empty list, and the terminal commands
    /// stay in the table.
    ///
    /// Falsification: let `list` answer every entry for the agent
    /// kind. The empty assertion then goes RED.
    #[test]
    fn list_agent_is_empty() {
        let registry = ProcessRegistry::new();
        let controller = test_id(71);
        register_one(
            &registry,
            &controller,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );
        register_one(
            &registry,
            &controller,
            ProcessKind::Terminal,
            "sleep 300",
            1_700_000_001,
        );

        assert!(
            registry.list(Some(ProcessKind::Agent)).is_empty(),
            "no entry carries the agent kind"
        );
        assert_eq!(
            registry.list(Some(ProcessKind::Terminal)).len(),
            2,
            "the two commands stay in the table"
        );
        assert_eq!(registry.list(None).len(), 2, "the table holds two entries");
    }

    /// The lookup of an ended entry answers nothing.
    ///
    /// The entry stands while the process runs. It leaves after the
    /// exit status, and the lookup of its identifier then answers
    /// nothing. An identifier that no entry ever held answers nothing
    /// too.
    ///
    /// Falsification: keep the entry in the table in `remove`. The
    /// assertion after the end then goes RED.
    #[test]
    fn get_of_ended_id_is_none() {
        let registry = ProcessRegistry::new();
        let controller = test_id(81);
        let entry = register_one(
            &registry,
            &controller,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );

        assert!(registry.mark_running(&entry.id, 4242, -4242));
        let running = registry.get(&entry.id).expect("the entry must stand");
        assert_eq!(running.state, ProcessState::Running);
        assert_eq!(running.pid, Some(4242));

        assert!(registry.finish(&entry.id).is_some());
        registry.remove(&entry.id);
        assert!(
            registry.get(&entry.id).is_none(),
            "the ended entry answers nothing"
        );
        assert!(
            registry.get("00000000").is_none(),
            "an unknown identifier answers nothing"
        );
        assert!(registry.list(None).is_empty(), "the table holds no entry");
    }

    /// The reply form names the Controller of the process.
    ///
    /// The display name comes from the record of the Controller. A
    /// Controller without a record takes the empty name, and the short
    /// Device ID still names it.
    ///
    /// Falsification: answer the empty name in `Daemon::process_info`
    /// (`src/lib.rs`). The name assertion then goes RED.
    #[test]
    fn info_carries_controller_name() {
        let directory = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon = crate::Daemon::start(directory.path().to_path_buf())
            .expect("the service state must build");

        let key = lptr_identity::SpkiDer::from(vec![42u8; 91]);
        let controller = DeviceId::from_spki(key.as_bytes());
        {
            let mut store = daemon
                .trust_store()
                .lock()
                .expect("the trust store lock must hold");
            store
                .insert(lptr_trust::store::PeerRecord {
                    device_id: controller.clone(),
                    public_key_spki: key,
                    display_name: "desk".to_string(),
                    linked_at: 1,
                    last_seen: 1,
                    control_grant: Some(lptr_trust::store::ControlGrant {
                        controller_id: controller.clone(),
                        granted_at: 1,
                        capabilities: Vec::new(),
                    }),
                    control_link: None,
                })
                .expect("the record must be written");
        }

        let entry = register_one(
            daemon.processes(),
            &controller,
            ProcessKind::Terminal,
            "sleep 600",
            1_700_000_000,
        );
        daemon.processes().mark_running(&entry.id, 4242, -4242);
        let entry = daemon
            .processes()
            .get(&entry.id)
            .expect("the entry must stand");
        let info = daemon.process_info(&entry);

        assert_eq!(
            info.controller_name, "desk",
            "the name comes from the record"
        );
        assert_eq!(info.controller_short_id, controller.short());
        assert_eq!(info.id, entry.id);
        assert_eq!(info.kind, "terminal");
        assert_eq!(info.state, "running");
        assert_eq!(info.command, "sleep 600");
        assert_eq!(info.cwd, "/tmp");
        assert_eq!(info.pid, Some(4242));
        assert_eq!(
            info.started, "2023-11-14 22:13 UTC",
            "the start time carries the time form of the point table"
        );

        // A Controller without a record takes the empty name.
        let stranger = DeviceId::from_spki(&[7u8; 91]);
        let other = register_one(
            daemon.processes(),
            &stranger,
            ProcessKind::Terminal,
            "sleep 300",
            1_700_000_001,
        );
        let other = daemon.process_info(&other);
        assert_eq!(other.controller_name, "", "no record names the Controller");
        assert_eq!(other.controller_short_id, stranger.short());
        assert_eq!(other.pid, None, "no process number before the spawn");
        assert_eq!(other.state, "starting");
    }

    /// A holder of a unit case: one answer per session or child ID.
    #[derive(Default)]
    struct FakeHolder {
        /// The answer of each session or child ID.
        answers: Mutex<HashMap<String, Result<ProcessEnd, ProcessStopError>>>,
        /// The IDs that the registry asked for, in order.
        asked: Mutex<Vec<String>>,
        /// The IDs that reached the child stop, in order.
        children: Mutex<Vec<String>>,
    }

    impl FakeHolder {
        /// Set the answer of one session ID.
        fn answer(&self, id: &str, answer: Result<ProcessEnd, ProcessStopError>) {
            self.answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id.to_string(), answer);
        }

        /// The IDs that the registry asked for.
        fn asked(&self) -> Vec<String> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl HolderStop for FakeHolder {
        async fn stop_child(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
            self.children
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(id.to_string());
            self.stop_session_answer(id)
        }

        async fn stop_session(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
            self.stop_session_answer(id)
        }
    }

    impl FakeHolder {
        /// Record one ask and take its answer.
        fn stop_session_answer(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(id.to_string());
            self.answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id)
                .unwrap_or_else(|| Err(ProcessNotFound { id: id.to_string() }.into()))
        }
    }

    /// One exec child of the mirror, in the session `5e551010`.
    fn child_row(id: &str, controller: &DeviceId) -> HolderEntry {
        HolderEntry {
            session: Some("5e551010".to_string()),
            child: true,
            ..session_row(id, controller)
        }
    }

    /// One terminal session of the mirror.
    fn session_row(id: &str, controller: &DeviceId) -> HolderEntry {
        HolderEntry {
            id: id.to_string(),
            controller_id: controller.full(),
            controller_short_id: controller.short(),
            controller_name: "desk".to_string(),
            started_at: 1_700_000_000,
            cwd: "/tmp".to_string(),
            command: "/bin/sh".to_string(),
            pid: 4242,
            session: None,
            child: false,
        }
    }

    /// Let the owner of one entry end it at the ask with one end.
    fn owner_ends(registry: &Arc<ProcessRegistry>, entry: ProcessEntry, end: Option<ProcessEnd>) {
        let owner = Arc::clone(registry);
        tokio::spawn(async move {
            entry.end.wait().await;
            owner.remove_ended(&entry.id, end);
        });
    }

    /// The stop answers one of three ends, and each one is true.
    ///
    /// A process of the Service that a signal ends gives that signal. A
    /// process that ends by itself at the instant of the ask gives its own
    /// code, not a signal. A terminal session of the holder gives the answer
    /// of the holder. That answer is the signal or the own code of its shell.
    /// A shell that still runs gives its process ID. The shell end of a stop
    /// answer maps to these three ends one to one. No answer is the first
    /// signal of the end path in place of another end.
    ///
    /// An exec child of the mirror goes to the child stop of the holder,
    /// never to the session stop. Its answer is the signal of its end. A
    /// child that exited by itself at the instant of the stop gives its own
    /// code. A
    /// child that ended just before the stop gives the not-found error. The
    /// end of a child maps to the two ends one to one.
    ///
    /// The errors stay errors. An unknown ID gives the not-found error,
    /// and the holder is not asked. A session that the holder no longer
    /// holds gives the same error. An entry that leaves without a process
    /// gives it too. An entry whose owner holds it past the deadline and
    /// the grace gives the unconfirmed error.
    ///
    /// Falsification: answer `Signal { number: 15 }` for an end without a
    /// signal in `stop_owned`, as the earlier fallback did. The own code
    /// assertion goes RED. Send every row of the mirror to the session
    /// stop: the child assertions go RED.
    #[tokio::test]
    async fn three_stop_results() {
        use lptr_cap_terminal::session_msg::{ChildEnd, ShellEnd};
        let registry = Arc::new(ProcessRegistry::new());
        let controller = test_id(91);
        let holder = FakeHolder::default();

        let killed = register(&registry, &controller);
        let id = killed.id.clone();
        owner_ends(&registry, killed, Some(ProcessEnd::Signal { number: 9 }));
        assert_eq!(
            registry.stop(&id, &holder).await,
            Ok(ProcessEnd::Signal { number: 9 }),
            "a signal names its number"
        );
        assert!(registry.get(&id).is_none(), "the entry must leave");

        let quiet = register(&registry, &controller);
        let id = quiet.id.clone();
        owner_ends(&registry, quiet, Some(ProcessEnd::Exited { code: 3 }));
        assert_eq!(
            registry.stop(&id, &holder).await,
            Ok(ProcessEnd::Exited { code: 3 }),
            "an exit at the instant of the ask names its own code"
        );

        for (session, answer) in [
            ("5e551010", ProcessEnd::Signal { number: 1 }),
            ("5e551020", ProcessEnd::Exited { code: 7 }),
            ("5e551030", ProcessEnd::StillRunning { pid: 4242 }),
        ] {
            registry.mirror_add(session_row(session, &controller));
            holder.answer(session, Ok(answer));
            assert_eq!(
                registry.stop(session, &holder).await,
                Ok(answer),
                "the session {session} gives the answer of the holder"
            );
        }
        for (shell_end, end) in [
            (ShellEnd::Signal(1), ProcessEnd::Signal { number: 1 }),
            (ShellEnd::Code(7), ProcessEnd::Exited { code: 7 }),
            (
                ShellEnd::RunningPid(4242),
                ProcessEnd::StillRunning { pid: 4242 },
            ),
        ] {
            assert_eq!(crate::process::terminal::process_end(shell_end), end);
        }

        for (child, answer) in [
            ("c41d0010", ProcessEnd::Signal { number: 15 }),
            ("c41d0020", ProcessEnd::Exited { code: 3 }),
        ] {
            registry.mirror_add(child_row(child, &controller));
            holder.answer(child, Ok(answer));
            assert_eq!(
                registry.stop(child, &holder).await,
                Ok(answer),
                "the child {child} gives the answer of the holder"
            );
        }
        registry.mirror_add(child_row("c41d0030", &controller));
        assert_eq!(
            registry.stop("c41d0030", &holder).await,
            Err(ProcessNotFound {
                id: "c41d0030".to_string()
            }
            .into()),
            "a child that just ended names no process"
        );
        assert_eq!(
            *holder
                .children
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![
                "c41d0010".to_string(),
                "c41d0020".to_string(),
                "c41d0030".to_string()
            ],
            "every child row, and no session row, reached the child stop"
        );
        for (child_end, end) in [
            (ChildEnd::Signal(15), ProcessEnd::Signal { number: 15 }),
            (ChildEnd::Code(3), ProcessEnd::Exited { code: 3 }),
        ] {
            assert_eq!(crate::process::terminal::child_process_end(child_end), end);
        }

        registry.mirror_add(session_row("5e551040", &controller));
        assert_eq!(
            registry.stop("5e551040", &holder).await,
            Err(ProcessNotFound {
                id: "5e551040".to_string()
            }
            .into()),
            "a session that just ended names no process"
        );
        assert_eq!(
            registry.stop("00000000", &holder).await,
            Err(ProcessNotFound {
                id: "00000000".to_string()
            }
            .into()),
            "an unknown identifier answers the error"
        );
        assert!(
            !holder.asked().contains(&"00000000".to_string()),
            "an unknown identifier reaches no holder"
        );

        let unborn = register(&registry, &controller);
        let id = unborn.id.clone();
        owner_ends(&registry, unborn, None);
        assert_eq!(
            registry.stop(&id, &holder).await,
            Err(ProcessNotFound { id: id.clone() }.into()),
            "an entry that left without a process names no process"
        );

        let held = register(&registry, &controller);
        let id = held.id.clone();
        held.end
            .ask_by(tokio::time::Instant::now() + std::time::Duration::from_millis(100));
        assert_eq!(
            registry.stop(&id, &holder).await,
            Err(ProcessStopError::Unconfirmed { id: id.clone() }),
            "an owner past its deadline gives no end"
        );
        registry.remove(&id);
    }

    /// The rows hold the Service and the mirror in start order. The mirror
    /// stays at a revoke and at the stop of the Service.
    ///
    /// Entry A of the Service comes first, session S of the mirror second,
    /// entry B third. The rows keep that order, and the agent kind keeps none
    /// of them. A replace keeps the rank of S and puts the new session T
    /// last. The count, the length, the end of a Controller, and the end of
    /// every process cover A and B alone. A terminal session of the holder
    /// outlives a revoke and the Service.
    ///
    /// Falsification: let `end_all_by` also clear the mirror. The rows
    /// after the stop then miss S, and the last assertion goes RED.
    #[test]
    fn rows_hold_the_mirror_in_start_order() {
        let registry = ProcessRegistry::new();
        let controller = test_id(95);
        let a = register(&registry, &controller);
        registry.mirror_add(session_row("5e55a001", &controller));
        let b = register(&registry, &controller);
        let ids = |kind| {
            registry
                .rows(kind)
                .iter()
                .map(|row| row.id().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(None),
            vec![a.id.clone(), "5e55a001".to_string(), b.id.clone()]
        );
        assert_eq!(ids(Some(ProcessKind::Terminal)).len(), 3);
        assert!(ids(Some(ProcessKind::Agent)).is_empty());

        registry.mirror_replace(vec![
            session_row("5e55a002", &controller),
            session_row("5e55a001", &controller),
        ]);
        assert_eq!(
            ids(None),
            vec![
                a.id.clone(),
                "5e55a001".to_string(),
                b.id.clone(),
                "5e55a002".to_string()
            ],
            "a session that stays keeps its place"
        );
        let info = match registry.row("5e55a001") {
            Some(ProcessRow::Holder(entry)) => entry.to_info(),
            other => panic!("the row of the session: {other:?}"),
        };
        assert_eq!(info.kind, "terminal");
        assert_eq!(info.controller_short_id, controller.short());
        assert_eq!(info.pid, Some(4242));
        assert_eq!(info.command, "/bin/sh");
        assert_eq!(info.state, "running");
        assert_eq!(info.session, None, "a session entry holds no session field");

        assert_eq!(registry.len(), 2, "the length counts the Service");
        assert_eq!(registry.count_for(&controller), 2);
        assert_eq!(registry.end_for(&controller), 2, "a revoke asks A and B");
        assert_eq!(registry.end_all(), 2, "a stop asks A and B");
        assert!(
            registry.mirror_get("5e55a001").is_some() && registry.mirror_get("5e55a002").is_some(),
            "the mirror stays"
        );
        assert!(registry.mirror_remove("5e55a002"));
        assert!(
            !registry.mirror_remove("5e55a002"),
            "a second remove finds nothing"
        );
        registry.mirror_clear();
        assert_eq!(ids(None), vec![a.id, b.id]);
    }

    /// The end of a process stands when its entry leaves the table.
    ///
    /// A stop reads the table, misses the entry, and then reads the
    /// end signal of that entry. The registry therefore records the
    /// end under the lock of the table. A reader in that window reads
    /// the signal of the exit status, not the first signal of the end
    /// path.
    ///
    /// Falsification: record the end after the block of the table
    /// lock in `remove_ended_after`. The reader then finds no end, and
    /// the case goes RED.
    #[test]
    fn the_end_stands_when_the_entry_leaves_the_table() {
        let registry = ProcessRegistry::new();
        let controller = test_id(93);
        let entry = register(&registry, &controller);
        let end = Arc::clone(&entry.end);
        let id = entry.id.clone();
        registry.mark_running(&id, 4242, -4242);

        // The reader stands between the removal and the wake-up. A
        // stop of another caller reads the two values there.
        let mut read: Option<(bool, Option<ProcessEnd>)> = None;
        let signal = ProcessEnd::Signal { number: 9 };
        let gone = registry.remove_ended_after(&id, Some(signal), || {
            read = Some((registry.get(&id).is_some(), end.ended()));
        });

        assert_eq!(gone.map(|entry| entry.id), Some(id), "the removal answers");
        assert_eq!(
            read,
            Some((false, Some(signal))),
            "a reader that misses the entry reads the end"
        );
    }

    /// The owner of a process wakes up at the end signal.
    #[tokio::test]
    async fn the_end_signal_wakes_the_owner() {
        let registry = Arc::new(ProcessRegistry::new());
        let controller = test_id(41);
        let entry = register(&registry, &controller);
        let signal = Arc::clone(&entry.end);

        let waiter = tokio::spawn(async move { signal.wait().await });
        // The signal can rise before or after the wait starts. Both
        // orders wake the owner.
        assert_eq!(registry.end_for(&controller), 1);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the owner must wake up inside the bound")
            .expect("the wait task must finish");

        // A signal that already stands returns at once.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            registry
                .get(&entry.id)
                .expect("the entry must stand")
                .end
                .wait(),
        )
        .await
        .expect("a raised signal must return at once");
    }
}
