//! The table of the running processes of the Service.
//!
//! The Target registers one entry before it spawns a process. The entry
//! carries the state of that process and the signal that ends it. The
//! entry leaves the table after the exit status is known.
//!
//! One Controller can ask for many processes. The table therefore
//! carries a bound for the Service and a bound for one Controller.

use lptr_identity::DeviceId;
use lptr_ipc::ProcessInfo;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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

/// The number that stands for no signal.
///
/// No signal of the system carries the number zero. The value
/// therefore marks a process that ended with its own exit code.
const NO_SIGNAL: i32 = 0;

/// The first signal that the end of a process group sends.
///
/// The owner of the process sends it at the ask, and it sends the
/// second signal after the grace. A stop that finds no exit signal
/// reports this number, because the end path always sends it.
const FIRST_END_SIGNAL: i32 = libc::SIGTERM;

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
/// number of the exit signal into it. A caller of the stop reads that
/// number after the entry left the table.
#[derive(Debug, Default)]
pub struct EndSignal {
    /// When the end of the process is due, after the ask.
    ///
    /// The value is nothing while no caller asked for the end.
    deadline: Mutex<Option<tokio::time::Instant>>,
    /// The wake-up of the waiting owner.
    notify: Notify,
    /// The number of the signal that ended the process.
    ///
    /// The owner writes it with the exit status. [`NO_SIGNAL`] stands
    /// for a process that ended with its own exit code.
    ended_with: AtomicI32,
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

    /// Record the signal that ended the process.
    ///
    /// The owner calls it with the exit status of the process. `None`
    /// stands for a process that ended with its own exit code.
    pub(crate) fn record_end(&self, signal: Option<i32>) {
        self.ended_with
            .store(signal.unwrap_or(NO_SIGNAL), Ordering::SeqCst);
    }

    /// The number of the signal that ended the process.
    ///
    /// The answer is `None` before the exit status. A process that
    /// ended with its own exit code answers `None` too.
    pub(crate) fn ended_with(&self) -> Option<i32> {
        match self.ended_with.load(Ordering::SeqCst) {
            NO_SIGNAL => None,
            signal => Some(signal),
        }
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
        }
    }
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
struct Ranked {
    /// The rank of the registration.
    rank: u64,
    /// The entry itself.
    entry: ProcessEntry,
}

/// The table of the running processes of the Service.
///
/// The table holds plain data behind one lock. Every call takes the
/// lock, changes one entry, and releases it. No call awaits while it
/// holds the lock.
#[derive(Debug, Default)]
pub struct ProcessRegistry {
    /// The entries, keyed by the registry ID.
    entries: Mutex<HashMap<String, Ranked>>,
    /// The rank of the next registration.
    next_rank: AtomicU64,
    /// The wake-up of a caller that waits for an entry to leave.
    left: Notify,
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
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<String, Ranked>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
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
        let id = free_id(&table)?;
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
    /// `signal` is the number of the signal that ended the process. A
    /// process that ended with its own exit code gives `None`. A
    /// caller of [`ProcessRegistry::stop`] reads that number.
    pub(crate) fn remove_ended(&self, id: &str, signal: Option<i32>) -> Option<ProcessEntry> {
        self.remove_ended_after(id, signal, || {})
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
        signal: Option<i32>,
        between: impl FnOnce(),
    ) -> Option<ProcessEntry> {
        let entry = {
            let mut table = self.table();
            // The record of the end stands before the entry leaves the
            // table. Both steps hold one lock. A caller that misses
            // the entry therefore reads the signal of its end.
            if let Some(ranked) = table.get(id) {
                ranked.entry.end.record_end(signal);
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

    /// End one process and wait for its exit.
    ///
    /// The call records the ask of the end with
    /// [`ProcessRegistry::finish`], the call of a revoke. The owner of
    /// the process then ends the process group: SIGTERM at the ask,
    /// SIGKILL one step before the deadline. This call adds no path
    /// of its own.
    ///
    /// The first ask of an end records its deadline. This call reads
    /// that deadline, so a stop behind another end adds no second
    /// bound.
    ///
    /// The entry stands while the process group of the command holds
    /// the output. A shell that already ended therefore keeps its
    /// entry, and this call waits for the group of that command.
    ///
    /// The answer is the number of the signal that ended the process.
    /// A process that ended with its own exit code reports the first
    /// signal of the end path.
    ///
    /// An identifier that no entry holds gives the error, and the call
    /// then signals nothing. An entry that stays past the deadline
    /// reports the first signal too, so the caller waits no longer.
    pub(crate) async fn stop(&self, id: &str) -> Result<i32, ProcessNotFound> {
        let Some(entry) = self.get(id) else {
            return Err(ProcessNotFound { id: id.to_string() });
        };
        // The signal of the entry outlives the table. The end of the
        // process writes the exit signal into it.
        let end = Arc::clone(&entry.end);
        // An entry that left the table between the two calls needs no
        // wait. Its process ended, and its signal stands.
        if let Some(deadline) = self.finish(id) {
            self.wait_while(deadline, || self.table().contains_key(id))
                .await;
        }
        Ok(end.ended_with().unwrap_or(FIRST_END_SIGNAL))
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

    /// Return the entries of one kind, in start order.
    ///
    /// `kind` of `None` keeps every entry. The rows come in the order
    /// of the registrations, so the process that started first comes
    /// first.
    pub fn list(&self, kind: Option<ProcessKind>) -> Vec<ProcessEntry> {
        let mut ranked: Vec<Ranked> = self
            .table()
            .values()
            .filter(|ranked| kind.is_none_or(|wanted| ranked.entry.kind == wanted))
            .cloned()
            .collect();
        ranked.sort_by_key(|ranked| ranked.rank);
        ranked.into_iter().map(|ranked| ranked.entry).collect()
    }

    /// Return the number of processes of one Controller.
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

    /// Return the number of entries.
    pub fn len(&self) -> usize {
        self.table().len()
    }

    /// Return true when no process runs.
    pub fn is_empty(&self) -> bool {
        self.table().is_empty()
    }
}

/// Build one identifier that no entry holds.
///
/// The identifier carries four random bytes as lowercase hex. The form
/// is the form of the link request ID.
fn free_id(table: &HashMap<String, Ranked>) -> Result<String, ProcessError> {
    for _ in 0..ID_ATTEMPTS {
        let mut bytes = [0u8; PROCESS_ID_LEN / 2];
        getrandom::fill(&mut bytes).map_err(|error| ProcessError::NoRandom {
            detail: error.to_string(),
        })?;
        let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if !table.contains_key(&id) {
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

    /// The stop answers the signal that ended the process.
    ///
    /// The stop raises the end signal of the entry. The owner of the
    /// process ends the process group and drops the entry with the
    /// exit status. The stop then answers the number of that status.
    ///
    /// A process that ended with its own exit code answers the first
    /// signal of the end path. An identifier that no entry holds
    /// answers the error, and an entry that already left answers it
    /// too.
    ///
    /// Falsification: answer `FIRST_END_SIGNAL` in every case in
    /// `stop`. The assertion on the second signal then goes RED.
    #[tokio::test]
    async fn stop_answers_the_signal_of_the_end() {
        let registry = Arc::new(ProcessRegistry::new());
        let controller = test_id(91);

        // The owner of the process reads the ask and drops the entry
        // with the exit status of the second signal.
        let killed = register(&registry, &controller);
        let owner = Arc::clone(&registry);
        let id = killed.id.clone();
        tokio::spawn(async move {
            killed.end.wait().await;
            owner.remove_ended(&id, Some(9));
        });
        assert_eq!(
            registry.stop(&killed.id).await,
            Ok(9),
            "the stop answers the signal of the exit status"
        );
        assert!(registry.get(&killed.id).is_none(), "the entry must leave");

        // A process that ends with its own exit code answers the first
        // signal of the end path.
        let quiet = register(&registry, &controller);
        let owner = Arc::clone(&registry);
        let id = quiet.id.clone();
        tokio::spawn(async move {
            quiet.end.wait().await;
            owner.remove_ended(&id, None);
        });
        assert_eq!(
            registry.stop(&quiet.id).await,
            Ok(FIRST_END_SIGNAL),
            "the stop answers the first signal of the end path"
        );

        // An identifier of no entry answers the error.
        assert_eq!(
            registry.stop("00000000").await,
            Err(ProcessNotFound {
                id: "00000000".to_string()
            }),
            "an unknown identifier answers the error"
        );
        assert_eq!(
            registry.stop(&quiet.id).await,
            Err(ProcessNotFound { id: quiet.id }),
            "an entry that left answers the error"
        );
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
    /// lock in `remove_ended_after`. The reader then finds no signal,
    /// and the case goes RED.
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
        let mut read: Option<(bool, Option<i32>)> = None;
        let gone = registry.remove_ended_after(&id, Some(9), || {
            read = Some((registry.get(&id).is_some(), end.ended_with()));
        });

        assert_eq!(gone.map(|entry| entry.id), Some(id), "the removal answers");
        assert_eq!(
            read,
            Some((false, Some(9))),
            "a reader that misses the entry reads the signal of the end"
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
