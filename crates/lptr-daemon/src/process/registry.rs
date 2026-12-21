//! The table of the processes on this Point.
//!
//! The session holder runs every process of the terminal capability: one
//! terminal session per pane shell, and one exec child per command. The
//! table mirrors them from the watch feed of the holder. The holder owns
//! them, so no revoke and no stop of the Service reaches them. Only
//! `process stop` does, through the holder.

use crate::watch::{Change, ChangeHub};
use lptr_cap_terminal::session_msg::{HolderState, SessionSummary};
use lptr_ipc::{ProcessEnd, ProcessInfo};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Notify;

/// What one registered process serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessKind {
    /// One command of the terminal capability.
    Terminal,
    /// One session of an Agent.
    ///
    /// The mirror entry of such a session names its Agent. The mirror
    /// fills it from a holder summary of the kind `agent`.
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

/// Where one process of the table stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// The process runs.
    Running,
    /// A stop ends the process now.
    Ending,
}

impl ProcessState {
    /// The stable word of this state.
    pub fn as_str(self) -> &'static str {
        match self {
            ProcessState::Running => "running",
            ProcessState::Ending => "ending",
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
    /// The handle of an asynchronous exec child. A synchronous child and
    /// a terminal session hold none.
    pub handle: Option<String>,
    /// The summary of a terminal session, as the holder reported it. The
    /// `terminal list` watch takes its rows from it. An exec child holds
    /// none. The box keeps the entry small in a change event.
    pub summary: Option<Box<SessionSummary>>,
    /// What the process serves. The holder feed gives
    /// [`ProcessKind::Terminal`].
    pub kind: ProcessKind,
    /// The ID of the Agent of a session of kind [`ProcessKind::Agent`].
    /// Every other entry holds none.
    pub agent: Option<String>,
}

impl HolderEntry {
    /// Build the reply form of this entry.
    ///
    /// The holder keeps no state word apart from `running`: an entry
    /// leaves the mirror when its process leaves the holder.
    pub fn to_info(&self) -> ProcessInfo {
        ProcessInfo {
            id: self.id.clone(),
            kind: self.kind.as_str().to_string(),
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

/// One row of the registry.
///
/// The session holder runs every process of this release, so each row is
/// a process of the holder.
#[derive(Debug, Clone)]
pub enum ProcessRow {
    /// A process that the session holder runs.
    Holder(HolderEntry),
}

impl ProcessRow {
    /// The registry ID of the row.
    pub fn id(&self) -> &str {
        match self {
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
}

/// The registry holds no entry with that identifier.
///
/// An identifier that no entry ever held gives this error. An entry
/// that left the table at the end of its process gives it too.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no process of this service holds the identifier {id}")]
pub struct ProcessNotFound {
    /// The identifier that the caller named.
    pub id: String,
}

/// One entry with the rank of its arrival.
///
/// The rank rises with every new entry. The rows of the registry follow
/// it, so the rows come in start order. The start time of the entry
/// holds whole seconds only. Two processes of one second therefore keep
/// their order here.
#[derive(Debug, Clone)]
struct Ranked<T> {
    /// The rank of the arrival.
    rank: u64,
    /// The entry itself.
    entry: T,
}

/// The table of the processes on this Point.
///
/// The table holds plain data behind three locks. One lock covers the
/// mirror of the holder, and one covers the IDs that a stop ends now. The
/// third covers the state of the holder. Every call takes a lock, changes
/// the data, and releases it. No call awaits while it holds a lock, and
/// no call holds two of the locks at once.
#[derive(Debug, Default)]
pub struct ProcessRegistry {
    /// The mirror of the session holder, keyed by the registry ID.
    mirrored: Mutex<HashMap<String, Ranked<HolderEntry>>>,
    /// The rank of the next new entry.
    next_rank: AtomicU64,
    /// The wake-up of a caller that waits for a change of the mirror.
    mirror_changed: Notify,
    /// The IDs of the mirror that a stop ends now.
    stopping: Mutex<HashSet<String>>,
    /// The state of the session holder at the last start of a feed.
    /// `None` means that no feed started yet: no holder is known.
    holder: Mutex<Option<HolderState>>,
    /// The build text of the session holder at the last start of a feed.
    /// `None` means that no feed found a holder.
    holder_build: Mutex<Option<String>>,
    /// The change hub of the watches, once the Service sets it.
    changes: std::sync::OnceLock<Arc<ChangeHub>>,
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
        let mut stopping = self
            .registry
            .stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if stopping.remove(&self.id) {
            self.registry.publish(Change::MirrorStopping {
                id: self.id.clone(),
                ending: false,
            });
        }
    }
}

impl ProcessRegistry {
    /// Build an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish every later change of the mirror into `hub`.
    ///
    /// The Service sets the hub once at its start. A second call keeps
    /// the first hub.
    pub fn set_changes(&self, hub: Arc<ChangeHub>) {
        let _ = self.changes.set(hub);
    }

    /// Publish one change of the mirror, while the caller holds its lock.
    fn publish(&self, change: Change) {
        if let Some(hub) = self.changes.get() {
            hub.publish(change);
        }
    }

    /// Take the mirror of the holder.
    ///
    /// A poisoned lock means a panic while a call held it. The mirror
    /// holds plain data, and every call writes whole entries. The
    /// recovery therefore keeps the registry usable.
    fn mirror(&self) -> std::sync::MutexGuard<'_, HashMap<String, Ranked<HolderEntry>>> {
        self.mirrored.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// End one process of the holder and read its end.
    ///
    /// A terminal session ends through `holder`: the holder closes its
    /// pty and reports how the shell ended. An exec child ends through
    /// `holder` too. The holder ends its process group and reports how
    /// the child ended.
    ///
    /// The answer is one of three ends, and each one is true. The first is
    /// the signal that ended the process. The second is the own exit code of
    /// the process. The third is the process ID of a shell that still runs
    /// after the stop of its session. The call never puts one end in place of
    /// another.
    ///
    /// An identifier that no row holds gives the not-found error, and the
    /// call then asks the holder nothing.
    pub(crate) async fn stop<H: HolderStop>(
        &self,
        id: &str,
        holder: &H,
    ) -> Result<ProcessEnd, ProcessStopError> {
        let Some(entry) = self.mirror_get(id) else {
            return Err(ProcessNotFound { id: id.to_string() }.into());
        };
        // The row shows the ending state while the stop runs. A watch
        // gets the mark as one change.
        {
            let mut stopping = self.stopping.lock().unwrap_or_else(PoisonError::into_inner);
            if stopping.insert(id.to_string()) {
                self.publish(Change::MirrorStopping {
                    id: id.to_string(),
                    ending: true,
                });
            }
        }
        let _mark = StopMark {
            registry: self,
            id: id.to_string(),
        };
        if entry.child {
            holder.stop_child(id).await
        } else {
            holder.stop_session(id).await
        }
    }

    /// Return every row of one kind, in start order.
    ///
    /// The kind of a row is the kind of its entry. `kind` of `None` keeps
    /// every row.
    pub fn rows(&self, kind: Option<ProcessKind>) -> Vec<ProcessRow> {
        self.rows_then(kind, || {})
    }

    /// Return every row of one kind, in start order.
    ///
    /// The call runs `after_read` under the lock of the mirror after the
    /// read.
    ///
    /// A watch reads its snapshot this way. `after_read` records the last
    /// event of the mirror that the read shows. The call must not take
    /// the lock of the mirror.
    pub fn rows_then(
        &self,
        kind: Option<ProcessKind>,
        after_read: impl FnOnce(),
    ) -> Vec<ProcessRow> {
        let mirror = self.mirror();
        let mut rows: Vec<Ranked<HolderEntry>> = mirror
            .values()
            .filter(|ranked| kind.is_none_or(|wanted| wanted == ranked.entry.kind))
            .cloned()
            .collect();
        after_read();
        drop(mirror);
        rows.sort_by_key(|ranked| ranked.rank);
        rows.into_iter()
            .map(|ranked| ProcessRow::Holder(ranked.entry))
            .collect()
    }

    /// Return the names of the running sessions of one Agent, in start
    /// order.
    ///
    /// A running session of an Agent is a row of kind
    /// [`ProcessKind::Agent`] whose Agent field holds `agent`. The name
    /// is the session name of its summary, else the registry ID.
    ///
    /// Lock order: the mirror alone.
    pub fn agent_sessions(&self, agent: &str) -> Vec<String> {
        let mirror = self.mirror();
        let mut rows: Vec<&Ranked<HolderEntry>> = mirror
            .values()
            .filter(|ranked| {
                ranked.entry.kind == ProcessKind::Agent
                    && ranked.entry.agent.as_deref() == Some(agent)
            })
            .collect();
        rows.sort_by_key(|ranked| ranked.rank);
        rows.into_iter()
            .map(|ranked| match &ranked.entry.summary {
                Some(summary) => summary.name.clone(),
                None => ranked.entry.id.clone(),
            })
            .collect()
    }

    /// Return the row of one ID.
    pub fn row(&self, id: &str) -> Option<ProcessRow> {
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
            let mut ranked: Vec<&Ranked<HolderEntry>> = next.values().collect();
            ranked.sort_by_key(|ranked| ranked.rank);
            let entries = ranked.into_iter().map(|r| r.entry.clone()).collect();
            *mirror = next;
            self.publish(Change::MirrorReplaced(entries));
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
            self.publish(Change::MirrorAdded(entry.clone()));
            mirror.insert(entry.id.clone(), Ranked { rank, entry });
        }
        self.mirror_changed.notify_waiters();
    }

    /// Remove one entry from the mirror of the holder.
    ///
    /// The answer is true when the mirror held the entry.
    pub fn mirror_remove(&self, id: &str) -> bool {
        let removed = {
            let mut mirror = self.mirror();
            let removed = mirror.remove(id).is_some();
            if removed {
                self.publish(Change::MirrorRemoved(id.to_string()));
            }
            removed
        };
        self.mirror_changed.notify_waiters();
        removed
    }

    /// Empty the mirror of the holder.
    ///
    /// The Service calls this when no holder runs, and when the holder
    /// closes its feed. A holder that ended took its sessions with it.
    pub fn mirror_clear(&self) {
        {
            let mut mirror = self.mirror();
            mirror.clear();
            self.publish(Change::MirrorReplaced(Vec::new()));
        }
        self.mirror_changed.notify_waiters();
    }

    /// Set the state of the session holder, as the start of a feed found
    /// it.
    ///
    /// A new state publishes one mirror change under the lock of the
    /// state. The same state publishes nothing.
    pub fn set_holder_state(&self, state: HolderState) {
        let mut holder = self.holder.lock().unwrap_or_else(PoisonError::into_inner);
        if *holder != Some(state) {
            *holder = Some(state);
            self.publish(Change::HolderState(state));
        }
    }

    /// The state of the session holder, as the last start of a feed found
    /// it. Before the first start no holder is known, so it is absent.
    pub fn holder_state(&self) -> HolderState {
        self.holder
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or(HolderState::Absent)
    }

    /// Set the build text of the session holder, as the start of a feed
    /// found it. `None` clears the text.
    ///
    /// A text that is not a holder build text reads as no text. The IPC
    /// answer thus carries no byte outside that form.
    pub fn set_holder_build(&self, build: Option<&str>) {
        let build = build
            .filter(|build| lptr_cap_terminal::holder::state::is_build_text(build))
            .map(str::to_string);
        *self
            .holder_build
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = build;
    }

    /// The build text of the session holder, as the last start of a feed
    /// found it. The read starts no holder.
    pub fn holder_build(&self) -> Option<String> {
        self.holder_build
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The state of the session holder, when a feed found one.
    ///
    /// The answer is nothing before the first start of a feed.
    pub fn holder_known(&self) -> Option<HolderState> {
        *self.holder.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Return one entry of the mirror of the holder.
    pub fn mirror_get(&self, id: &str) -> Option<HolderEntry> {
        self.mirror().get(id).map(|ranked| ranked.entry.clone())
    }

    /// Return the session entry of the mirror that a selector names.
    ///
    /// The selector is a session name, or `$` and a session ID, as the
    /// holder reads it. An exec child is no session, so it never matches.
    pub fn session_by_selector(&self, selector: &str) -> Option<HolderEntry> {
        let by_id = selector.strip_prefix(lptr_cap_terminal::session_msg::ID_SELECTOR_PREFIX);
        self.mirror()
            .values()
            .map(|ranked| &ranked.entry)
            .find(|entry| {
                let Some(summary) = entry.summary.as_deref() else {
                    return false;
                };
                match by_id {
                    Some(id) => summary.id == id,
                    None => summary.name == selector,
                }
            })
            .cloned()
    }

    /// Report whether a stop ends the mirror row of one ID now.
    pub fn is_stopping(&self, id: &str) -> bool {
        self.stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
    }

    /// The next change of the mirror, as a wake-up.
    ///
    /// A caller enables the wake-up before it reads the mirror. A change
    /// after that read then reaches the caller.
    pub(crate) fn mirror_change(&self) -> tokio::sync::futures::Notified<'_> {
        self.mirror_changed.notified()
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

    /// Return the IDs of the rows of every kind.
    ///
    /// The call runs `after_read` under the lock of the mirror after the
    /// read.
    ///
    /// The list holds [`ProcessRegistry::row_count`] IDs in no fixed
    /// order. A watch reads the IDs for its snapshot. `after_read` records the
    /// last event of the mirror that the read shows. The call must not
    /// take the lock of the mirror.
    pub fn row_ids_then(&self, after_read: impl FnOnce()) -> Vec<String> {
        let mirror = self.mirror();
        let ids = mirror.keys().cloned().collect();
        after_read();
        ids
    }

    /// Return the number of rows of every kind.
    ///
    /// The count equals the length of [`ProcessRegistry::rows`] without a
    /// kind.
    pub fn row_count(&self) -> usize {
        self.mirror().len()
    }

    /// Count the synchronous exec children that one Controller started.
    ///
    /// `controller_id` is the full Device ID of the Controller. The count
    /// holds each mirror row of an exec child of that Controller without
    /// a handle. A revoke of the Controller ends each such child. Terminal
    /// sessions and asynchronous children stay after a revoke, so the
    /// count leaves them out. The holder feed adds a row at the start of
    /// a child and removes it at its end. A row thus follows the life of
    /// its child.
    ///
    /// Lock order: the mirror alone.
    pub fn sync_children_of(&self, controller_id: &str) -> usize {
        self.mirror()
            .values()
            .filter(|ranked| {
                let entry = &ranked.entry;
                entry.child && entry.handle.is_none() && entry.controller_id == controller_id
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;

    /// Build a Device ID from a seed byte.
    fn test_id(seed: u8) -> DeviceId {
        DeviceId::from_spki(&[seed; 91])
    }

    /// The identifiers of the rows of one kind, in the order of the rows.
    fn row_ids(registry: &ProcessRegistry, kind: Option<ProcessKind>) -> Vec<String> {
        registry
            .rows(kind)
            .iter()
            .map(|row| row.id().to_string())
            .collect()
    }

    /// The mirror entry of one row.
    fn entry_of(row: &ProcessRow) -> &HolderEntry {
        match row {
            ProcessRow::Holder(entry) => entry,
        }
    }

    /// The rows come in start order.
    ///
    /// Two Controllers start one session each, and the first Controller
    /// then starts a command. The row of the first entry comes first. The
    /// start time holds whole seconds. Two entries of one second therefore
    /// keep the order of their arrival in the mirror.
    ///
    /// An entry that leaves the mirror leaves the rows with it.
    ///
    /// Falsification: sort the rows by the reverse rank in `rows`. The
    /// first order assertion then goes RED.
    #[test]
    fn list_in_start_order() {
        let registry = ProcessRegistry::new();
        let first = test_id(51);
        let second = test_id(52);

        registry.mirror_add(session_row("5e55b001", &first));
        registry.mirror_add(session_row("5e55b002", &second));
        registry.mirror_add(HolderEntry {
            started_at: 1_700_000_001,
            command: "echo three".to_string(),
            ..child_row("c41db003", &first)
        });

        assert_eq!(
            row_ids(&registry, None),
            vec!["5e55b001", "5e55b002", "c41db003"],
            "the rows follow the arrivals"
        );
        let rows = registry.rows(None);
        assert_eq!(
            entry_of(&rows[0]).controller_short_id,
            first.short(),
            "the first row keeps its Controller"
        );
        assert_eq!(
            entry_of(&rows[1]).controller_short_id,
            second.short(),
            "the second row keeps its Controller"
        );
        assert_eq!(
            entry_of(&rows[2]).command,
            "echo three",
            "the row keeps the command text"
        );
        assert_eq!(
            entry_of(&rows[2]).started_at,
            1_700_000_001,
            "the row keeps the start time"
        );

        assert!(registry.mirror_remove("5e55b002"));
        assert_eq!(
            row_ids(&registry, None),
            vec!["5e55b001", "c41db003"],
            "an entry that leaves the mirror leaves the rows"
        );
    }

    /// The rows of one kind hold the entries of that kind alone.
    ///
    /// Every process of the holder is of the terminal kind. The terminal
    /// filter keeps each row, and no row carries the agent kind. Each kind
    /// word reads back to its kind.
    ///
    /// Falsification: drop the kind filter of `rows`. The agent assertion
    /// then goes RED.
    #[test]
    fn list_filters_by_kind() {
        let registry = ProcessRegistry::new();
        let controller = test_id(61);
        registry.mirror_add(session_row("5e55c001", &controller));
        registry.mirror_add(child_row("c41dc002", &controller));

        assert_eq!(
            row_ids(&registry, Some(ProcessKind::Terminal)),
            vec!["5e55c001", "c41dc002"],
            "the terminal rows hold the session and the command"
        );
        assert!(
            row_ids(&registry, Some(ProcessKind::Agent)).is_empty(),
            "no row carries the agent kind"
        );
        assert_eq!(
            row_ids(&registry, None),
            vec!["5e55c001", "c41dc002"],
            "the rows of every kind hold both entries"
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

    /// The agent rows of this release are empty.
    ///
    /// No capability starts an agent process yet. The filter therefore
    /// answers the empty list, and the terminal rows stay.
    ///
    /// Falsification: drop the kind filter of `rows`. The empty assertion
    /// then goes RED.
    #[test]
    fn list_agent_is_empty() {
        let registry = ProcessRegistry::new();
        let controller = test_id(71);
        registry.mirror_add(session_row("5e55e001", &controller));
        registry.mirror_add(session_row("5e55e002", &controller));

        assert!(
            registry.rows(Some(ProcessKind::Agent)).is_empty(),
            "no row carries the agent kind"
        );
        assert_eq!(
            registry.rows(Some(ProcessKind::Terminal)).len(),
            2,
            "the two sessions stay in the rows"
        );
        assert_eq!(registry.row_count(), 2, "the table holds two rows");
    }

    /// The lookup of an ended entry answers nothing.
    ///
    /// The entry stands while its process runs in the holder. It leaves the
    /// mirror at the end of the process, and the lookup of its identifier
    /// then answers nothing. An identifier that no entry ever held answers
    /// nothing too.
    ///
    /// Falsification: keep the entry in the mirror in `mirror_remove`. The
    /// assertion after the end then goes RED.
    #[test]
    fn get_of_ended_id_is_none() {
        let registry = ProcessRegistry::new();
        let controller = test_id(81);
        registry.mirror_add(child_row("c41dd001", &controller));

        let running = registry.row("c41dd001").expect("the entry must stand");
        assert_eq!(entry_of(&running).pid, 4242);
        assert_eq!(entry_of(&running).to_info().state, "running");

        assert!(registry.mirror_remove("c41dd001"), "the entry leaves");
        assert!(
            registry.row("c41dd001").is_none(),
            "the ended entry answers nothing"
        );
        assert!(
            registry.row("00000000").is_none(),
            "an unknown identifier answers nothing"
        );
        assert!(registry.rows(None).is_empty(), "the table holds no row");
        assert_eq!(registry.row_count(), 0, "the count holds no row");
    }

    /// The count of a Controller holds its exec children without a handle
    /// alone.
    ///
    /// Controller A has a session, an asynchronous child, and two
    /// synchronous children. Controller B has one synchronous child. The
    /// count of A is two, and the count of B is one. The end of a child
    /// removes its row, and the count follows.
    ///
    /// Falsification: let `sync_children_of` count a child with a handle.
    /// The count of A goes to three, and the first assertion goes RED. Let
    /// it count the children of every Controller. The child of B then
    /// counts for A, and the first assertion goes RED too.
    #[test]
    fn sync_children_count_by_controller_without_handle() {
        let registry = ProcessRegistry::new();
        let first = test_id(111);
        let second = test_id(112);
        registry.mirror_add(session_row("5e55f001", &first));
        registry.mirror_add(HolderEntry {
            handle: Some("work:1".to_string()),
            ..child_row("c41df002", &first)
        });
        registry.mirror_add(child_row("c41df003", &first));
        registry.mirror_add(HolderEntry {
            session: None,
            ..child_row("c41df004", &first)
        });
        registry.mirror_add(child_row("c41df005", &second));

        assert_eq!(
            registry.sync_children_of(&first.full()),
            2,
            "two synchronous children of the first Controller"
        );
        assert_eq!(
            registry.sync_children_of(&second.full()),
            1,
            "one synchronous child of the second Controller"
        );
        assert!(registry.mirror_remove("c41df003"));
        assert_eq!(
            registry.sync_children_of(&first.full()),
            1,
            "an ended child leaves the count"
        );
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
            handle: None,
            summary: None,
            kind: ProcessKind::Terminal,
            agent: None,
        }
    }
    /// One Agent session of the mirror for `agent`, with the session
    /// name `name` in its summary.
    fn agent_session_row(id: &str, agent: &str, name: &str, controller: &DeviceId) -> HolderEntry {
        let summary = SessionSummary {
            id: id.to_string(),
            name: name.to_string(),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1_700_000_000_000,
            creator: lptr_cap_terminal::session_msg::ControllerInfo {
                id: controller.full(),
                short_id: controller.short(),
                name: "desk".to_string(),
            },
            shell_pid: 4242,
            attached: 0,
            state: "running".to_string(),
            kind: "terminal".to_string(),
            agent: None,
            command: None,
        };
        HolderEntry {
            summary: Some(Box::new(summary)),
            kind: ProcessKind::Agent,
            agent: Some(agent.to_string()),
            ..session_row(id, controller)
        }
    }

    /// `agent_sessions` names the Agent rows of one Agent alone.
    ///
    /// The mirror holds a row of kind `agent` for `codex-work` with the
    /// session name `task-1`, and a terminal row. The call for
    /// `codex-work` gives `task-1`; the call for `other` gives nothing.
    /// The kind filter of `rows` reads the field of the entry.
    ///
    /// Falsification: drop the kind check of `agent_sessions`. A
    /// terminal row with the Agent field then counts, and the test goes
    /// RED.
    #[test]
    fn agent_sessions_names_the_rows_of_one_agent() {
        let registry = ProcessRegistry::new();
        let controller = test_id(61);
        registry.mirror_add(agent_session_row(
            "a9e0c001",
            "codex-work",
            "task-1",
            &controller,
        ));
        registry.mirror_add(session_row("5e55c002", &controller));
        registry.mirror_add(HolderEntry {
            agent: Some("codex-work".to_string()),
            ..session_row("5e55c003", &controller)
        });
        assert_eq!(registry.agent_sessions("codex-work"), ["task-1"]);
        assert!(registry.agent_sessions("other").is_empty());
        assert_eq!(row_ids(&registry, Some(ProcessKind::Agent)), ["a9e0c001"]);
        assert_eq!(
            row_ids(&registry, Some(ProcessKind::Terminal)),
            ["5e55c002", "5e55c003"]
        );
        let rows = registry.rows(Some(ProcessKind::Agent));
        assert_eq!(entry_of(&rows[0]).to_info().kind, "agent");
        assert!(registry.mirror_remove("a9e0c001"));
        assert!(registry.agent_sessions("codex-work").is_empty());
    }

    /// A holder summary of the kind `agent` gives an Agent row.
    ///
    /// The mirror builds the entry from the summary of an Agent session.
    /// The entry has the kind `agent` and the Agent ID. Its command text is
    /// the path and the arguments of the program. Its directory and its
    /// process ID are those of the summary. The row lists under the kind
    /// `agent` alone, and `agent_sessions` names it. A summary of the kind
    /// `terminal` keeps its shell as the command and no Agent ID.
    ///
    /// Falsification: let `session_entry` give every summary the kind
    /// `terminal`. The Agent filter then lists no row, and the test goes
    /// RED.
    #[test]
    fn an_agent_entry_maps_its_kind() {
        let registry = ProcessRegistry::new();
        let controller = test_id(62);
        let mut summary = agent_session_row("a9e0c002", "codex-work", "task-1", &controller)
            .summary
            .expect("a summary");
        summary.kind = lptr_cap_terminal::session_msg::KIND_AGENT.to_string();
        summary.agent = Some("codex-work".to_string());
        summary.command = Some("/work/bin/codex --profile work".to_string());
        summary.start_dir = "/work".to_string();
        registry.mirror_add(crate::process::mirror::session_entry(&summary));
        let mut plain = summary.clone();
        plain.id = "5e55c004".to_string();
        plain.name = "shell".to_string();
        plain.kind = lptr_cap_terminal::session_msg::KIND_TERMINAL.to_string();
        plain.agent = None;
        plain.command = None;
        registry.mirror_add(crate::process::mirror::session_entry(&plain));

        assert_eq!(row_ids(&registry, Some(ProcessKind::Agent)), ["a9e0c002"]);
        assert_eq!(
            row_ids(&registry, Some(ProcessKind::Terminal)),
            ["5e55c004"]
        );
        assert_eq!(registry.agent_sessions("codex-work"), ["task-1"]);
        let rows = registry.rows(Some(ProcessKind::Agent));
        let entry = entry_of(&rows[0]);
        assert_eq!(entry.agent.as_deref(), Some("codex-work"));
        let info = entry.to_info();
        assert_eq!(info.kind, "agent");
        assert_eq!(info.command, "/work/bin/codex --profile work");
        assert_eq!(info.cwd, "/work");
        assert_eq!(info.pid, Some(4242));
        let rows = registry.rows(Some(ProcessKind::Terminal));
        let shell = entry_of(&rows[0]).to_info();
        assert_eq!(shell.command, "/bin/sh");
        assert_eq!(entry_of(&rows[0]).agent, None);
    }

    /// A stop publishes its mark as two mirror changes. The mark goes on
    /// at its start and off at its end, in that order.
    ///
    /// Falsification: drop the publish in the drop of `StopMark`. The
    /// second change never comes, and the case goes RED.
    #[tokio::test]
    async fn a_stop_publishes_its_mark() {
        use crate::watch::{Change, ChangeHub, Source};
        let hub = Arc::new(ChangeHub::new());
        let registry = ProcessRegistry::new();
        registry.set_changes(Arc::clone(&hub));
        registry.mirror_add(session_row("5e551010", &test_id(1)));
        let mut changes = hub.subscribe(&[Source::Mirror]);
        let holder = FakeHolder::default();
        holder.answer("5e551010", Ok(ProcessEnd::Exited { code: 0 }));
        registry
            .stop("5e551010", &holder)
            .await
            .expect("the stop ends the session");
        let mut marks = Vec::new();
        for _ in 0..2 {
            let event = tokio::time::timeout(std::time::Duration::from_secs(5), changes.next())
                .await
                .expect("a change inside the bound")
                .expect("the hub runs");
            if let Change::MirrorStopping { id, ending } = event.change {
                marks.push((id, ending));
            }
        }
        assert_eq!(
            marks,
            [
                ("5e551010".to_string(), true),
                ("5e551010".to_string(), false)
            ],
            "the mark on, then off"
        );
    }

    /// The stop answers one of three ends, and each one is true.
    ///
    /// A terminal session of the holder gives the answer of the holder.
    /// That answer is the signal or the own code of its shell. A shell that
    /// still runs gives its process ID. The shell end of a stop answer maps
    /// to these three ends one to one. No answer is the first signal of the
    /// end path in place of another end.
    ///
    /// An exec child goes to the child stop of the holder, never to the
    /// session stop. Its answer is the signal of its end. A child that
    /// exited by itself at the instant of the stop gives its own code. A
    /// child that ended just before the stop gives the not-found error. The
    /// end of a child maps to the two ends one to one.
    ///
    /// The errors stay errors. An unknown ID gives the not-found error, and
    /// the holder is not asked. A session that the holder no longer holds
    /// gives the same error.
    ///
    /// Falsification: send every row of the mirror to the session stop in
    /// `stop`. The child assertions then go RED.
    #[tokio::test]
    async fn three_stop_results() {
        use lptr_cap_terminal::session_msg::{ChildEnd, ShellEnd};
        let registry = ProcessRegistry::new();
        let controller = test_id(91);
        let holder = FakeHolder::default();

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
        assert!(
            !registry.is_stopping("5e551010"),
            "the mark of a stop leaves with the stop"
        );
    }

    /// The rows hold the mirror in start order, and a replace keeps the
    /// place of an entry that stays.
    ///
    /// Session S comes first and session U second. The agent kind keeps none
    /// of them. A replace with T and S keeps the rank of S and puts the new
    /// session T last; U leaves. The row of S gives the reply form of a
    /// running session. A remove and a clear empty the rows.
    ///
    /// Falsification: let `mirror_replace` give every entry the next rank.
    /// The rows after the replace then put T before S, and the place
    /// assertion goes RED.
    #[test]
    fn rows_hold_the_mirror_in_start_order() {
        let registry = ProcessRegistry::new();
        let controller = test_id(95);
        registry.mirror_add(session_row("5e55a001", &controller));
        registry.mirror_add(session_row("5e55a003", &controller));
        assert_eq!(row_ids(&registry, None), vec!["5e55a001", "5e55a003"]);
        assert_eq!(row_ids(&registry, Some(ProcessKind::Terminal)).len(), 2);
        assert!(row_ids(&registry, Some(ProcessKind::Agent)).is_empty());

        registry.mirror_replace(vec![
            session_row("5e55a002", &controller),
            session_row("5e55a001", &controller),
        ]);
        assert_eq!(
            row_ids(&registry, None),
            vec!["5e55a001", "5e55a002"],
            "a session that stays keeps its place"
        );
        let info = entry_of(&registry.row("5e55a001").expect("the row of the session")).to_info();
        assert_eq!(info.kind, "terminal");
        assert_eq!(info.controller_short_id, controller.short());
        assert_eq!(info.pid, Some(4242));
        assert_eq!(info.command, "/bin/sh");
        assert_eq!(info.state, "running");
        assert_eq!(info.session, None, "a session entry holds no session field");
        assert_eq!(registry.row_count(), 2, "the count follows the rows");

        assert!(registry.mirror_remove("5e55a002"));
        assert!(
            !registry.mirror_remove("5e55a002"),
            "a second remove finds nothing"
        );
        registry.mirror_clear();
        assert!(
            row_ids(&registry, None).is_empty(),
            "a clear empties the rows"
        );
    }

    /// The registry keeps a holder build text and clears it. A text that
    /// is not a holder build text reads as no text.
    ///
    /// Falsification: drop the filter in `set_holder_build`. The text
    /// with a space then stays, and the last assertion goes RED.
    #[test]
    fn the_holder_build_takes_a_build_text_only() {
        let registry = ProcessRegistry::new();
        assert_eq!(registry.holder_build(), None);
        registry.set_holder_build(Some("0.1.0+012345678.dirty"));
        assert_eq!(
            registry.holder_build().as_deref(),
            Some("0.1.0+012345678.dirty")
        );
        registry.set_holder_build(None);
        assert_eq!(registry.holder_build(), None);
        registry.set_holder_build(Some("0.1.0 /tmp/x"));
        assert_eq!(registry.holder_build(), None, "a bad text reads as none");
    }
}
