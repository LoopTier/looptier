//! The session table of the holder.
//!
//! The table holds every terminal session of the holder, keyed by its
//! ID. It hands out the IDs, the default names, and the pane IDs. An ID
//! is 8 hex characters and unique while the holder runs. A pane ID is a
//! number that the holder never gives twice. A name without a request
//! is the first free number from 0, as tmux does.
//!
//! The table also holds the ephemeral terminal sessions. Each one is the
//! session of one exec child that names no session. It has no name and
//! no pane, and no selector reaches it. The list and the watch feed never
//! show it; the feed shows its child alone. It leaves the table with the
//! end of its child.
//!
//! The handle numbers of the asynchronous children count per session
//! name. A number never comes twice for one name while the holder runs,
//! also after the session of that name ended. A handle of an ended
//! session thus never reaches a later session of the same name. The table
//! keeps the counters of at most [`HANDLE_NAME_LIMIT`] names. At that
//! bound an asynchronous child of a new name does not start. Every
//! counter stays.
//!
//! The table also holds the watchers of the registry mirror. Each change
//! of the table reaches every watcher under the lock of the table. The
//! events of a watcher thus keep the order of the changes, and a new
//! watcher gets the list and then every later change.
//!
//! A start reserves its IDs and its name before it starts its child. The
//! child starts with no lock of the table, so a slow fork or exec holds
//! no other request. The reservation keeps the IDs and the name from
//! every other start until the entry registers, or until the start gives
//! the place back.
//!
//! Each exec child that ends leaves an end record: its summary with its
//! end. The record stays until the Service confirms the end line of the
//! child. The list of a new watcher holds every running child and every
//! end record, so no end is lost while no feed runs. A child whose
//! session ended runs on until the group rule ends it, and it stays in the
//! list in that time. At [`END_RECORD_LIMIT`] records the holder refuses a
//! new exec child. It never drops a record.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::holder::job::{EndCell, JobParts, PauseSignal, ResultCell, StopSignal};
use crate::holder::pane::{ClientQueue, PaneCmd, PaneHandle};
use crate::holder::restart::Gate;
use crate::holder::socket::{SESSION_CHANGED_VERSION, WATCH_LAGGED_VERSION};
use crate::holder::state::{ChildState, EphemeralState, RunningChild, TableState};
use crate::session_msg::{
    self, ChildEnd, ChildSummary, ClientInfo, ERR_HOLDER_LOST, ERR_NAME_IN_USE,
    ERR_RESOURCE_EXHAUSTED, ERR_WATCH_LAGGED, ID_SELECTOR_PREFIX, SessionMsg, SessionMsgError,
    SessionSummary, split_handle, split_watch_list,
};

/// The number of events that may wait for one watcher.
///
/// The Service reads its feed at once. An event comes only at the start or
/// the end of a session or a child, and at an attach or a detach. A watcher
/// that falls this far behind loses its feed: the holder closes it after
/// the events that wait. A watcher of [`WATCH_LAGGED_VERSION`] or later
/// first gets one notice after those events: `error` with the code
/// [`ERR_WATCH_LAGGED`]. On that notice the Service keeps its rows and
/// reads the whole list again at once. A watcher of an earlier version
/// gets no notice. Its Service reads the close as the end of the holder.
pub(crate) const WATCH_BACKLOG: usize = 1024;

/// The most end records that the holder keeps without a confirmation.
///
/// A Service with a live feed confirms each record at once. A feed that
/// stays down lets the records grow. At this count the holder refuses a
/// new exec child with `resource_exhausted`, and it drops no record. A
/// child that runs at that time still leaves its record at its end.
pub const END_RECORD_LIMIT: usize = 1024;

/// The most session names whose handle counter the holder keeps.
///
/// A handle number never comes twice for a name while the holder runs. The
/// table thus keeps the counter of a name after its session ended. A
/// Controller that starts asynchronous children in many new names would
/// grow the table without a bound. At this count a new name gets no
/// counter, and its asynchronous start gets `resource_exhausted`. Every
/// counter of the table stays.
///
/// One entry holds a name of at most
/// [`MAX_NAME_BYTES`](crate::session_msg::MAX_NAME_BYTES) (256) bytes, the
/// string header, and the counter: about 300 bytes. A full table thus
/// holds about 3 MB. A person uses far fewer names in the life of one
/// holder.
pub const HANDLE_NAME_LIMIT: usize = 10_000;

/// The number of random draws for one free session ID.
const ID_ATTEMPTS: usize = 16;

/// The length of a session ID in hex characters.
pub const SESSION_ID_LEN: usize = 8;

/// One terminal session of the table.
#[derive(Debug)]
pub(crate) struct SessionEntry {
    /// The fields that a list answer shows.
    pub summary: SessionSummary,
    /// The pane ID.
    pub pane_id: u32,
    /// The channels of the pane task.
    pub pane: PaneHandle,
    /// The attached clients, in the order of their attach.
    pub clients: Vec<ClientInfo>,
    /// The exec children, keyed by child ID.
    pub children: BTreeMap<String, ChildEntry>,
}

/// One exec child of a session.
///
/// A synchronous child leaves at its end. An asynchronous child stays
/// with its end and its result. It leaves when one read takes the result,
/// or when the session ends.
#[derive(Debug)]
pub(crate) struct ChildEntry {
    /// The fields that a show answer and the watch feed carry.
    pub summary: ChildSummary,
    /// The ask for the end of the child.
    pub stop: StopSignal,
    /// The result of an asynchronous child.
    pub result: Option<Arc<ResultCell>>,
    /// The end of the child, for a `child_stop`.
    pub ended: EndCell,
    /// The pause of the child for a restart in place.
    pub pause: PauseSignal,
    /// The process group and the pipe descriptors of the child while it
    /// runs, for the holder state document. The job owns the pipes.
    pub running: Option<RunningChild>,
    /// A copy of the connection that a restart in place keeps for this
    /// child. It is the stream of a synchronous child. For an asynchronous
    /// child it is the first reader that waits for the result. The task of
    /// the connection owns the connection itself. The entry owns this copy
    /// for its whole life. The number of the copy thus never names a closed
    /// or reused descriptor in the holder state document.
    pub exec_keep: Option<OwnedFd>,
}

impl ChildEntry {
    /// Copy the child for the holder state document.
    ///
    /// A child whose end is known holds no process and no pipe. The copy
    /// names the kept connection of the child (see
    /// [`ChildState::exec_fd`]).
    fn export(&self) -> ChildState {
        ChildState {
            summary: self.summary.clone(),
            running: self.running.filter(|_| self.summary.end.is_none()),
            result: self.result.as_ref().map(|cell| cell.export()),
            exec_fd: self.exec_keep.as_ref().map(AsRawFd::as_raw_fd),
        }
    }

    /// The parts that the job task of this child holds.
    pub(crate) fn task_parts(&self) -> JobParts {
        JobParts {
            stop: self.stop.clone(),
            pause: self.pause.clone(),
            result: self.result.clone(),
            ended: self.ended.clone(),
        }
    }

    /// Build a child from the holder state document.
    ///
    /// The child gets a new ask for its end and a pause with the gate of
    /// the holder. A child whose end is known gets that end in its end
    /// cell. Its result blocks move out of `saved` with no copy. The kept
    /// connection stays with the caller, which gives it to a task. The
    /// task then gives the entry its copy (see
    /// [`SessionTable::keep_exec_fd`]).
    pub(crate) fn import(saved: &mut ChildState, gate: &Arc<Gate>) -> Self {
        let ended = EndCell::new();
        if let Some(end) = saved.summary.end {
            ended.record(end);
        }
        Self {
            summary: saved.summary.clone(),
            stop: StopSignal::new(),
            result: saved.result.as_mut().map(ResultCell::import),
            ended,
            pause: PauseSignal::with_gate(Arc::clone(gate)),
            running: saved.running,
            exec_keep: None,
        }
    }
}

/// The parts of the session table for the holder state document.
#[derive(Debug)]
pub(crate) struct TableExport {
    /// The counters and the end records.
    pub table: TableState,
    /// The terminal sessions, in the order of their IDs.
    pub sessions: Vec<SessionExport>,
    /// The ephemeral sessions, each with its one child.
    pub ephemeral: Vec<EphemeralState>,
    /// The running exec children whose session ended.
    pub orphans: Vec<ChildState>,
}

/// One terminal session of a [`TableExport`]. The pane task gives the
/// state of its pane.
#[derive(Debug)]
pub(crate) struct SessionExport {
    /// The fields that a list answer shows.
    pub summary: SessionSummary,
    /// The attached clients, in the order of their attach.
    pub clients: Vec<ClientInfo>,
    /// The channels of the pane task.
    pub pane: PaneHandle,
    /// The exec children, in the order of their IDs.
    pub children: Vec<ChildState>,
}

impl SessionEntry {
    /// Count one attached client.
    ///
    /// The `attached` field of the summary follows the list of clients.
    pub fn join(&mut self, client: ClientInfo) {
        self.clients.push(client);
        self.summary.attached = count_of(self.clients.len());
    }

    /// Remove one attached client by its client ID.
    pub fn leave(&mut self, client: u32) {
        self.clients.retain(|info| info.client != client);
        self.summary.attached = count_of(self.clients.len());
    }
}

/// Narrow a number of clients to the width of the protocol.
fn count_of(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// One watcher of the registry mirror.
#[derive(Debug)]
struct Watcher {
    /// The watcher ID.
    id: u64,
    /// The holder protocol version of the connection of the watcher.
    version: u32,
    /// The events that wait for the writer of the watcher.
    queue: Arc<ClientQueue>,
}

/// The terminal sessions of one holder.
#[derive(Debug, Default)]
pub(crate) struct SessionTable {
    /// The sessions, keyed by ID.
    sessions: BTreeMap<String, SessionEntry>,
    /// The ephemeral sessions, keyed by session ID. Each one holds its
    /// one child.
    ephemeral: BTreeMap<String, ChildEntry>,
    /// The running exec children whose session ended, keyed by child ID.
    /// The group rule ends each one, and it then leaves its end record.
    orphans: BTreeMap<String, ChildEntry>,
    /// The end records that the Service has not confirmed, in the order
    /// of the ends. Each one is the summary of a child with its end.
    ended: Vec<ChildSummary>,
    /// The last handle number of each session name. The map keeps a name
    /// after its session ended, so no number comes twice for a name. It
    /// holds at most [`HANDLE_NAME_LIMIT`] names.
    handles: HashMap<String, u64>,
    /// The new names whose handle-counter place a start holds. Each
    /// name carries the number of such starts.
    reserved_handles: HashMap<String, usize>,
    /// The IDs that a start holds while its child starts. A child start
    /// also holds the ID of its session. Two child starts can hold the
    /// ID of one session. Each ID thus carries the number of starts that
    /// hold it.
    reserved_ids: BTreeMap<String, usize>,
    /// The names that a start holds while its shell starts.
    reserved_names: BTreeSet<String>,
    /// The last pane ID that the table gave.
    last_pane: u32,
    /// The watchers of the registry mirror.
    watchers: Vec<Watcher>,
    /// The last watcher ID that the table gave.
    last_watcher: u64,
    /// Whether a holder stop was decided. No session registers after it.
    stopping: bool,
    /// The ID that the next draw tries first, for a test.
    #[cfg(test)]
    id_hint: Option<String>,
}

impl SessionTable {
    /// Build an empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Copy every part of the table for the holder state document.
    ///
    /// The copy holds the handle counters, the last pane ID, and the end
    /// records. It also holds every session with its clients and its
    /// children, the ephemeral sessions, and the orphans. The watchers stay out: each
    /// watch feed opens again after the restart. The reservations stay out
    /// too: each start ends before the export.
    pub fn export(&self) -> TableExport {
        let sessions = self
            .sessions
            .values()
            .map(|entry| SessionExport {
                summary: entry.summary.clone(),
                clients: entry.clients.clone(),
                pane: entry.pane.clone(),
                children: entry.children.values().map(ChildEntry::export).collect(),
            })
            .collect();
        let ephemeral = self
            .ephemeral
            .iter()
            .map(|(session, child)| EphemeralState {
                session: session.clone(),
                child: child.export(),
            })
            .collect();
        TableExport {
            table: TableState {
                handles: self
                    .handles
                    .iter()
                    .map(|(name, n)| (name.clone(), *n))
                    .collect(),
                last_pane: self.last_pane,
                ended: self.ended.clone(),
            },
            sessions,
            ephemeral,
            orphans: self.orphans.values().map(ChildEntry::export).collect(),
        }
    }

    /// Take the counters and the end records of the holder state
    /// document.
    ///
    /// No ID, handle number, or pane ID of the old image then comes again.
    /// The sessions and the children follow with [`SessionTable::insert`],
    /// [`SessionTable::add_ephemeral`], and [`SessionTable::add_orphan`].
    pub fn import(&mut self, saved: TableState) {
        self.handles = saved.handles.into_iter().collect();
        self.last_pane = saved.last_pane;
        self.ended = saved.ended;
    }

    /// The pause signals of every exec child that runs, for the quiesce of
    /// a restart in place.
    pub fn pause_signals(&self) -> Vec<PauseSignal> {
        self.sessions
            .values()
            .flat_map(|entry| entry.children.values())
            .chain(self.ephemeral.values())
            .chain(self.orphans.values())
            .filter(|child| child.summary.end.is_none())
            .map(|child| child.pause.clone())
            .collect()
    }

    /// Send the restart event to every watcher, and close each feed.
    ///
    /// A watcher of an earlier holder version gets the close alone.
    pub fn end_watchers_for_restart(&mut self) {
        for watcher in self.watchers.drain(..) {
            if watcher.version >= crate::holder::socket::RESTART_VERSION {
                watcher
                    .queue
                    .push_msg(&SessionMsg::HolderRestarting { client: None });
            }
            watcher.queue.close();
        }
    }

    /// Add one running exec child whose session ended, from the holder
    /// state document.
    pub fn add_orphan(&mut self, child: ChildEntry) {
        self.orphans.insert(child.summary.id.clone(), child);
    }

    /// The number of sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Pick the name of a new session.
    ///
    /// A requested name must be free, else the answer is the code
    /// `name_in_use`. Without a request the name is the first free number
    /// from 0. The caller checked the name rules before.
    pub fn pick_name(&self, requested: Option<&str>) -> Result<String, &'static str> {
        match requested {
            Some(name) if self.name_in_use(name) => Err(ERR_NAME_IN_USE),
            Some(name) => Ok(name.to_string()),
            None => Ok((0u64..)
                .map(|number| number.to_string())
                .find(|name| !self.name_in_use(name))
                .unwrap_or_default()),
        }
    }

    /// Report whether a session, or a start, holds a name.
    fn name_in_use(&self, name: &str) -> bool {
        self.reserved_names.contains(name)
            || self
                .sessions
                .values()
                .any(|entry| entry.summary.name == name)
    }

    /// Reserve the name of a new session.
    ///
    /// The name comes from [`SessionTable::pick_name`]. No other start
    /// gets it until the session registers, or until the start gives it
    /// back with [`SessionTable::release`].
    pub fn reserve_name(&mut self, requested: Option<&str>) -> Result<String, &'static str> {
        let name = self.pick_name(requested)?;
        self.reserved_names.insert(name.clone());
        Ok(name)
    }

    /// Reserve `count` free IDs for a start.
    ///
    /// Each ID comes from [`SessionTable::free_id`]. No other start gets
    /// one of them until the entry registers, or until the start gives
    /// them back with [`SessionTable::release`]. When one draw gives no
    /// ID, the call gives every drawn ID back and answers
    /// `resource_exhausted`. After a decided holder stop it answers
    /// `holder_lost` and draws nothing.
    pub fn reserve_ids(&mut self, count: usize) -> Result<Vec<String>, &'static str> {
        if self.stopping {
            return Err(ERR_HOLDER_LOST);
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(id) = self.free_id() else {
                self.release(&ids, None);
                return Err(ERR_RESOURCE_EXHAUSTED);
            };
            self.hold_id(&id);
            ids.push(id);
        }
        Ok(ids)
    }

    /// Hold the ID of a live session for a start.
    ///
    /// The session can end while the child starts with no lock. Its ID
    /// then stays out of the draws of [`SessionTable::free_id`] until
    /// the start gives it back with [`SessionTable::release`]. No new
    /// session thus takes the ID of the session that the start selected.
    /// Each hold counts. Two starts on one session hold its ID twice, and
    /// the ID stays held until both gave it back.
    pub fn hold_id(&mut self, id: &str) {
        let count = self.reserved_ids.entry(id.to_string()).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Give reserved IDs and a reserved name back.
    ///
    /// The registration of the entry calls this under the same lock. No
    /// gap thus stands between the reservation and the entry. A start
    /// that failed calls it too. Each ID gives back one hold. The ID
    /// stays held while another start still holds it.
    pub fn release(&mut self, ids: &[String], name: Option<&str>) {
        for id in ids {
            if let Some(count) = self.reserved_ids.get_mut(id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.reserved_ids.remove(id);
                }
            }
        }
        if let Some(name) = name {
            self.reserved_names.remove(name);
        }
    }

    /// Reserve the place of a session name in the table of the handle
    /// counters.
    ///
    /// A name with a counter needs no place. A new name takes one of the
    /// free places. Starts of one new name share its place. The answer
    /// is false at the bound of the table, and nothing changes. The
    /// registration of the child gives the place back with
    /// [`SessionTable::release_handle_room`], after it took the handle
    /// number. A start that failed gives it back too.
    pub fn reserve_handle_room(&mut self, name: &str) -> bool {
        if self.handles.contains_key(name) {
            return true;
        }
        if let Some(count) = self.reserved_handles.get_mut(name) {
            *count = count.saturating_add(1);
            return true;
        }
        if self.handles.len() + self.reserved_handles.len() >= HANDLE_NAME_LIMIT {
            return false;
        }
        self.reserved_handles.insert(name.to_string(), 1);
        true
    }

    /// Give the place of a session name back (see
    /// [`SessionTable::reserve_handle_room`]).
    pub fn release_handle_room(&mut self, name: &str) {
        if let Some(count) = self.reserved_handles.get_mut(name) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.reserved_handles.remove(name);
            }
        }
    }

    /// Pick a free ID for a session or an exec child.
    ///
    /// The ID holds four random bytes as lowercase hex. No session, no
    /// child, no start, and no end record of the table holds it, ephemeral
    /// ones included. It thus names one registry entry. A confirmation thus
    /// never reaches a later child. The answer is nothing when no free ID
    /// came from the random source.
    pub fn free_id(&self) -> Option<String> {
        #[cfg(test)]
        if let Some(hint) = self.id_hint.as_deref()
            && !self.id_taken(hint)
        {
            return Some(hint.to_string());
        }
        for _ in 0..ID_ATTEMPTS {
            let mut bytes = [0u8; SESSION_ID_LEN / 2];
            getrandom::fill(&mut bytes).ok()?;
            let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            if !self.id_taken(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Report whether an ID names an entry, a start, or an end record.
    fn id_taken(&self, id: &str) -> bool {
        self.sessions.contains_key(id)
            || self.reserved_ids.contains_key(id)
            || self
                .sessions
                .values()
                .any(|entry| entry.children.contains_key(id))
            || self.ephemeral.contains_key(id)
            || self.ephemeral.values().any(|child| child.summary.id == id)
            || self.orphans.contains_key(id)
            || self.ended.iter().any(|record| record.id == id)
    }

    /// Report whether a session name can take a handle number.
    ///
    /// A name with a counter always can, and so can a name with a
    /// reserved place. Another new name can while the counters and the
    /// reserved places together stay under [`HANDLE_NAME_LIMIT`]. A
    /// start reserves the place of its name before it starts a process
    /// (see [`SessionTable::reserve_handle_room`]), so a refusal starts
    /// none.
    pub fn handle_room(&self, name: &str) -> bool {
        self.handles.contains_key(name)
            || self.reserved_handles.contains_key(name)
            || self.handles.len() + self.reserved_handles.len() < HANDLE_NAME_LIMIT
    }

    /// Give the next handle number of a session name.
    ///
    /// The numbers count from 1 for each name. The count stays after the
    /// session of that name ended. No number thus comes twice for a name
    /// while the holder runs. A new name at the bound of the table gets no
    /// number (see [`SessionTable::handle_room`]), and no counter changes.
    pub fn next_handle(&mut self, name: &str) -> Option<u64> {
        if !self.handle_room(name) {
            return None;
        }
        let last = self.handles.entry(name.to_string()).or_insert(0);
        *last = last.saturating_add(1);
        Some(*last)
    }

    /// The number of names with a handle counter, for a test.
    #[cfg(test)]
    pub fn handle_name_count(&self) -> usize {
        self.handles.len()
    }

    /// Let the next draw of [`SessionTable::free_id`] try this ID first,
    /// for a test.
    #[cfg(test)]
    pub fn set_id_hint(&mut self, id: &str) {
        self.id_hint = Some(id.to_string());
    }

    /// Give the next pane ID. No ID comes twice while the holder runs.
    pub fn next_pane_id(&mut self) -> u32 {
        self.last_pane = self.last_pane.wrapping_add(1);
        self.last_pane
    }

    /// Report whether a holder stop was decided.
    pub fn stopping(&self) -> bool {
        self.stopping
    }

    /// Decide a holder stop. Each later reservation of a start fails with
    /// `holder_lost`, and so does each later registration.
    pub fn mark_stopping(&mut self) {
        self.stopping = true;
    }

    /// Add one session, and tell every watcher.
    pub fn insert(&mut self, entry: SessionEntry) {
        let added = SessionMsg::SessionAdded {
            session: entry.summary.clone(),
        };
        self.sessions.insert(entry.summary.id.clone(), entry);
        self.announce(&added);
    }

    /// Remove one session by ID, and tell every watcher.
    ///
    /// The children of the session end with it. Each one gets the ask for
    /// its end, and each result goes. A child that still runs stays in the
    /// table and in the watch feed until its end. Its end then leaves an
    /// end record with the real end. The answer holds the session without
    /// its children.
    pub fn remove(&mut self, id: &str) -> Option<SessionEntry> {
        let mut entry = self.sessions.remove(id)?;
        for (child_id, child) in std::mem::take(&mut entry.children) {
            child.stop.ask();
            if let Some(result) = &child.result {
                result.drop_result();
            }
            if child.summary.end.is_none() {
                self.orphans.insert(child_id, child);
            }
        }
        self.announce(&SessionMsg::SessionRemoved {
            session: entry.summary.id.clone(),
        });
        Some(entry)
    }

    /// Add one exec child to its session, and tell every watcher.
    ///
    /// The answer is false when the session is gone. The caller then ends
    /// the child.
    pub fn add_child(&mut self, session: &str, child: ChildEntry) -> bool {
        let added = SessionMsg::ChildAdded {
            child: child.summary.clone(),
        };
        let Some(entry) = self.sessions.get_mut(session) else {
            return false;
        };
        entry.children.insert(child.summary.id.clone(), child);
        self.announce(&added);
        true
    }

    /// Add one ephemeral session with its child, and tell every watcher.
    ///
    /// The watchers get the child alone. The session gets no event: the
    /// list never shows it.
    pub fn add_ephemeral(&mut self, session: String, child: ChildEntry) {
        let added = SessionMsg::ChildAdded {
            child: child.summary.clone(),
        };
        self.ephemeral.insert(session, child);
        self.announce(&added);
    }

    /// The number of ephemeral sessions, for a test.
    #[cfg(test)]
    pub fn ephemeral_len(&self) -> usize {
        self.ephemeral.len()
    }

    /// The children of the ephemeral sessions, for a test.
    #[cfg(test)]
    pub fn ephemeral_children(&self) -> Vec<ChildSummary> {
        self.ephemeral
            .values()
            .map(|child| child.summary.clone())
            .collect()
    }

    /// Record the end of one exec child, and tell every watcher.
    ///
    /// The child leaves an end record with its end, and the event carries
    /// the end. The Service writes the end line from either. A synchronous
    /// child leaves its session. An asynchronous child stays with its end
    /// until its result is read. The ephemeral session of a child ends
    /// with it. A child whose session ended leaves the table. The feed
    /// thus never keeps a child that ended.
    pub fn child_ended(&mut self, session: &str, child: &str, end: ChildEnd) {
        let summary = if self
            .ephemeral
            .get(session)
            .is_some_and(|entry| entry.summary.id == child)
        {
            self.ephemeral.remove(session).map(|entry| entry.summary)
        } else if let Some(entry) = self.sessions.get_mut(session) {
            match entry.children.get_mut(child) {
                Some(kept) if kept.result.is_some() => {
                    kept.summary.end = Some(end);
                    Some(kept.summary.clone())
                }
                Some(_) => entry.children.remove(child).map(|entry| entry.summary),
                None => None,
            }
        } else {
            self.orphans.remove(child).map(|entry| entry.summary)
        };
        // No part of the table holds the child. It thus has no start line
        // in the log, and it needs no end line.
        let Some(mut summary) = summary else {
            return;
        };
        summary.end = Some(end);
        self.ended.push(summary);
        self.announce(&SessionMsg::ChildRemoved {
            id: child.to_string(),
            end: Some(end),
        });
    }

    /// Drop the end record of one child after the Service confirmed it.
    ///
    /// The answer is false for an ID that names no end record. Such a
    /// confirmation changes nothing.
    pub fn confirm_end(&mut self, id: &str) -> bool {
        let before = self.ended.len();
        self.ended.retain(|record| record.id != id);
        self.ended.len() != before
    }

    /// Report whether the end records reach [`END_RECORD_LIMIT`].
    ///
    /// A new exec child then gets `resource_exhausted`.
    pub fn end_records_full(&self) -> bool {
        self.ended.len() >= END_RECORD_LIMIT
    }

    /// The number of end records, for a test.
    #[cfg(test)]
    pub fn end_record_count(&self) -> usize {
        self.ended.len()
    }

    /// Add one end record without a child, for a test of the bound.
    #[cfg(test)]
    pub fn add_end_record(&mut self, record: ChildSummary) {
        self.ended.push(record);
    }

    /// Find a running exec child by its ID, for a stop of the Service.
    ///
    /// The child runs in a terminal session or in an ephemeral one, or
    /// its session ended before it. A child whose end is known, and an ID
    /// of a session, give nothing. The answer is the ask for the end of
    /// the child and its end cell.
    pub fn running_child(&self, id: &str) -> Option<(StopSignal, EndCell)> {
        self.sessions
            .values()
            .filter_map(|entry| entry.children.get(id))
            .chain(
                self.ephemeral
                    .values()
                    .filter(|child| child.summary.id == id),
            )
            .chain(self.orphans.get(id))
            .find(|child| child.summary.end.is_none())
            .map(|child| (child.stop.clone(), child.ended.clone()))
    }

    /// Find the result of an asynchronous child by its handle.
    ///
    /// The handle is `<name>:<n>`, and its name names a session by the
    /// name alone. The answer is the session ID, the child ID, and the
    /// result. A handle without a result gives nothing.
    pub fn find_result(&self, handle: &str) -> Option<(String, String, Arc<ResultCell>)> {
        let (name, _) = split_handle(handle).ok()?;
        let entry = self
            .sessions
            .values()
            .find(|entry| entry.summary.name == name)?;
        entry.children.values().find_map(|child| {
            let result = child.result.as_ref()?;
            (child.summary.handle.as_deref() == Some(handle)).then(|| {
                (
                    entry.summary.id.clone(),
                    child.summary.id.clone(),
                    Arc::clone(result),
                )
            })
        })
    }

    /// Take one exec child out of its session, for the read of its result.
    pub fn take_child(&mut self, session: &str, child: &str) -> Option<ChildEntry> {
        self.sessions.get_mut(session)?.children.remove(child)
    }

    /// Find one exec child by its session and its ID.
    ///
    /// The child runs in a terminal session or in an ephemeral one, or
    /// its session ended before it. The search order is that of
    /// [`SessionTable::child_ended`].
    fn child_mut(&mut self, session: &str, child: &str) -> Option<&mut ChildEntry> {
        if self
            .ephemeral
            .get(session)
            .is_some_and(|entry| entry.summary.id == child)
        {
            return self.ephemeral.get_mut(session);
        }
        match self.sessions.get_mut(session) {
            Some(entry) => entry.children.get_mut(child),
            None => self.orphans.get_mut(child),
        }
    }

    /// Keep a copy of the connection of one child across a restart in
    /// place.
    ///
    /// The connection streams a synchronous child, or it is a reader that
    /// waits for the result of an asynchronous child. Only the first such
    /// connection of a child is kept. The entry owns the copy until it
    /// leaves the table, or until [`SessionTable::drop_exec_fd`]. The
    /// answer is true when this connection is the kept one. A copy that
    /// the system refuses keeps nothing: the exec then closes the
    /// connection.
    pub fn keep_exec_fd(&mut self, session: &str, child: &str, fd: BorrowedFd<'_>) -> bool {
        match self.child_mut(session, child) {
            Some(child) if child.exec_keep.is_none() => match fd.try_clone_to_owned() {
                Ok(copy) => {
                    child.exec_keep = Some(copy);
                    true
                }
                Err(_) => false,
            },
            _ => false,
        }
    }

    /// Close the kept copy of the connection of one child.
    ///
    /// Only the task whose connection is the kept one calls this.
    pub fn drop_exec_fd(&mut self, session: &str, child: &str) {
        if let Some(child) = self.child_mut(session, child) {
            child.exec_keep = None;
        }
    }

    /// Put a child back after a read of its result failed.
    ///
    /// A session that ended in between keeps nothing: the result went with
    /// it.
    pub fn restore_child(&mut self, session: &str, child: ChildEntry) {
        match self.sessions.get_mut(session) {
            Some(entry) => {
                entry.children.insert(child.summary.id.clone(), child);
            }
            None => {
                if let Some(result) = &child.result {
                    result.drop_result();
                }
            }
        }
    }

    /// Add one watcher of the registry mirror.
    ///
    /// The queue gets the list first, split as a list answer. The list
    /// holds every session in the order of creation. It also holds every
    /// running exec child. The child runs in a session or in an ephemeral
    /// session, or its session ended before it. Every end record follows
    /// them, in the order of the ends. The list holds no ephemeral session.
    /// Every later change of the table follows the list. The list and the
    /// registration happen under one lock, so no change falls between
    /// them. `version` is the holder protocol version of the connection.
    /// It decides which events the watcher gets. The answer is the watcher
    /// ID.
    pub fn watch(&mut self, queue: Arc<ClientQueue>, version: u32) -> Result<u64, SessionMsgError> {
        let mut entries: Vec<&SessionEntry> = self.sessions.values().collect();
        entries.sort_by_key(|entry| entry.pane_id);
        let running = entries
            .iter()
            .flat_map(|entry| entry.children.values())
            .chain(self.ephemeral.values())
            .chain(self.orphans.values())
            .filter(|child| child.summary.end.is_none())
            .map(|child| child.summary.clone());
        let children: Vec<ChildSummary> = running.chain(self.ended.iter().cloned()).collect();
        for part in split_watch_list(self.summaries(), children)? {
            queue.push_msg(&part);
        }
        self.last_watcher = self.last_watcher.wrapping_add(1);
        self.watchers.push(Watcher {
            id: self.last_watcher,
            version,
            queue,
        });
        Ok(self.last_watcher)
    }

    /// The number of watchers, for a test.
    #[cfg(test)]
    pub fn watcher_count(&self) -> usize {
        self.watchers.len()
    }

    /// Remove one watcher. A watcher that left before is no error.
    pub fn unwatch(&mut self, id: u64) {
        self.watchers.retain(|watcher| watcher.id != id);
    }

    /// Tell the watchers the new summary of one session after an attach
    /// or a detach.
    ///
    /// Only a watcher of [`SESSION_CHANGED_VERSION`] or later gets the
    /// event. A watcher of an earlier version knows no such event. An ID
    /// that names no session gives no event.
    pub fn announce_changed(&mut self, id: &str) {
        let Some(entry) = self.sessions.get(id) else {
            return;
        };
        let changed = SessionMsg::SessionChanged {
            session: entry.summary.clone(),
        };
        self.announce_from(&changed, SESSION_CHANGED_VERSION);
    }

    /// Put one event in the queue of every watcher.
    fn announce(&mut self, event: &SessionMsg) {
        self.announce_from(event, 1);
    }

    /// Put one event in the queue of every watcher of a version or later.
    ///
    /// A watcher with [`WATCH_BACKLOG`] waiting events loses its feed:
    /// its queue closes, and it leaves the table. A watcher of
    /// [`WATCH_LAGGED_VERSION`] or later first gets the lag notice at the
    /// end of its queue.
    fn announce_from(&mut self, event: &SessionMsg, version: u32) {
        let Ok(body) = session_msg::encode(event) else {
            return;
        };
        let body: Arc<[u8]> = Arc::from(body);
        self.watchers.retain(|watcher| {
            if watcher.version < version {
                return true;
            }
            if watcher.queue.len() >= WATCH_BACKLOG {
                if watcher.version >= WATCH_LAGGED_VERSION {
                    watcher.queue.push_msg(&SessionMsg::Error {
                        code: ERR_WATCH_LAGGED.to_string(),
                        id: None,
                    });
                }
                watcher.queue.close();
                return false;
            }
            watcher.queue.push(Arc::clone(&body));
            true
        });
    }

    /// Find the session that a selector names, for a change.
    ///
    /// A selector that starts with `$` names a session by its ID. Any other
    /// selector is an exact name, and it never matches an ID. A name of 8
    /// hex characters thus names one session only.
    pub fn find_mut(&mut self, selector: &str) -> Option<&mut SessionEntry> {
        match selector.strip_prefix(ID_SELECTOR_PREFIX) {
            Some(id) => self.sessions.get_mut(id),
            None => self
                .sessions
                .values_mut()
                .find(|entry| entry.summary.name == selector),
        }
    }

    /// Find one session by ID, for a change.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut SessionEntry> {
        self.sessions.get_mut(id)
    }

    /// The summaries of every session, in the order of creation.
    pub fn summaries(&self) -> Vec<SessionSummary> {
        let mut entries: Vec<&SessionEntry> = self.sessions.values().collect();
        entries.sort_by_key(|entry| entry.pane_id);
        entries
            .into_iter()
            .map(|entry| entry.summary.clone())
            .collect()
    }

    /// The command channels of every pane.
    pub fn pane_channels(&self) -> Vec<mpsc::Sender<PaneCmd>> {
        self.sessions
            .values()
            .map(|entry| entry.pane.commands.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::{ControllerInfo, id_selector};

    /// Add a session of one name to a table, with a pane that is no
    /// process.
    fn add(table: &mut SessionTable, name: &str) -> String {
        let id = table.free_id().expect("a free ID must come");
        let pane_id = table.next_pane_id();
        let (pane, _) = crate::holder::pane::channels();
        table.insert(SessionEntry {
            summary: SessionSummary {
                id: id.clone(),
                name: name.to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/".to_string(),
                created: 0,
                creator: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                shell_pid: 1,
                attached: 0,
                state: "running".to_string(),
                kind: "terminal".to_string(),
                agent: None,
                command: None,
            },
            pane_id,
            pane,
            clients: Vec::new(),
            children: BTreeMap::new(),
        });
        id
    }

    /// Default names are the first free number from 0.
    ///
    /// Three unnamed sessions get `0`, `1`, and `2`. After the stop of
    /// `1`, the next unnamed session gets `1`. A requested name in use
    /// gives `name_in_use`. IDs are 8 hex characters, and pane IDs never
    /// come twice.
    ///
    /// Falsification: let `pick_name` count from the number of sessions.
    /// The fourth session then gets `3`, and the name assertion goes RED.
    #[test]
    fn first_free_number() {
        let mut table = SessionTable::new();
        let mut ids = Vec::new();
        for expected in ["0", "1", "2"] {
            let name = table.pick_name(None).expect("a default name must come");
            assert_eq!(name, expected);
            ids.push(add(&mut table, &name));
        }
        table.remove(&ids[1]).expect("session 1 must leave");
        assert_eq!(table.pick_name(None), Ok("1".to_string()));
        let again = add(&mut table, "1");
        assert_eq!(table.pick_name(None), Ok("3".to_string()));

        assert_eq!(table.pick_name(Some("2")), Err(ERR_NAME_IN_USE));
        assert_eq!(table.pick_name(Some("build")), Ok("build".to_string()));

        for id in ids.iter().chain(std::iter::once(&again)) {
            assert_eq!(id.len(), SESSION_ID_LEN);
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            );
        }
        let panes: Vec<u32> = table
            .summaries()
            .iter()
            .map(|summary| {
                table
                    .find_mut(&id_selector(&summary.id))
                    .expect("the session must be found")
                    .pane_id
            })
            .collect();
        assert_eq!(
            panes,
            vec![1, 3, 4],
            "pane IDs keep their order and never repeat"
        );
        assert_eq!(
            table.find_mut("1").map(|entry| entry.summary.id.clone()),
            Some(again.clone()),
            "a name finds its session"
        );
        assert_eq!(
            table
                .find_mut(&id_selector(&again))
                .map(|entry| entry.summary.name.clone()),
            Some("1".to_string()),
            "an ID finds its session"
        );
    }

    /// A selector is a name first. An ID needs the `$` prefix.
    ///
    /// Session A carries the name `20260925`: 8 hex characters, the form of
    /// an ID. Session B carries another name. The word `20260925` selects A.
    /// The word `$` plus the ID of B selects B. The bare ID of B selects
    /// nothing. A word of `$` and a name selects nothing. A word of `$` and
    /// no ID form selects nothing, and neither does `$` alone.
    ///
    /// Falsification: let `find_mut` match an ID for a bare word again. The
    /// bare ID of B then selects B, and its assertion goes RED.
    #[test]
    fn selector_is_a_name_first() {
        let mut table = SessionTable::new();
        let first = add(&mut table, "20260925");
        let second = add(&mut table, "other");
        let name_of = |table: &mut SessionTable, selector: &str| {
            table
                .find_mut(selector)
                .map(|entry| entry.summary.name.clone())
        };
        assert_eq!(
            name_of(&mut table, "20260925"),
            Some("20260925".to_string()),
            "a name of the ID form selects its session"
        );
        assert_eq!(
            name_of(&mut table, &id_selector(&second)),
            Some("other".to_string()),
            "$ and an ID select that session"
        );
        assert_eq!(
            name_of(&mut table, &id_selector(&first)),
            Some("20260925".to_string())
        );
        assert_eq!(
            name_of(&mut table, &second),
            None,
            "a bare ID selects nothing"
        );
        assert_eq!(name_of(&mut table, "other"), Some("other".to_string()));
        if first != "20260925" {
            assert_eq!(
                name_of(&mut table, "$20260925"),
                None,
                "$ and a name select nothing"
            );
        }
        for word in ["$", "$xyz", "$other", "$0a1b2c3d0"] {
            assert_eq!(name_of(&mut table, word), None, "{word:?} selects nothing");
        }
    }

    /// A watcher that reads nothing loses its feed at the backlog bound.
    /// A watcher of version 2 reads the lag notice before the close.
    ///
    /// Watchers A and C read nothing. A has the version
    /// [`WATCH_LAGGED_VERSION`], and C has version 1. Watcher B takes each
    /// event at once. The table then gets [`WATCH_BACKLOG`] changes and one
    /// more. A and C hold the list and every event up to the bound. A then
    /// holds one more event: `error` with the code [`ERR_WATCH_LAGGED`]. C
    /// holds no notice. Both queues close, so each writer ends after the
    /// events that wait. A and C leave the table. B keeps its feed and gets
    /// every change.
    ///
    /// Falsification: drop the bound check of `announce`. The queue of A
    /// then stays open and grows, and the close assertion goes RED. Drop
    /// the notice of `announce_from`. The notice assertion of A goes RED.
    /// Drop its version check. The close assertion of C goes RED.
    #[tokio::test]
    async fn slow_watcher_loses_its_feed() {
        let mut table = SessionTable::new();
        add(&mut table, "first");
        let slow = ClientQueue::new();
        let quick = ClientQueue::new();
        let old = ClientQueue::new();
        table
            .watch(Arc::clone(&slow), WATCH_LAGGED_VERSION)
            .expect("the watch must start");
        table
            .watch(
                Arc::clone(&quick),
                crate::holder::socket::HOLDER_PROTOCOL.max,
            )
            .expect("the watch must start");
        table
            .watch(Arc::clone(&old), 1)
            .expect("the watch must start");
        assert_eq!(slow.len(), 1, "the list comes first");
        assert_eq!(old.len(), 1, "the list comes first");
        assert!(quick.next().await.is_some(), "the list comes first");

        let mut ids = Vec::new();
        for index in 0..=WATCH_BACKLOG {
            let id = add(&mut table, &format!("s{index}"));
            assert!(quick.next().await.is_some(), "B takes every event");
            ids.push(id);
        }
        assert_eq!(table.watcher_count(), 1, "A and C left the table");
        assert_eq!(
            slow.len(),
            WATCH_BACKLOG + 1,
            "A holds the events up to the bound and the notice"
        );
        assert_eq!(
            old.len(),
            WATCH_BACKLOG,
            "C holds the events up to the bound"
        );
        for _ in 0..WATCH_BACKLOG {
            let body = slow.next().await.expect("A reads each event");
            let event = session_msg::decode(&body);
            assert!(
                matches!(
                    event,
                    Ok(SessionMsg::Sessions { .. } | SessionMsg::SessionAdded { .. })
                ),
                "A reads a change before the notice: {event:?}"
            );
            assert!(old.next().await.is_some(), "C reads each event");
        }
        let notice = slow.next().await.map(|body| session_msg::decode(&body));
        assert!(
            matches!(
                &notice,
                Some(Ok(SessionMsg::Error { code, id: None })) if code == ERR_WATCH_LAGGED
            ),
            "A reads the notice last: {notice:?}"
        );
        assert!(slow.next().await.is_none(), "the queue of A is closed");
        let after = old.next().await.map(|body| session_msg::decode(&body));
        assert!(
            after.is_none(),
            "C gets no notice, and its queue is closed: {after:?}"
        );

        table.remove(&ids[0]).expect("the session must leave");
        let removed = quick.next().await.expect("B gets the end");
        assert!(matches!(
            session_msg::decode(&removed),
            Ok(SessionMsg::SessionRemoved { session }) if session == ids[0]
        ));
    }

    /// An imported child keeps the end that the document names.
    ///
    /// A child that ended with code 3 comes back with that end in its end
    /// cell. A `child_stop` thus reads it at once. A running child comes
    /// back with no end and its process group.
    ///
    /// Falsification: let `ChildEntry::import` skip the end record. The
    /// wait for the end then passes its bound, and that assertion goes RED.
    #[tokio::test]
    async fn an_imported_child_keeps_its_end() {
        let summary = ChildSummary {
            id: "0000a0a0".to_string(),
            session: "0a0a0a0a".to_string(),
            handle: Some("work:1".to_string()),
            controller: ControllerInfo {
                id: String::new(),
                short_id: String::new(),
                name: String::new(),
            },
            command: "true".to_string(),
            cwd: "/".to_string(),
            pid: 5151,
            created: 0,
            end: Some(ChildEnd::Code(3)),
            ephemeral: false,
        };
        let mut ended = ChildState {
            summary: summary.clone(),
            running: None,
            result: None,
            exec_fd: None,
        };
        let child = ChildEntry::import(&mut ended, &Gate::new());
        let end = tokio::time::timeout(std::time::Duration::from_secs(1), child.ended.wait())
            .await
            .expect("the end must be known at once");
        assert_eq!(end, Some(ChildEnd::Code(3)));
        assert_eq!(child.summary, summary);
        assert!(child.result.is_none());

        let running = RunningChild {
            pgid: 5151,
            stdout_fd: 11,
            stderr_fd: 12,
        };
        let mut live = ChildState {
            summary: ChildSummary {
                end: None,
                ..summary
            },
            running: Some(running),
            result: None,
            exec_fd: None,
        };
        let child = ChildEntry::import(&mut live, &Gate::new());
        assert_eq!(child.running, Some(running));
        let waited =
            tokio::time::timeout(std::time::Duration::from_millis(100), child.ended.wait()).await;
        assert!(waited.is_err(), "a running child has no end yet");
    }
}
