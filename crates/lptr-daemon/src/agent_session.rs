//! The Agent sessions of the Service.
//!
//! An Agent session is a terminal session of the session holder whose
//! pane runs the executable of an Agent. The Service of the controlled
//! Point keeps one record per session in `<data-dir>/agent-sessions.json`
//! (see [`lptr_cap_agent::records`]). The record keeps the LoopTier name
//! and ID across the processes of the session.
//!
//! A session request is the first message of an `agent` stream.
//! [`serve_stream`] reads that message and gives a session request to
//! [`AgentSessions`]. Every other request goes to the registry part of
//! the capability, unchanged. A command of the own Point takes the same
//! path through two local stream ends (see [`crate::local_stream_ends`]).
//!
//! A start runs the steps of the spec in order: the Agent entry, the
//! probe of its executable, the session directory, the branch, the
//! program, the holder, and the record. A failed step starts nothing.
//! Each path that puts a process in a pane reads its entry with a start
//! mark, and it holds the mark to its end. A removal of the Agent is
//! refused while the mark exists. So no session starts for an Agent
//! that a removal took in the middle of the start. An
//! attach relays the stream to one holder connection, as the terminal
//! relay does. A record whose process ended by itself reads `ended`. The
//! Service finds that end in the mirror of the holder: the mirror then
//! holds no session of the record. A follower task marks the record at
//! each change of the mirror, and each command checks again. An `ended`
//! record with a native session ID starts again with the resume form of
//! its type at the next attach.
//!
//! The agent gives each session a native session ID of its own. Claude
//! Code takes the ID at its start. For the other types the Service reads
//! the store of the agent when a command needs the ID (see
//! [`lptr_cap_agent::stores`]). It takes the newest entry of the session
//! directory whose time is at or after the start. `list --all` adds the
//! saved sessions of each store that no record holds. An attach of the
//! form `@<native-id>` starts a new Agent session with the resume form
//! in the directory of a saved session.
//!
//! A send writes the key bytes of a prompt to the pane through the
//! key-sequence input of the holder, with no attach. An interrupt writes
//! the interrupt key of the type the same way. A key of two writes waits
//! the pause of its type between them.
//!
//! No log line holds a prompt, a key, an argument, a variable value, or a
//! native session ID. A start, a resume, and an end each give one debug
//! line with the LoopTier ID and the type. A send and an interrupt each
//! give one debug line with the LoopTier ID and the byte lengths.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use lptr_cap_agent::agent_msg::{self, AgentMsg, SessionEnd};
use lptr_cap_agent::git::GitError;
use lptr_cap_agent::launch::{self, Launch, LaunchError};
use lptr_cap_agent::model::{AgentEntry, AgentType};
use lptr_cap_agent::records::{
    self, Creator, ProcessRef, RecordError, RecordStore, STATE_RUNNING, SessionRecord,
};
use lptr_cap_agent::stores::{self, SavedSession, StoreError, StoreRead};
use lptr_cap_agent::{AgentError, AgentService};
use lptr_cap_terminal::client::{HolderConnection, InputError};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{
    self as session_msg, ClientInfo, ClientKind, ControllerInfo, ERR_CWD_MISSING, ERR_HOLDER_LOST,
    ERR_HOLDER_UNAVAILABLE, ERR_HOLDER_VERSION, ERR_NAME_IN_USE, ERR_SESSION_NOT_FOUND,
    HolderState, ID_SELECTOR_PREFIX, KIND_AGENT, PaneProgram, SessionMsg, id_selector,
};
use lptr_ipc::{
    AgentSessionEntry, ERR_AGENT_UNAVAILABLE, ERR_INVALID_PARAMS, ERR_NATIVE_ID_UNKNOWN,
    ERR_NO_RESUME_FORM, ERR_SESSION_ENDED, ERR_UNKNOWN_COMMAND, ProcessEnd, SavedSessionEntry,
    StoreWarning, TerminalClientEntry,
};

use crate::process::mirror::closed_by_holder;
use crate::process::registry::{ProcessRegistry, ProcessStopError};
use crate::process::terminal::{FlowEntry, RelayScope, TerminalService};
use crate::{StreamEvent, StreamHandle, StreamReceiver, StreamSender};

/// The first character of a selector that names a saved session by its
/// native session ID.
pub const NATIVE_SELECTOR_PREFIX: char = '@';

/// The most names that a start without `--name` tries.
const NAME_ATTEMPTS: usize = 64;

/// The internal error code of a failed read or write of the records.
const ERR_INTERNAL: &str = "internal_error";

/// The bound of the wait for one further part of a prompt.
const SEND_PART_BOUND: Duration = Duration::from_secs(10);

/// The detail of a refusal of the prompt bytes.
const DETAIL_DATA: &str = "data";

/// The detail of an attach of a saved session that names no Agent.
const DETAIL_AGENT: &str = "agent";

/// The shortest time between two reads of the store of one Agent for a
/// native session ID.
const NATIVE_READ_GAP: Duration = Duration::from_secs(1);

/// The pause between two connects of one absent check.
const ABSENT_CHECK_STEP: Duration = Duration::from_millis(100);

/// The most connects of one absent check.
const ABSENT_CHECK_CONNECTS: usize = 50;

/// The longest detail of one store warning, in bytes. The warnings of a
/// list share the first frame of its answer.
const MAX_WARNING_DETAIL_BYTES: usize = 512;

/// The most saved sessions of one Agent in a list answer: the newest
/// ones. One warning of the Agent names the count that is left out.
pub const MAX_SAVED_ROWS: usize = 200;

/// The most bytes of the saved rows of one list answer, in the form of
/// the IPC reply. The reply of a list has a cap of 1 MiB.
pub const MAX_SAVED_BYTES: usize = 512 * 1024;

/// The native ID reads of the stores of the Agents.
#[derive(Debug, Default)]
struct NativeReads {
    /// The start time of the last read of the store of each Agent.
    started: HashMap<String, Instant>,
    /// The Agents whose native ID read still runs.
    running: HashSet<String>,
}

/// The mark of one native ID read that runs. The drop removes the mark.
///
/// The task of the read holds the mark. The mark thus goes at the end of
/// that task, also when the caller of the read went away before.
#[derive(Debug)]
struct RunningRead {
    /// The reads of the Service.
    reads: Arc<Mutex<NativeReads>>,
    /// The Agent ID.
    agent: String,
}

impl Drop for RunningRead {
    fn drop(&mut self) {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .running
            .remove(&self.agent);
    }
}

/// What a read of the stores serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreUse {
    /// The native session IDs of the records that miss one.
    NativeIds,
    /// The saved sessions of the whole store.
    Saved,
}

/// A refusal of a session request: one code and its detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The stable code.
    pub code: String,
    /// The detail of the code.
    pub detail: Option<String>,
}

impl Refusal {
    /// A refusal of one code with no detail.
    fn code(code: &str) -> Self {
        Self {
            code: code.to_string(),
            detail: None,
        }
    }

    /// A refusal of one code with a detail.
    fn with(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            detail: Some(detail.into()),
        }
    }

    /// The body of `error { code, detail? }`.
    fn body(&self) -> Vec<u8> {
        let message = AgentMsg::Error {
            code: self.code.clone(),
            detail: self.detail.clone(),
        };
        agent_msg::encode(&message).unwrap_or_else(|_| {
            agent_msg::encode(&AgentMsg::Error {
                code: self.code.clone(),
                detail: None,
            })
            .unwrap_or_default()
        })
    }
}

impl From<AgentError> for Refusal {
    fn from(error: AgentError) -> Self {
        Self::with(error.code(), error.detail())
    }
}

impl From<RecordError> for Refusal {
    fn from(error: RecordError) -> Self {
        Self::with(ERR_INTERNAL, error.to_string())
    }
}

impl From<GitError> for Refusal {
    fn from(error: GitError) -> Self {
        Self {
            code: error.code().to_string(),
            detail: error.detail(),
        }
    }
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::with(error.code(), warning_detail(error.detail()))
    }
}

impl From<LaunchError> for Refusal {
    fn from(error: LaunchError) -> Self {
        match error {
            LaunchError::NoResumeForm(_) => Self::code(ERR_NO_RESUME_FORM),
            LaunchError::UnknownType(word) => Self::with(lptr_ipc::ERR_UNKNOWN_TYPE, word),
        }
    }
}

/// The values of one start request.
#[derive(Debug, Clone)]
struct NewRequest {
    /// The Agent ID.
    agent: String,
    /// The session directory.
    cwd: String,
    /// The branch to check out.
    branch: Option<String>,
    /// The LoopTier name.
    name: Option<String>,
    /// The first number of columns.
    cols: u16,
    /// The first number of rows.
    rows: u16,
}

/// One process that a start put in a pane of the holder.
#[derive(Debug, Clone)]
struct Launched {
    /// The holder session ID.
    session: String,
    /// The LoopTier name, as the holder took it.
    name: String,
    /// The pane ID.
    pane: u32,
    /// The process ID.
    pid: u32,
    /// The start time, in milliseconds since the Unix epoch.
    started: u64,
}

/// The Agent sessions of one Service.
#[derive(Debug)]
pub struct AgentSessions {
    /// The record file.
    records: Arc<RecordStore>,
    /// The registry and the probe of the agent capability.
    agent: Arc<AgentService>,
    /// The terminal capability: the holder, its mirror, and the relay.
    terminal: Arc<TerminalService>,
    /// The data folder of the Service.
    data_dir: PathBuf,
    /// The native ID reads of the stores: the last start per Agent, and
    /// the reads that run.
    native_reads: Arc<Mutex<NativeReads>>,
    /// The task that follows the mirror of the holder, once it runs.
    follower: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for AgentSessions {
    fn drop(&mut self) {
        let follower = self
            .follower
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(task) = follower.take() {
            task.abort();
        }
    }
}

impl AgentSessions {
    /// Build the Agent sessions of a Service over its data folder.
    pub fn new(data_dir: &Path, agent: Arc<AgentService>, terminal: Arc<TerminalService>) -> Self {
        Self {
            records: Arc::new(RecordStore::new(data_dir.join(records::FILE_NAME))),
            agent,
            terminal,
            data_dir: data_dir.to_path_buf(),
            native_reads: Arc::new(Mutex::new(NativeReads::default())),
            follower: Mutex::new(None),
        }
    }

    /// Start the task that follows the mirror of the holder, once.
    ///
    /// The task marks a record as `ended` when its process leaves the
    /// mirror. It thus sets the state at the end of the process, with no
    /// command. The first session request of a Service starts the task,
    /// and the drop of the Agent sessions stops it.
    pub(crate) fn follow_mirror(self: &Arc<Self>) {
        let mut follower = self.follower.lock().unwrap_or_else(PoisonError::into_inner);
        if follower.is_none() {
            *follower = Some(tokio::spawn(follow(
                Arc::downgrade(self),
                Arc::clone(self.processes()),
            )));
        }
    }

    /// The record file of the Service.
    pub fn records(&self) -> &RecordStore {
        &self.records
    }

    /// The process registry of the Service.
    fn processes(&self) -> &Arc<ProcessRegistry> {
        self.terminal.processes()
    }

    /// Run one change of the records on the blocking pool.
    async fn update<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Vec<SessionRecord>) -> Result<(T, bool), Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        let records = Arc::clone(&self.records);
        tokio::task::spawn_blocking(move || records.update(work))
            .await
            .unwrap_or_else(|error| Err(Refusal::with(ERR_INTERNAL, error.to_string())))
    }

    /// Read the records, and mark each record whose process left the
    /// holder as `ended`.
    ///
    /// The mark needs a current mirror: a running feed, or a feed that
    /// found no holder. Without one the records stay as they are.
    async fn reconcile(&self) -> Result<Vec<SessionRecord>, Refusal> {
        let current = self.terminal.mirror_is_current().await;
        self.mark_gone(current).await
    }

    /// Mark the records whose process left the mirror, after a change of
    /// the mirror.
    ///
    /// The call starts no feed. It trusts the mirror only after a feed
    /// gave its list, or found no holder. Before that the mirror of a new
    /// Service is empty, and every record keeps its state. An absent
    /// holder counts only after a connect found none. The caller is the
    /// follower task, which calls after a change of the mirror only (see
    /// [`follow`]).
    async fn end_gone(&self) {
        let known = match self.processes().holder_known() {
            Some(HolderState::Running) => true,
            // A feed that met a close names the holder absent. A Service
            // that stalled can read such a close from a live holder. A
            // connect confirms the state before the records end.
            Some(HolderState::Absent) => self.holder_is_absent().await,
            _ => false,
        };
        if known && let Err(refusal) = self.mark_gone(true).await {
            tracing::debug!(code = %refusal.code, "agent session records did not update");
        }
    }

    /// Whether a connect finds no session holder.
    ///
    /// The call starts no holder. A connect that finds no listener gives
    /// true, and a holder that answers gives false. A holder that ends
    /// closes its connections before its listener. A connect in that
    /// moment passes, and it then meets the close. Such a connect decides
    /// nothing: the call connects again after [`ABSENT_CHECK_STEP`]. A
    /// connect that fails for another cause gives false. So does the last
    /// of [`ABSENT_CHECK_CONNECTS`] connects: the state is then not known.
    async fn holder_is_absent(&self) -> bool {
        let probe = SessionMsg::SessionInput {
            session: String::new(),
            data: Vec::new(),
        };
        for _ in 0..ABSENT_CHECK_CONNECTS {
            match self.terminal.connect_holder(&probe).await {
                Err(HolderError::NotRunning { .. }) => return true,
                Err(error) if closed_by_holder(&error) => {
                    tokio::time::sleep(ABSENT_CHECK_STEP).await;
                }
                _ => return false,
            }
        }
        false
    }

    /// Read the records. With `current`, mark each record whose process
    /// the mirror does not hold as `ended`.
    ///
    /// The mark and its debug line come under the lock of the records, so
    /// each end gives one line.
    ///
    /// A record that holds no process reads `ended`. A start writes the
    /// state `running` with a process only, but a file can hold another
    /// form. The call sets such a record to `ended` with one debug line.
    /// That mark needs no mirror: the record names no process to find.
    async fn mark_gone(&self, current: bool) -> Result<Vec<SessionRecord>, Refusal> {
        let processes = Arc::clone(self.processes());
        self.update(move |records| {
            let mut changed = false;
            for record in records.iter_mut() {
                match &record.process {
                    Some(process) => {
                        if current && processes.mirror_get(&process.session).is_none() {
                            log_end(record);
                            record.end();
                            changed = true;
                        }
                    }
                    None if !record.is_ended() => {
                        tracing::debug!(
                            id = %record.id,
                            "agent session record without a process reads ended"
                        );
                        record.end();
                        changed = true;
                    }
                    None => {}
                }
            }
            Ok((records.clone(), changed))
        })
        .await
    }

    /// Read the records for the snapshot of a watch.
    ///
    /// The call marks the ended records first, as a list does. It then
    /// reads the records under the lock of the record file. Under that
    /// lock it also reads the last sequence number of the record source.
    /// The call reads no agent store.
    pub(crate) async fn watch_snapshot(
        &self,
        hub: &Arc<crate::watch::ChangeHub>,
    ) -> Result<(Vec<SessionRecord>, u64), Refusal> {
        self.reconcile().await?;
        let records = Arc::clone(&self.records);
        let hub = Arc::clone(hub);
        tokio::task::spawn_blocking(move || {
            records.load_then(|| hub.last_sequence(crate::watch::Source::AgentSessions))
        })
        .await
        .map_err(|error| Refusal::with(ERR_INTERNAL, error.to_string()))?
        .map_err(Refusal::from)
    }

    /// Read the records as a command needs them.
    ///
    /// The call marks the ended records first. It then reads the store
    /// of each Agent that has a record without a native session ID. One
    /// Agent gets at most one such read per [`NATIVE_READ_GAP`]. It gets
    /// no new read while one of its native ID reads runs. The read of an
    /// OpenCode store lists the directories of those records alone.
    async fn current(&self) -> Result<Vec<SessionRecord>, Refusal> {
        let records = self.reconcile().await?;
        let agents: Vec<String> = {
            let mut reads = self
                .native_reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut agents: Vec<String> = Vec::new();
            for record in records.iter().filter(|record| wants_native_id(record)) {
                let recent = reads
                    .started
                    .get(&record.agent)
                    .is_some_and(|last| last.elapsed() < NATIVE_READ_GAP);
                // The mark of this call also keeps an Agent from a second
                // place in the list.
                if !recent && !reads.running.contains(&record.agent) {
                    reads.started.insert(record.agent.clone(), Instant::now());
                    reads.running.insert(record.agent.clone());
                    agents.push(record.agent.clone());
                }
            }
            agents
        };
        if agents.is_empty() {
            return Ok(records);
        }
        // The lock is free here: the drop of a mark takes it.
        let marks: HashMap<String, RunningRead> = agents
            .into_iter()
            .map(|agent| {
                let mark = RunningRead {
                    reads: Arc::clone(&self.native_reads),
                    agent: agent.clone(),
                };
                (agent, mark)
            })
            .collect();
        let entries: Vec<AgentEntry> = self
            .agent
            .entries()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| marks.contains_key(&entry.id))
            .collect();
        let reads = self
            .read_stores(entries, &records, StoreUse::NativeIds, marks)
            .await;
        self.learn_native_ids(records, &reads).await
    }

    /// Read the store of each entry, all at the same time.
    ///
    /// The answer keeps the order of `entries`. A read that fails gives
    /// one debug line with the ID of the Agent and the code. A read for
    /// the native IDs names the directories of the records that miss
    /// their ID. A read for the saved sessions names every directory of
    /// the records of the Agent.
    ///
    /// `marks` holds the mark of each native ID read of the call. The
    /// task of a read takes the mark of its Agent and holds it to its
    /// end. A mark without an entry goes at once: its Agent gets no read.
    /// A read for the saved sessions has no mark.
    async fn read_stores(
        &self,
        entries: Vec<AgentEntry>,
        records: &[SessionRecord],
        store_use: StoreUse,
        mut marks: HashMap<String, RunningRead>,
    ) -> Vec<(AgentEntry, Result<StoreRead, StoreError>)> {
        let tasks: Vec<_> = entries
            .into_iter()
            .map(|entry| {
                let mark = marks.remove(&entry.id);
                let wanted = |record: &SessionRecord| match store_use {
                    StoreUse::NativeIds => wants_native_id(record),
                    StoreUse::Saved => true,
                };
                let env = self.agent.store_env(
                    &entry,
                    &self.data_dir,
                    record_directories(records, &entry.id, wanted),
                );
                tokio::spawn(async move {
                    let _mark = mark;
                    let read = match store_use {
                        StoreUse::NativeIds => stores::read_for_native_ids(&entry, &env).await,
                        StoreUse::Saved => stores::read(&entry, &env).await,
                    };
                    (entry, read)
                })
            })
            .collect();
        drop(marks);
        let mut reads = Vec::with_capacity(tasks.len());
        for task in tasks {
            // A read task that ended without its answer gives no store.
            let Ok((entry, read)) = task.await else {
                continue;
            };
            if let Err(error) = &read {
                tracing::debug!(
                    agent = %entry.id,
                    code = error.code(),
                    "agent store read failed"
                );
            }
            reads.push((entry, read));
        }
        reads
    }

    /// Give each record without a native session ID its ID from a read
    /// of the store of its Agent.
    ///
    /// The ID of a record is the newest entry of its directory whose time
    /// is at or after its creation. An ID that another record holds is
    /// not taken. The records take their entries newest record first. An
    /// older record thus never takes the entry of a newer session of its
    /// directory. A found ID stays in the record.
    async fn learn_native_ids(
        &self,
        records: Vec<SessionRecord>,
        reads: &[(AgentEntry, Result<StoreRead, StoreError>)],
    ) -> Result<Vec<SessionRecord>, Refusal> {
        let saved: HashMap<String, Vec<SavedSession>> = reads
            .iter()
            .filter_map(|(entry, read)| {
                let read = read.as_ref().ok()?;
                Some((entry.id.clone(), read.sessions.clone()))
            })
            .collect();
        let wanted = records
            .iter()
            .any(|record| wants_native_id(record) && saved.contains_key(&record.agent));
        if !wanted {
            return Ok(records);
        }
        self.update(move |records| {
            let mut held: HashSet<(String, String)> = records
                .iter()
                .filter_map(|record| Some((record.agent.clone(), record.native_id.clone()?)))
                .collect();
            let mut changed = false;
            // The newest record takes its entry first. An older record
            // then takes the newest entry that is left.
            let mut order: Vec<usize> = (0..records.len()).collect();
            order.sort_by_key(|&index| std::cmp::Reverse(records[index].created));
            for index in order {
                let record = &mut records[index];
                if !wants_native_id(record) {
                    continue;
                }
                let Some(sessions) = saved.get(&record.agent) else {
                    continue;
                };
                let found = pick_native_id(record, sessions, |id| {
                    held.contains(&(record.agent.clone(), id.to_string()))
                });
                if let Some(id) = found {
                    held.insert((record.agent.clone(), id.clone()));
                    record.native_id = Some(id);
                    changed = true;
                }
            }
            Ok((records.clone(), changed))
        })
        .await
    }

    /// Serve one session request of a stream.
    ///
    /// `early_credit` is the credit that the Controller gave before its
    /// request. The task ends when the answer is out, or when the attach
    /// ends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve(
        self: Arc<Self>,
        request: AgentMsg,
        sender: StreamSender,
        mut receiver: StreamReceiver,
        controller: ControllerInfo,
        early_credit: u32,
        flow: FlowEntry,
    ) {
        self.follow_mirror();
        let attach = match request {
            AgentMsg::AgentSessionNew {
                agent,
                cwd,
                branch,
                name,
                cols,
                rows,
                attach,
            } => {
                let request = NewRequest {
                    agent,
                    cwd,
                    branch,
                    name,
                    cols,
                    rows,
                };
                match self.start(&controller, request, &flow).await {
                    Ok((record, launched)) => {
                        let started = AgentMsg::AgentSessionStarted {
                            id: record.id,
                            name: launched.name,
                            session: launched.session.clone(),
                            pane: launched.pane,
                            native_id: record.native_id,
                        };
                        if !send_message(&sender, &started).await {
                            return;
                        }
                        attach.then(|| SessionMsg::SessionAttach {
                            session: id_selector(&launched.session),
                            cols: Some(cols),
                            rows: Some(rows),
                            control: false,
                            controller: None,
                            rejoin: None,
                        })
                    }
                    Err(refusal) => {
                        let _ = sender.send(refusal.body()).await;
                        None
                    }
                }
            }
            AgentMsg::AgentSessionAttach {
                session,
                agent,
                cols,
                rows,
                control,
            } => match self
                .prepare_attach(&controller, &session, agent.as_deref(), cols, rows, &flow)
                .await
            {
                Ok(resumed) => {
                    let AgentMsg::AgentSessionResumed { session, .. } = &resumed else {
                        return;
                    };
                    let attach = SessionMsg::SessionAttach {
                        session: id_selector(session),
                        cols,
                        rows,
                        control,
                        controller: None,
                        rejoin: None,
                    };
                    if !send_message(&sender, &resumed).await {
                        return;
                    }
                    Some(attach)
                }
                Err(refusal) => {
                    let _ = sender.send(refusal.body()).await;
                    None
                }
            },
            AgentMsg::AgentSessionList { agent, all } => {
                let bodies = match self.list(agent.as_deref(), all).await {
                    Ok(bodies) => bodies,
                    Err(refusal) => vec![refusal.body()],
                };
                send_bodies(&sender, bodies).await;
                None
            }
            AgentMsg::AgentSessionShow { session } => {
                let bodies = match self.show(&session).await {
                    Ok(bodies) => bodies,
                    Err(refusal) => vec![refusal.body()],
                };
                send_bodies(&sender, bodies).await;
                None
            }
            AgentMsg::AgentSessionStop { session } => {
                let stopped = self.stop(&session).await;
                let _ = sender.send(answer_body(stopped)).await;
                None
            }
            AgentMsg::AgentSessionSend {
                session,
                data,
                more,
                paste,
            } => {
                let sent = match read_prompt(data, more, &sender, &mut receiver, &flow).await {
                    Ok(prompt) => self.send(&session, &prompt, paste, &flow).await,
                    Err(refusal) => Err(refusal),
                };
                let _ = sender.send(answer_body(sent)).await;
                None
            }
            AgentMsg::AgentSessionInterrupt { session } => {
                let interrupted = self.interrupt(&session, &flow).await;
                let _ = sender.send(answer_body(interrupted)).await;
                None
            }
            _ => {
                let _ = sender.send(Refusal::code(ERR_UNKNOWN_COMMAND).body()).await;
                None
            }
        };
        match attach {
            Some(request) => {
                self.terminal
                    .relay(
                        RelayScope::Agent,
                        sender,
                        receiver,
                        request,
                        controller,
                        early_credit,
                        &flow,
                    )
                    .await;
            }
            None => sender.close().await,
        }
    }

    /// Start one Agent session: the six steps of a start.
    ///
    /// The answer is the record and the launched process. A failed step
    /// starts nothing and writes no record.
    ///
    /// The start holds the start mark of its Agent from the read of the
    /// entry to its end. The branch step can take a long time, and the
    /// mirror does not hold the session of this start yet. The mark
    /// refuses a removal of the Agent in that time.
    async fn start(
        &self,
        controller: &ControllerInfo,
        request: NewRequest,
        flow: &FlowEntry,
    ) -> Result<(SessionRecord, Launched), Refusal> {
        let (entry, _start_mark) = self.agent.entry_for_start(&request.agent).await?;
        let path = self.available_path(&entry).await?;
        let cwd = checked_cwd(&request.cwd).await?;
        // The branch step checks the named branch out. Without a branch
        // the start reads the current branch, and that read never fails.
        let git = self.agent.git();
        let branch = match request.branch {
            Some(branch) => {
                git.check_out(&cwd, &branch).await?;
                Some(branch)
            }
            None => git.current_branch(&cwd).await,
        };
        let native_id = launch::fresh_native_id(&entry.agent_type);
        let program = launch::start_form(&entry, &path, native_id.as_deref())?;
        let records = self.reconcile().await?;
        let names = self.free_names(&records, request.name.as_deref())?;
        let launched = self
            .launch_pane(
                controller,
                &entry,
                program,
                &cwd,
                names,
                request.cols,
                request.rows,
                flow,
            )
            .await?;
        let record = self
            .record_launch(controller, &entry, &cwd, branch, native_id, &launched)
            .await?;
        Ok((record, launched))
    }

    /// Write the record of a process that a start put in a pane.
    ///
    /// A record that does not write stops the process again: no record
    /// would hold it.
    async fn record_launch(
        &self,
        controller: &ControllerInfo,
        entry: &AgentEntry,
        cwd: &Path,
        branch: Option<String>,
        native_id: Option<String>,
        launched: &Launched,
    ) -> Result<SessionRecord, Refusal> {
        let record = SessionRecord {
            id: String::new(),
            name: launched.name.clone(),
            agent: entry.id.clone(),
            agent_type: entry.agent_type.as_word().to_string(),
            directory: cwd.display().to_string(),
            branch,
            native_id,
            created: launched.started,
            creator: Creator {
                id: controller.id.clone(),
                short_id: controller.short_id.clone(),
                name: controller.name.clone(),
            },
            state: STATE_RUNNING.to_string(),
            process: Some(ProcessRef {
                session: launched.session.clone(),
                pid: launched.pid,
                started: launched.started,
                pane: launched.pane,
            }),
        };
        let written = self
            .update(move |records| {
                let mut record = record;
                record.id = records::new_id(records)?;
                records.push(record.clone());
                Ok((record, true))
            })
            .await;
        match written {
            Ok(record) => {
                log_start(&record, "agent session start");
                Ok(record)
            }
            Err(refusal) => {
                // No record holds the process, so it stops again.
                let _ = crate::process::registry::HolderStop::stop_session(
                    self.terminal.as_ref(),
                    &launched.session,
                )
                .await;
                Err(refusal)
            }
        }
    }

    /// The path of the executable of an entry, from its probe.
    ///
    /// A probe that finds no working executable gives `agent_unavailable`
    /// with the probe result.
    async fn available_path(&self, entry: &AgentEntry) -> Result<String, Refusal> {
        let availability = self.agent.probe_entry(entry).await;
        match &availability.path {
            Some(path) if availability.state == lptr_cap_agent::probe::STATE_AVAILABLE => {
                Ok(path.clone())
            }
            path => {
                let shown = path
                    .clone()
                    .or_else(|| entry.exec.clone())
                    .or_else(|| entry.agent_type.executable().map(str::to_string))
                    .unwrap_or_default();
                let cause = availability
                    .cause
                    .clone()
                    .unwrap_or_else(|| availability.state.clone());
                Err(Refusal::with(
                    ERR_AGENT_UNAVAILABLE,
                    format!("{shown} ({cause})"),
                ))
            }
        }
    }

    /// The names that a start tries, in order.
    ///
    /// A named start tries its name alone, and a record that holds the
    /// name refuses it with `name_in_use`. A start without a name tries
    /// the free numbers from 0. No record and no session of the mirror
    /// holds them.
    fn free_names(
        &self,
        records: &[SessionRecord],
        name: Option<&str>,
    ) -> Result<Vec<String>, Refusal> {
        if let Some(name) = name {
            session_msg::check_session_name(name)
                .map_err(|_| Refusal::with(ERR_INVALID_PARAMS, "name"))?;
            if records.iter().any(|record| record.name == name) {
                return Err(Refusal::code(ERR_NAME_IN_USE));
            }
            return Ok(vec![name.to_string()]);
        }
        let processes = self.processes();
        Ok((0..)
            .map(|number: u32| number.to_string())
            .filter(|name| {
                !records.iter().any(|record| record.name == *name)
                    && processes.session_by_selector(name).is_none()
            })
            .take(NAME_ATTEMPTS)
            .collect())
    }

    /// Put one program in a new pane of the holder.
    ///
    /// The holder takes the first name of `names` that no session holds.
    /// A holder before protocol version 3 gives `holder_version`. The
    /// mirror shows the session before the call returns.
    #[allow(clippy::too_many_arguments)]
    async fn launch_pane(
        &self,
        controller: &ControllerInfo,
        entry: &AgentEntry,
        program: Launch,
        cwd: &Path,
        names: Vec<String>,
        cols: u16,
        rows: u16,
        flow: &FlowEntry,
    ) -> Result<Launched, Refusal> {
        let program = PaneProgram {
            path: program.path,
            args: program.args,
            env: program.env,
        };
        let mut last = Refusal::code(ERR_NAME_IN_USE);
        for name in names {
            let request = SessionMsg::SessionNew {
                name: Some(name),
                cwd: Some(cwd.display().to_string()),
                shell: None,
                cols,
                rows,
                attach: false,
                controller: Some(controller.clone()),
                kind: Some(KIND_AGENT.to_string()),
                agent: Some(entry.id.clone()),
                program: Some(program.clone()),
            };
            let connection = self
                .terminal
                .connect_holder(&request)
                .await
                .map_err(|error| holder_refusal(&error))?;
            match self.start_on(connection, &request, flow).await {
                Ok(launched) => return Ok(launched),
                Err(refusal) if refusal.code == ERR_NAME_IN_USE => last = refusal,
                Err(refusal) => return Err(refusal),
            }
        }
        Err(last)
    }

    /// Send one start form on a holder connection and read its answer.
    async fn start_on(
        &self,
        mut connection: HolderConnection,
        request: &SessionMsg,
        flow: &FlowEntry,
    ) -> Result<Launched, Refusal> {
        if !connection.serves_programs() {
            return Err(Refusal::code(ERR_HOLDER_VERSION));
        }
        // A revoke that came first starts nothing.
        if !flow.admit(true) {
            return Err(Refusal::code(lptr_ipc::ERR_NO_GRANT));
        }
        // The start time of a session that the mirror does not hold yet.
        // The clock read comes before the start form, so the time is never
        // after the start of the process.
        let sent_at = now_millis();
        let answer = match connection.send(request).await {
            Ok(()) => connection.recv().await,
            Err(error) => Err(error),
        };
        flow.set_in_flight(false);
        let (session, name, pane) = match answer {
            Ok(SessionMsg::SessionStarted {
                session,
                name,
                pane,
            }) => (session, name, pane),
            Ok(SessionMsg::Error { code, .. }) => return Err(Refusal::code(&code)),
            Ok(_) => return Err(Refusal::code(ERR_HOLDER_LOST)),
            Err(error) => return Err(holder_refusal(&error)),
        };
        self.terminal.mirror().settle(&session, true).await;
        let entry = self.processes().mirror_get(&session);
        let (pid, started) = entry
            .and_then(|entry| entry.summary)
            .map(|summary| (summary.shell_pid, summary.created))
            .unwrap_or((0, sent_at));
        Ok(Launched {
            session,
            name,
            pane,
            pid,
            started,
        })
    }

    /// Prepare the attach of one selector.
    ///
    /// A running record answers at once. An `ended` record starts its
    /// resume form first. A selector of the form `@<native-id>` names a
    /// session of the Agent `agent` by its native session ID. A record
    /// that holds the ID serves it. Without such a record the attach
    /// starts a saved session of the store (see
    /// [`AgentSessions::start_saved`]). The answer is the first message
    /// of the attach.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_attach(
        &self,
        controller: &ControllerInfo,
        selector: &str,
        agent: Option<&str>,
        cols: Option<u16>,
        rows: Option<u16>,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        let records = self.current().await?;
        let record = match selector.strip_prefix(NATIVE_SELECTOR_PREFIX) {
            Some(native_id) => {
                let Some(agent) = agent else {
                    return Err(Refusal::with(ERR_INVALID_PARAMS, DETAIL_AGENT));
                };
                let held = records.iter().find(|record| {
                    record.agent == agent && record.native_id.as_deref() == Some(native_id)
                });
                match held {
                    Some(record) => record.clone(),
                    None => {
                        return self
                            .start_saved(controller, agent, native_id, &records, cols, rows, flow)
                            .await;
                    }
                }
            }
            None => find(&records, selector)?.clone(),
        };
        if let Some(process) = &record.process {
            return Ok(AgentMsg::AgentSessionResumed {
                id: record.id,
                session: process.session.clone(),
                pane: process.pane,
                resumed: false,
            });
        }
        self.resume(controller, record, cols, rows, flow).await
    }

    /// Start a new Agent session from a saved session of a store.
    ///
    /// The store of the Agent must hold the native session ID. The new
    /// process runs the resume form of the type in the directory of the
    /// saved session. The session gets a generated name and a new record
    /// with the native ID. A custom Agent gives `no_resume_form`. A store
    /// that does not read gives `store_unreadable`. An ID that the store
    /// does not hold gives `session_not_found`. Each refusal starts
    /// nothing. The call holds the start mark of the Agent to its end, as
    /// a start does.
    #[allow(clippy::too_many_arguments)]
    async fn start_saved(
        &self,
        controller: &ControllerInfo,
        agent: &str,
        native_id: &str,
        records: &[SessionRecord],
        cols: Option<u16>,
        rows: Option<u16>,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        let (entry, _start_mark) = self.agent.entry_for_start(agent).await?;
        if !stores::has_store(&entry.agent_type) {
            return Err(Refusal::code(ERR_NO_RESUME_FORM));
        }
        let mut reads = self
            .read_stores(
                vec![entry.clone()],
                records,
                StoreUse::Saved,
                HashMap::new(),
            )
            .await;
        let read = match reads.pop() {
            Some((_, read)) => read?,
            None => return Err(Refusal::code(ERR_INTERNAL)),
        };
        let saved = read
            .sessions
            .into_iter()
            .find(|session| session.native_id == native_id)
            .ok_or_else(|| Refusal::code(ERR_SESSION_NOT_FOUND))?;
        let Some(directory) = saved.directory else {
            return Err(Refusal::code(ERR_CWD_MISSING));
        };
        let path = self.available_path(&entry).await?;
        let program = launch::resume_form(&entry, &path, native_id)?;
        let cwd = checked_cwd(&directory).await?;
        let branch = self.agent.git().current_branch(&cwd).await;
        let names = self.free_names(records, None)?;
        let launched = self
            .launch_pane(
                controller,
                &entry,
                program,
                &cwd,
                names,
                cols.unwrap_or(lptr_cap_terminal::holder::pty::DEFAULT_COLS),
                rows.unwrap_or(lptr_cap_terminal::holder::pty::DEFAULT_ROWS),
                flow,
            )
            .await?;
        let record = self
            .record_launch(
                controller,
                &entry,
                &cwd,
                branch,
                Some(native_id.to_string()),
                &launched,
            )
            .await?;
        // No record that read `ended` started again: the session is new.
        Ok(AgentMsg::AgentSessionResumed {
            id: record.id,
            session: launched.session,
            pane: launched.pane,
            resumed: false,
        })
    }

    /// Start the resume form of an `ended` record, and mark it running.
    ///
    /// A custom Agent gives `no_resume_form`, and a record without a
    /// native ID gives `native_id_unknown`. Each refusal keeps the record
    /// `ended`. The resume runs no checkout: it reads the current branch.
    /// The call holds the start mark of the Agent to its end, as a start
    /// does.
    async fn resume(
        &self,
        controller: &ControllerInfo,
        record: SessionRecord,
        cols: Option<u16>,
        rows: Option<u16>,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        if AgentType::from_word(&record.agent_type) == AgentType::Custom {
            return Err(Refusal::code(ERR_NO_RESUME_FORM));
        }
        let Some(native_id) = record.native_id.clone() else {
            return Err(Refusal::code(ERR_NATIVE_ID_UNKNOWN));
        };
        let (entry, _start_mark) = self.agent.entry_for_start(&record.agent).await?;
        let path = self.available_path(&entry).await?;
        let program = launch::resume_form(&entry, &path, &native_id)?;
        let cwd = checked_cwd(&record.directory).await?;
        let branch = self.agent.git().current_branch(&cwd).await;
        let launched = self
            .launch_pane(
                controller,
                &entry,
                program,
                &cwd,
                vec![record.name.clone()],
                cols.unwrap_or(lptr_cap_terminal::holder::pty::DEFAULT_COLS),
                rows.unwrap_or(lptr_cap_terminal::holder::pty::DEFAULT_ROWS),
                flow,
            )
            .await?;
        let id = record.id.clone();
        let process = ProcessRef {
            session: launched.session.clone(),
            pid: launched.pid,
            started: launched.started,
            pane: launched.pane,
        };
        let resumed = self
            .update(move |records| {
                let Some(stored) = records.iter_mut().find(|stored| stored.id == id) else {
                    return Err(Refusal::code(ERR_SESSION_NOT_FOUND));
                };
                stored.state = STATE_RUNNING.to_string();
                stored.process = Some(process);
                stored.branch = branch;
                Ok((stored.clone(), true))
            })
            .await?;
        log_start(&resumed, "agent session resume");
        Ok(AgentMsg::AgentSessionResumed {
            id: resumed.id,
            session: launched.session,
            pane: launched.pane,
            resumed: true,
        })
    }

    /// The bodies of a list answer.
    ///
    /// With `all`, the answer adds the saved sessions of the stores of
    /// the Agents, or of the Agent `agent` alone. A saved session whose
    /// native ID a record holds is not repeated. A store that does not
    /// read gives one warning and never fails the list.
    async fn list(&self, agent: Option<&str>, all: bool) -> Result<Vec<Vec<u8>>, Refusal> {
        let (records, saved, warnings) = if all {
            self.records_and_saved(agent).await?
        } else {
            (self.current().await?, Vec::new(), Vec::new())
        };
        let names = self.agent_names().await;
        let processes = self.processes();
        let rows: Vec<AgentSessionEntry> = records
            .iter()
            .filter(|record| agent.is_none_or(|agent| record.agent == agent))
            .map(|record| entry_row(record, &names, attached_in(processes, record)))
            .collect();
        let holder = crate::ipc_server::holder_word(processes.holder_state());
        agent_msg::split_sessions(holder, rows, saved, warnings)
            .map_err(|error| Refusal::with(ERR_INTERNAL, error.to_string()))
    }

    /// The records, the saved sessions of the stores, and the warnings.
    ///
    /// One read of each store serves two uses. It gives the native
    /// session IDs that the records still miss, and it gives the saved
    /// rows. A failed store thus gives one debug line per list. One Agent
    /// gives at most its [`MAX_SAVED_ROWS`] newest saved sessions. The
    /// saved rows of all Agents together hold at most [`MAX_SAVED_BYTES`].
    /// One warning of an Agent names the count of its rows that are left
    /// out.
    async fn records_and_saved(
        &self,
        agent: Option<&str>,
    ) -> Result<
        (
            Vec<SessionRecord>,
            Vec<SavedSessionEntry>,
            Vec<StoreWarning>,
        ),
        Refusal,
    > {
        let records = self.reconcile().await?;
        let entries: Vec<AgentEntry> = self
            .agent
            .entries()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| agent.is_none_or(|agent| entry.id == agent))
            .filter(|entry| stores::has_store(&entry.agent_type))
            .collect();
        {
            let mut reads = self
                .native_reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for entry in &entries {
                reads.started.insert(entry.id.clone(), Instant::now());
            }
        }
        let reads = self
            .read_stores(entries, &records, StoreUse::Saved, HashMap::new())
            .await;
        let records = self.learn_native_ids(records, &reads).await?;
        let mut saved = Vec::new();
        let mut warnings = Vec::new();
        let mut room = MAX_SAVED_BYTES;
        for (entry, read) in reads {
            let warn = |detail: &str| StoreWarning {
                agent: entry.id.clone(),
                code: lptr_ipc::ERR_STORE_UNREADABLE.to_string(),
                detail: warning_detail(detail),
            };
            let read = match read {
                Ok(read) => read,
                Err(error) => {
                    warnings.push(warn(error.detail()));
                    continue;
                }
            };
            if let Some(bound) = &read.bound {
                warnings.push(warn(bound));
            }
            let held: HashSet<&str> = records
                .iter()
                .filter(|record| record.agent == entry.id)
                .filter_map(|record| record.native_id.as_deref())
                .collect();
            // The sessions come newest first, so the first rows stay.
            let mut rows: Vec<SavedSession> = read
                .sessions
                .into_iter()
                .filter(|session| !held.contains(session.native_id.as_str()))
                .collect();
            let over_rows = rows.len().saturating_sub(MAX_SAVED_ROWS);
            rows.truncate(MAX_SAVED_ROWS);
            let rows: Vec<SavedSessionEntry> = rows
                .into_iter()
                .map(|session| SavedSessionEntry {
                    agent: entry.id.clone(),
                    agent_type: entry.agent_type.as_word().to_string(),
                    native_id: session.native_id,
                    directory: session.directory,
                    created: session.created,
                })
                .collect();
            let (rows, over_bytes) = fit_saved(rows, &mut room);
            let left_out = over_rows + over_bytes;
            if left_out > 0 {
                warnings.push(StoreWarning {
                    agent: entry.id.clone(),
                    code: lptr_ipc::WARN_SAVED_LEFT_OUT.to_string(),
                    detail: left_out.to_string(),
                });
            }
            saved.extend(rows);
        }
        Ok((records, saved, warnings))
    }

    /// The bodies of a show answer.
    async fn show(&self, selector: &str) -> Result<Vec<Vec<u8>>, Refusal> {
        let records = self.current().await?;
        let record = find(&records, selector)?;
        let names = self.agent_names().await;
        let row = entry_row(record, &names, attached_in(self.processes(), record));
        let clients = match &record.process {
            Some(process) => self.clients_of(&process.session).await?,
            None => Vec::new(),
        };
        agent_msg::split_session_info(row, clients)
            .map_err(|error| Refusal::with(ERR_INTERNAL, error.to_string()))
    }

    /// The attached clients of one holder session.
    async fn clients_of(&self, session: &str) -> Result<Vec<TerminalClientEntry>, Refusal> {
        let request = SessionMsg::SessionShow {
            session: id_selector(session),
            controller: None,
        };
        let mut connection = self
            .terminal
            .connect_holder(&request)
            .await
            .map_err(|error| holder_refusal(&error))?;
        connection
            .send(&request)
            .await
            .map_err(|error| holder_refusal(&error))?;
        let mut clients = Vec::new();
        loop {
            match connection.recv().await {
                Ok(SessionMsg::SessionInfo {
                    clients: part,
                    more,
                    ..
                })
                | Ok(SessionMsg::SessionInfoMore {
                    clients: part,
                    more,
                    ..
                }) => {
                    clients.extend(part.into_iter().map(client_row));
                    if !more {
                        return Ok(clients);
                    }
                }
                // The process ended in between: it has no client.
                Ok(SessionMsg::Error { code, .. }) if code == ERR_SESSION_NOT_FOUND => {
                    return Ok(Vec::new());
                }
                Ok(SessionMsg::Error { code, .. }) => return Err(Refusal::code(&code)),
                Ok(_) => return Err(Refusal::code(ERR_HOLDER_LOST)),
                Err(error) => return Err(holder_refusal(&error)),
            }
        }
    }

    /// Stop one Agent session and remove its record.
    ///
    /// A running process ends as a terminal session ends. The holder
    /// closes its pty and reports one of the three results. An `ended`
    /// record goes with no result. The stop reads no store: the record
    /// goes, and no native session ID serves it.
    async fn stop(&self, selector: &str) -> Result<AgentMsg, Refusal> {
        let records = self.reconcile().await?;
        let record = find(&records, selector)?.clone();
        let (session, end) = match &record.process {
            Some(process) => {
                let stopped = crate::process::registry::HolderStop::stop_session(
                    self.terminal.as_ref(),
                    &process.session,
                )
                .await;
                match stopped {
                    Ok(end) => (process.session.clone(), Some(wire_end(end))),
                    // The process left the holder in between.
                    Err(ProcessStopError::NotFound(_)) => (process.session.clone(), None),
                    Err(ProcessStopError::Holder { code }) => return Err(Refusal::code(&code)),
                }
            }
            None => (String::new(), None),
        };
        let id = record.id.clone();
        // The follower can mark the record first. It then wrote the end
        // line, and this call writes none.
        let ran = self
            .update(move |records| {
                let ran = records
                    .iter()
                    .any(|stored| stored.id == id && stored.process.is_some());
                records.retain(|stored| stored.id != id);
                Ok((ran, true))
            })
            .await?;
        if ran {
            log_end(&record);
        }
        Ok(AgentMsg::AgentSessionStopped {
            id: record.id,
            session,
            end,
        })
    }

    /// Write the key bytes of one prompt to the pane of a session.
    ///
    /// The bytes are the prompt and the Enter key of the type. A prompt
    /// with a line feed, and a prompt with `paste`, stand inside the paste
    /// markers. So does every prompt of a type whose key table takes the
    /// paste form always. The bytes go in blocks of at most 32 768 bytes, each on a
    /// UTF-8 character edge, in order. The answer counts every byte that
    /// reached the pane. An `ended` record gives `session_ended`.
    async fn send(
        self: &Arc<Self>,
        selector: &str,
        prompt: &[u8],
        paste: bool,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        let (record, session, keys) = self.running(selector).await?;
        let bytes = launch::prompt_keys(&keys, prompt, paste);
        let blocks = launch::cut_blocks(&bytes, launch::MAX_BLOCK_BYTES);
        let sizes: Vec<usize> = blocks.iter().map(|block| block.len()).collect();
        self.write_keys(&session, &blocks, Duration::ZERO, flow)
            .await?;
        tracing::debug!(
            id = %record.id,
            bytes = bytes.len(),
            blocks = ?sizes,
            "agent session send"
        );
        Ok(AgentMsg::AgentSessionSent {
            id: record.id,
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        })
    }

    /// Write the interrupt key of the type to the pane of a session.
    ///
    /// A key of two writes waits the pause of its type between them. The
    /// key goes also when the agent runs no response. An `ended` record
    /// gives `session_ended`.
    async fn interrupt(
        self: &Arc<Self>,
        selector: &str,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        let (record, session, keys) = self.running(selector).await?;
        let interrupt = keys.interrupt;
        self.write_keys(&session, interrupt.writes, interrupt.pause, flow)
            .await?;
        tracing::debug!(
            id = %record.id,
            bytes = interrupt.bytes().len(),
            writes = interrupt.writes.len(),
            "agent session interrupt"
        );
        Ok(AgentMsg::AgentSessionInterrupted { id: record.id })
    }

    /// The record of a running session, its holder session ID, and the
    /// key table of its type.
    ///
    /// A record without a process reads `ended` and gives
    /// `session_ended`. No resume runs, so no key reaches a start dialog.
    ///
    /// The keys need no native session ID. A record can still miss its
    /// ID. The call then starts the read of the stores, and it does not
    /// wait for that read. A slow store thus holds no send and no
    /// interrupt. While a native ID read of an Agent runs, the call
    /// starts no new read of its store (see [`AgentSessions::current`]).
    async fn running(
        self: &Arc<Self>,
        selector: &str,
    ) -> Result<(SessionRecord, String, launch::KeyTable), Refusal> {
        let records = self.reconcile().await?;
        if records.iter().any(wants_native_id) {
            let sessions = Arc::clone(self);
            tokio::spawn(async move {
                if let Err(refusal) = sessions.current().await {
                    tracing::debug!(code = %refusal.code, "agent session records did not update");
                }
            });
        }
        let record = find(&records, selector)?.clone();
        let Some(session) = record
            .process
            .as_ref()
            .map(|process| process.session.clone())
        else {
            return Err(Refusal::code(ERR_SESSION_ENDED));
        };
        let agent_type = AgentType::from_word(&record.agent_type);
        let table = launch::table(&agent_type)
            .ok_or_else(|| Refusal::with(lptr_ipc::ERR_UNKNOWN_TYPE, record.agent_type.clone()))?;
        Ok((record, session, table.keys))
    }

    /// Write key bytes to the pane of one holder session, in order.
    ///
    /// All writes share one holder connection. Each write waits for the
    /// answer of the one before, and `pause` passes between two writes. A
    /// holder that lost the session gives `session_ended`: the process
    /// ended in between. A stall gives `input_stalled`, and the bytes
    /// before it stay in the pane.
    async fn write_keys(
        &self,
        session: &str,
        writes: &[&[u8]],
        pause: Duration,
        flow: &FlowEntry,
    ) -> Result<(), Refusal> {
        let selector = id_selector(session);
        let probe = SessionMsg::SessionInput {
            session: selector.clone(),
            data: Vec::new(),
        };
        // A revoke that came first writes nothing.
        if !flow.admit(false) {
            return Err(Refusal::code(lptr_ipc::ERR_NO_GRANT));
        }
        let mut connection = self
            .terminal
            .connect_holder(&probe)
            .await
            .map_err(|error| holder_refusal(&error))?;
        if !connection.serves_programs() {
            return Err(Refusal::code(ERR_HOLDER_VERSION));
        }
        for (index, write) in writes.iter().enumerate() {
            if index > 0 && !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
            match connection.input(&selector, write.to_vec()).await {
                Ok(_) => {}
                Err(InputError::Holder(code)) if code == ERR_SESSION_NOT_FOUND => {
                    return Err(Refusal::code(ERR_SESSION_ENDED));
                }
                Err(InputError::Holder(code)) => return Err(Refusal::code(&code)),
                Err(InputError::Connection(error)) => return Err(holder_refusal(&error)),
            }
        }
        Ok(())
    }

    /// The display names of the Agents, by ID. A registry that does not
    /// read gives no name.
    pub(crate) async fn agent_names(&self) -> BTreeMap<String, String> {
        names_of(self.agent.entries().await.unwrap_or_default())
    }

    /// The display names of the Agents, read on the thread of the caller.
    ///
    /// The apply step of a watch cannot wait, so it reads the names this
    /// way. The read is one small file. A registry that does not read
    /// gives no name.
    pub(crate) fn agent_names_now(&self) -> BTreeMap<String, String> {
        names_of(self.agent.entries_now().unwrap_or_default())
    }
}

/// The display names of the entries, by ID.
fn names_of(entries: Vec<AgentEntry>) -> BTreeMap<String, String> {
    entries
        .into_iter()
        .map(|entry| (entry.id, entry.name))
        .collect()
}

/// Follow the mirror of the holder for the Agent sessions.
///
/// The task wakes at each change of the mirror and marks the records
/// whose process left it. It registers its next wake-up before each
/// check, so a change during the check starts one more check. The task
/// ends when the Agent sessions are gone.
///
/// The task runs no check before the first change. The first feed of a
/// Service names the state of the holder first. A moment later it puts
/// its list in the mirror. A check in that moment would read an empty mirror
/// of a running holder, and it would end every record. Each change of
/// the mirror comes after its list, so a check after a change reads the
/// list.
async fn follow(sessions: Weak<AgentSessions>, processes: Arc<ProcessRegistry>) {
    let mut changed = Box::pin(processes.mirror_change());
    changed.as_mut().enable();
    loop {
        changed.as_mut().await;
        changed = Box::pin(processes.mirror_change());
        changed.as_mut().enable();
        let Some(sessions) = sessions.upgrade() else {
            return;
        };
        sessions.end_gone().await;
    }
}

/// Keep the first saved rows of one Agent that fit the room of a list
/// answer.
///
/// The rows come newest first. `room` is the number of bytes that the
/// answer still takes. Each kept row takes its IPC size from it. The
/// first row that does not fit ends the saved rows of the answer: the
/// room is then zero. The answer is the kept rows and the count of the
/// rows that are left out.
fn fit_saved(rows: Vec<SavedSessionEntry>, room: &mut usize) -> (Vec<SavedSessionEntry>, usize) {
    let total = rows.len();
    let mut kept = Vec::with_capacity(total);
    for row in rows {
        // A row that does not encode fits no answer.
        let size = lptr_ipc::encode_body(&row).map_or(usize::MAX, |body| body.len());
        if size > *room {
            *room = 0;
            break;
        }
        *room -= size;
        kept.push(row);
    }
    let left_out = total - kept.len();
    (kept, left_out)
}

/// Whether a record still misses the native session ID that a store of
/// its type can give.
fn wants_native_id(record: &SessionRecord) -> bool {
    record.native_id.is_none() && stores::has_store(&AgentType::from_word(&record.agent_type))
}

/// The directories of the records of one Agent that `wanted` keeps,
/// newest record first, each once.
fn record_directories(
    records: &[SessionRecord],
    agent: &str,
    wanted: impl Fn(&SessionRecord) -> bool,
) -> Vec<String> {
    let mut own: Vec<&SessionRecord> = records
        .iter()
        .filter(|record| record.agent == agent && wanted(record))
        .collect();
    own.sort_by_key(|record| std::cmp::Reverse(record.created));
    let mut directories: Vec<String> = Vec::new();
    for record in own {
        if !directories.contains(&record.directory) {
            directories.push(record.directory.clone());
        }
    }
    directories
}

/// Whether two directory texts name one directory.
///
/// Equal texts do. So do two texts with one canonical path: an agent can
/// name its directory through another link than the record.
fn same_directory(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (Path::new(a).canonicalize(), Path::new(b).canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The native session ID of one record among the saved sessions of the
/// store of its Agent.
///
/// `sessions` come newest first. The answer is the first session that
/// meets two rules. Its directory is the directory of the record. Its
/// time is at or after the creation of the record. A session without a
/// time, and a session that `held` names, are not taken.
fn pick_native_id(
    record: &SessionRecord,
    sessions: &[SavedSession],
    held: impl Fn(&str) -> bool,
) -> Option<String> {
    sessions
        .iter()
        .filter(|session| session.created.is_some_and(|time| time >= record.created))
        .filter(|session| !held(&session.native_id))
        .find(|session| {
            session
                .directory
                .as_deref()
                .is_some_and(|directory| same_directory(directory, &record.directory))
        })
        .map(|session| session.native_id.clone())
}

/// The detail of one store warning: the path or the command, cut to
/// [`MAX_WARNING_DETAIL_BYTES`] at a character boundary.
fn warning_detail(detail: &str) -> String {
    if detail.len() <= MAX_WARNING_DETAIL_BYTES {
        return detail.to_string();
    }
    let mut cut = MAX_WARNING_DETAIL_BYTES - '…'.len_utf8();
    while !detail.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &detail[..cut])
}

/// Read the whole prompt of a send: the first block and every part.
///
/// Each part gives its bytes back to the Controller as credit. Three
/// faults give `invalid_params` with the detail `data`. They are a part
/// that does not come within [`SEND_PART_BOUND`], a prompt over
/// [`agent_msg::MAX_PROMPT_BYTES`], and a close of the flow. A body that
/// is not a part breaks the protocol of the stream.
async fn read_prompt(
    first: Vec<u8>,
    more: bool,
    sender: &StreamSender,
    receiver: &mut StreamReceiver,
    flow: &FlowEntry,
) -> Result<Vec<u8>, Refusal> {
    let refused = || Refusal::with(ERR_INVALID_PARAMS, DETAIL_DATA);
    let mut prompt = first;
    let mut more = more;
    while more {
        let event = tokio::select! {
            biased;
            () = flow.closed() => return Err(refused()),
            event = tokio::time::timeout(SEND_PART_BOUND, receiver.recv()) => event,
        };
        let body = match event {
            Ok(Some(StreamEvent::Data(body))) => body,
            Ok(Some(StreamEvent::Credit(_))) => continue,
            Ok(Some(StreamEvent::Closed) | None) | Err(_) => return Err(refused()),
        };
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let _ = sender.grant_credit(taken).await;
        match agent_msg::decode(&body) {
            Ok(AgentMsg::AgentSessionSendMore { data, more: next }) => {
                if prompt.len() + data.len() > agent_msg::MAX_PROMPT_BYTES {
                    return Err(refused());
                }
                prompt.extend_from_slice(&data);
                more = next;
            }
            _ => {
                sender.report_violation().await;
                return Err(refused());
            }
        }
    }
    Ok(prompt)
}

/// The body of one answer: the message, or the refusal.
fn answer_body(answer: Result<AgentMsg, Refusal>) -> Vec<u8> {
    match answer {
        Ok(message) => agent_msg::encode(&message)
            .unwrap_or_else(|error| Refusal::with(ERR_INTERNAL, error.to_string()).body()),
        Err(refusal) => refusal.body(),
    }
}

/// Find the record of one selector: a name, or `$` and the LoopTier ID.
fn find<'a>(records: &'a [SessionRecord], selector: &str) -> Result<&'a SessionRecord, Refusal> {
    let found = match selector.strip_prefix(ID_SELECTOR_PREFIX) {
        Some(id) => records.iter().find(|record| record.id == id),
        None => records.iter().find(|record| record.name == selector),
    };
    found.ok_or_else(|| Refusal::code(ERR_SESSION_NOT_FOUND))
}

/// Check a session directory as the holder does: absolute, present, and
/// readable.
async fn checked_cwd(cwd: &str) -> Result<PathBuf, Refusal> {
    if !Path::new(cwd).is_absolute() {
        return Err(Refusal::with(ERR_INVALID_PARAMS, "cwd"));
    }
    let cwd = cwd.to_string();
    tokio::task::spawn_blocking(move || lptr_cap_terminal::spawn::check_cwd(&cwd))
        .await
        .map_err(|error| Refusal::with(ERR_INTERNAL, error.to_string()))?
        .map_err(|error| Refusal::code(error.code()))
}

/// The refusal of a holder that did not serve a request.
///
/// A holder of another protocol range gives `holder_version`. Every other
/// fault gives `holder_unavailable`, with one warn line that names the
/// cause.
fn holder_refusal(error: &HolderError) -> Refusal {
    match error.code() {
        Some(code) => Refusal::code(code),
        None => {
            lptr_log::emit!(lptr_log::catalog::HOLDER_UNAVAILABLE, error = error);
            Refusal::code(ERR_HOLDER_UNAVAILABLE)
        }
    }
}

/// The number of the attached clients of the process of one record, as
/// the mirror of the holder holds it. An `ended` record has none.
fn attached_in(processes: &ProcessRegistry, record: &SessionRecord) -> u32 {
    record
        .process
        .as_ref()
        .and_then(|process| processes.mirror_get(&process.session))
        .and_then(|entry| entry.summary)
        .map_or(0, |summary| summary.attached)
}

/// The row of one record, with the attached clients of its process.
pub(crate) fn entry_row(
    record: &SessionRecord,
    names: &BTreeMap<String, String>,
    attached: u32,
) -> AgentSessionEntry {
    AgentSessionEntry {
        id: record.id.clone(),
        name: record.name.clone(),
        agent: record.agent.clone(),
        agent_name: names.get(&record.agent).cloned().unwrap_or_default(),
        agent_type: record.agent_type.clone(),
        directory: record.directory.clone(),
        branch: record.branch.clone(),
        created: record.created,
        creator_short_id: record.creator.short_id.clone(),
        creator_name: record.creator.name.clone(),
        state: record.state.clone(),
        session: record
            .process
            .as_ref()
            .map(|process| process.session.clone()),
        pid: record.process.as_ref().map(|process| process.pid),
        started: record.process.as_ref().map(|process| process.started),
        attached,
        native_id: record.native_id.clone(),
    }
}

/// The row of one attached client of a show answer.
fn client_row(info: ClientInfo) -> TerminalClientEntry {
    TerminalClientEntry {
        client: info.client,
        short_id: info.controller.short_id,
        name: info.controller.name,
        attached: info.attached,
        kind: match info.kind {
            ClientKind::Interactive => "interactive",
            ClientKind::Control => "control",
        }
        .to_string(),
    }
}

/// The wire form of one end of a stopped process.
fn wire_end(end: ProcessEnd) -> SessionEnd {
    match end {
        ProcessEnd::Signal { number } => SessionEnd::Signal(number),
        ProcessEnd::Exited { code } => SessionEnd::Code(code),
        ProcessEnd::StillRunning { pid } => SessionEnd::RunningPid(pid),
    }
}

/// The IPC form of one wire end.
pub(crate) fn process_end(end: SessionEnd) -> ProcessEnd {
    match end {
        SessionEnd::Signal(number) => ProcessEnd::Signal { number },
        SessionEnd::Code(code) => ProcessEnd::Exited { code },
        SessionEnd::RunningPid(pid) => ProcessEnd::StillRunning { pid },
    }
}

/// Write the debug line of a start or a resume. The line holds the
/// LoopTier ID and the type, never a word of the program.
fn log_start(record: &SessionRecord, what: &'static str) {
    tracing::debug!(id = %record.id, agent_type = %record.agent_type, "{what}");
}

/// Write the debug line of the end of a process.
fn log_end(record: &SessionRecord) {
    tracing::debug!(id = %record.id, agent_type = %record.agent_type, "agent session end");
}

/// The time now, in milliseconds since the Unix epoch.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Send one message on a stream. The answer is false when the stream is
/// gone.
async fn send_message(sender: &StreamSender, message: &AgentMsg) -> bool {
    match agent_msg::encode(message) {
        Ok(body) => sender.send(body).await.is_ok(),
        Err(error) => {
            let _ = sender
                .send(Refusal::with(ERR_INTERNAL, error.to_string()).body())
                .await;
            false
        }
    }
}

/// Send the bodies of one answer, in order.
async fn send_bodies(sender: &StreamSender, bodies: Vec<Vec<u8>>) {
    for body in bodies {
        if sender.send(body).await.is_err() {
            return;
        }
    }
}

/// Serve one admitted `agent` stream.
///
/// The task reads the first message. A session request goes to
/// `sessions`. Every other first message goes to the registry part of
/// the capability, unchanged. Its credit is not given back yet. The
/// caller enters the flow in the flow table before this call, under the
/// trust lock of the gate.
pub(crate) fn serve_stream(
    sessions: Arc<AgentSessions>,
    agent: Arc<AgentService>,
    handle: StreamHandle,
    controller: ControllerInfo,
    flow: FlowEntry,
) {
    tokio::spawn(async move {
        let mut handle = handle;
        let mut credit = 0u32;
        let first = loop {
            tokio::select! {
                biased;
                () = flow.closed() => {
                    handle.close().await;
                    return;
                }
                event = handle.recv() => match event {
                    Some(StreamEvent::Data(body)) => break body,
                    Some(StreamEvent::Credit(bytes)) => credit = credit.saturating_add(bytes),
                    Some(StreamEvent::Closed) | None => return,
                },
            }
        };
        match agent_msg::decode(&first) {
            Ok(request) if request.is_session_request() => {
                let (sender, receiver) = handle.split();
                let taken = u32::try_from(first.len()).unwrap_or(u32::MAX);
                let _ = sender.grant_credit(taken).await;
                sessions
                    .serve(request, sender, receiver, controller, credit, flow)
                    .await;
            }
            // The registry part reads the body again. It also answers a
            // body that breaks a bound, and it reports a violation.
            decoded => {
                if matches!(decoded, Ok(AgentMsg::AgentRemove { .. })) {
                    crate::agent::refresh_for_removal(&sessions.terminal).await;
                }
                drop(flow);
                let short_id = controller.short_id.clone();
                let files_controller = lptr_cap_files::files_msg::ControllerInfo {
                    id: controller.id,
                    short_id: controller.short_id,
                    name: controller.name,
                };
                agent.serve(crate::agent::AgentStreamHandle::new(
                    crate::files::FilesStreamHandle::with_first(handle, files_controller, first),
                    short_id,
                ));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One record of an Agent in a directory, created at a time.
    fn record(agent: &str, directory: &str, created: u64) -> SessionRecord {
        SessionRecord {
            id: format!("{created:08x}"),
            name: format!("task-{created}"),
            agent: agent.to_string(),
            agent_type: "codex".to_string(),
            directory: directory.to_string(),
            branch: None,
            native_id: None,
            created,
            creator: Creator {
                id: "c".repeat(52),
                short_id: "cccccccc".to_string(),
                name: "desk".to_string(),
            },
            state: STATE_RUNNING.to_string(),
            process: None,
        }
    }

    /// One saved session of a store.
    fn saved(id: &str, directory: Option<&str>, created: Option<u64>) -> SavedSession {
        SavedSession {
            native_id: id.to_string(),
            directory: directory.map(str::to_string),
            created,
        }
    }

    /// The native ID of a record is the newest entry of its directory at
    /// or after its creation.
    ///
    /// The store holds five entries, newest first. An entry of another
    /// directory is not taken, and neither is an entry without a
    /// directory or without a time. An entry before the creation of the
    /// record is not taken. An entry at the creation time is. An ID that
    /// another record holds is left to that record. A directory that
    /// resolves to the directory of the record through a link matches.
    ///
    /// Falsification: drop the time filter of `pick_native_id`. The
    /// record of the later time then takes the older entry, and the test
    /// goes RED.
    #[test]
    fn the_native_id_is_the_newest_entry_of_the_directory() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let work = dir.path().canonicalize().expect("the folder").join("work");
        std::fs::create_dir(&work).expect("the work folder");
        let link = work.with_file_name("link");
        std::os::unix::fs::symlink(&work, &link).expect("the link");
        let work = work.display().to_string();
        let sessions = [
            saved("other-dir", Some("/elsewhere"), Some(900)),
            saved("no-dir", None, Some(800)),
            saved("no-time", Some(&work), None),
            saved("newest", Some(&work), Some(700)),
            saved("at-start", Some(&work), Some(500)),
            saved("before", Some(&work), Some(499)),
        ];
        let free = |_: &str| false;
        assert_eq!(
            pick_native_id(&record("a", &work, 500), &sessions, free),
            Some("newest".to_string())
        );
        assert_eq!(
            pick_native_id(&record("a", &work, 500), &sessions, |id| id == "newest"),
            Some("at-start".to_string()),
            "an ID of another record is not taken"
        );
        assert_eq!(
            pick_native_id(&record("a", &work, 701), &sessions, free),
            None,
            "every entry of the directory is older than the record"
        );
        assert_eq!(
            pick_native_id(&record("a", "/nowhere", 0), &sessions, free),
            None
        );
        let through_link = link.display().to_string();
        assert_eq!(
            pick_native_id(&record("a", &through_link, 500), &sessions, free),
            Some("newest".to_string()),
            "a link to the directory names the same directory"
        );
    }

    /// The record directories of an Agent come newest record first, each
    /// once, and without the records of another Agent. A filter keeps the
    /// records that miss their native ID.
    #[test]
    fn the_record_directories_of_an_agent() {
        let records = [
            record("a", "/one", 10),
            record("b", "/other", 40),
            record("a", "/two", 30),
            record("a", "/one", 20),
        ];
        let every = |_: &SessionRecord| true;
        assert_eq!(record_directories(&records, "a", every), ["/two", "/one"]);
        assert_eq!(record_directories(&records, "b", every), ["/other"]);
        assert!(record_directories(&records, "c", every).is_empty());
        // A read for the native IDs keeps the records that miss one.
        let mut known = records.to_vec();
        known[2].native_id = Some("n-2".to_string());
        assert_eq!(
            record_directories(&known, "a", wants_native_id),
            ["/one"],
            "the record of /two holds its ID"
        );
    }

    /// The saved rows of an answer stop at the byte bound.
    ///
    /// Each row holds a directory of 4 000 bytes. The room takes the
    /// first rows, newest first, and the count of the others is the
    /// answer. The kept rows fit the room. After the first row that does
    /// not fit, the room is zero. A small row of the next Agent is thus
    /// left out too. A room for every row keeps every row.
    ///
    /// Falsification: let `fit_saved` keep every row. The kept rows then
    /// pass the room, and the test goes RED.
    #[test]
    fn the_saved_rows_stop_at_the_byte_bound() {
        let row = |index: usize, directory: String| SavedSessionEntry {
            agent: "codex-1".to_string(),
            agent_type: "codex".to_string(),
            native_id: format!("native-{index:03}"),
            directory: Some(directory),
            created: Some(1_794_000_000_000),
        };
        let rows: Vec<SavedSessionEntry> = (0..150)
            .map(|index| row(index, format!("/{}", "d".repeat(3_999))))
            .collect();
        let size = lptr_ipc::encode_body(&rows[0])
            .expect("a row encodes")
            .len();
        assert!(size > 4_000 && size < 4_200, "{size}");

        let mut room = MAX_SAVED_BYTES;
        let (kept, left_out) = fit_saved(rows.clone(), &mut room);
        assert_eq!(kept.len(), MAX_SAVED_BYTES / size);
        assert_eq!(kept.len() + left_out, 150);
        assert!(left_out > 0);
        assert_eq!(kept, rows[..kept.len()], "the first rows stay");
        assert_eq!(room, 0, "the answer takes no further saved row");
        let (next, next_out) = fit_saved(vec![row(900, "/w".to_string())], &mut room);
        assert!(next.is_empty());
        assert_eq!(next_out, 1);

        let mut wide = 150 * size;
        let (all, none) = fit_saved(rows.clone(), &mut wide);
        assert_eq!((all.len(), none, wide), (150, 0, 0));
        assert_eq!(MAX_SAVED_BYTES, 524_288);
    }

    /// A long warning detail is cut at a character boundary.
    #[test]
    fn a_warning_detail_is_cut() {
        assert_eq!(warning_detail("/short"), "/short");
        let long = "é".repeat(MAX_WARNING_DETAIL_BYTES);
        let cut = warning_detail(&long);
        assert!(cut.len() <= MAX_WARNING_DETAIL_BYTES, "{}", cut.len());
        assert!(cut.ends_with('…'));
    }

    /// The mark of a native ID read stays until its task ends, also
    /// after its caller went away.
    ///
    /// The Agent `oc-1` has one record without a native session ID. The
    /// list command of the Agent is a script. It writes one line per
    /// list call and then waits 8 s. A task reads the records, and the
    /// list call starts. The test stops that task. The task of the store
    /// read runs on and holds the mark of the Agent. After the gap
    /// between two reads, a second read of the records answers at once.
    /// It starts no list call: the script wrote one line.
    ///
    /// Falsification: let the caller of `read_stores` hold the marks to
    /// its end. The stop of the first task then drops the mark. The
    /// second read starts a second list call, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_native_id_read_keeps_its_mark_after_its_caller() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().expect("a folder");
        let root = tmp.path().canonicalize().expect("the root");
        let work = root.join("work");
        let data = root.join("data");
        for folder in [&work, &data] {
            std::fs::create_dir(folder).expect("the folder");
        }
        let calls = root.join("calls");
        let script = root.join("list-agent");
        let text = calls.display().to_string();
        assert!(!text.contains('\''), "the test path holds no quote: {text}");
        // Another call than the list, such as the version probe of the
        // add, answers at once.
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = session ]; then\n  echo call >> '{text}'\n  \
                 sleep 8\n  echo '[]'\nelse\n  echo 1.0.0\nfi\n"
            ),
        )
        .expect("the script writes");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");

        let daemon = Arc::new(crate::Daemon::start(data).expect("the daemon starts"));
        daemon
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        daemon
            .agent()
            .add(lptr_cap_agent::NewAgent {
                id: "oc-1".to_string(),
                agent_type: "opencode".to_string(),
                name: "List Agent".to_string(),
                exec: Some(script.display().to_string()),
                ..lptr_cap_agent::NewAgent::default()
            })
            .await
            .expect("the add");
        let sessions = Arc::clone(daemon.agent_sessions());
        let pushed = SessionRecord {
            agent_type: "opencode".to_string(),
            ..record("oc-1", &work.display().to_string(), 1)
        };
        sessions
            .records()
            .update(move |records| {
                records.push(pushed);
                Ok::<_, RecordError>(((), true))
            })
            .expect("the write");
        let count = || {
            std::fs::read_to_string(&calls)
                .unwrap_or_default()
                .lines()
                .count()
        };

        let reader = Arc::clone(&sessions);
        let first = tokio::spawn(async move { reader.current().await.map(|_| ()) });
        let deadline = Instant::now() + Duration::from_secs(10);
        while count() < 1 {
            assert!(Instant::now() < deadline, "the list call starts");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        first.abort();
        assert!(first.await.is_err(), "the first caller is stopped");

        tokio::time::sleep(NATIVE_READ_GAP + Duration::from_millis(200)).await;
        let asked = Instant::now();
        let second = tokio::time::timeout(Duration::from_secs(10), sessions.current()).await;
        assert!(matches!(second, Ok(Ok(_))), "the second read answers");
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "the second read waits for no list call: {:?}",
            asked.elapsed()
        );
        assert_eq!(count(), 1, "the second read starts no list call");
    }

    /// A record that reads `running` and holds no process is set to
    /// `ended`, with or without a current mirror.
    ///
    /// The file holds three records. `task-1` reads `running` with no
    /// process. `task-2` reads `ended`. `task-3` reads `running` with a
    /// process that the mirror does not hold. A reconcile step without a
    /// current mirror sets `task-1` to `ended` and writes the file. It
    /// keeps `task-3`: only a current mirror tells that its process is
    /// gone. A step with a current mirror then ends `task-3` too.
    ///
    /// Falsification: let `mark_gone` skip a record that holds no
    /// process. `task-1` then stays `running`, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_running_record_without_a_process_is_set_to_ended() {
        let tmp = tempfile::TempDir::new().expect("a folder");
        let data = tmp.path().canonicalize().expect("the root").join("data");
        std::fs::create_dir(&data).expect("the folder");
        let daemon = Arc::new(crate::Daemon::start(data).expect("the daemon starts"));
        let sessions = Arc::clone(daemon.agent_sessions());
        let ended = SessionRecord {
            state: records::STATE_ENDED.to_string(),
            ..record("a-1", "/work", 2)
        };
        let with_process = SessionRecord {
            process: Some(ProcessRef {
                session: "5e551010".to_string(),
                pid: 4242,
                started: 3,
                pane: 1,
            }),
            ..record("a-1", "/work", 3)
        };
        let pushed = vec![record("a-1", "/work", 1), ended, with_process];
        sessions
            .records()
            .update(move |records| {
                records.extend(pushed);
                Ok::<_, RecordError>(((), true))
            })
            .expect("the write");
        let states = |records: &[SessionRecord]| -> Vec<(String, bool)> {
            records
                .iter()
                .map(|record| (record.state.clone(), record.process.is_some()))
                .collect()
        };
        let running = STATE_RUNNING.to_string();
        let ended = records::STATE_ENDED.to_string();

        let first = sessions.mark_gone(false).await.expect("the first step");
        let expected = vec![
            (ended.clone(), false),
            (ended.clone(), false),
            (running, true),
        ];
        assert_eq!(states(&first), expected, "the answer of the step");
        let stored = sessions.records().load().expect("the read");
        assert_eq!(states(&stored), expected, "the file after the step");

        let second = sessions.mark_gone(true).await.expect("the second step");
        assert_eq!(
            states(&second),
            vec![(ended.clone(), false); 3],
            "a current mirror ends the record of a process that is gone"
        );
    }

    /// A removal is refused while a start of a saved session or a resume
    /// runs.
    ///
    /// The executable of the Agent `oc-1` is a script. Its list call
    /// waits for a file of the test. With a mark file, its version call
    /// waits for a second file. An attach of `@ses_none` reads the entry
    /// and waits in the list call of the store. The removal of `oc-1` in
    /// that time gives the busy error with no session name. After the
    /// list call the attach fails with `session_not_found`. An attach of
    /// the `ended` record `task-7` then reads the entry and waits in the
    /// version call of the probe. The removal is refused again. The
    /// resume then fails at its directory, which does not exist. No
    /// start runs after it, so the last removal passes.
    ///
    /// Falsification: read the entry of `resume` with no start mark. The
    /// second removal then passes, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_is_refused_while_a_saved_start_or_a_resume_runs() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().expect("a folder");
        let root = tmp.path().canonicalize().expect("the root");
        let data = root.join("data");
        std::fs::create_dir(&data).expect("the folder");
        let here = root.display().to_string();
        assert!(!here.contains('\''), "the test path holds no quote: {here}");
        // Each wait of the script ends by itself after 20 s.
        let script = root.join("gated-agent");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nhere='{here}'\nif [ \"$1\" = session ]; then\n  gate=list\n\
                 elif [ -e \"$here/slow-probe\" ]; then\n  gate=probe\nelse\n  echo 1.0.0\n  exit 0\nfi\n\
                 : > \"$here/waiting-$gate\"\nn=0\n\
                 while [ ! -e \"$here/go-$gate\" ] && [ $n -lt 400 ]; do\n  sleep 0.05\n  n=$((n + 1))\ndone\n\
                 if [ $gate = list ]; then\n  echo '[]'\nelse\n  echo 1.0.0\nfi\n"
            ),
        )
        .expect("the script writes");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");

        let daemon = Arc::new(crate::Daemon::start(data).expect("the daemon starts"));
        daemon
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        daemon
            .agent()
            .add(lptr_cap_agent::NewAgent {
                id: "oc-1".to_string(),
                agent_type: "opencode".to_string(),
                name: "Gated Agent".to_string(),
                exec: Some(script.display().to_string()),
                ..lptr_cap_agent::NewAgent::default()
            })
            .await
            .expect("the add");
        let sessions = Arc::clone(daemon.agent_sessions());
        let peer = lptr_identity::DeviceId::from_spki(&[61; 91]);
        let attach = |selector: &'static str, agent: Option<&'static str>| {
            let sessions = Arc::clone(&sessions);
            let flow = daemon.terminal().open_flow(&peer);
            let controller = ControllerInfo {
                id: "c".repeat(52),
                short_id: "cccccccc".to_string(),
                name: "desk".to_string(),
            };
            tokio::spawn(async move {
                sessions
                    .prepare_attach(&controller, selector, agent, None, None, &flow)
                    .await
            })
        };
        let wait_for = |name: &'static str| {
            let file = root.join(name);
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !file.exists() {
                    assert!(Instant::now() < deadline, "the file {name} comes");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let busy = Err(AgentError::Busy {
            id: "oc-1".to_string(),
            sessions: Vec::new(),
        });
        let bound = Duration::from_secs(15);

        let saved_start = attach("@ses_none", Some("oc-1"));
        wait_for("waiting-list").await;
        assert_eq!(
            daemon.agent().remove("oc-1").await,
            busy,
            "the start of a saved session runs"
        );
        std::fs::write(root.join("go-list"), "").expect("the list call goes on");
        let answer = tokio::time::timeout(bound, saved_start)
            .await
            .expect("the saved start ends")
            .expect("the task of the saved start");
        assert_eq!(answer, Err(Refusal::code(ERR_SESSION_NOT_FOUND)));

        let ended = SessionRecord {
            agent_type: "opencode".to_string(),
            native_id: Some("ses_1".to_string()),
            state: records::STATE_ENDED.to_string(),
            ..record("oc-1", &root.join("gone").display().to_string(), 7)
        };
        sessions
            .records()
            .update(move |records| {
                records.push(ended);
                Ok::<_, RecordError>(((), true))
            })
            .expect("the write");
        std::fs::write(root.join("slow-probe"), "").expect("the probe mark");
        let resume = attach("task-7", None);
        wait_for("waiting-probe").await;
        assert_eq!(daemon.agent().remove("oc-1").await, busy, "the resume runs");
        std::fs::write(root.join("go-probe"), "").expect("the probe goes on");
        let answer = tokio::time::timeout(bound, resume)
            .await
            .expect("the resume ends")
            .expect("the task of the resume");
        assert_eq!(answer, Err(Refusal::code(ERR_CWD_MISSING)));

        daemon
            .agent()
            .remove("oc-1")
            .await
            .expect("no start runs: the removal passes");
    }
}
