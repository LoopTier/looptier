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
//! program, the holder, and the record. A failed step starts nothing. An
//! attach relays the stream to one holder connection, as the terminal
//! relay does. A record whose process ended by itself reads `ended`. The
//! Service finds that end when a command reads the records: the mirror of
//! the holder then holds no session of the record. An `ended` record
//! with a native session ID starts again with the resume form of its type
//! at the next attach.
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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use lptr_cap_agent::agent_msg::{self, AgentMsg, SessionEnd};
use lptr_cap_agent::git::GitError;
use lptr_cap_agent::launch::{self, Launch, LaunchError};
use lptr_cap_agent::model::{AgentEntry, AgentType};
use lptr_cap_agent::records::{
    self, Creator, ProcessRef, RecordError, RecordStore, STATE_RUNNING, SessionRecord,
};
use lptr_cap_agent::{AgentError, AgentService};
use lptr_cap_terminal::client::{HolderConnection, InputError};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{
    self as session_msg, ClientInfo, ClientKind, ControllerInfo, ERR_HOLDER_LOST,
    ERR_HOLDER_UNAVAILABLE, ERR_HOLDER_VERSION, ERR_NAME_IN_USE, ERR_SESSION_NOT_FOUND,
    ID_SELECTOR_PREFIX, KIND_AGENT, PaneProgram, SessionMsg, id_selector,
};
use lptr_ipc::{
    AgentSessionEntry, ERR_AGENT_UNAVAILABLE, ERR_INVALID_PARAMS, ERR_NATIVE_ID_UNKNOWN,
    ERR_NO_RESUME_FORM, ERR_SESSION_ENDED, ERR_UNKNOWN_COMMAND, ProcessEnd, TerminalClientEntry,
};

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
}

impl AgentSessions {
    /// Build the Agent sessions of a Service over its data folder.
    pub fn new(data_dir: &Path, agent: Arc<AgentService>, terminal: Arc<TerminalService>) -> Self {
        Self {
            records: Arc::new(RecordStore::new(data_dir.join(records::FILE_NAME))),
            agent,
            terminal,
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
        let processes = Arc::clone(self.processes());
        self.update(move |records| {
            let mut changed = false;
            if current {
                for record in records.iter_mut() {
                    let gone = record
                        .process
                        .as_ref()
                        .is_some_and(|process| processes.mirror_get(&process.session).is_none());
                    if gone {
                        log_end(record);
                        record.end();
                        changed = true;
                    }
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
    async fn start(
        &self,
        controller: &ControllerInfo,
        request: NewRequest,
        flow: &FlowEntry,
    ) -> Result<(SessionRecord, Launched), Refusal> {
        let entry = self.agent.entry(&request.agent).await?;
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
                Ok((record, launched))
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
            .unwrap_or((0, now_millis()));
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
    /// resume form first. The answer is the first message of the attach.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_attach(
        &self,
        controller: &ControllerInfo,
        selector: &str,
        _agent: Option<&str>,
        cols: Option<u16>,
        rows: Option<u16>,
        flow: &FlowEntry,
    ) -> Result<AgentMsg, Refusal> {
        // The attach of a saved session comes with the resume story.
        if selector.starts_with(NATIVE_SELECTOR_PREFIX) {
            return Err(Refusal::with(ERR_INVALID_PARAMS, "session"));
        }
        let records = self.reconcile().await?;
        let record = find(&records, selector)?.clone();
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

    /// Start the resume form of an `ended` record, and mark it running.
    ///
    /// A custom Agent gives `no_resume_form`, and a record without a
    /// native ID gives `native_id_unknown`. Each refusal keeps the record
    /// `ended`. The resume runs no checkout: it reads the current branch.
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
        let entry = self.agent.entry(&record.agent).await?;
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
    /// The saved sessions of the stores come with the resume story. The
    /// answer thus holds no saved row and no warning yet.
    async fn list(&self, agent: Option<&str>, _all: bool) -> Result<Vec<Vec<u8>>, Refusal> {
        let records = self.reconcile().await?;
        let names = self.agent_names().await;
        let processes = self.processes();
        let rows: Vec<AgentSessionEntry> = records
            .iter()
            .filter(|record| agent.is_none_or(|agent| record.agent == agent))
            .map(|record| entry_row(record, &names, processes))
            .collect();
        let holder = crate::ipc_server::holder_word(processes.holder_state());
        agent_msg::split_sessions(holder, rows, Vec::new(), Vec::new())
            .map_err(|error| Refusal::with(ERR_INTERNAL, error.to_string()))
    }

    /// The bodies of a show answer.
    async fn show(&self, selector: &str) -> Result<Vec<Vec<u8>>, Refusal> {
        let records = self.reconcile().await?;
        let record = find(&records, selector)?;
        let names = self.agent_names().await;
        let row = entry_row(record, &names, self.processes());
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
    /// record goes with no result.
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
        self.update(move |records| {
            records.retain(|stored| stored.id != id);
            Ok(((), true))
        })
        .await?;
        if record.process.is_some() {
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
    /// markers. The bytes go in blocks of at most 32 768 bytes, each on a
    /// UTF-8 character edge, in order. The answer counts every byte that
    /// reached the pane. An `ended` record gives `session_ended`.
    async fn send(
        &self,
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
    async fn interrupt(&self, selector: &str, flow: &FlowEntry) -> Result<AgentMsg, Refusal> {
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
    async fn running(
        &self,
        selector: &str,
    ) -> Result<(SessionRecord, String, launch::KeyTable), Refusal> {
        let records = self.reconcile().await?;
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
    async fn agent_names(&self) -> BTreeMap<String, String> {
        self.agent
            .entries()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|entry| (entry.id, entry.name))
            .collect()
    }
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

/// The row of one record, with the attached clients of its process.
fn entry_row(
    record: &SessionRecord,
    names: &BTreeMap<String, String>,
    processes: &ProcessRegistry,
) -> AgentSessionEntry {
    let attached = record
        .process
        .as_ref()
        .and_then(|process| processes.mirror_get(&process.session))
        .and_then(|entry| entry.summary)
        .map_or(0, |summary| summary.attached);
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
            _ => {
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
