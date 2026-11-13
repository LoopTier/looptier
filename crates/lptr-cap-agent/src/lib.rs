//! The agent capability of LoopTier.
//!
//! A person registers the coding agents of a Point in the Agent registry
//! `<data-dir>/agents.json` of that Point. [`model`] holds the Agent
//! types, the entry, the ID rule, the typed fields, and the bounds.
//! [`registry`] holds the file and its lock. [`probe`] finds the
//! executable of an entry and runs its version flag under a bound.
//! [`agent_msg`] holds the messages of the `agent` stream. [`launch`]
//! builds the program of an Agent session from an entry, and [`records`]
//! keeps the Agent session records of the Point. [`git`] runs the branch
//! step of a start. [`stores`] reads the saved sessions that each agent
//! keeps in its own store.
//!
//! [`AgentService`] runs the five operations on the own registry. The
//! Service of the Point calls it for a local request. It also gives each
//! admitted `agent` stream to [`AgentService::serve`] through the
//! [`AgentStream`] trait, so this crate needs no part of the Service.

pub mod agent_msg;
pub mod error;
pub mod git;
pub mod launch;
pub mod model;
pub mod probe;
pub mod records;
pub mod registry;
pub mod stores;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use lptr_ipc::{AgentAddResult, AgentRow, AgentShowResult};

use crate::agent_msg::AgentMsg;
pub use crate::error::AgentError;
use crate::model::{AgentEntry, AgentType};
use crate::probe::SearchEnv;
use crate::registry::{AgentRegistry, StartMark, Stored};

/// The names of the running sessions of one Agent.
///
/// The Service builds the check over its process registry. A removal
/// asks it under the registry lock, before the write.
pub type BusyCheck = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// The stream is gone: the Session ended, or the stream closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream is gone")]
pub struct StreamGone;

/// One admitted `agent` stream, as the Service gives it.
///
/// The Service implements this trait for its stream handle. A send waits
/// while the stream holds no credit.
pub trait AgentStream: Send + 'static {
    /// Send one message body as one DATA frame.
    fn send(&mut self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Take the next message body of the peer. The call answers nothing
    /// when the stream closed.
    fn recv(&mut self) -> impl Future<Output = Option<Vec<u8>>> + Send;

    /// Close the stream.
    fn close(&mut self) -> impl Future<Output = ()> + Send;

    /// Report that the peer broke the protocol. The Session then closes.
    fn report_violation(&mut self) -> impl Future<Output = ()> + Send;

    /// The short Device ID of the authenticated Controller.
    ///
    /// The Target names the peer of the Session here. A stream without
    /// that record answers nothing.
    fn controller_short_id(&self) -> Option<String> {
        None
    }
}

/// The values of a new Agent.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NewAgent {
    /// The immutable ID.
    pub id: String,
    /// The type word.
    pub agent_type: String,
    /// The display name.
    pub name: String,
    /// The configured absolute path of the executable.
    pub exec: Option<String>,
    /// The typed fields, keyed by their JSON name.
    pub fields: BTreeMap<String, String>,
    /// The launch arguments.
    pub args: Vec<String>,
    /// The environment of the launch.
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for NewAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAgent")
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("exec", &self.exec)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// The change of one Agent. An absent value keeps its field.
///
/// An empty `exec` clears the path of a known type. An empty value of a
/// typed field clears that field. `args` and `env` replace the whole
/// value. `agent_type` and `id` are immutable: a change that carries
/// either is refused.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AgentChange {
    /// The new display name.
    pub name: Option<String>,
    /// The new executable path.
    pub exec: Option<String>,
    /// The typed fields to change.
    pub fields: Option<BTreeMap<String, String>>,
    /// The new launch arguments.
    pub args: Option<Vec<String>>,
    /// The new environment.
    pub env: Option<BTreeMap<String, String>>,
    /// A new type: always refused.
    pub agent_type: Option<String>,
    /// A new ID: always refused.
    pub id: Option<String>,
}

impl std::fmt::Debug for AgentChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentChange")
            .field("exec", &self.exec)
            .field("fields", &self.fields)
            .field("args", &self.args.as_ref().map(Vec::len))
            .field(
                "env",
                &self.env.as_ref().map(|env| env.keys().collect::<Vec<_>>()),
            )
            .field("agent_type", &self.agent_type)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The detail of a change that carries the type or the ID.
pub const DETAIL_IMMUTABLE: &str = "immutable";

/// The detail of a change that carries no field.
pub const DETAIL_NO_FIELD: &str = "fields";

/// The detail of a request with `--network` on the own Point.
pub const DETAIL_NETWORK: &str = "network";

impl AgentChange {
    /// Whether the change carries no field.
    fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.exec.is_none()
            && self.fields.is_none()
            && self.args.is_none()
            && self.env.is_none()
    }

    /// Apply the change to one entry, and answer the names of the
    /// fields that it carried.
    fn apply(self, entry: &mut AgentEntry) -> Result<Vec<String>, AgentError> {
        let mut changed = Vec::new();
        if let Some(name) = self.name {
            model::check_name(&name)?;
            entry.name = name;
            changed.push("name".to_string());
        }
        if let Some(exec) = self.exec {
            if exec.is_empty() {
                if entry.agent_type == AgentType::Custom {
                    return Err(model::ModelError::ExecMissing.into());
                }
                entry.exec = None;
            } else {
                model::check_exec(&entry.agent_type, Some(&exec))?;
                entry.exec = Some(exec);
            }
            changed.push("exec".to_string());
        }
        if let Some(fields) = self.fields {
            for (name, value) in fields {
                let Some(spec) = entry.agent_type.field(&name) else {
                    return Err(model::ModelError::ForeignField {
                        agent_type: entry.agent_type.as_word().to_string(),
                        field: name,
                        flags: entry.agent_type.flag_list(),
                    }
                    .into());
                };
                if value.is_empty() {
                    entry.fields.remove(&name);
                } else {
                    model::check_field_value(spec, &value)?;
                    entry.fields.insert(name.clone(), value);
                }
                changed.push(name);
            }
        }
        model::check_dependent_fields(&entry.agent_type, &entry.fields)?;
        if let Some(args) = self.args {
            model::check_args(&args)?;
            entry.args = args;
            changed.push("args".to_string());
        }
        if let Some(env) = self.env {
            model::check_env(&env)?;
            entry.env = env;
            changed.push("env".to_string());
        }
        model::check_size(entry)?;
        Ok(changed)
    }
}

/// The agent capability of one Service.
///
/// The service owns the registry file of its Point. Every operation
/// reads the file at its start; the service never reads it at the start
/// of the Service. A read operation probes the executable of each entry
/// that it names.
pub struct AgentService {
    /// The registry file with its lock.
    registry: Arc<AgentRegistry>,
    /// The running sessions of an Agent.
    busy: BusyCheck,
    /// The environment of the search, when it is not the one of this
    /// process.
    search: Mutex<Option<SearchEnv>>,
    /// Every answer body that the stream task sent. Test use only.
    #[cfg(any(test, feature = "test-hooks"))]
    sent_bodies: Mutex<Vec<Vec<u8>>>,
    /// The bounds of the git calls, when a test set them.
    #[cfg(any(test, feature = "test-hooks"))]
    git_bounds: Mutex<Option<git::Bounds>>,
}

impl std::fmt::Debug for AgentService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentService")
            .field("path", &self.registry.path())
            .finish_non_exhaustive()
    }
}

/// The entries of the stored forms, in the same order.
fn plain_entries(stored: Vec<Stored>) -> Vec<AgentEntry> {
    stored
        .into_iter()
        .map(|stored| match stored {
            Stored::Known(entry) | Stored::Unknown(entry) => entry,
        })
        .collect()
}

impl AgentService {
    /// Build the capability over the registry file at `path`.
    pub fn new(path: PathBuf, busy: BusyCheck) -> Self {
        Self {
            registry: Arc::new(AgentRegistry::new(path)),
            busy,
            search: Mutex::new(None),
            #[cfg(any(test, feature = "test-hooks"))]
            sent_bodies: Mutex::new(Vec::new()),
            #[cfg(any(test, feature = "test-hooks"))]
            git_bounds: Mutex::new(None),
        }
    }

    /// Set the bounds of the git calls. A test sets short bounds, so a
    /// call that hangs ends soon.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_git_bounds(&self, bounds: git::Bounds) {
        *self
            .git_bounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(bounds);
    }

    /// Every answer body that the stream task of this service sent, in
    /// order. A test reads the wire form of the answers here.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn sent_bodies(&self) -> Vec<Vec<u8>> {
        self.sent_bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The path of the registry file.
    pub fn registry_path(&self) -> &Path {
        self.registry.path()
    }

    /// Set the environment of the executable search.
    ///
    /// The probe reads the `PATH` and the home of this process by
    /// default. A host that runs the Service in its own process, such as
    /// a test, sets another one.
    pub fn set_search(&self, env: SearchEnv) {
        *self.search.lock().unwrap_or_else(PoisonError::into_inner) = Some(env);
    }

    /// The git of the branch step: the `PATH` of the next search.
    ///
    /// The Service runs the `git` of its own search path. A host that set
    /// another search with [`AgentService::set_search`] gets its `PATH`.
    pub fn git(&self) -> git::Git {
        let git = git::Git::new(self.search().path_var);
        #[cfg(any(test, feature = "test-hooks"))]
        let git = match *self
            .git_bounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            Some(bounds) => git.with_bounds(bounds),
            None => git,
        };
        git
    }

    /// What a read of the store of one entry needs from this Service.
    ///
    /// The home is the one of the executable search, and so is the path
    /// of the executable. `data_dir` is the data folder of the Service.
    /// `record_dirs` holds the directories of the session records of the
    /// Agent, newest record first.
    pub fn store_env(
        &self,
        entry: &AgentEntry,
        data_dir: &Path,
        record_dirs: Vec<String>,
    ) -> stores::StoreEnv {
        let search = self.search();
        stores::StoreEnv {
            exec: probe::locate(&entry.agent_type, entry.exec.as_deref(), &search),
            home: search.home,
            data_dir: data_dir.to_path_buf(),
            record_dirs,
        }
    }

    /// The environment of the next search.
    fn search(&self) -> SearchEnv {
        self.search
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(SearchEnv::of_process)
    }

    /// Run one registry operation on the blocking pool.
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&AgentRegistry) -> Result<T, AgentError> + Send + 'static,
    ) -> Result<T, AgentError> {
        let registry = Arc::clone(&self.registry);
        let path = registry.path().display().to_string();
        tokio::task::spawn_blocking(move || work(&registry))
            .await
            .unwrap_or_else(|error| {
                Err(AgentError::Io {
                    path,
                    detail: error.to_string(),
                })
            })
    }

    /// List every entry with its availability, in file order.
    ///
    /// The probes of the list run at the same time.
    pub async fn list(&self) -> Result<Vec<AgentRow>, AgentError> {
        let stored = self.blocking(AgentRegistry::load).await?;
        let probes = stored
            .iter()
            .map(|stored| {
                let entry = stored.entry();
                (entry.agent_type.clone(), entry.exec.clone())
            })
            .collect();
        let results = probe::probe_all(probes, &self.search()).await;
        Ok(stored
            .into_iter()
            .zip(results)
            .map(|(stored, availability)| {
                let entry = stored.entry();
                AgentRow {
                    id: entry.id.clone(),
                    agent_type: entry.agent_type.as_word().to_string(),
                    name: entry.name.clone(),
                    availability,
                }
            })
            .collect())
    }

    /// Read one entry of the registry.
    ///
    /// An ID that no entry holds gives [`AgentError::UnknownAgent`] with
    /// the known IDs. The call runs no probe.
    pub async fn entry(&self, id: &str) -> Result<AgentEntry, AgentError> {
        let wanted = id.to_string();
        self.blocking(move |registry| {
            let stored = registry.load()?;
            let known: Vec<String> = stored
                .iter()
                .map(|stored| stored.entry().id.clone())
                .collect();
            stored
                .into_iter()
                .find(|stored| stored.entry().id == wanted)
                .map(|stored| match stored {
                    Stored::Known(entry) | Stored::Unknown(entry) => entry,
                })
                .ok_or(AgentError::UnknownAgent { id: wanted, known })
        })
        .await
    }

    /// Read one entry of the registry for a session start.
    ///
    /// The answer holds the entry and the mark of the start. A removal of
    /// the Agent is refused while the mark exists (see
    /// [`AgentRegistry::entry_for_start`]). The caller holds the mark
    /// until its session runs in the holder, or until its start failed.
    /// An ID that no entry holds gives [`AgentError::UnknownAgent`] with
    /// the known IDs. The call runs no probe.
    pub async fn entry_for_start(&self, id: &str) -> Result<(AgentEntry, StartMark), AgentError> {
        let wanted = id.to_string();
        self.blocking(move |registry| registry.entry_for_start(&wanted))
            .await
    }

    /// Read every entry of the registry, in file order, with no probe.
    pub async fn entries(&self) -> Result<Vec<AgentEntry>, AgentError> {
        let stored = self.blocking(AgentRegistry::load).await?;
        Ok(plain_entries(stored))
    }

    /// Read every entry of the registry on the thread of the caller, in
    /// file order, with no probe.
    ///
    /// The read is one small file under the lock of the registry. A
    /// caller that cannot wait uses it in place of
    /// [`AgentService::entries`].
    pub fn entries_now(&self) -> Result<Vec<AgentEntry>, AgentError> {
        self.registry.load().map(plain_entries)
    }

    /// Probe the executable of one entry, as `agent show` does.
    pub async fn probe_entry(&self, entry: &AgentEntry) -> lptr_ipc::Availability {
        probe::probe(&entry.agent_type, entry.exec.as_deref(), &self.search()).await
    }

    /// Show one entry with its availability and its environment values.
    pub async fn show(&self, id: &str) -> Result<AgentShowResult, AgentError> {
        let entry = self.entry(id).await?;
        let availability = self.probe_entry(&entry).await;
        Ok(AgentShowResult {
            id: entry.id,
            agent_type: entry.agent_type.as_word().to_string(),
            name: entry.name,
            exec: entry.exec,
            fields: entry.fields,
            args: entry.args,
            env: entry
                .env
                .into_iter()
                .map(|(key, value)| (key, Some(value)))
                .collect(),
            created: entry.created,
            availability,
        })
    }

    /// Add one entry and probe its executable.
    ///
    /// The add succeeds when the executable is absent: the answer then
    /// reads `unavailable`.
    pub async fn add(&self, request: NewAgent) -> Result<AgentAddResult, AgentError> {
        model::check_id(&request.id)?;
        let agent_type = AgentType::parse_known(&request.agent_type)
            .ok_or_else(|| AgentError::UnknownType(request.agent_type.clone()))?;
        let entry = AgentEntry {
            id: request.id,
            agent_type,
            name: request.name,
            exec: request.exec,
            fields: request.fields,
            args: request.args,
            env: request.env,
            created: now_unix(),
        };
        entry.check()?;
        let stored = entry.clone();
        self.blocking(move |registry| registry.add(&stored)).await?;
        let availability =
            probe::probe(&entry.agent_type, entry.exec.as_deref(), &self.search()).await;
        Ok(AgentAddResult {
            id: entry.id,
            agent_type: entry.agent_type.as_word().to_string(),
            name: entry.name,
            availability,
        })
    }

    /// Change one entry, and answer the names of the fields that the
    /// change carried.
    pub async fn set(&self, id: &str, change: AgentChange) -> Result<Vec<String>, AgentError> {
        if change.agent_type.is_some() || change.id.is_some() {
            return Err(AgentError::Invalid(DETAIL_IMMUTABLE.to_string()));
        }
        if change.is_empty() {
            return Err(AgentError::Invalid(DETAIL_NO_FIELD.to_string()));
        }
        let id = id.to_string();
        self.blocking(move |registry| registry.update(&id, |entry| change.apply(entry)))
            .await
    }

    /// Remove one entry. A running session of the Agent refuses the
    /// removal, and the entry stays. So does a session start that runs.
    pub async fn remove(&self, id: &str) -> Result<(), AgentError> {
        let id = id.to_string();
        let busy = Arc::clone(&self.busy);
        self.blocking(move |registry| registry.remove(&id, |id| busy(id)))
            .await
    }

    /// Serve one admitted stream in a task of its own.
    ///
    /// The call must run inside a Tokio runtime. The task ends when the
    /// answer is sent, or when the stream closes.
    pub fn serve<S: AgentStream>(self: &Arc<Self>, stream: S) {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.run(stream).await });
    }

    /// Read the one request of a stream and answer it.
    ///
    /// A body that does not decode breaks the protocol, and so does an
    /// answer in the place of the request. The Session then closes. A
    /// request that breaks a rule gets `error { code, detail }`, and the
    /// Session stays.
    async fn run<S: AgentStream>(self: Arc<Self>, mut stream: S) {
        let Some(body) = stream.recv().await else {
            return;
        };
        let request = match agent_msg::decode_unchecked(&body) {
            Ok(request) if request.is_request() => request,
            _ => {
                stream.report_violation().await;
                return;
            }
        };
        let peer = stream.controller_short_id().unwrap_or_default();
        // A request over a field bound breaks a rule, not the protocol.
        // It gets the error answer, and the Session stays.
        let bodies = match request.check() {
            Ok(()) => self.answer(request, &peer).await,
            Err(error) => vec![encode_error(&encode_failure(&error))],
        };
        #[cfg(any(test, feature = "test-hooks"))]
        self.sent_bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(bodies.iter().cloned());
        for body in bodies {
            if stream.send(body).await.is_err() {
                return;
            }
        }
        stream.close().await;
    }

    /// The answer bodies of one request of the Controller `peer`.
    async fn answer(&self, request: AgentMsg, peer: &str) -> Vec<Vec<u8>> {
        let answer = match request {
            AgentMsg::AgentList {} => {
                return match self.list().await {
                    Ok(rows) => agent_msg::split_listing(rows)
                        .unwrap_or_else(|error| vec![encode_error(&encode_failure(&error))]),
                    Err(error) => vec![encode_error(&error)],
                };
            }
            AgentMsg::AgentShow { id } => self.show(&id).await.map(|shown| AgentMsg::AgentInfo {
                id: shown.id,
                agent_type: shown.agent_type,
                name: shown.name,
                exec: shown.exec,
                fields: shown.fields,
                args: shown.args,
                env_keys: shown.env.into_keys().collect(),
                created: shown.created,
                availability: shown.availability,
            }),
            AgentMsg::AgentAdd {
                id,
                agent_type,
                name,
                exec,
                fields,
                args,
                env,
            } => {
                let request = NewAgent {
                    id,
                    agent_type,
                    name,
                    exec,
                    fields,
                    args,
                    env,
                };
                self.add(request).await.map(|added| {
                    lptr_log::emit!(
                        lptr_log::catalog::AGENT_ADDED,
                        id = added.id,
                        controller = lptr_log::ShortId::new(peer)
                    );
                    AgentMsg::AgentAdded {
                        id: added.id,
                        availability: added.availability,
                    }
                })
            }
            AgentMsg::AgentSet {
                agent,
                name,
                exec,
                fields,
                args,
                env,
                agent_type,
                id,
            } => {
                let change = AgentChange {
                    name,
                    exec,
                    fields,
                    args,
                    env,
                    agent_type,
                    id,
                };
                self.set(&agent, change).await.map(|changed| {
                    lptr_log::emit!(
                        lptr_log::catalog::AGENT_CHANGED,
                        id = agent,
                        controller = lptr_log::ShortId::new(peer)
                    );
                    AgentMsg::AgentChanged { id: agent, changed }
                })
            }
            AgentMsg::AgentRemove { id } => self.remove(&id).await.map(|()| {
                lptr_log::emit!(
                    lptr_log::catalog::AGENT_REMOVED,
                    id = id,
                    controller = lptr_log::ShortId::new(peer)
                );
                AgentMsg::AgentRemoved { id }
            }),
            // A session request needs the session host of the Service.
            // A service without one has no provider for it.
            request if request.is_session_request() => {
                let message = AgentMsg::Error {
                    code: lptr_ipc::ERR_NO_PROVIDER.to_string(),
                    detail: None,
                };
                return agent_msg::encode(&message)
                    .map(|body| vec![body])
                    .unwrap_or_default();
            }
            // The caller passes requests alone.
            _ => return Vec::new(),
        };
        let message = match answer {
            Ok(message) => message,
            Err(error) => return vec![encode_error(&error)],
        };
        match agent_msg::encode(&message) {
            Ok(body) => vec![body],
            Err(error) => vec![encode_error(&encode_failure(&error))],
        }
    }
}

/// The error of an answer that did not encode.
fn encode_failure(error: &agent_msg::AgentMsgError) -> AgentError {
    match error.field() {
        Some(field) => AgentError::Invalid(field.to_string()),
        None => AgentError::Invalid(error.to_string()),
    }
}

/// The body of `error { code, detail }` for one error.
///
/// The detail of an error stays inside its bound, so the body always
/// encodes. A body that still fails gives the code alone.
fn encode_error(error: &AgentError) -> Vec<u8> {
    let message = AgentMsg::Error {
        code: error.code().to_string(),
        detail: Some(error.detail()),
    };
    agent_msg::encode(&message).unwrap_or_else(|_| {
        agent_msg::encode(&AgentMsg::Error {
            code: error.code().to_string(),
            detail: None,
        })
        .unwrap_or_default()
    })
}

/// The current time in UTC Unix seconds.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service over a fresh folder whose busy check names no session.
    fn service() -> (tempfile::TempDir, AgentService) {
        let dir = tempfile::TempDir::new().expect("a folder");
        let service = AgentService::new(
            dir.path().join(registry::FILE_NAME),
            Arc::new(|_: &str| Vec::new()),
        );
        service.set_search(SearchEnv::default());
        (dir, service)
    }

    /// A codex Agent with the ID `id`.
    fn codex(id: &str) -> NewAgent {
        NewAgent {
            id: id.to_string(),
            agent_type: "codex".to_string(),
            name: format!("Codex {id}"),
            fields: BTreeMap::from([("home".to_string(), "/h".to_string())]),
            ..NewAgent::default()
        }
    }

    /// The add checks the rules of the model before it reads the file.
    #[tokio::test]
    async fn an_add_checks_the_rules_before_the_file() {
        let (dir, service) = service();
        let cases = [
            (
                NewAgent {
                    id: "-bad".to_string(),
                    ..codex("x")
                },
                "invalid_params",
                "id",
            ),
            (
                NewAgent {
                    agent_type: "gemini".to_string(),
                    ..codex("x")
                },
                "unknown_type",
                "gemini",
            ),
            (
                NewAgent {
                    args: vec!["a".to_string(); 65],
                    ..codex("x")
                },
                "invalid_params",
                "args",
            ),
            (
                NewAgent {
                    agent_type: "custom".to_string(),
                    fields: BTreeMap::new(),
                    ..codex("x")
                },
                "invalid_params",
                "exec",
            ),
        ];
        for (request, code, detail) in cases {
            let error = service.add(request).await.expect_err("a refusal");
            assert_eq!(error.code(), code, "{error}");
            assert_eq!(error.detail(), detail, "{error}");
        }
        assert!(
            !dir.path().join(registry::FILE_NAME).exists(),
            "no file exists"
        );
    }

    /// The add, the list, and the show agree; a missing executable reads
    /// `unavailable`.
    #[tokio::test]
    async fn an_add_lists_and_shows_its_values() {
        let (_dir, service) = service();
        let added = service.add(codex("codex-work")).await.expect("the add");
        assert_eq!(added.availability.state, probe::STATE_UNAVAILABLE);
        assert_eq!(
            added.availability.cause.as_deref(),
            Some(probe::CAUSE_NOT_FOUND)
        );
        let rows = service.list().await.expect("the list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "codex-work");
        let shown = service.show("codex-work").await.expect("the show");
        assert_eq!(shown.fields["home"], "/h");
        let error = service.show("nothing").await.expect_err("unknown");
        assert_eq!(
            error,
            AgentError::UnknownAgent {
                id: "nothing".to_string(),
                known: vec!["codex-work".to_string()]
            }
        );
    }

    /// One stream of a test: the bodies of the peer go in, the answers
    /// of the service come out.
    struct TestStream {
        /// The bodies of the peer, in order.
        inbound: std::collections::VecDeque<Vec<u8>>,
        /// The bodies that the service sent.
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        /// Whether the service closed the stream.
        closed: Arc<std::sync::atomic::AtomicBool>,
        /// Whether the service reported a protocol violation.
        violated: Arc<std::sync::atomic::AtomicBool>,
    }

    impl AgentStream for TestStream {
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(body);
            Ok(())
        }

        async fn recv(&mut self) -> Option<Vec<u8>> {
            self.inbound.pop_front()
        }

        async fn close(&mut self) {
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        async fn report_violation(&mut self) {
            self.violated
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// What one stream gave back.
    struct Answered {
        /// The decoded answers, in order.
        answers: Vec<AgentMsg>,
        /// Whether the service closed the stream.
        closed: bool,
        /// Whether the service reported a protocol violation.
        violated: bool,
    }

    /// Serve one wire request body on a test stream and read the answers.
    async fn serve_body(service: &Arc<AgentService>, body: Vec<u8>) -> Answered {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let violated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = TestStream {
            inbound: std::collections::VecDeque::from([body]),
            sent: Arc::clone(&sent),
            closed: Arc::clone(&closed),
            violated: Arc::clone(&violated),
        };
        Arc::clone(service).run(stream).await;
        let answers = sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|body| agent_msg::decode(body).expect("the answer decodes"))
            .collect();
        Answered {
            answers,
            closed: closed.load(std::sync::atomic::Ordering::SeqCst),
            violated: violated.load(std::sync::atomic::Ordering::SeqCst),
        }
    }

    /// A wire `agent_set` body with `agent_type` or `id` is refused as
    /// immutable.
    ///
    /// Each body gets `error { invalid_params, immutable }`, and the
    /// stream closes with no protocol violation. The file stays byte for
    /// byte, so the entry keeps its ID, its type, and its name.
    ///
    /// Falsification: drop the immutable check of `AgentService::set`.
    /// The body with `id` and `name` then changes the name, and the test
    /// goes RED.
    #[tokio::test]
    async fn a_set_body_with_type_or_id_is_invalid_params() {
        let (_dir, service) = service();
        let service = Arc::new(service);
        service.add(codex("codex-work")).await.expect("the add");
        let before = std::fs::read(service.registry_path()).expect("the file");
        let set = |agent_type: Option<&str>, id: Option<&str>| AgentMsg::AgentSet {
            agent: "codex-work".to_string(),
            name: Some("Other".to_string()),
            exec: None,
            fields: None,
            args: None,
            env: None,
            agent_type: agent_type.map(str::to_string),
            id: id.map(str::to_string),
        };
        for body in [set(Some("claude"), None), set(None, Some("other"))] {
            let body = agent_msg::encode(&body).expect("the body encodes");
            let answered = serve_body(&service, body).await;
            assert_eq!(
                answered.answers,
                [AgentMsg::Error {
                    code: "invalid_params".to_string(),
                    detail: Some(DETAIL_IMMUTABLE.to_string()),
                }]
            );
            assert!(answered.closed, "the stream closes");
            assert!(!answered.violated, "a refusal is no protocol violation");
        }
        assert_eq!(
            std::fs::read(service.registry_path()).expect("the file"),
            before,
            "the entry is unchanged"
        );
    }

    /// A wire request over a field bound gets `invalid_params` with the
    /// field, and the Session stays.
    ///
    /// The bodies skip the encode checks: one `agent_add` holds 65
    /// arguments, and one holds a type word of 70 bytes. Each gets
    /// `error { invalid_params, <field> }`, the stream closes, and no
    /// violation is reported. A body that is no CBOR map is a violation.
    ///
    /// Falsification: run the field bounds inside the decode of `run`.
    /// The bodies then end as violations, and the test goes RED.
    #[tokio::test]
    async fn a_request_over_a_bound_gets_the_field_and_keeps_the_session() {
        let (_dir, service) = service();
        let service = Arc::new(service);
        let raw = |message: &AgentMsg| {
            let mut body = Vec::new();
            ciborium::into_writer(message, &mut body).expect("the body writes");
            body
        };
        let add = |agent_type: String, args: Vec<String>| AgentMsg::AgentAdd {
            id: "a-1".to_string(),
            agent_type,
            name: "A".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args,
            env: BTreeMap::new(),
        };
        for (message, field) in [
            (add("codex".to_string(), vec!["a".to_string(); 65]), "args"),
            (add("t".repeat(70), Vec::new()), "agent_type"),
        ] {
            let answered = serve_body(&service, raw(&message)).await;
            assert_eq!(
                answered.answers,
                [AgentMsg::Error {
                    code: "invalid_params".to_string(),
                    detail: Some(field.to_string()),
                }]
            );
            assert!(answered.closed, "the stream closes");
            assert!(!answered.violated, "the Session stays");
        }
        let answered = serve_body(&service, vec![0x01]).await;
        assert!(
            answered.violated,
            "a body that is no map breaks the protocol"
        );
        assert!(answered.answers.is_empty());
        assert!(
            !service.registry_path().exists(),
            "no refusal writes the file"
        );
    }

    /// An entry over one frame body is refused on `add` and on `set`.
    ///
    /// The refusal is `invalid_params` with the detail `size`, before
    /// any write.
    ///
    /// Falsification: drop the size check of `apply`. The `set` then
    /// writes the large list, and the test goes RED.
    #[tokio::test]
    async fn an_entry_over_one_frame_body_is_refused_on_add_and_set() {
        let (_dir, service) = service();
        let large = vec!["a".repeat(2_000); 64];
        let error = service
            .add(NewAgent {
                args: large.clone(),
                ..codex("big-1")
            })
            .await
            .expect_err("a refusal");
        assert_eq!(error, AgentError::Invalid("size".to_string()));
        assert!(!service.registry_path().exists(), "the add writes nothing");
        service.add(codex("codex-work")).await.expect("the add");
        let before = std::fs::read(service.registry_path()).expect("the file");
        let error = service
            .set(
                "codex-work",
                AgentChange {
                    args: Some(large),
                    ..AgentChange::default()
                },
            )
            .await
            .expect_err("a refusal");
        assert_eq!(error, AgentError::Invalid("size".to_string()));
        assert_eq!(
            std::fs::read(service.registry_path()).expect("the file"),
            before
        );
    }

    /// The set rules of a change.
    ///
    /// A list and a map replace the whole value, and an empty value
    /// clears a field. Each refusal leaves the file.
    ///
    /// Falsification: let `apply` extend the arguments in place of the
    /// replace. The list then holds three values, and the test goes RED.
    #[tokio::test]
    async fn the_set_rules_replace_clear_and_refuse() {
        let (_dir, service) = service();
        service
            .add(NewAgent {
                exec: Some("/usr/bin/codex".to_string()),
                fields: BTreeMap::from([
                    ("home".to_string(), "/h".to_string()),
                    ("profile".to_string(), "work".to_string()),
                ]),
                args: vec!["--a".to_string(), "--b".to_string()],
                env: BTreeMap::from([("A".to_string(), "1".to_string())]),
                ..codex("codex-work")
            })
            .await
            .expect("the add");
        service
            .add(NewAgent {
                agent_type: "custom".to_string(),
                exec: Some("/usr/bin/true".to_string()),
                fields: BTreeMap::new(),
                ..codex("my-1")
            })
            .await
            .expect("the custom add");

        let changed = service
            .set(
                "codex-work",
                AgentChange {
                    exec: Some(String::new()),
                    fields: Some(BTreeMap::from([("profile".to_string(), String::new())])),
                    args: Some(vec!["--x".to_string()]),
                    env: Some(BTreeMap::from([("B".to_string(), "2".to_string())])),
                    ..AgentChange::default()
                },
            )
            .await
            .expect("the change");
        assert_eq!(changed, ["exec", "profile", "args", "env"]);
        let shown = service.show("codex-work").await.expect("the show");
        assert_eq!(shown.exec, None, "an empty exec clears the path");
        assert_eq!(
            shown.fields,
            BTreeMap::from([("home".to_string(), "/h".to_string())]),
            "an empty value clears the field and keeps the other"
        );
        assert_eq!(shown.args, ["--x"], "the list is replaced");
        assert_eq!(
            shown.env,
            BTreeMap::from([("B".to_string(), Some("2".to_string()))]),
            "the map is replaced"
        );

        let before = std::fs::read(service.registry_path()).expect("the file");
        let refusals = [
            (
                "my-1",
                AgentChange {
                    exec: Some(String::new()),
                    ..AgentChange::default()
                },
                AgentError::Invalid("exec".to_string()),
            ),
            (
                "codex-work",
                AgentChange {
                    name: Some("CODEX MY-1".to_string()),
                    ..AgentChange::default()
                },
                AgentError::DuplicateName("CODEX MY-1".to_string()),
            ),
            (
                "codex-work",
                AgentChange::default(),
                AgentError::Invalid(DETAIL_NO_FIELD.to_string()),
            ),
            (
                "nothing",
                AgentChange {
                    name: Some("x".to_string()),
                    ..AgentChange::default()
                },
                AgentError::UnknownAgent {
                    id: "nothing".to_string(),
                    known: vec!["codex-work".to_string(), "my-1".to_string()],
                },
            ),
        ];
        for (id, change, expected) in refusals {
            assert_eq!(service.set(id, change).await, Err(expected), "{id}");
        }
        assert_eq!(
            std::fs::read(service.registry_path()).expect("the file"),
            before,
            "no refusal writes the file"
        );
    }

    /// A change of a field of another type names the type and its
    /// fields.
    #[tokio::test]
    async fn set_over_ipc_refuses_a_field_of_another_type() {
        let (_dir, service) = service();
        service.add(codex("codex-work")).await.expect("the add");
        let change = AgentChange {
            fields: Some(BTreeMap::from([(
                "config_dir".to_string(),
                "/x".to_string(),
            )])),
            ..AgentChange::default()
        };
        let before = std::fs::read(service.registry_path()).expect("the file");
        let error = service
            .set("codex-work", change)
            .await
            .expect_err("a refusal");
        assert_eq!(
            std::fs::read(service.registry_path()).expect("the file"),
            before,
            "the refusal writes nothing"
        );
        assert_eq!(error.code(), "invalid_params");
        let detail = error.detail();
        assert!(detail.contains("codex"), "{detail}");
        assert!(detail.contains("--codex-home, --profile"), "{detail}");
    }

    /// A Pi body with a provider and no model is refused on add and set.
    ///
    /// The add of such a body gives `invalid_params` with the detail
    /// `model`, and no file exists. A Pi entry with neither field adds.
    /// A set of the provider alone on it gives the same refusal, and the
    /// file stays byte for byte. A set of both passes.
    ///
    /// Falsification: drop the dependent-field check of `AgentChange::apply`. The set
    /// of the provider alone then passes, and the test goes RED.
    #[tokio::test]
    async fn a_pi_provider_without_a_model_is_refused() {
        let (dir, service) = service();
        let pi = |id: &str, fields: &[(&str, &str)]| NewAgent {
            id: id.to_string(),
            agent_type: "pi".to_string(),
            name: format!("Pi {id}"),
            fields: fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            ..NewAgent::default()
        };
        let error = service
            .add(pi("pi-3", &[("provider", "anthropic")]))
            .await
            .expect_err("a refusal");
        assert_eq!(error.code(), "invalid_params", "{error}");
        assert_eq!(error.detail(), "model", "{error}");
        assert!(
            !dir.path().join(registry::FILE_NAME).exists(),
            "no file exists"
        );

        service.add(pi("pi-2", &[])).await.expect("the add");
        let before = std::fs::read(service.registry_path()).expect("the file");
        let change = |fields: &[(&str, &str)]| AgentChange {
            fields: Some(
                fields
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
            ),
            ..AgentChange::default()
        };
        let error = service
            .set("pi-2", change(&[("provider", "anthropic")]))
            .await
            .expect_err("a refusal");
        assert_eq!(error.code(), "invalid_params", "{error}");
        assert_eq!(error.detail(), "model", "{error}");
        assert_eq!(
            std::fs::read(service.registry_path()).expect("the file"),
            before,
            "the refusal writes nothing"
        );
        let changed = service
            .set(
                "pi-2",
                change(&[("provider", "anthropic"), ("model", "claude-sonnet")]),
            )
            .await
            .expect("both fields pass");
        assert_eq!(changed, ["model", "provider"]);
    }

    /// A session body on a gate without the session provider gets
    /// `no_provider`.
    ///
    /// The registry part of the capability serves the stream alone: a
    /// gate built without the session provider. Each session body then
    /// gets `error { no_provider }`, and the stream closes with no
    /// protocol violation.
    ///
    /// Falsification: let the session arm of `answer` give
    /// `unknown_command`. The code then differs, and the test goes RED.
    #[tokio::test]
    async fn a_session_body_without_the_session_provider_gets_no_provider() {
        let (_dir, service) = service();
        let service = Arc::new(service);
        let bodies = [
            AgentMsg::AgentSessionList {
                agent: None,
                all: false,
            },
            AgentMsg::AgentSessionInterrupt {
                session: "task-1".to_string(),
            },
        ];
        for body in bodies {
            let kind = body.kind();
            let answered = serve_body(
                &service,
                agent_msg::encode(&body).expect("the body encodes"),
            )
            .await;
            assert_eq!(answered.answers.len(), 1, "{kind}");
            assert!(
                matches!(
                    &answered.answers[0],
                    AgentMsg::Error { code, .. } if code == lptr_ipc::ERR_NO_PROVIDER
                ),
                "{kind}: {}",
                answered.answers[0].kind()
            );
            assert!(answered.closed, "{kind}: the stream closes");
            assert!(!answered.violated, "{kind}: no protocol violation");
        }
    }
}
