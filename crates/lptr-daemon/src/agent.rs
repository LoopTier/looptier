//! The agent capability of the Service.
//!
//! The capability itself lives in the `lptr-cap-agent` crate. This
//! module registers it as a provider and adapts the stream handle of a
//! Session to the stream trait of that crate. The stream gate gives each
//! admitted `agent` stream to [`AgentService::serve`]. The module also
//! builds the busy check of a removal over the process registry.

use std::path::Path;
use std::sync::Arc;

use lptr_cap_agent::agent_msg::{self, AgentMsg};
use lptr_cap_agent::{
    AgentChange, AgentError, AgentService, AgentStream, BusyCheck, DETAIL_NETWORK, NewAgent,
    StreamGone,
};
use lptr_cap_files::FilesStream;
use lptr_ipc::{
    AgentAddParams, AgentAddResult, AgentListParams, AgentListResult, AgentParams,
    AgentRemoveResult, AgentSetParams, AgentSetResult, AgentShowResult, CMD_AGENT_ADD,
    CMD_AGENT_LIST, CMD_AGENT_REMOVE, CMD_AGENT_SET, CMD_AGENT_SHOW, ERR_INVALID_PARAMS,
    ERR_TARGET_SILENT, IpcError, KEY_TARGET_SILENT, ServerMsg, decode_body, encode_body,
};

use crate::files::FilesStreamHandle;
use crate::ipc_server::exec_session_lost;
use crate::process::registry::ProcessRegistry;
use crate::{Capability, Daemon, Provider, StreamEvent, StreamHandle};

impl Provider for AgentService {
    fn capability(&self) -> Capability {
        Capability::Agent
    }
}

/// Build the agent capability of a Service over its data folder.
///
/// The registry is `<data-dir>/agents.json`. A removal asks the process
/// registry for the running sessions of the Agent.
pub(crate) fn service(data_dir: &Path, processes: &Arc<ProcessRegistry>) -> AgentService {
    AgentService::new(
        data_dir.join(lptr_cap_agent::registry::FILE_NAME),
        busy_check(processes),
    )
}

/// The busy check of a removal.
///
/// The check names the running sessions of the Agent in the mirror of
/// the session holder.
pub(crate) fn busy_check(processes: &Arc<ProcessRegistry>) -> BusyCheck {
    let processes = Arc::clone(processes);
    Arc::new(move |id: &str| processes.agent_sessions(id))
}

/// One admitted `agent` stream of a Session.
///
/// The adapter keeps the credit rule of the files stream. A send waits
/// until the peer granted room for the body. A read gives the credit of
/// its body back. The adapter names the Controller of the stream by the
/// peer of the Session.
#[derive(Debug)]
pub struct AgentStreamHandle {
    /// The stream with its view of the credit.
    inner: FilesStreamHandle,
    /// The short Device ID of the authenticated Controller.
    controller_short_id: String,
}

impl AgentStreamHandle {
    /// Wrap one admitted stream of the Controller with `short_id`.
    pub fn new(inner: FilesStreamHandle, controller_short_id: String) -> Self {
        Self {
            inner,
            controller_short_id,
        }
    }
}

impl AgentStream for AgentStreamHandle {
    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.inner.send(body).await.map_err(|_| StreamGone)
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.inner.recv().await
    }

    async fn close(&mut self) {
        self.inner.close().await;
    }

    async fn report_violation(&mut self) {
        self.inner.report_violation().await;
    }

    fn controller_short_id(&self) -> Option<String> {
        Some(self.controller_short_id.clone())
    }
}

// ---------------------------------------------------------------------------
// The IPC flow of the five agent commands
// ---------------------------------------------------------------------------

/// One agent command of the IPC surface.
struct Command {
    /// The Point of the command; absent for the own Point.
    point: Option<String>,
    /// The network of the Session.
    network: Option<String>,
    /// The request in its wire form.
    request: AgentMsg,
}

/// Read the params of one agent command.
///
/// A body that does not decode gives nothing. The rules of the model
/// are the work of the service.
fn decode_command(cmd: &str, params: &[u8]) -> Option<Command> {
    match cmd {
        CMD_AGENT_LIST => {
            let p: AgentListParams = if params.is_empty() {
                AgentListParams::default()
            } else {
                decode_body(params).ok()?
            };
            Some(Command {
                point: p.point,
                network: p.network,
                request: AgentMsg::AgentList {},
            })
        }
        CMD_AGENT_SHOW | CMD_AGENT_REMOVE => {
            let p: AgentParams = decode_body(params).ok()?;
            let request = if cmd == CMD_AGENT_SHOW {
                AgentMsg::AgentShow { id: p.agent }
            } else {
                AgentMsg::AgentRemove { id: p.agent }
            };
            Some(Command {
                point: p.point,
                network: p.network,
                request,
            })
        }
        CMD_AGENT_ADD => {
            let p: AgentAddParams = decode_body(params).ok()?;
            Some(Command {
                point: p.point,
                network: p.network,
                request: AgentMsg::AgentAdd {
                    id: p.id,
                    agent_type: p.agent_type,
                    name: p.name,
                    exec: p.exec,
                    fields: p.fields,
                    args: p.args,
                    env: p.env,
                },
            })
        }
        CMD_AGENT_SET => {
            let p: AgentSetParams = decode_body(params).ok()?;
            Some(Command {
                point: p.point,
                network: p.network,
                request: AgentMsg::AgentSet {
                    agent: p.agent,
                    name: p.name,
                    exec: p.exec,
                    fields: p.fields,
                    args: p.args,
                    env: p.env,
                    agent_type: p.agent_type,
                    id: p.id,
                },
            })
        }
        _ => None,
    }
}

/// The Agent ID that a request names, for the error line.
fn request_id(request: &AgentMsg) -> Option<&str> {
    match request {
        AgentMsg::AgentShow { id }
        | AgentMsg::AgentRemove { id }
        | AgentMsg::AgentAdd { id, .. } => Some(id),
        AgentMsg::AgentSet { agent, .. } => Some(agent),
        _ => None,
    }
}

/// The `invalid_params` reply with a detail.
fn invalid(detail: &str) -> ServerMsg {
    ServerMsg::err(lptr_cap_agent::error::ipc_error(
        ERR_INVALID_PARAMS,
        Some(detail),
        None,
    ))
}

/// The ok reply of one result body.
fn reply<T: serde::Serialize>(result: &T) -> ServerMsg {
    match encode_body(result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(error) => ServerMsg::err(crate::router::internal_ipc_error(&error.to_string())),
    }
}

/// Whether a Point value names this Point: a prefix of its Device ID.
fn is_own_point(daemon: &Daemon, point: &str) -> bool {
    lptr_identity::DeviceId::resolve_prefix(
        point,
        std::slice::from_ref(daemon.identity().device_id()),
    )
    .is_ok()
}

/// Serve one agent command of the IPC surface.
///
/// A command without a Point reads the own registry and opens no
/// Session. So does a command with a prefix of the own Device ID. `--network` then is an
/// error: the own Point takes no network. Every other Point gets one
/// `agent` stream on its linked Session.
pub(crate) async fn handle_command(daemon: &Arc<Daemon>, cmd: &str, params: &[u8]) -> ServerMsg {
    let Some(command) = decode_command(cmd, params) else {
        return invalid("params");
    };
    let own = command
        .point
        .as_deref()
        .is_none_or(|point| is_own_point(daemon, point));
    if !own {
        return relay(daemon, command).await;
    }
    if command.network.is_some() {
        return invalid(DETAIL_NETWORK);
    }
    if matches!(command.request, AgentMsg::AgentRemove { .. }) {
        refresh_for_removal(daemon.terminal()).await;
    }
    serve_local(daemon.agent(), command.request).await
}

/// Bring the mirror of the holder up to date before a removal.
///
/// A removal reads the running sessions of its Agent in the mirror. The
/// mirror of a new Service is empty until a read fills it. Without this
/// call, a removal right after a Service start would pass while a
/// session of the Agent runs.
pub(crate) async fn refresh_for_removal(terminal: &crate::process::terminal::TerminalService) {
    terminal.refresh_mirror().await;
}

/// Serve one request from the own registry.
async fn serve_local(service: &AgentService, request: AgentMsg) -> ServerMsg {
    let id = request_id(&request).map(str::to_string);
    let failed = |error: AgentError| ServerMsg::err(error.to_ipc(id.as_deref()));
    match request {
        AgentMsg::AgentList {} => match service.list().await {
            Ok(agents) => reply(&AgentListResult { agents }),
            Err(error) => failed(error),
        },
        AgentMsg::AgentShow { id: wanted } => match service.show(&wanted).await {
            Ok(shown) => reply(&shown),
            Err(error) => failed(error),
        },
        AgentMsg::AgentAdd {
            id: new_id,
            agent_type,
            name,
            exec,
            fields,
            args,
            env,
        } => {
            let request = NewAgent {
                id: new_id,
                agent_type,
                name,
                exec,
                fields,
                args,
                env,
            };
            match service.add(request).await {
                Ok(added) => reply(&added),
                Err(error) => failed(error),
            }
        }
        AgentMsg::AgentSet {
            agent,
            name,
            exec,
            fields,
            args,
            env,
            agent_type,
            id: new_id,
        } => {
            let change = AgentChange {
                name,
                exec,
                fields,
                args,
                env,
                agent_type,
                id: new_id,
            };
            match service.set(&agent, change).await {
                Ok(changed) => reply(&AgentSetResult { id: agent, changed }),
                Err(error) => failed(error),
            }
        }
        AgentMsg::AgentRemove { id: wanted } => match service.remove(&wanted).await {
            Ok(()) => reply(&AgentRemoveResult { id: wanted }),
            Err(error) => failed(error),
        },
        _ => invalid("params"),
    }
}

/// Relay one request to a controlled Point over one `agent` stream.
///
/// The flow opens the stream on the path of a terminal command. It sends
/// the request, reads the answer, and closes the stream. An answer that
/// does not fit the request breaks the protocol: the Session closes.
async fn relay(daemon: &Arc<Daemon>, command: Command) -> ServerMsg {
    let point = command.point.unwrap_or_default();
    // The codec checks every bound of the request before the dial.
    let body = match agent_msg::encode(&command.request) {
        Ok(body) => body,
        // A request over one frame body breaks the size rule of an entry.
        Err(agent_msg::AgentMsgError::BodyTooLong { .. }) => {
            return invalid(&lptr_cap_agent::model::ModelError::Size.detail());
        }
        Err(error) => return invalid(error.field().unwrap_or("params")),
    };
    let opened = crate::ipc_server::open_capability_stream(
        daemon,
        &point,
        command.network.as_deref(),
        Capability::Agent,
    )
    .await;
    let (mut handle, _peer) = match opened {
        Ok(opened) => opened,
        Err(reply) => return reply,
    };
    if handle.send(body).await.is_err() {
        return exec_session_lost();
    }
    let reply = relay_answer(&mut handle, &command.request).await;
    handle.close().await;
    reply
}

/// Read the answer of the Target to one request and map it to the reply
/// of the client.
async fn relay_answer(handle: &mut StreamHandle, request: &AgentMsg) -> ServerMsg {
    let id = request_id(request).map(str::to_string);
    let first = match next_answer(handle).await {
        Ok(message) => message,
        Err(reply) => return reply,
    };
    match (request, first) {
        (_, AgentMsg::Error { code, detail }) => ServerMsg::err(lptr_cap_agent::error::ipc_error(
            &code,
            detail.as_deref(),
            id.as_deref(),
        )),
        (AgentMsg::AgentList {}, AgentMsg::Agents { mut list, mut more }) => {
            while more {
                match next_answer(handle).await {
                    Ok(AgentMsg::AgentsMore {
                        list: part,
                        more: next,
                    }) => {
                        list.extend(part);
                        more = next;
                    }
                    Ok(_) => return violation(handle).await,
                    Err(reply) => return reply,
                }
            }
            reply(&AgentListResult { agents: list })
        }
        (
            AgentMsg::AgentShow { id: wanted },
            AgentMsg::AgentInfo {
                id: shown,
                agent_type,
                name,
                exec,
                fields,
                args,
                env_keys,
                created,
                availability,
            },
        ) if *wanted == shown => reply(&AgentShowResult {
            id: shown,
            agent_type,
            name,
            exec,
            fields,
            args,
            // The Target never sends a value.
            env: env_keys.into_iter().map(|key| (key, None)).collect(),
            created,
            availability,
        }),
        (
            AgentMsg::AgentAdd {
                id: wanted,
                agent_type,
                name,
                ..
            },
            AgentMsg::AgentAdded {
                id: added,
                availability,
            },
        ) if *wanted == added => reply(&AgentAddResult {
            id: added,
            agent_type: agent_type.clone(),
            name: name.clone(),
            availability,
        }),
        (
            AgentMsg::AgentSet { agent, .. },
            AgentMsg::AgentChanged {
                id: changed_id,
                changed,
            },
        ) if *agent == changed_id => reply(&AgentSetResult {
            id: changed_id,
            changed,
        }),
        (AgentMsg::AgentRemove { id: wanted }, AgentMsg::AgentRemoved { id: removed })
            if *wanted == removed =>
        {
            reply(&AgentRemoveResult { id: removed })
        }
        _ => violation(handle).await,
    }
}

/// Report an answer out of the order of the flow. The Session closes.
async fn violation(handle: &mut StreamHandle) -> ServerMsg {
    handle.report_violation().await;
    exec_session_lost()
}

/// Wait for the next answer of the Target.
///
/// Each wait ends after [`crate::EXEC_ACK_BOUND`]. A body that does not
/// decode breaks the protocol, and so does a request in the place of an
/// answer. The Session then closes. The call gives the credit of each body back.
async fn next_answer(handle: &mut StreamHandle) -> Result<AgentMsg, ServerMsg> {
    loop {
        let event = tokio::time::timeout(crate::EXEC_ACK_BOUND, handle.recv()).await;
        let body = match event {
            Err(_) => {
                return Err(ServerMsg::err(IpcError::simple(
                    ERR_TARGET_SILENT,
                    KEY_TARGET_SILENT,
                )));
            }
            Ok(Some(StreamEvent::Data(body))) => body,
            Ok(Some(StreamEvent::Credit(_))) => continue,
            Ok(Some(StreamEvent::Closed) | None) => return Err(exec_session_lost()),
        };
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let _ = handle.grant_credit(taken).await;
        return match agent_msg::decode(&body) {
            Ok(message) if !message.is_request() => Ok(message),
            _ => Err(violation(handle).await),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::registry::{HolderEntry, ProcessKind};
    use lptr_cap_agent::{AgentError, NewAgent};

    /// One mirror row of `kind` for `agent`, with the session name `name`.
    fn agent_row(id: &str, name: &str, agent: Option<&str>, kind: ProcessKind) -> HolderEntry {
        let creator = lptr_cap_terminal::session_msg::ControllerInfo {
            id: "c".repeat(52),
            short_id: "cccccccc".to_string(),
            name: "desk".to_string(),
        };
        let summary = lptr_cap_terminal::session_msg::SessionSummary {
            id: id.to_string(),
            name: name.to_string(),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1_700_000_000_000,
            creator,
            shell_pid: 4242,
            attached: 0,
            state: "running".to_string(),
            kind: "terminal".to_string(),
            agent: None,
            command: None,
        };
        HolderEntry {
            id: id.to_string(),
            controller_id: "c".repeat(52),
            controller_short_id: "cccccccc".to_string(),
            controller_name: "desk".to_string(),
            started_at: 1_700_000_000,
            cwd: "/tmp".to_string(),
            command: "/bin/sh".to_string(),
            pid: 4242,
            session: None,
            child: false,
            handle: None,
            summary: Some(Box::new(summary)),
            kind,
            agent: agent.map(str::to_string),
        }
    }

    /// A removal is refused while a session row names the Agent.
    ///
    /// The mirror holds a row of kind `agent` for `codex-work` and a
    /// terminal row. The first removal fails with `agent_busy` and the
    /// session name, and the file keeps the entry. After the row leaves
    /// the mirror, the removal succeeds.
    ///
    /// Falsification: let `busy_check` answer an empty list. The first
    /// removal then succeeds, and the test goes RED.
    #[tokio::test]
    async fn a_removal_is_refused_while_a_session_row_names_the_agent() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let processes = Arc::new(ProcessRegistry::new());
        processes.mirror_add(agent_row(
            "a9e0c001",
            "task-1",
            Some("codex-work"),
            ProcessKind::Agent,
        ));
        processes.mirror_add(agent_row("5e551010", "shell", None, ProcessKind::Terminal));
        let agent = service(dir.path(), &processes);
        agent.set_search(lptr_cap_agent::probe::SearchEnv::default());
        agent
            .add(NewAgent {
                id: "codex-work".to_string(),
                agent_type: "codex".to_string(),
                name: "Codex (work)".to_string(),
                ..NewAgent::default()
            })
            .await
            .expect("the add");
        assert_eq!(
            agent.remove("codex-work").await,
            Err(AgentError::Busy {
                id: "codex-work".to_string(),
                sessions: vec!["task-1".to_string()]
            })
        );
        let file = std::fs::read_to_string(agent.registry_path()).expect("the file");
        assert!(file.contains("codex-work"), "the entry stays: {file}");
        assert!(processes.mirror_remove("a9e0c001"));
        agent.remove("codex-work").await.expect("the removal");
        let file = std::fs::read_to_string(agent.registry_path()).expect("the file");
        assert!(!file.contains("codex-work"), "the entry is gone: {file}");
    }
}
