//! The messages of the agent stream.
//!
//! An agent stream of a linked Session carries these messages. Every
//! message is one CBOR map in one body, and its `type` field names the
//! message. The first message of the Controller is one request. The
//! Target answers it and closes the stream.
//!
//! The `type` key names the message, so a message names the type of an
//! Agent with the key `agent_type`. A row of a listing is a map of its
//! own and keeps the key `type`.
//!
//! Every field of a message comes from the peer. The decode checks the
//! size of the body first, and it checks every field bound after it
//! reads the map. The encode runs the same checks, so no message leaves
//! this end over a bound. The rules of the model, such as the ID rule,
//! are the work of the service, not of this codec.
//!
//! The session messages share the stream with the registry messages. A
//! session request is the first message of its stream too. An attach,
//! and a start with an attach, then carry the messages of the session
//! protocol of the terminal capability, unchanged: `attached`, the
//! snapshot, and the events one way, and the keys the other way.

use std::collections::BTreeMap;

use lptr_ipc::{
    AgentRow, AgentSessionEntry, Availability, SavedSessionEntry, StoreWarning, TerminalClientEntry,
};
use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Serialize};

use crate::model::{
    AgentEntry, MAX_ARG_BYTES, MAX_ARGS, MAX_ENV_KEY_BYTES, MAX_ENV_KEYS, MAX_ENV_VALUE_BYTES,
    MAX_PATH_BYTES,
};

/// The largest body of one message, in bytes.
///
/// One body fills at most one DATA frame of the wire.
pub const MAX_BODY_BYTES: usize = MAX_FRAME_PAYLOAD;

/// The largest ID, type word, state, cause, or error code, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// The largest display name, version, or field name, in bytes.
///
/// A text of 64 characters takes at most 256 bytes in UTF-8.
pub const MAX_TEXT_BYTES: usize = 256;

/// The most typed fields of one message. The largest type has four.
pub const MAX_FIELDS: usize = 8;

/// The most names in the `changed` list of one answer.
pub const MAX_CHANGED: usize = 16;

/// The largest block of prompt bytes in one `agent_session_send` or
/// `agent_session_send_more`, in bytes. A prompt over it crosses the
/// stream in parts.
pub const MAX_SEND_BLOCK_BYTES: usize = 32_768;

/// The largest prompt of one `agent_session_send` with its parts, in
/// bytes. The bound stays under the message cap of the Local IPC.
pub const MAX_PROMPT_BYTES: usize = 1_000_000;

/// How a stopped Agent session ended: the three results of a terminal
/// stop.
///
/// The body carries one key: `{ signal }`, `{ code }`, or `{ running_pid }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEnd {
    /// A signal ended the process.
    Signal(i32),
    /// The process exited with this code.
    Code(i32),
    /// The process still runs as this process ID.
    RunningPid(u32),
}

/// The largest detail of an error, in bytes.
pub const MAX_DETAIL_BYTES: usize = crate::error::MAX_DETAIL_BYTES;

/// The bytes that a listing part keeps free for the head of its row
/// list. Nine bytes hold the largest head of a CBOR list.
const LIST_HEAD_RESERVE: usize = 9;

/// The CBOR recursion limit of one message.
///
/// The deepest message holds a map in a map in a list in a map. The
/// limit leaves room for that and bounds the work of a malformed body.
const CBOR_RECURSION_LIMIT: usize = 8;

/// One message of the agent stream.
///
/// The `Debug` form names the message and its Agent ID only. It never
/// shows an argument or an environment value. An attach request shows
/// the kind of its selector, and never the selector. That text can hold
/// a native session ID.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMsg {
    /// The request to list the Agents.
    AgentList {},
    /// The request to show one Agent.
    AgentShow {
        /// The ID of the Agent.
        id: String,
    },
    /// The request to add one Agent.
    AgentAdd {
        /// The ID of the new Agent.
        id: String,
        /// The type word.
        agent_type: String,
        /// The display name.
        name: String,
        /// The configured path of the executable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec: Option<String>,
        /// The typed fields, keyed by their JSON name.
        #[serde(default)]
        fields: BTreeMap<String, String>,
        /// The launch arguments.
        #[serde(default)]
        args: Vec<String>,
        /// The environment of the launch.
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    /// The request to change one Agent.
    ///
    /// `agent` names the Agent. `agent_type` and `id` are immutable: the
    /// Target refuses a request that carries either.
    AgentSet {
        /// The ID of the Agent to change.
        agent: String,
        /// The new display name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// The new executable path; an empty text clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec: Option<String>,
        /// The typed fields to change; an empty value clears one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fields: Option<BTreeMap<String, String>>,
        /// The new launch arguments.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        args: Option<Vec<String>>,
        /// The new environment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env: Option<BTreeMap<String, String>>,
        /// A new type: always refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_type: Option<String>,
        /// A new ID: always refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// The request to remove one Agent.
    AgentRemove {
        /// The ID of the Agent.
        id: String,
    },
    /// The first part of a listing.
    Agents {
        /// The rows of this part.
        list: Vec<AgentRow>,
        /// Whether `agents_more` parts follow.
        more: bool,
    },
    /// A further part of a listing.
    AgentsMore {
        /// The rows of this part.
        list: Vec<AgentRow>,
        /// Whether further parts follow.
        more: bool,
    },
    /// The answer of `agent_show`. It names the environment keys and
    /// never a value.
    AgentInfo {
        /// The ID of the Agent.
        id: String,
        /// The type word.
        agent_type: String,
        /// The display name.
        name: String,
        /// The configured path of the executable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec: Option<String>,
        /// The typed fields.
        #[serde(default)]
        fields: BTreeMap<String, String>,
        /// The launch arguments.
        #[serde(default)]
        args: Vec<String>,
        /// The environment keys.
        #[serde(default)]
        env_keys: Vec<String>,
        /// The time of the add, in UTC Unix seconds.
        created: u64,
        /// The probe result.
        availability: Availability,
    },
    /// The answer of `agent_add`.
    AgentAdded {
        /// The ID of the new Agent.
        id: String,
        /// The probe result.
        availability: Availability,
    },
    /// The answer of `agent_set`.
    AgentChanged {
        /// The ID of the Agent.
        id: String,
        /// The names of the fields that the request carried.
        changed: Vec<String>,
    },
    /// The answer of `agent_remove`.
    AgentRemoved {
        /// The ID of the removed Agent.
        id: String,
    },
    /// The request to start an Agent session.
    AgentSessionNew {
        /// The Agent ID.
        agent: String,
        /// The absolute session directory.
        cwd: String,
        /// The branch to check out first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        /// The LoopTier name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// The first number of columns.
        cols: u16,
        /// The first number of rows.
        rows: u16,
        /// Whether the attach flow follows the start.
        attach: bool,
    },
    /// The request to attach to an Agent session.
    AgentSessionAttach {
        /// The selector: a name, `$` and the LoopTier ID, or `@` and a
        /// native session ID.
        session: String,
        /// The Agent of an `@` selector.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// The number of columns of the client terminal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cols: Option<u16>,
        /// The number of rows of the client terminal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rows: Option<u16>,
        /// Whether the client is a control client.
        control: bool,
    },
    /// The request to list the Agent sessions.
    AgentSessionList {
        /// Keep the rows of this Agent alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// Add the saved sessions of the stores of the agents.
        #[serde(default)]
        all: bool,
    },
    /// The request to show one Agent session.
    AgentSessionShow {
        /// The selector: a name, or `$` and the LoopTier ID.
        session: String,
    },
    /// The request to write a prompt into an Agent session, or its first
    /// part.
    AgentSessionSend {
        /// The selector: a name, or `$` and the LoopTier ID.
        session: String,
        /// The first block of the prompt bytes.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        /// Whether `agent_session_send_more` parts follow.
        more: bool,
        /// Whether the prompt takes the paste form also without a line
        /// feed. A prompt from the standard input takes it.
        #[serde(default)]
        paste: bool,
    },
    /// A further part of the prompt of `agent_session_send`.
    AgentSessionSendMore {
        /// The next block of the prompt bytes.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        /// Whether further parts follow.
        more: bool,
    },
    /// The request to send the interrupt key of the type.
    AgentSessionInterrupt {
        /// The selector: a name, or `$` and the LoopTier ID.
        session: String,
    },
    /// The request to stop one Agent session.
    AgentSessionStop {
        /// The selector: a name, or `$` and the LoopTier ID.
        session: String,
    },
    /// The Agent session started.
    AgentSessionStarted {
        /// The LoopTier ID.
        id: String,
        /// The LoopTier name.
        name: String,
        /// The holder session ID.
        session: String,
        /// The pane ID.
        pane: u32,
        /// The native session ID, when the Target knows it at the start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native_id: Option<String>,
    },
    /// The first answer of an attach. The attach flow follows.
    ///
    /// `resumed` is true when the attach started a new process with the
    /// resume form of the type.
    AgentSessionResumed {
        /// The LoopTier ID.
        id: String,
        /// The holder session ID of the current process.
        session: String,
        /// The pane ID.
        pane: u32,
        /// Whether a new process started.
        resumed: bool,
    },
    /// The first part of a session list.
    AgentSessions {
        /// The state word of the session holder.
        holder: String,
        /// The rows of the records.
        list: Vec<AgentSessionEntry>,
        /// The saved sessions of the stores.
        #[serde(default)]
        saved: Vec<SavedSessionEntry>,
        /// The stores that did not read.
        #[serde(default)]
        warnings: Vec<StoreWarning>,
        /// Whether `agent_sessions_more` parts follow.
        more: bool,
    },
    /// A further part of a session list.
    AgentSessionsMore {
        /// The rows of this part.
        list: Vec<AgentSessionEntry>,
        /// The saved sessions of this part.
        #[serde(default)]
        saved: Vec<SavedSessionEntry>,
        /// Whether further parts follow.
        more: bool,
    },
    /// The answer of `agent_session_show`, or its first part.
    AgentSessionInfo {
        /// The session with the fields of a list row.
        record: AgentSessionEntry,
        /// The attached clients.
        clients: Vec<TerminalClientEntry>,
        /// Whether `agent_session_info_more` parts follow.
        more: bool,
    },
    /// A further part of a show answer.
    AgentSessionInfoMore {
        /// The next attached clients.
        clients: Vec<TerminalClientEntry>,
        /// Whether further parts follow.
        more: bool,
    },
    /// The prompt reached the agent.
    AgentSessionSent {
        /// The LoopTier ID.
        id: String,
        /// The number of prompt bytes.
        bytes: u64,
    },
    /// The interrupt key reached the agent.
    AgentSessionInterrupted {
        /// The LoopTier ID.
        id: String,
    },
    /// The Agent session stopped, and its record is gone.
    AgentSessionStopped {
        /// The LoopTier ID.
        id: String,
        /// The holder session ID of the process that ended; empty for a
        /// record that read `ended`.
        session: String,
        /// How the process ended; none for a record that read `ended`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end: Option<SessionEnd>,
    },
    /// The refusal of a request. The stream then closes.
    Error {
        /// The stable code.
        code: String,
        /// The detail text of the code.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

impl std::fmt::Debug for AgentMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct(self.kind());
        match self {
            AgentMsg::AgentShow { id }
            | AgentMsg::AgentRemove { id }
            | AgentMsg::AgentRemoved { id }
            | AgentMsg::AgentAdd { id, .. }
            | AgentMsg::AgentInfo { id, .. }
            | AgentMsg::AgentAdded { id, .. } => {
                out.field("id", id);
            }
            AgentMsg::AgentSet { agent, .. } => {
                out.field("agent", agent);
            }
            AgentMsg::AgentChanged { id, changed } => {
                out.field("id", id).field("changed", changed);
            }
            AgentMsg::Agents { list, more } | AgentMsg::AgentsMore { list, more } => {
                out.field("rows", &list.len()).field("more", more);
            }
            AgentMsg::AgentSessionNew { agent, .. } => {
                out.field("agent", agent);
            }
            AgentMsg::AgentSessionList { agent, all } => {
                out.field("agent", agent).field("all", all);
            }
            AgentMsg::AgentSessionAttach { session, .. } => {
                out.field("selector", &lptr_ipc::agent_selector_kind(session));
            }
            AgentMsg::AgentSessionShow { session }
            | AgentMsg::AgentSessionInterrupt { session }
            | AgentMsg::AgentSessionStop { session } => {
                out.field("session", session);
            }
            AgentMsg::AgentSessionSend {
                session,
                data,
                more,
                paste,
            } => {
                out.field("session", session)
                    .field("bytes", &data.len())
                    .field("more", more)
                    .field("paste", paste);
            }
            AgentMsg::AgentSessionSendMore { data, more } => {
                out.field("bytes", &data.len()).field("more", more);
            }
            AgentMsg::AgentSessionStarted { id, .. }
            | AgentMsg::AgentSessionResumed { id, .. }
            | AgentMsg::AgentSessionSent { id, .. }
            | AgentMsg::AgentSessionInterrupted { id }
            | AgentMsg::AgentSessionStopped { id, .. } => {
                out.field("id", id);
            }
            AgentMsg::AgentSessions {
                list, saved, more, ..
            }
            | AgentMsg::AgentSessionsMore { list, saved, more } => {
                out.field("rows", &list.len())
                    .field("saved", &saved.len())
                    .field("more", more);
            }
            AgentMsg::AgentSessionInfo { record, more, .. } => {
                out.field("id", &record.id).field("more", more);
            }
            AgentMsg::AgentSessionInfoMore { clients, more } => {
                out.field("clients", &clients.len()).field("more", more);
            }
            AgentMsg::Error { code, detail } => {
                out.field("code", code);
                // The detail of `duplicate_name` is a display name.
                if code == lptr_ipc::ERR_DUPLICATE_NAME {
                    out.field("detail", &detail.as_ref().map(|_| "[redacted]"));
                } else {
                    out.field("detail", detail);
                }
            }
            AgentMsg::AgentList {} => {}
        }
        out.finish_non_exhaustive()
    }
}

impl AgentMsg {
    /// Whether the message is a request of the Controller.
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            AgentMsg::AgentList {}
                | AgentMsg::AgentShow { .. }
                | AgentMsg::AgentAdd { .. }
                | AgentMsg::AgentSet { .. }
                | AgentMsg::AgentRemove { .. }
        ) || self.is_session_request()
    }

    /// Whether the message is a request of an Agent session.
    ///
    /// The Service serves such a request with the session holder. The
    /// registry part of the stream never sees it.
    pub fn is_session_request(&self) -> bool {
        matches!(
            self,
            AgentMsg::AgentSessionNew { .. }
                | AgentMsg::AgentSessionAttach { .. }
                | AgentMsg::AgentSessionList { .. }
                | AgentMsg::AgentSessionShow { .. }
                | AgentMsg::AgentSessionSend { .. }
                | AgentMsg::AgentSessionInterrupt { .. }
                | AgentMsg::AgentSessionStop { .. }
        )
    }

    /// The wire name of the message.
    pub fn kind(&self) -> &'static str {
        match self {
            AgentMsg::AgentList {} => "agent_list",
            AgentMsg::AgentShow { .. } => "agent_show",
            AgentMsg::AgentAdd { .. } => "agent_add",
            AgentMsg::AgentSet { .. } => "agent_set",
            AgentMsg::AgentRemove { .. } => "agent_remove",
            AgentMsg::Agents { .. } => "agents",
            AgentMsg::AgentsMore { .. } => "agents_more",
            AgentMsg::AgentInfo { .. } => "agent_info",
            AgentMsg::AgentAdded { .. } => "agent_added",
            AgentMsg::AgentChanged { .. } => "agent_changed",
            AgentMsg::AgentRemoved { .. } => "agent_removed",
            AgentMsg::AgentSessionNew { .. } => "agent_session_new",
            AgentMsg::AgentSessionAttach { .. } => "agent_session_attach",
            AgentMsg::AgentSessionList { .. } => "agent_session_list",
            AgentMsg::AgentSessionShow { .. } => "agent_session_show",
            AgentMsg::AgentSessionSend { .. } => "agent_session_send",
            AgentMsg::AgentSessionSendMore { .. } => "agent_session_send_more",
            AgentMsg::AgentSessionInterrupt { .. } => "agent_session_interrupt",
            AgentMsg::AgentSessionStop { .. } => "agent_session_stop",
            AgentMsg::AgentSessionStarted { .. } => "agent_session_started",
            AgentMsg::AgentSessionResumed { .. } => "agent_session_resumed",
            AgentMsg::AgentSessions { .. } => "agent_sessions",
            AgentMsg::AgentSessionsMore { .. } => "agent_sessions_more",
            AgentMsg::AgentSessionInfo { .. } => "agent_session_info",
            AgentMsg::AgentSessionInfoMore { .. } => "agent_session_info_more",
            AgentMsg::AgentSessionSent { .. } => "agent_session_sent",
            AgentMsg::AgentSessionInterrupted { .. } => "agent_session_interrupted",
            AgentMsg::AgentSessionStopped { .. } => "agent_session_stopped",
            AgentMsg::Error { .. } => "error",
        }
    }

    /// Check every field bound of the message.
    ///
    /// [`decode`] runs this check. [`decode_unchecked`] leaves it to the
    /// caller, so a request over a bound can get its error answer.
    pub(crate) fn check(&self) -> Result<(), AgentMsgError> {
        match self {
            AgentMsg::AgentList {} => Ok(()),
            AgentMsg::AgentShow { id } | AgentMsg::AgentRemove { id } => label("id", id),
            AgentMsg::AgentRemoved { id } => label("id", id),
            AgentMsg::AgentAdd {
                id,
                agent_type,
                name,
                exec,
                fields,
                args,
                env,
            } => {
                label("id", id)?;
                label("agent_type", agent_type)?;
                bound("name", name.len(), MAX_TEXT_BYTES)?;
                check_exec(exec.as_ref())?;
                check_fields(fields)?;
                check_args(args)?;
                check_env(env)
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
                label("agent", agent)?;
                if let Some(name) = name {
                    bound("name", name.len(), MAX_TEXT_BYTES)?;
                }
                check_exec(exec.as_ref())?;
                if let Some(fields) = fields {
                    check_fields(fields)?;
                }
                if let Some(args) = args {
                    check_args(args)?;
                }
                if let Some(env) = env {
                    check_env(env)?;
                }
                if let Some(agent_type) = agent_type {
                    label("agent_type", agent_type)?;
                }
                if let Some(id) = id {
                    label("id", id)?;
                }
                Ok(())
            }
            AgentMsg::Agents { list, .. } | AgentMsg::AgentsMore { list, .. } => {
                list.iter().try_for_each(check_row)
            }
            AgentMsg::AgentInfo {
                id,
                agent_type,
                name,
                exec,
                fields,
                args,
                env_keys,
                availability,
                ..
            } => {
                label("id", id)?;
                label("agent_type", agent_type)?;
                bound("name", name.len(), MAX_TEXT_BYTES)?;
                check_exec(exec.as_ref())?;
                check_fields(fields)?;
                check_args(args)?;
                count("env_keys", env_keys.len(), MAX_ENV_KEYS)?;
                for key in env_keys {
                    bound("env_keys", key.len(), MAX_ENV_KEY_BYTES)?;
                }
                check_availability(availability)
            }
            AgentMsg::AgentAdded { id, availability } => {
                label("id", id)?;
                check_availability(availability)
            }
            AgentMsg::AgentChanged { id, changed } => {
                label("id", id)?;
                count("changed", changed.len(), MAX_CHANGED)?;
                changed.iter().try_for_each(|name| label("changed", name))
            }
            AgentMsg::Error { code, detail } => {
                label("code", code)?;
                if let Some(detail) = detail {
                    bound("detail", detail.len(), MAX_DETAIL_BYTES)?;
                }
                Ok(())
            }
            AgentMsg::AgentSessionNew {
                agent,
                cwd,
                branch,
                name,
                ..
            } => {
                label("agent", agent)?;
                bound("cwd", cwd.len(), MAX_PATH_BYTES)?;
                if let Some(branch) = branch {
                    bound("branch", branch.len(), MAX_TEXT_BYTES)?;
                }
                if let Some(name) = name {
                    bound("name", name.len(), MAX_TEXT_BYTES)?;
                }
                Ok(())
            }
            AgentMsg::AgentSessionAttach { session, agent, .. } => {
                bound("session", session.len(), MAX_TEXT_BYTES)?;
                if let Some(agent) = agent {
                    label("agent", agent)?;
                }
                Ok(())
            }
            AgentMsg::AgentSessionList { agent, .. } => match agent {
                Some(agent) => label("agent", agent),
                None => Ok(()),
            },
            AgentMsg::AgentSessionShow { session }
            | AgentMsg::AgentSessionInterrupt { session }
            | AgentMsg::AgentSessionStop { session } => {
                bound("session", session.len(), MAX_TEXT_BYTES)
            }
            AgentMsg::AgentSessionSend { session, data, .. } => {
                bound("session", session.len(), MAX_TEXT_BYTES)?;
                bound("data", data.len(), MAX_SEND_BLOCK_BYTES)
            }
            AgentMsg::AgentSessionSendMore { data, .. } => {
                bound("data", data.len(), MAX_SEND_BLOCK_BYTES)
            }
            AgentMsg::AgentSessionStarted {
                id,
                name,
                session,
                native_id,
                ..
            } => {
                label("id", id)?;
                bound("name", name.len(), MAX_TEXT_BYTES)?;
                label("session", session)?;
                if let Some(native_id) = native_id {
                    bound("native_id", native_id.len(), MAX_TEXT_BYTES)?;
                }
                Ok(())
            }
            AgentMsg::AgentSessionResumed { id, session, .. } => {
                label("id", id)?;
                label("session", session)
            }
            AgentMsg::AgentSessions {
                holder,
                list,
                saved,
                warnings,
                ..
            } => {
                label("holder", holder)?;
                list.iter().try_for_each(check_session_row)?;
                saved.iter().try_for_each(check_saved_row)?;
                warnings.iter().try_for_each(|warning| {
                    label("warnings.agent", &warning.agent)?;
                    label("warnings.code", &warning.code)?;
                    bound("warnings.detail", warning.detail.len(), MAX_PATH_BYTES)
                })
            }
            AgentMsg::AgentSessionsMore { list, saved, .. } => {
                list.iter().try_for_each(check_session_row)?;
                saved.iter().try_for_each(check_saved_row)
            }
            AgentMsg::AgentSessionInfo {
                record, clients, ..
            } => {
                check_session_row(record)?;
                clients.iter().try_for_each(check_client_row)
            }
            AgentMsg::AgentSessionInfoMore { clients, .. } => {
                clients.iter().try_for_each(check_client_row)
            }
            AgentMsg::AgentSessionSent { id, .. } | AgentMsg::AgentSessionInterrupted { id } => {
                label("id", id)
            }
            AgentMsg::AgentSessionStopped { id, session, .. } => {
                label("id", id)?;
                label("session", session)
            }
        }
    }
}

/// Check one row of a session list or a show answer.
fn check_session_row(row: &AgentSessionEntry) -> Result<(), AgentMsgError> {
    label("id", &row.id)?;
    bound("name", row.name.len(), MAX_TEXT_BYTES)?;
    label("agent", &row.agent)?;
    bound("agent_name", row.agent_name.len(), MAX_TEXT_BYTES)?;
    label("type", &row.agent_type)?;
    bound("directory", row.directory.len(), MAX_PATH_BYTES)?;
    if let Some(branch) = &row.branch {
        bound("branch", branch.len(), MAX_TEXT_BYTES)?;
    }
    label("creator_short_id", &row.creator_short_id)?;
    bound("creator_name", row.creator_name.len(), MAX_TEXT_BYTES)?;
    label("state", &row.state)?;
    if let Some(session) = &row.session {
        label("session", session)?;
    }
    if let Some(native_id) = &row.native_id {
        bound("native_id", native_id.len(), MAX_TEXT_BYTES)?;
    }
    Ok(())
}

/// Check one saved session row.
fn check_saved_row(row: &SavedSessionEntry) -> Result<(), AgentMsgError> {
    label("saved.agent", &row.agent)?;
    label("saved.type", &row.agent_type)?;
    bound("saved.native_id", row.native_id.len(), MAX_TEXT_BYTES)?;
    if let Some(directory) = &row.directory {
        bound("saved.directory", directory.len(), MAX_PATH_BYTES)?;
    }
    Ok(())
}

/// Check one attached client of a show answer.
fn check_client_row(row: &TerminalClientEntry) -> Result<(), AgentMsgError> {
    label("clients.short_id", &row.short_id)?;
    bound("clients.name", row.name.len(), MAX_TEXT_BYTES)?;
    label("clients.kind", &row.kind)
}

/// One item of a session list part: a row of a record or a saved row.
#[derive(Clone)]
enum ListItem {
    /// A row of a record. The box keeps the two items close in size.
    Row(Box<AgentSessionEntry>),
    /// A saved session of a store.
    Saved(SavedSessionEntry),
}

/// The CBOR length of one serializable value, with no bound check.
fn value_len<T: Serialize>(value: &T) -> Result<usize, AgentMsgError> {
    let mut body = Vec::new();
    ciborium::into_writer(value, &mut body).map_err(|error| AgentMsgError::Encode {
        detail: error.to_string(),
    })?;
    Ok(body.len())
}

/// Pack items into parts whose bodies each fill at most one frame.
///
/// `frame` is the length of the largest empty part, and `reserve` the
/// room that the heads of its lists take. An item over one body by
/// itself fails the split.
fn pack<T>(
    items: Vec<T>,
    frame: usize,
    item_len: impl Fn(&T) -> Result<usize, AgentMsgError>,
) -> Result<Vec<Vec<T>>, AgentMsgError> {
    let mut parts: Vec<Vec<T>> = vec![Vec::new()];
    let mut used = frame;
    for item in items {
        let len = item_len(&item)?;
        if frame + len > MAX_BODY_BYTES {
            return Err(AgentMsgError::BodyTooLong { len: frame + len });
        }
        let current = parts.last().map_or(0, Vec::len);
        if current > 0 && used + len > MAX_BODY_BYTES {
            parts.push(Vec::new());
            used = frame;
        }
        used += len;
        if let Some(part) = parts.last_mut() {
            part.push(item);
        }
    }
    Ok(parts)
}

/// Split a prompt into the bodies of `agent_session_send` and its parts.
///
/// The first body is `agent_session_send` with the selector and the paste
/// flag. Each later body is `agent_session_send_more`. Each body carries
/// at most [`MAX_SEND_BLOCK_BYTES`] prompt bytes, in order, and every body
/// but the last carries `more: true`. An empty prompt gives one body. A
/// prompt over [`MAX_PROMPT_BYTES`] gives the field error `data`.
pub fn split_send(session: &str, data: &[u8], paste: bool) -> Result<Vec<Vec<u8>>, AgentMsgError> {
    bound("data", data.len(), MAX_PROMPT_BYTES)?;
    let blocks: Vec<&[u8]> = if data.is_empty() {
        vec![data]
    } else {
        data.chunks(MAX_SEND_BLOCK_BYTES).collect()
    };
    let last = blocks.len() - 1;
    blocks
        .into_iter()
        .enumerate()
        .map(|(index, block)| {
            let more = index < last;
            let msg = if index == 0 {
                AgentMsg::AgentSessionSend {
                    session: session.to_string(),
                    data: block.to_vec(),
                    more,
                    paste,
                }
            } else {
                AgentMsg::AgentSessionSendMore {
                    data: block.to_vec(),
                    more,
                }
            };
            encode(&msg)
        })
        .collect()
}

/// Split a session list into the bodies of its parts.
///
/// The first part is `agent_sessions` with the holder state and the
/// warnings, and each later part is `agent_sessions_more`. The rows come
/// first, then the saved sessions, in order. Every part but the last
/// carries `more: true`, and each body fills at most one frame. An empty
/// list gives one part with no row.
pub fn split_sessions(
    holder: &str,
    rows: Vec<AgentSessionEntry>,
    saved: Vec<SavedSessionEntry>,
    warnings: Vec<StoreWarning>,
) -> Result<Vec<Vec<u8>>, AgentMsgError> {
    let first_empty = AgentMsg::AgentSessions {
        holder: holder.to_string(),
        list: Vec::new(),
        saved: Vec::new(),
        warnings: warnings.clone(),
        more: false,
    };
    // Two list heads of the largest form, and the room of `more: true`.
    let frame = encode(&first_empty)?.len() + 2 * LIST_HEAD_RESERVE;
    let items: Vec<ListItem> = rows
        .into_iter()
        .map(|row| ListItem::Row(Box::new(row)))
        .chain(saved.into_iter().map(ListItem::Saved))
        .collect();
    let parts = pack(items, frame, |item| match item {
        ListItem::Row(row) => value_len(row),
        ListItem::Saved(row) => value_len(row),
    })?;
    let last = parts.len() - 1;
    let mut warnings = Some(warnings);
    parts
        .into_iter()
        .enumerate()
        .map(|(index, items)| {
            let more = index < last;
            let mut list = Vec::new();
            let mut saved = Vec::new();
            for item in items {
                match item {
                    ListItem::Row(row) => list.push(*row),
                    ListItem::Saved(row) => saved.push(row),
                }
            }
            let msg = if index == 0 {
                AgentMsg::AgentSessions {
                    holder: holder.to_string(),
                    list,
                    saved,
                    warnings: warnings.take().unwrap_or_default(),
                    more,
                }
            } else {
                AgentMsg::AgentSessionsMore { list, saved, more }
            };
            encode(&msg)
        })
        .collect()
}

/// Split a show answer into the bodies of its parts.
///
/// The first part is `agent_session_info` with the record, and each later
/// part is `agent_session_info_more`. The clients keep their order.
pub fn split_session_info(
    record: AgentSessionEntry,
    clients: Vec<TerminalClientEntry>,
) -> Result<Vec<Vec<u8>>, AgentMsgError> {
    let first_empty = AgentMsg::AgentSessionInfo {
        record: record.clone(),
        clients: Vec::new(),
        more: false,
    };
    let frame = encode(&first_empty)?.len() + LIST_HEAD_RESERVE;
    let parts = pack(clients, frame, value_len)?;
    let last = parts.len() - 1;
    let mut record = Some(record);
    parts
        .into_iter()
        .enumerate()
        .map(|(index, clients)| {
            let more = index < last;
            let msg = match (index, record.take()) {
                (0, Some(record)) => AgentMsg::AgentSessionInfo {
                    record,
                    clients,
                    more,
                },
                _ => AgentMsg::AgentSessionInfoMore { clients, more },
            };
            encode(&msg)
        })
        .collect()
}

/// Check one row of a listing.
fn check_row(row: &AgentRow) -> Result<(), AgentMsgError> {
    label("id", &row.id)?;
    label("type", &row.agent_type)?;
    bound("name", row.name.len(), MAX_TEXT_BYTES)?;
    check_availability(&row.availability)
}

/// Check one probe result.
fn check_availability(availability: &Availability) -> Result<(), AgentMsgError> {
    label("availability.state", &availability.state)?;
    if let Some(path) = &availability.path {
        bound("availability.path", path.len(), MAX_PATH_BYTES)?;
    }
    if let Some(version) = &availability.version {
        bound("availability.version", version.len(), MAX_TEXT_BYTES)?;
    }
    if let Some(cause) = &availability.cause {
        label("availability.cause", cause)?;
    }
    Ok(())
}

/// Check an executable path.
fn check_exec(exec: Option<&String>) -> Result<(), AgentMsgError> {
    match exec {
        Some(exec) => bound("exec", exec.len(), MAX_PATH_BYTES),
        None => Ok(()),
    }
}

/// Check the typed fields of a message.
fn check_fields(fields: &BTreeMap<String, String>) -> Result<(), AgentMsgError> {
    count("fields", fields.len(), MAX_FIELDS)?;
    for (name, value) in fields {
        label("fields", name)?;
        bound("fields", value.len(), MAX_PATH_BYTES)?;
    }
    Ok(())
}

/// Check the launch arguments of a message.
fn check_args(args: &[String]) -> Result<(), AgentMsgError> {
    count("args", args.len(), MAX_ARGS)?;
    args.iter()
        .try_for_each(|arg| bound("args", arg.len(), MAX_ARG_BYTES))
}

/// Check the environment of a message.
fn check_env(env: &BTreeMap<String, String>) -> Result<(), AgentMsgError> {
    count("env", env.len(), MAX_ENV_KEYS)?;
    for (key, value) in env {
        bound("env", key.len(), MAX_ENV_KEY_BYTES)?;
        bound("env", value.len(), MAX_ENV_VALUE_BYTES)?;
    }
    Ok(())
}

/// Why a message did not encode or decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentMsgError {
    /// The body passes the frame bound.
    #[error("the body holds {len} bytes, the limit is {MAX_BODY_BYTES}")]
    BodyTooLong {
        /// The length of the body.
        len: usize,
    },
    /// A field passes its bound.
    #[error("the field {field} holds {len} bytes, the limit is {max}")]
    FieldTooLong {
        /// The name of the field.
        field: &'static str,
        /// The length of the field.
        len: usize,
        /// The bound of the field.
        max: usize,
    },
    /// A list or a map holds too many items.
    #[error("the field {field} holds {count} items, the limit is {max}")]
    TooMany {
        /// The name of the field.
        field: &'static str,
        /// The count of the items.
        count: usize,
        /// The bound of the field.
        max: usize,
    },
    /// The body is no message of this protocol.
    #[error("the body does not decode: {detail}")]
    Decode {
        /// What the decoder reported.
        detail: String,
    },
    /// The message did not encode.
    #[error("the message does not encode: {detail}")]
    Encode {
        /// What the encoder reported.
        detail: String,
    },
}

impl AgentMsgError {
    /// The name of the field that broke its bound, when one did.
    pub fn field(&self) -> Option<&'static str> {
        match self {
            AgentMsgError::FieldTooLong { field, .. } | AgentMsgError::TooMany { field, .. } => {
                Some(field)
            }
            _ => None,
        }
    }
}

/// Check one text label against [`MAX_LABEL_BYTES`].
fn label(field: &'static str, value: &str) -> Result<(), AgentMsgError> {
    bound(field, value.len(), MAX_LABEL_BYTES)
}

/// Check one field length against its bound.
fn bound(field: &'static str, len: usize, max: usize) -> Result<(), AgentMsgError> {
    if len > max {
        return Err(AgentMsgError::FieldTooLong { field, len, max });
    }
    Ok(())
}

/// Check one item count against its bound.
fn count(field: &'static str, count: usize, max: usize) -> Result<(), AgentMsgError> {
    if count > max {
        return Err(AgentMsgError::TooMany { field, count, max });
    }
    Ok(())
}

/// Encode one message as a CBOR body.
///
/// The call refuses a message over a bound, so no oversize body reaches
/// the wire.
pub fn encode(msg: &AgentMsg) -> Result<Vec<u8>, AgentMsgError> {
    msg.check()?;
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| AgentMsgError::Encode {
        detail: error.to_string(),
    })?;
    if body.len() > MAX_BODY_BYTES {
        return Err(AgentMsgError::BodyTooLong { len: body.len() });
    }
    Ok(body)
}

/// Decode one message from a CBOR body.
///
/// The body comes from the peer. The call checks the length of the body
/// before it reads, and it checks every field bound after it reads. The
/// body holds exactly one CBOR value: a byte after it fails the decode.
pub fn decode(body: &[u8]) -> Result<AgentMsg, AgentMsgError> {
    let msg = decode_unchecked(body)?;
    msg.check()?;
    Ok(msg)
}

/// Decode one message from a CBOR body, without the field bounds.
///
/// The call checks the length of the body and the trailing bytes, as
/// [`decode`] does. The caller runs [`AgentMsg::check`] next. A Target
/// thus answers a request over a bound with an error and keeps the
/// Session.
pub(crate) fn decode_unchecked(body: &[u8]) -> Result<AgentMsg, AgentMsgError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(AgentMsgError::BodyTooLong { len: body.len() });
    }
    let mut reader = std::io::Cursor::new(body);
    let msg: AgentMsg =
        ciborium::de::from_reader_with_recursion_limit(&mut reader, CBOR_RECURSION_LIMIT).map_err(
            |error| AgentMsgError::Decode {
                detail: error.to_string(),
            },
        )?;
    let read = usize::try_from(reader.position()).unwrap_or(usize::MAX);
    if read != body.len() {
        return Err(AgentMsgError::Decode {
            detail: format!(
                "{} bytes follow the message",
                body.len().saturating_sub(read)
            ),
        });
    }
    Ok(msg)
}

/// The length of one message in a CBOR body, in bytes, with no bound
/// check.
fn cbor_len(msg: &AgentMsg) -> Option<usize> {
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).ok()?;
    Some(body.len())
}

/// Whether one entry fits one frame body on the wire.
///
/// Two messages carry a whole entry. The `agent_add` request carries the
/// environment values. The `agent_info` answer carries the keys and the
/// probe result; the check gives it the largest probe result. Both must
/// fit [`MAX_BODY_BYTES`].
pub(crate) fn entry_fits(entry: &AgentEntry) -> bool {
    let add = AgentMsg::AgentAdd {
        id: entry.id.clone(),
        agent_type: entry.agent_type.as_word().to_string(),
        name: entry.name.clone(),
        exec: entry.exec.clone(),
        fields: entry.fields.clone(),
        args: entry.args.clone(),
        env: entry.env.clone(),
    };
    let largest = Availability {
        state: "unavailable".to_string(),
        path: Some("p".repeat(MAX_PATH_BYTES)),
        version: Some("v".repeat(MAX_TEXT_BYTES)),
        cause: Some("c".repeat(MAX_LABEL_BYTES)),
    };
    let info = AgentMsg::AgentInfo {
        id: entry.id.clone(),
        agent_type: entry.agent_type.as_word().to_string(),
        name: entry.name.clone(),
        exec: entry.exec.clone(),
        fields: entry.fields.clone(),
        args: entry.args.clone(),
        env_keys: entry.env.keys().cloned().collect(),
        created: entry.created,
        availability: largest,
    };
    [add, info]
        .iter()
        .all(|msg| cbor_len(msg).is_some_and(|len| len <= MAX_BODY_BYTES))
}

/// The length of one row in a CBOR body, in bytes.
fn row_len(row: &AgentRow) -> Result<usize, AgentMsgError> {
    let mut body = Vec::new();
    ciborium::into_writer(row, &mut body).map_err(|error| AgentMsgError::Encode {
        detail: error.to_string(),
    })?;
    Ok(body.len())
}

/// Split the rows of a listing into the bodies of its parts.
///
/// The first part is `agents`, each later part `agents_more`. Every part
/// but the last carries `more: true`. Each body fills at most
/// [`MAX_BODY_BYTES`]. An empty listing gives one `agents` part with no
/// row.
pub fn split_listing(rows: Vec<AgentRow>) -> Result<Vec<Vec<u8>>, AgentMsgError> {
    // The map around the list of the larger part, with the head of the
    // list kept free.
    let empty = AgentMsg::AgentsMore {
        list: Vec::new(),
        more: false,
    };
    let frame = encode(&empty)?.len() + LIST_HEAD_RESERVE;
    let mut parts: Vec<Vec<AgentRow>> = vec![Vec::new()];
    let mut used = frame;
    for row in rows {
        let len = row_len(&row)?;
        if frame + len > MAX_BODY_BYTES {
            return Err(AgentMsgError::BodyTooLong { len: frame + len });
        }
        let current = parts.last().map_or(0, Vec::len);
        if current > 0 && used + len > MAX_BODY_BYTES {
            parts.push(Vec::new());
            used = frame;
        }
        used += len;
        if let Some(part) = parts.last_mut() {
            part.push(row);
        }
    }
    let last = parts.len() - 1;
    parts
        .into_iter()
        .enumerate()
        .map(|(index, list)| {
            let more = index < last;
            let msg = if index == 0 {
                AgentMsg::Agents { list, more }
            } else {
                AgentMsg::AgentsMore { list, more }
            };
            encode(&msg)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One probe result for the cases.
    fn available() -> Availability {
        Availability {
            state: "available".to_string(),
            path: Some("/home/user/.local/bin/codex".to_string()),
            version: Some("codex-cli 0.160.0".to_string()),
            cause: None,
        }
    }

    /// One row of a listing.
    fn row(index: usize) -> AgentRow {
        AgentRow {
            id: format!("agent-{index:04}"),
            agent_type: "codex".to_string(),
            name: format!("Agent number {index}"),
            availability: available(),
        }
    }

    /// Every message of the stream survives the encode and the decode.
    ///
    /// Falsification: drop the `env_keys` field from the encode of
    /// `agent_info`. The answer then decodes without the keys, and the
    /// test goes RED.
    #[test]
    fn every_message_round_trips() {
        let env = BTreeMap::from([("TOKEN".to_string(), "secret".to_string())]);
        let fields = BTreeMap::from([("home".to_string(), "/h".to_string())]);
        let messages = [
            AgentMsg::AgentList {},
            AgentMsg::AgentShow {
                id: "codex-work".into(),
            },
            AgentMsg::AgentAdd {
                id: "codex-work".into(),
                agent_type: "codex".into(),
                name: "Codex (work)".into(),
                exec: Some("/usr/bin/codex".into()),
                fields: fields.clone(),
                args: vec!["--model".into(), "gpt-5".into()],
                env: env.clone(),
            },
            AgentMsg::AgentSet {
                agent: "codex-work".into(),
                name: Some("New".into()),
                exec: Some(String::new()),
                fields: Some(fields.clone()),
                args: Some(Vec::new()),
                env: Some(env),
                agent_type: None,
                id: None,
            },
            AgentMsg::AgentSet {
                agent: "codex-work".into(),
                name: None,
                exec: None,
                fields: None,
                args: None,
                env: None,
                agent_type: Some("claude".into()),
                id: Some("other".into()),
            },
            AgentMsg::AgentRemove {
                id: "codex-work".into(),
            },
            AgentMsg::Agents {
                list: vec![row(1), row(2)],
                more: true,
            },
            AgentMsg::AgentsMore {
                list: vec![row(3)],
                more: false,
            },
            AgentMsg::AgentInfo {
                id: "codex-work".into(),
                agent_type: "codex".into(),
                name: "Codex (work)".into(),
                exec: None,
                fields,
                args: vec!["--model".into()],
                env_keys: vec!["TOKEN".into()],
                created: 1_761_955_200,
                availability: available(),
            },
            AgentMsg::AgentAdded {
                id: "codex-work".into(),
                availability: available(),
            },
            AgentMsg::AgentChanged {
                id: "codex-work".into(),
                changed: vec!["profile".into()],
            },
            AgentMsg::AgentRemoved {
                id: "codex-work".into(),
            },
            AgentMsg::Error {
                code: "unknown_agent".into(),
                detail: Some("claude-1".into()),
            },
        ];
        for message in messages {
            let body = encode(&message).expect("the message encodes");
            assert_eq!(decode(&body).expect("the body decodes"), message);
        }
        let body = encode(&AgentMsg::AgentList {}).expect("the list encodes");
        let mut longer = body.clone();
        longer.push(0);
        assert!(decode(&longer).is_err(), "a byte after the message fails");
        assert!(decode(&[0x01]).is_err(), "a body that is no map fails");
    }

    /// One row of a session list.
    fn session_row(index: usize) -> AgentSessionEntry {
        AgentSessionEntry {
            id: format!("{index:08x}"),
            name: format!("task-{index}"),
            agent: "codex-work".to_string(),
            agent_name: "Codex (work)".to_string(),
            agent_type: "codex".to_string(),
            directory: "/home/user/src/looptier".to_string(),
            branch: Some("main".to_string()),
            created: 1_794_000_000_000,
            creator_short_id: "cccccccc".to_string(),
            creator_name: "desk".to_string(),
            state: "running".to_string(),
            session: Some("5e551010".to_string()),
            pid: Some(4242),
            started: Some(1_794_000_000_000),
            attached: 1,
            native_id: Some("019a2b3c-0000-4000-8000-000000000000".to_string()),
        }
    }

    /// One attached client of a show answer.
    fn client(index: u32) -> TerminalClientEntry {
        TerminalClientEntry {
            client: index,
            short_id: "cccccccc".to_string(),
            name: "desk".to_string(),
            attached: 1_794_000_000_000,
            kind: "control".to_string(),
        }
    }

    /// Every session message round-trips with its bounds, and the long
    /// answers split into parts.
    ///
    /// A send of an older Controller has no `paste` field, and it decodes
    /// with `paste: false`.
    ///
    /// The body is a CBOR map with the fields `type`, `session`, `data`,
    /// and `more` alone.
    ///
    /// Falsification: drop the serde default of `paste` in
    /// `AgentSessionSend`. The body then does not decode, and the test
    /// goes RED.
    #[test]
    fn a_send_without_the_paste_field_decodes_as_false() {
        use ciborium::value::Value;
        let text = |text: &str| Value::Text(text.to_string());
        let map = Value::Map(vec![
            (text("type"), text("agent_session_send")),
            (text("session"), text("task-1")),
            (text("data"), Value::Bytes(b"hi".to_vec())),
            (text("more"), Value::Bool(false)),
        ]);
        let mut body = Vec::new();
        ciborium::into_writer(&map, &mut body).expect("the map encodes");
        assert_eq!(
            decode(&body),
            Ok(AgentMsg::AgentSessionSend {
                session: "task-1".to_string(),
                data: b"hi".to_vec(),
                more: false,
                paste: false,
            })
        );
    }

    /// Each message of the session part of the stream survives the encode
    /// and the decode. A session name over 256 bytes and a prompt block
    /// over 32 768 bytes fail the encode. 2 000 rows and 2 000 saved
    /// sessions split into `agent_sessions` and `agent_sessions_more`
    /// parts, each inside one body. The parts join to the input in order.
    /// 3 000 clients split a show answer the same way. A session request
    /// is a request, and an answer is not.
    ///
    /// Falsification: drop `saved` from the parts of `split_sessions`. The
    /// joined saved list is then empty, and the test goes RED.
    #[test]
    fn each_session_message_round_trips() {
        let messages = [
            AgentMsg::AgentSessionNew {
                agent: "codex-work".into(),
                cwd: "/work".into(),
                branch: Some("main".into()),
                name: Some("task-1".into()),
                cols: 80,
                rows: 24,
                attach: true,
            },
            AgentMsg::AgentSessionAttach {
                session: "@019a".into(),
                agent: Some("codex-work".into()),
                cols: Some(80),
                rows: None,
                control: false,
            },
            AgentMsg::AgentSessionList {
                agent: None,
                all: true,
            },
            AgentMsg::AgentSessionShow {
                session: "$0a1b2c3d".into(),
            },
            AgentMsg::AgentSessionSend {
                session: "task-1".into(),
                data: vec![b'x'; MAX_SEND_BLOCK_BYTES],
                more: true,
                paste: true,
            },
            AgentMsg::AgentSessionSendMore {
                data: b"rest".to_vec(),
                more: false,
            },
            AgentMsg::AgentSessionInterrupt {
                session: "task-1".into(),
            },
            AgentMsg::AgentSessionStop {
                session: "task-1".into(),
            },
            AgentMsg::AgentSessionStarted {
                id: "0a1b2c3d".into(),
                name: "task-1".into(),
                session: "5e551010".into(),
                pane: 3,
                native_id: None,
            },
            AgentMsg::AgentSessionResumed {
                id: "0a1b2c3d".into(),
                session: "5e551011".into(),
                pane: 4,
                resumed: true,
            },
            AgentMsg::AgentSessions {
                holder: "running".into(),
                list: vec![session_row(1)],
                saved: vec![SavedSessionEntry {
                    agent: "codex-work".into(),
                    agent_type: "codex".into(),
                    native_id: "019a".into(),
                    directory: None,
                    created: Some(1),
                }],
                warnings: vec![StoreWarning {
                    agent: "pi-1".into(),
                    code: "store_unreadable".into(),
                    detail: "/h/pi/sessions".into(),
                }],
                more: false,
            },
            AgentMsg::AgentSessionsMore {
                list: vec![session_row(2)],
                saved: Vec::new(),
                more: false,
            },
            AgentMsg::AgentSessionInfo {
                record: session_row(1),
                clients: vec![client(1)],
                more: true,
            },
            AgentMsg::AgentSessionInfoMore {
                clients: vec![client(2)],
                more: false,
            },
            AgentMsg::AgentSessionSent {
                id: "0a1b2c3d".into(),
                bytes: 14,
            },
            AgentMsg::AgentSessionInterrupted {
                id: "0a1b2c3d".into(),
            },
            AgentMsg::AgentSessionStopped {
                id: "0a1b2c3d".into(),
                session: "5e551010".into(),
                end: Some(SessionEnd::RunningPid(4242)),
            },
            AgentMsg::AgentSessionStopped {
                id: "0a1b2c3d".into(),
                session: String::new(),
                end: None,
            },
        ];
        for message in messages {
            let body = encode(&message)
                .unwrap_or_else(|error| panic!("{} encodes: {error}", message.kind()));
            assert_eq!(decode(&body).expect("the body decodes"), message);
            assert_eq!(
                message.is_session_request(),
                message.kind().starts_with("agent_session_")
                    && !message.kind().ends_with("_more")
                    && [
                        "agent_session_new",
                        "agent_session_attach",
                        "agent_session_list",
                        "agent_session_show",
                        "agent_session_send",
                        "agent_session_interrupt",
                        "agent_session_stop"
                    ]
                    .contains(&message.kind()),
                "{}",
                message.kind()
            );
        }
        let long_name = AgentMsg::AgentSessionShow {
            session: "n".repeat(MAX_TEXT_BYTES + 1),
        };
        assert_eq!(
            encode(&long_name).expect_err("too long").field(),
            Some("session")
        );
        let big = AgentMsg::AgentSessionSend {
            session: "task-1".into(),
            data: vec![b'x'; MAX_SEND_BLOCK_BYTES + 1],
            more: false,
            paste: false,
        };
        assert_eq!(encode(&big).expect_err("too long").field(), Some("data"));
        let text = format!(
            "{:?}",
            AgentMsg::AgentSessionSend {
                session: "task-1".into(),
                data: b"secret-prompt".to_vec(),
                more: false,
                paste: false,
            }
        );
        assert!(!text.contains("secret"), "{text}");

        let rows: Vec<AgentSessionEntry> = (0..2_000).map(session_row).collect();
        let saved: Vec<SavedSessionEntry> = (0..2_000)
            .map(|index| SavedSessionEntry {
                agent: "codex-work".into(),
                agent_type: "codex".into(),
                native_id: format!("019a2b3c-0000-4000-8000-{index:012}"),
                directory: Some("/home/user/src/looptier".into()),
                created: Some(1_794_000_000_000),
            })
            .collect();
        let bodies =
            split_sessions("running", rows.clone(), saved.clone(), Vec::new()).expect("the split");
        assert!(bodies.len() > 2, "the list needs more than two bodies");
        let mut joined_rows = Vec::new();
        let mut joined_saved = Vec::new();
        let last = bodies.len() - 1;
        for (index, body) in bodies.iter().enumerate() {
            assert!(body.len() <= MAX_BODY_BYTES, "body {index}: {}", body.len());
            let (list, part_saved, more) = match decode(body).expect("the part decodes") {
                AgentMsg::AgentSessions {
                    list, saved, more, ..
                } if index == 0 => (list, saved, more),
                AgentMsg::AgentSessionsMore { list, saved, more } if index > 0 => {
                    (list, saved, more)
                }
                other => panic!("part {index} is {}", other.kind()),
            };
            assert_eq!(more, index < last);
            joined_rows.extend(list);
            joined_saved.extend(part_saved);
        }
        assert_eq!(joined_rows, rows);
        assert_eq!(joined_saved, saved);
        let empty = split_sessions("absent", Vec::new(), Vec::new(), Vec::new()).expect("split");
        assert_eq!(empty.len(), 1);

        let clients: Vec<TerminalClientEntry> = (0..3_000).map(client).collect();
        let bodies = split_session_info(session_row(1), clients.clone()).expect("the split");
        assert!(bodies.len() > 1);
        let mut joined = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            assert!(body.len() <= MAX_BODY_BYTES);
            match decode(body).expect("the part decodes") {
                AgentMsg::AgentSessionInfo { clients, .. } if index == 0 => joined.extend(clients),
                AgentMsg::AgentSessionInfoMore { clients, .. } if index > 0 => {
                    joined.extend(clients)
                }
                other => panic!("part {index} is {}", other.kind()),
            }
        }
        assert_eq!(joined, clients);
    }

    /// One codex entry `edge-1` at the size bound.
    ///
    /// It holds `full` arguments of 4 096 bytes and one of `last` bytes.
    /// Its created time takes 5 CBOR bytes.
    fn edge(full: usize, last: usize) -> AgentEntry {
        let mut args = vec!["a".repeat(4_096); full];
        if last > 0 {
            args.push("a".repeat(last));
        }
        AgentEntry {
            id: "edge-1".to_string(),
            agent_type: crate::model::AgentType::Codex,
            name: "Edge".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args,
            env: BTreeMap::new(),
            created: 1_794_000_000,
        }
    }

    /// The `agent_add` form of an entry.
    fn add_of(entry: &AgentEntry) -> AgentMsg {
        AgentMsg::AgentAdd {
            id: entry.id.clone(),
            agent_type: entry.agent_type.as_word().to_string(),
            name: entry.name.clone(),
            exec: entry.exec.clone(),
            fields: entry.fields.clone(),
            args: entry.args.clone(),
            env: entry.env.clone(),
        }
    }

    /// The size rule measures the `agent_info` answer with the largest
    /// probe result too.
    ///
    /// 15 arguments of 4 096 bytes fit one body as an `agent_add`. The
    /// `agent_info` with the largest probe result does not fit, so the
    /// rule refuses the entry. Then take 14 such arguments. A last one of
    /// 3 575 bytes fits, and one of 3 576 bytes does not.
    ///
    /// Falsification: measure the `agent_add` alone, or give the probe
    /// result no path. The 15-argument entry then fits, and the test goes
    /// RED. Add 4 096 bytes of slack. The 3 576-byte entry then fits.
    #[test]
    fn the_info_side_of_the_size_rule() {
        let wide = edge(15, 0);
        let add = cbor_len(&add_of(&wide)).expect("the add encodes");
        assert!(add <= MAX_BODY_BYTES, "the add body fits: {add}");
        assert!(
            !entry_fits(&wide),
            "the info with the largest probe does not"
        );
        assert!(entry_fits(&edge(14, 3_575)), "3 575 bytes fit");
        assert!(!entry_fits(&edge(14, 3_576)), "3 576 bytes do not");
    }

    /// The `Debug` form names the message and its ID, and never an
    /// argument or an environment value.
    ///
    /// Falsification: derive `Debug` for `AgentMsg`. The text then holds
    /// the secret value, and the test goes RED.
    #[test]
    fn the_debug_form_hides_args_and_env_values() {
        let env = BTreeMap::from([("TOKEN".to_string(), "secret-env".to_string())]);
        let messages = [
            AgentMsg::AgentAdd {
                id: "a-1".into(),
                agent_type: "codex".into(),
                name: "A".into(),
                exec: None,
                fields: BTreeMap::new(),
                args: vec!["secret-arg".into()],
                env: env.clone(),
            },
            AgentMsg::AgentSet {
                agent: "a-1".into(),
                name: None,
                exec: None,
                fields: None,
                args: Some(vec!["secret-arg".into()]),
                env: Some(env),
                agent_type: None,
                id: None,
            },
        ];
        for message in messages {
            let text = format!("{message:?}");
            assert!(text.contains("a-1"), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
        let taken = AgentMsg::Error {
            code: lptr_ipc::ERR_DUPLICATE_NAME.to_string(),
            detail: Some("Secret Name".to_string()),
        };
        let text = format!("{taken:?}");
        assert!(!text.contains("Secret Name"), "{text}");
        assert!(text.contains("duplicate_name"), "{text}");
    }

    /// The `Debug` form of an attach request and of a start answer hides
    /// a native session ID.
    ///
    /// The attach request names a saved session by `@native-secret`. Its
    /// text shows the selector kind `native_id` and no part of the ID. An
    /// attach by a name shows the kind `name`, and not the name. The
    /// start answer and the parts of a list hold the native ID too. Their
    /// texts hold no part of it.
    ///
    /// Falsification: show the selector of `agent_session_attach` in the
    /// `Debug` form. The text then holds the native ID, and the test goes
    /// RED.
    #[test]
    fn the_debug_form_hides_a_native_session_id() {
        let attach = |selector: &str| AgentMsg::AgentSessionAttach {
            session: selector.into(),
            agent: Some("a-1".into()),
            cols: None,
            rows: None,
            control: false,
        };
        let by_native = format!("{:?}", attach("@native-secret"));
        assert!(!by_native.contains("secret"), "{by_native}");
        assert!(
            by_native.contains(r#"selector: "native_id""#),
            "{by_native}"
        );
        let by_name = format!("{:?}", attach("task-1"));
        assert!(by_name.contains(r#"selector: "name""#), "{by_name}");
        assert!(!by_name.contains("task-1"), "{by_name}");

        let saved = SavedSessionEntry {
            agent: "a-1".into(),
            agent_type: "codex".into(),
            native_id: "native-secret".into(),
            directory: None,
            created: None,
        };
        let answers = [
            AgentMsg::AgentSessionStarted {
                id: "0a1b2c3d".into(),
                name: "task-1".into(),
                session: "5e551010".into(),
                pane: 1,
                native_id: Some("native-secret".into()),
            },
            AgentMsg::AgentSessions {
                holder: "running".into(),
                list: Vec::new(),
                saved: vec![saved.clone()],
                warnings: Vec::new(),
                more: true,
            },
            AgentMsg::AgentSessionsMore {
                list: Vec::new(),
                saved: vec![saved],
                more: false,
            },
        ];
        for answer in answers {
            let text = format!("{answer:?}");
            assert!(!text.contains("secret"), "{text}");
        }
    }

    /// A request with 65 arguments fails the encode on the field `args`.
    ///
    /// Falsification: drop the count check of `check_args`. The encode
    /// then passes, and the test goes RED.
    #[test]
    fn an_oversized_request_fails_the_encode() {
        let request = AgentMsg::AgentAdd {
            id: "a-1".into(),
            agent_type: "codex".into(),
            name: "A".into(),
            exec: None,
            fields: BTreeMap::new(),
            args: vec!["a".into(); MAX_ARGS + 1],
            env: BTreeMap::new(),
        };
        let error = encode(&request).expect_err("the encode fails");
        assert_eq!(error.field(), Some("args"), "{error}");
        let long_name = AgentMsg::AgentAdd {
            id: "a-1".into(),
            agent_type: "codex".into(),
            name: "n".repeat(MAX_TEXT_BYTES + 1),
            exec: None,
            fields: BTreeMap::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        assert_eq!(
            encode(&long_name).expect_err("the encode fails").field(),
            Some("name")
        );
    }

    /// A long list splits into `agents` and `agents_more` parts.
    ///
    /// 2 000 rows need more than one body. Each body stays inside the
    /// frame bound, and the last carries `more: false`. The rows join to
    /// the whole list in order.
    ///
    /// Falsification: drop the size check of `split_listing`. The one
    /// body then passes the bound, and the encode fails RED.
    #[test]
    fn a_long_list_splits_into_agents_more() {
        let rows: Vec<AgentRow> = (0..2_000).map(row).collect();
        let bodies = split_listing(rows.clone()).expect("the split");
        assert!(bodies.len() > 1, "the list needs more than one body");
        let mut joined = Vec::new();
        let last = bodies.len() - 1;
        for (index, body) in bodies.iter().enumerate() {
            assert!(body.len() <= MAX_BODY_BYTES, "body {index}: {}", body.len());
            let (list, more) = match decode(body).expect("the part decodes") {
                AgentMsg::Agents { list, more } if index == 0 => (list, more),
                AgentMsg::AgentsMore { list, more } if index > 0 => (list, more),
                other => panic!("part {index} is {}", other.kind()),
            };
            assert_eq!(more, index < last, "part {index}");
            joined.extend(list);
        }
        assert_eq!(joined, rows);

        let empty = split_listing(Vec::new()).expect("the empty split");
        assert_eq!(
            empty
                .iter()
                .map(|body| decode(body).expect("decodes"))
                .collect::<Vec<_>>(),
            [AgentMsg::Agents {
                list: Vec::new(),
                more: false
            }]
        );
    }

    /// A prompt crosses the stream as one send and its parts, in order.
    ///
    /// A prompt of 70 000 bytes gives three bodies: one send and two
    /// parts. Each body carries at most 32 768 bytes. Every body but the
    /// last says `more`, and the blocks join to the prompt. The paste flag
    /// rides on the first body. An empty prompt gives one body. A prompt
    /// over 1 000 000 bytes gives the field error `data`.
    ///
    /// Falsification: let `split_send` put every block in a send body.
    /// The second body then decodes as a send, and the test goes RED.
    #[test]
    fn a_prompt_splits_into_send_parts() {
        let prompt: Vec<u8> = (0..70_000u32).map(|index| (index % 251) as u8).collect();
        let bodies = split_send("task-1", &prompt, true).expect("the split");
        assert_eq!(bodies.len(), 3);
        let mut joined = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            let more = index < 2;
            match decode(body).expect("the body decodes") {
                AgentMsg::AgentSessionSend {
                    session,
                    data,
                    more: got,
                    paste,
                } if index == 0 => {
                    assert_eq!(session, "task-1");
                    assert!(paste, "the paste flag rides on the send");
                    assert_eq!(got, more);
                    assert!(data.len() <= MAX_SEND_BLOCK_BYTES);
                    joined.extend(data);
                }
                AgentMsg::AgentSessionSendMore { data, more: got } if index > 0 => {
                    assert_eq!(got, more);
                    assert!(data.len() <= MAX_SEND_BLOCK_BYTES);
                    joined.extend(data);
                }
                other => panic!("body {index}: {}", other.kind()),
            }
        }
        assert_eq!(joined, prompt, "the blocks join to the prompt");
        let empty = split_send("task-1", b"", false).expect("the split");
        assert_eq!(empty.len(), 1);
        assert!(matches!(
            decode(&empty[0]),
            Ok(AgentMsg::AgentSessionSend { more: false, paste: false, ref data, .. }) if data.is_empty()
        ));
        let over = vec![b'x'; MAX_PROMPT_BYTES + 1];
        assert_eq!(
            split_send("task-1", &over, false)
                .expect_err("over the bound")
                .field(),
            Some("data")
        );
        assert_eq!(
            split_send("task-1", &over[1..], false)
                .expect("at the bound")
                .len(),
            31
        );
    }
}
