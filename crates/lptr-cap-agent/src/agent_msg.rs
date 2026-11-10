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

use std::collections::BTreeMap;

use lptr_ipc::{AgentRow, Availability};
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
/// shows an argument or an environment value.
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
        }
    }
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
}
