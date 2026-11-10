//! The errors of the agent capability and their IPC form.
//!
//! An error has one stable code and one detail text. The wire carries
//! the two as `error { code, detail? }`. [`ipc_error`] builds the IPC
//! error from the same two values and the ID of the request. A refusal
//! of the own Point and a refusal of a remote Point therefore render the
//! same line.

use std::collections::BTreeMap;

use lptr_ipc::IpcError;

use crate::model::ModelError;

/// The longest detail text of one error, in bytes.
///
/// A list of IDs or session names can pass it. The detail then ends with
/// `…` at a character boundary.
pub const MAX_DETAIL_BYTES: usize = 4_096;

/// The IPC code of a failed file operation of the registry.
pub const ERR_INTERNAL: &str = "internal_error";

/// Why an operation of the agent capability failed.
///
/// The `Debug` form of [`AgentError::DuplicateName`] hides the display
/// name.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// An Agent with the ID exists.
    #[error("an Agent with the ID {0} exists")]
    DuplicateAgent(String),
    /// Another Agent holds the display name, without case.
    #[error("an Agent named {0} exists")]
    DuplicateName(String),
    /// No Agent holds the ID.
    #[error("no Agent holds the ID {id}")]
    UnknownAgent {
        /// The ID of the request.
        id: String,
        /// The IDs of the registry, in file order.
        known: Vec<String>,
    },
    /// A session of the Agent runs.
    #[error("the Agent {id} has running sessions")]
    Busy {
        /// The ID of the Agent.
        id: String,
        /// The names of the running sessions.
        sessions: Vec<String>,
    },
    /// The type word is not a type of this build.
    #[error("the Agent type {0} is unknown")]
    UnknownType(String),
    /// A parameter breaks its rule. The value names the item.
    #[error("invalid parameter: {0}")]
    Invalid(String),
    /// The registry file does not parse.
    #[error("the registry {path} does not parse: {detail}")]
    RegistryInvalid {
        /// The path of the file.
        path: String,
        /// What the parser reported.
        detail: String,
    },
    /// A read or a write of the registry file failed.
    #[error("the registry {path} failed: {detail}")]
    Io {
        /// The path of the file.
        path: String,
        /// What the system reported.
        detail: String,
    },
}

impl std::fmt::Debug for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::DuplicateAgent(id) => f.debug_tuple("DuplicateAgent").field(id).finish(),
            AgentError::DuplicateName(_) => {
                f.debug_tuple("DuplicateName").field(&"[redacted]").finish()
            }
            AgentError::UnknownAgent { id, known } => f
                .debug_struct("UnknownAgent")
                .field("id", id)
                .field("known", known)
                .finish(),
            AgentError::Busy { id, sessions } => f
                .debug_struct("Busy")
                .field("id", id)
                .field("sessions", sessions)
                .finish(),
            AgentError::UnknownType(word) => f.debug_tuple("UnknownType").field(word).finish(),
            AgentError::Invalid(item) => f.debug_tuple("Invalid").field(item).finish(),
            AgentError::RegistryInvalid { path, detail } => f
                .debug_struct("RegistryInvalid")
                .field("path", path)
                .field("detail", detail)
                .finish(),
            AgentError::Io { path, detail } => f
                .debug_struct("Io")
                .field("path", path)
                .field("detail", detail)
                .finish(),
        }
    }
}

impl From<ModelError> for AgentError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::UnknownType(word) => AgentError::UnknownType(word),
            other => AgentError::Invalid(other.detail()),
        }
    }
}

impl AgentError {
    /// The stable code of the error. The IPC and the wire carry it
    /// unchanged.
    pub fn code(&self) -> &'static str {
        match self {
            AgentError::DuplicateAgent(_) => lptr_ipc::ERR_DUPLICATE_AGENT,
            AgentError::DuplicateName(_) => lptr_ipc::ERR_DUPLICATE_NAME,
            AgentError::UnknownAgent { .. } => lptr_ipc::ERR_UNKNOWN_AGENT,
            AgentError::Busy { .. } => lptr_ipc::ERR_AGENT_BUSY,
            AgentError::UnknownType(_) => lptr_ipc::ERR_UNKNOWN_TYPE,
            AgentError::Invalid(_) => lptr_ipc::ERR_INVALID_PARAMS,
            AgentError::RegistryInvalid { .. } => lptr_ipc::ERR_AGENT_REGISTRY_INVALID,
            AgentError::Io { .. } => ERR_INTERNAL,
        }
    }

    /// The detail text of the error, as the wire carries it.
    ///
    /// The text holds the one value of the code. That value is the ID, the
    /// name, the known IDs, or the session names. It can also be the type
    /// word, the item, or the path with the parse detail.
    pub fn detail(&self) -> String {
        let text = match self {
            AgentError::DuplicateAgent(id) => id.clone(),
            AgentError::DuplicateName(name) => name.clone(),
            AgentError::UnknownAgent { known, .. } => known.join(", "),
            AgentError::Busy { sessions, .. } => sessions.join(", "),
            AgentError::UnknownType(word) => word.clone(),
            AgentError::Invalid(item) => item.clone(),
            AgentError::RegistryInvalid { path, detail } | AgentError::Io { path, detail } => {
                format!("{path}: {detail}")
            }
        };
        cut_detail(text)
    }

    /// The IPC form of the error for the request of `id`.
    pub fn to_ipc(&self, id: Option<&str>) -> IpcError {
        ipc_error(self.code(), Some(&self.detail()), id)
    }
}

/// Cut a detail text to [`MAX_DETAIL_BYTES`] at a character boundary.
pub(crate) fn cut_detail(mut text: String) -> String {
    if text.len() <= MAX_DETAIL_BYTES {
        return text;
    }
    let mut cut = MAX_DETAIL_BYTES - '…'.len_utf8();
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    text.push('…');
    text
}

/// The text of an empty list in an error line.
const NONE_TEXT: &str = "-";

/// Build the IPC error of one agent error code.
///
/// `detail` is the detail text of the code. `id` is the Agent ID of the
/// request: the line of `unknown_agent` and `agent_busy` names it. The
/// local form and the relay of a remote answer call this function, so
/// both give the same line. A code outside the capability keeps its
/// code with the generic line of the Service.
pub fn ipc_error(code: &str, detail: Option<&str>, id: Option<&str>) -> IpcError {
    let detail = detail.unwrap_or_default();
    let id = id.unwrap_or_default();
    let listed = if detail.is_empty() { NONE_TEXT } else { detail };
    let (key, args): (&str, Vec<(&str, &str)>) = match code {
        lptr_ipc::ERR_DUPLICATE_AGENT => ("error-agent-duplicate", vec![("id", detail)]),
        lptr_ipc::ERR_DUPLICATE_NAME => ("error-agent-duplicate-name", vec![("name", detail)]),
        lptr_ipc::ERR_UNKNOWN_AGENT => ("error-agent-unknown", vec![("id", id), ("known", listed)]),
        lptr_ipc::ERR_AGENT_BUSY => ("error-agent-busy", vec![("id", id), ("sessions", listed)]),
        lptr_ipc::ERR_UNKNOWN_TYPE => ("error-agent-unknown-type", vec![("type", detail)]),
        lptr_ipc::ERR_INVALID_PARAMS => ("error-agent-invalid-params", vec![("detail", detail)]),
        lptr_ipc::ERR_AGENT_REGISTRY_INVALID => {
            ("error-agent-registry-invalid", vec![("detail", detail)])
        }
        _ => ("error-internal", vec![("detail", detail)]),
    };
    let args: BTreeMap<String, String> = args
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    IpcError::with_args(code, key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `Debug` form of a duplicate name hides the display name.
    ///
    /// Falsification: derive `Debug` for `AgentError`. The name then
    /// shows, and the test goes RED.
    #[test]
    fn the_debug_form_of_a_duplicate_name_hides_the_name() {
        let text = format!("{:?}", AgentError::DuplicateName("Secret Name".to_string()));
        assert!(!text.contains("Secret Name"), "{text}");
        assert!(text.contains("DuplicateName"), "{text}");
    }

    /// Each error keeps its code, and its IPC form names its value.
    #[test]
    fn each_error_has_its_code_and_line_arguments() {
        let unknown = AgentError::UnknownAgent {
            id: "nothing".to_string(),
            known: vec!["claude-1".to_string(), "codex-work".to_string()],
        };
        let ipc = unknown.to_ipc(Some("nothing"));
        assert_eq!(ipc.code, "unknown_agent");
        assert_eq!(ipc.key, "error-agent-unknown");
        assert_eq!(ipc.args["id"], "nothing");
        assert_eq!(ipc.args["known"], "claude-1, codex-work");

        let none = AgentError::UnknownAgent {
            id: "x".to_string(),
            known: Vec::new(),
        };
        assert_eq!(none.to_ipc(Some("x")).args["known"], "-");

        let busy = AgentError::Busy {
            id: "codex-work".to_string(),
            sessions: vec!["task-1".to_string()],
        };
        assert_eq!(busy.code(), "agent_busy");
        assert_eq!(busy.to_ipc(Some("codex-work")).args["sessions"], "task-1");

        assert_eq!(
            AgentError::from(ModelError::Id).to_ipc(None).args["detail"],
            "id"
        );
        assert_eq!(
            AgentError::from(ModelError::UnknownType("gemini".into())).code(),
            "unknown_type"
        );
        let long = AgentError::Invalid("é".repeat(MAX_DETAIL_BYTES));
        let detail = long.detail();
        assert!(detail.len() <= MAX_DETAIL_BYTES, "{}", detail.len());
        assert!(detail.ends_with('…'));
    }
}
