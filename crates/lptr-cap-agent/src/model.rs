//! The Agent model: the types, the entry, the ID rule, the typed fields,
//! and the bounds.
//!
//! One table per type names the typed fields with their command-line
//! flag, their JSON name, and their kind. The command line, the checks
//! of the Service, and the launch of a later release read the same
//! table. Every check here is pure: it reads values and touches no file.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The longest Agent ID, in characters.
pub const MAX_ID_LEN: usize = 64;

/// The longest display name, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// The most launch arguments of one Agent.
pub const MAX_ARGS: usize = 64;

/// The longest launch argument, in bytes.
pub const MAX_ARG_BYTES: usize = 4_096;

/// The most environment keys of one Agent.
pub const MAX_ENV_KEYS: usize = 64;

/// The longest environment key, in bytes.
pub const MAX_ENV_KEY_BYTES: usize = 128;

/// The longest environment value, in bytes.
pub const MAX_ENV_VALUE_BYTES: usize = 4_096;

/// The longest path field, in bytes. The bound is the `PATH_MAX` of
/// Linux and macOS.
pub const MAX_PATH_BYTES: usize = 4_096;

/// The longest text field, in characters.
pub const MAX_TEXT_CHARS: usize = 64;

/// The longest model pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;

/// The values of the Claude Code permission mode.
///
/// The spelling is the one of Claude Code: the "Available modes" table
/// of `code.claude.com/docs/en/permission-modes`, read on 2026-11-09.
/// That table also lists `bypassPermissions`. It is left out on
/// purpose: such a start goes through a launch argument only.
pub const PERMISSION_MODES: &[&str] = &["default", "acceptEdits", "plan", "auto", "dontAsk"];

/// The values of the Pi thinking level.
///
/// `default` sends no flag at the launch. The other values are the
/// levels of `--thinking` in `packages/coding-agent/docs/cli.md` of
/// Pi, read on 2026-11-09.
pub const THINKING_LEVELS: &[&str] = &[
    "default", "off", "minimal", "low", "medium", "high", "xhigh", "max",
];

/// The kind of one typed field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// A path on the Point.
    Path,
    /// A short text, such as a profile name.
    Text,
    /// A model pattern: 1 to [`MAX_PATTERN_BYTES`] bytes, no control
    /// character.
    Pattern,
    /// One value of a fixed list.
    Select(&'static [&'static str]),
}

/// One typed field of an Agent type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// The command-line flag without its two hyphens, such as
    /// `codex-home`.
    pub flag: &'static str,
    /// The name of the field in the registry file and on the wire.
    pub json: &'static str,
    /// The kind of the value.
    pub kind: FieldKind,
}

/// The typed fields of `codex`.
const CODEX_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        flag: "codex-home",
        json: "home",
        kind: FieldKind::Path,
    },
    FieldSpec {
        flag: "profile",
        json: "profile",
        kind: FieldKind::Text,
    },
];

/// The typed fields of `claude`.
const CLAUDE_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        flag: "config-dir",
        json: "config_dir",
        kind: FieldKind::Path,
    },
    FieldSpec {
        flag: "permission-mode",
        json: "permission_mode",
        kind: FieldKind::Select(PERMISSION_MODES),
    },
];

/// The typed fields of `pi`.
const PI_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        flag: "agent-dir",
        json: "agent_dir",
        kind: FieldKind::Path,
    },
    FieldSpec {
        flag: "session-dir",
        json: "session_dir",
        kind: FieldKind::Path,
    },
    FieldSpec {
        flag: "provider",
        json: "provider",
        kind: FieldKind::Text,
    },
    FieldSpec {
        flag: "pi-model",
        json: "model",
        kind: FieldKind::Pattern,
    },
    FieldSpec {
        flag: "thinking",
        json: "thinking",
        kind: FieldKind::Select(THINKING_LEVELS),
    },
];

/// The typed fields of `opencode`.
const OPENCODE_FIELDS: &[FieldSpec] = &[FieldSpec {
    flag: "config-file",
    json: "config_file",
    kind: FieldKind::Path,
}];

/// The typed fields of every type, for the command line.
///
/// A flag that two types share appears once.
pub fn all_fields() -> Vec<&'static FieldSpec> {
    let mut all: Vec<&'static FieldSpec> = Vec::new();
    for spec in CODEX_FIELDS
        .iter()
        .chain(CLAUDE_FIELDS)
        .chain(PI_FIELDS)
        .chain(OPENCODE_FIELDS)
    {
        if !all.iter().any(|known| known.flag == spec.flag) {
            all.push(spec);
        }
    }
    all
}

/// The type of one Agent.
///
/// The five known types carry their executable, their version flag,
/// and their typed fields. An entry of the registry file can name a
/// type that this build does not know. It keeps its word in
/// [`AgentType::Unknown`], and every rewrite of the file keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgentType {
    /// The Codex CLI.
    Codex,
    /// Claude Code.
    Claude,
    /// The Pi coding agent.
    Pi,
    /// OpenCode.
    Opencode,
    /// An executable that the user names with its path.
    Custom,
    /// A type word that this build does not know.
    Unknown(String),
}

impl AgentType {
    /// The words of the five known types, in the order of the command
    /// line.
    pub const WORDS: [&'static str; 5] = ["codex", "claude", "pi", "opencode", "custom"];

    /// Read one type word. A word outside [`AgentType::WORDS`] gives
    /// [`AgentType::Unknown`].
    pub fn from_word(word: &str) -> Self {
        match word {
            "codex" => AgentType::Codex,
            "claude" => AgentType::Claude,
            "pi" => AgentType::Pi,
            "opencode" => AgentType::Opencode,
            "custom" => AgentType::Custom,
            other => AgentType::Unknown(other.to_string()),
        }
    }

    /// Read one type word of a request. A word outside
    /// [`AgentType::WORDS`] gives nothing.
    pub fn parse_known(word: &str) -> Option<Self> {
        Some(Self::from_word(word)).filter(AgentType::is_known)
    }

    /// The stable word of the type.
    pub fn as_word(&self) -> &str {
        match self {
            AgentType::Codex => "codex",
            AgentType::Claude => "claude",
            AgentType::Pi => "pi",
            AgentType::Opencode => "opencode",
            AgentType::Custom => "custom",
            AgentType::Unknown(word) => word,
        }
    }

    /// Whether this build knows the type.
    pub fn is_known(&self) -> bool {
        !matches!(self, AgentType::Unknown(_))
    }

    /// The executable name that the probe searches for. The custom type
    /// and an unknown type have none: the custom type names its path.
    pub fn executable(&self) -> Option<&'static str> {
        match self {
            AgentType::Codex => Some("codex"),
            AgentType::Claude => Some("claude"),
            AgentType::Pi => Some("pi"),
            AgentType::Opencode => Some("opencode"),
            AgentType::Custom | AgentType::Unknown(_) => None,
        }
    }

    /// The flag that prints the version. The custom type has none, so
    /// its probe runs nothing.
    pub fn version_flag(&self) -> Option<&'static str> {
        match self {
            AgentType::Codex | AgentType::Claude | AgentType::Pi | AgentType::Opencode => {
                Some("--version")
            }
            AgentType::Custom | AgentType::Unknown(_) => None,
        }
    }

    /// The typed fields of the type.
    pub fn fields(&self) -> &'static [FieldSpec] {
        match self {
            AgentType::Codex => CODEX_FIELDS,
            AgentType::Claude => CLAUDE_FIELDS,
            AgentType::Pi => PI_FIELDS,
            AgentType::Opencode => OPENCODE_FIELDS,
            AgentType::Custom | AgentType::Unknown(_) => &[],
        }
    }

    /// The typed field of one JSON name, when the type has it.
    pub fn field(&self, json: &str) -> Option<&'static FieldSpec> {
        self.fields().iter().find(|spec| spec.json == json)
    }

    /// The flags of the typed fields, as `--codex-home, --profile`.
    ///
    /// A type without a typed field gives `-`.
    pub fn flag_list(&self) -> String {
        let flags: Vec<String> = self
            .fields()
            .iter()
            .map(|spec| format!("--{}", spec.flag))
            .collect();
        if flags.is_empty() {
            "-".to_string()
        } else {
            flags.join(", ")
        }
    }
}

impl std::fmt::Display for AgentType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_word())
    }
}

impl Serialize for AgentType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_word())
    }
}

impl<'de> Deserialize<'de> for AgentType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        Ok(AgentType::from_word(&word))
    }
}

/// Why a value breaks a rule of the model.
///
/// [`ModelError::detail`] names the item. The Service answers
/// `invalid_params` with that detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    /// The ID breaks the ID rule.
    #[error("the Agent ID must hold 1 to 64 lowercase letters, digits, and hyphens")]
    Id,
    /// The type word is not one of the five known words.
    #[error("the Agent type {0} is unknown")]
    UnknownType(String),
    /// The display name is empty, too long, or holds a control
    /// character.
    #[error("the display name must hold 1 to 64 characters and no control character")]
    Name,
    /// A value passes its bound or breaks its form. The value names the
    /// field.
    #[error("the field {0} holds a value outside its rule")]
    Field(String),
    /// A field of another type.
    #[error("the type {agent_type} takes no field {field}; it takes {flags}")]
    ForeignField {
        /// The word of the type of the entry.
        agent_type: String,
        /// The JSON name of the field.
        field: String,
        /// The flags of the fields that the type takes.
        flags: String,
    },
    /// A Pi entry with a provider and no model. Pi refuses to start
    /// with a provider alone.
    #[error("a Pi provider needs a model")]
    ModelMissing,
    /// A custom entry without an executable path.
    #[error("a custom Agent needs an executable path")]
    ExecMissing,
    /// The executable path is not absolute.
    #[error("the executable path must be absolute")]
    ExecRelative,
    /// The whole entry does not fit one frame body of the wire.
    #[error("the Agent entry does not fit one frame body")]
    Size,
}

impl ModelError {
    /// The detail of the `invalid_params` answer: the item that broke
    /// its rule.
    pub fn detail(&self) -> String {
        match self {
            ModelError::Id => "id".to_string(),
            ModelError::UnknownType(word) => word.clone(),
            ModelError::Name => "name".to_string(),
            ModelError::Field(field) => field.clone(),
            ModelError::ForeignField {
                agent_type,
                field,
                flags,
            } => format!("{field} ({agent_type}: {flags})"),
            ModelError::ModelMissing => PI_MODEL_FIELD.to_string(),
            ModelError::ExecMissing | ModelError::ExecRelative => "exec".to_string(),
            ModelError::Size => "size".to_string(),
        }
    }
}

/// Check an Agent ID against the ID rule.
///
/// The rule is `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`: 1 to 64
/// lowercase letters, digits, and hyphens, with no hyphen at either end.
pub fn check_id(id: &str) -> Result<(), ModelError> {
    let bytes = id.as_bytes();
    let allowed = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-';
    let edges_ok = bytes.first().is_some_and(|byte| *byte != b'-')
        && bytes.last().is_some_and(|byte| *byte != b'-');
    if bytes.len() > MAX_ID_LEN || !edges_ok || !bytes.iter().all(allowed) {
        return Err(ModelError::Id);
    }
    Ok(())
}

/// Check a display name: 1 to 64 characters, no control character.
pub fn check_name(name: &str) -> Result<(), ModelError> {
    let count = name.chars().count();
    if count == 0 || count > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(ModelError::Name);
    }
    Ok(())
}

/// The JSON name of the Pi provider field.
const PI_PROVIDER_FIELD: &str = "provider";

/// The JSON name of the Pi model field.
const PI_MODEL_FIELD: &str = "model";

/// Check the rules between the typed fields of one type.
///
/// A Pi entry with a provider needs a model: Pi takes `--provider` only
/// with `--model`. A model alone passes.
pub fn check_dependent_fields(
    agent_type: &AgentType,
    fields: &BTreeMap<String, String>,
) -> Result<(), ModelError> {
    if *agent_type == AgentType::Pi
        && fields.contains_key(PI_PROVIDER_FIELD)
        && !fields.contains_key(PI_MODEL_FIELD)
    {
        return Err(ModelError::ModelMissing);
    }
    Ok(())
}

/// Check the typed fields of one type.
///
/// Each name must be a field of the type, and each value must follow
/// the kind of its field. An empty value breaks the rule: an entry
/// never holds one. The rules between the fields apply too (see
/// [`check_dependent_fields`]).
pub fn check_fields(
    agent_type: &AgentType,
    fields: &BTreeMap<String, String>,
) -> Result<(), ModelError> {
    for (name, value) in fields {
        let Some(spec) = agent_type.field(name) else {
            return Err(ModelError::ForeignField {
                agent_type: agent_type.as_word().to_string(),
                field: name.clone(),
                flags: agent_type.flag_list(),
            });
        };
        check_field_value(spec, value)?;
    }
    check_dependent_fields(agent_type, fields)
}

/// Check one value of a typed field against its kind.
pub fn check_field_value(spec: &FieldSpec, value: &str) -> Result<(), ModelError> {
    let ok = match spec.kind {
        FieldKind::Path => {
            !value.is_empty() && value.len() <= MAX_PATH_BYTES && !value.contains('\0')
        }
        FieldKind::Text => {
            let count = value.chars().count();
            count > 0 && count <= MAX_TEXT_CHARS && !value.chars().any(char::is_control)
        }
        FieldKind::Pattern => {
            !value.is_empty()
                && value.len() <= MAX_PATTERN_BYTES
                && !value.chars().any(char::is_control)
        }
        FieldKind::Select(values) => values.contains(&value),
    };
    if ok {
        Ok(())
    } else {
        Err(ModelError::Field(spec.json.to_string()))
    }
}

/// Check the executable path of one type.
///
/// The custom type needs one. Every value must be an absolute path of
/// at most [`MAX_PATH_BYTES`] bytes.
pub fn check_exec(agent_type: &AgentType, exec: Option<&str>) -> Result<(), ModelError> {
    match exec {
        None if *agent_type == AgentType::Custom => Err(ModelError::ExecMissing),
        None => Ok(()),
        Some(path) if !path.starts_with('/') => Err(ModelError::ExecRelative),
        Some(path) if path.len() > MAX_PATH_BYTES || path.contains('\0') => {
            Err(ModelError::Field("exec".to_string()))
        }
        Some(_) => Ok(()),
    }
}

/// Check the launch arguments: at most [`MAX_ARGS`] values of at most
/// [`MAX_ARG_BYTES`] bytes, without a NUL byte.
pub fn check_args(args: &[String]) -> Result<(), ModelError> {
    let ok = args.len() <= MAX_ARGS
        && args
            .iter()
            .all(|arg| arg.len() <= MAX_ARG_BYTES && !arg.contains('\0'));
    if ok {
        Ok(())
    } else {
        Err(ModelError::Field("args".to_string()))
    }
}

/// Check one environment key: `^[A-Za-z_][A-Za-z0-9_]*$`, at most
/// [`MAX_ENV_KEY_BYTES`] bytes.
pub fn check_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() <= MAX_ENV_KEY_BYTES
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Check one environment value: at most [`MAX_ENV_VALUE_BYTES`] bytes,
/// without a NUL byte.
pub fn check_env_value(value: &str) -> bool {
    value.len() <= MAX_ENV_VALUE_BYTES && !value.contains('\0')
}

/// Check the environment: at most [`MAX_ENV_KEYS`] keys, each key and
/// value in its rule.
pub fn check_env(env: &BTreeMap<String, String>) -> Result<(), ModelError> {
    let ok = env.len() <= MAX_ENV_KEYS
        && env
            .iter()
            .all(|(key, value)| check_env_key(key) && check_env_value(value));
    if ok {
        Ok(())
    } else {
        Err(ModelError::Field("env".to_string()))
    }
}

/// One entry of the Agent registry.
///
/// The serde form is the entry schema of `agents.json`. `exec` is
/// absent when unset. `created` is UTC Unix seconds. The `Debug` form
/// never shows the display name, an argument, or an environment value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEntry {
    /// The immutable ID.
    pub id: String,
    /// The immutable type.
    #[serde(rename = "type")]
    pub agent_type: AgentType,
    /// The display name.
    pub name: String,
    /// The configured path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<String>,
    /// The typed fields, keyed by their JSON name.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// The launch arguments, in their order.
    #[serde(default)]
    pub args: Vec<String>,
    /// The environment of the launch.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The time of the add, in UTC Unix seconds.
    #[serde(default)]
    pub created: u64,
}

impl std::fmt::Debug for AgentEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentEntry")
            .field("id", &self.id)
            .field("agent_type", &self.agent_type)
            .field("name", &"[redacted]")
            .field("exec", &self.exec)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("created", &self.created)
            .finish()
    }
}

impl AgentEntry {
    /// Check every rule of the model on this entry of a known type.
    ///
    /// An entry of an unknown type gives [`ModelError::UnknownType`].
    pub fn check(&self) -> Result<(), ModelError> {
        check_id(&self.id)?;
        if !self.agent_type.is_known() {
            return Err(ModelError::UnknownType(
                self.agent_type.as_word().to_string(),
            ));
        }
        check_name(&self.name)?;
        check_exec(&self.agent_type, self.exec.as_deref())?;
        check_fields(&self.agent_type, &self.fields)?;
        check_args(&self.args)?;
        check_env(&self.env)?;
        check_size(self)
    }
}

/// Check that the whole entry fits one frame body of the wire.
///
/// The `agent_add` request with the environment values must fit, and so
/// must the `agent_info` answer with the largest probe result. Every
/// entry of the own Point is then readable from a Controller.
pub fn check_size(entry: &AgentEntry) -> Result<(), ModelError> {
    if crate::agent_msg::entry_fits(entry) {
        Ok(())
    } else {
        Err(ModelError::Size)
    }
}

/// Whether two display names are the same without case.
pub fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ID rule takes 1 to 64 lowercase letters, digits, and hyphens.
    ///
    /// Falsification: let `check_id` take uppercase letters. `A` then
    /// passes and the test goes RED.
    #[test]
    fn the_id_rule_takes_1_to_64_lowercase_hyphen_chars() {
        let max = "a".repeat(64);
        let over = "a".repeat(65);
        for id in ["a", "codex-work", max.as_str(), "0", "a-b-c", "9x"] {
            assert_eq!(check_id(id), Ok(()), "{id} passes");
        }
        for id in [over.as_str(), "", "A", "a_b", "a..b", "Codex", "a b", "é"] {
            assert_eq!(check_id(id), Err(ModelError::Id), "{id:?} fails");
        }
        assert_eq!(ModelError::Id.detail(), "id");
    }

    /// A hyphen at either end breaks the ID rule.
    ///
    /// Falsification: drop the edge check. `-a` then passes and the
    /// test goes RED.
    #[test]
    fn a_hyphen_at_either_end_is_refused() {
        for id in ["-a", "a-", "-", "--", "-codex-"] {
            assert_eq!(check_id(id), Err(ModelError::Id), "{id} fails");
        }
        assert_eq!(check_id("a-a"), Ok(()));
    }

    /// The five type words read back, and another word is unknown.
    #[test]
    fn the_type_words_read_back() {
        for word in AgentType::WORDS {
            let parsed = AgentType::parse_known(word).expect("a known word");
            assert_eq!(parsed.as_word(), word);
            assert!(parsed.is_known());
        }
        assert_eq!(AgentType::parse_known("gemini"), None);
        assert_eq!(
            AgentType::from_word("future"),
            AgentType::Unknown("future".to_string())
        );
        assert_eq!(AgentType::from_word("future").as_word(), "future");
    }

    /// The field table holds the flags and the JSON names of the spec.
    ///
    /// Falsification: rename the JSON name `home` to `codex_home`. The
    /// first row then differs and the test goes RED.
    #[test]
    fn the_field_table_holds_the_flags_and_json_names() {
        let rows = |agent_type: AgentType| -> Vec<(&str, &str)> {
            agent_type
                .fields()
                .iter()
                .map(|spec| (spec.flag, spec.json))
                .collect()
        };
        assert_eq!(
            rows(AgentType::Codex),
            [("codex-home", "home"), ("profile", "profile")]
        );
        assert_eq!(
            rows(AgentType::Claude),
            [
                ("config-dir", "config_dir"),
                ("permission-mode", "permission_mode")
            ]
        );
        assert_eq!(
            rows(AgentType::Pi),
            [
                ("agent-dir", "agent_dir"),
                ("session-dir", "session_dir"),
                ("provider", "provider"),
                ("pi-model", "model"),
                ("thinking", "thinking")
            ]
        );
        assert_eq!(rows(AgentType::Opencode), [("config-file", "config_file")]);
        assert!(rows(AgentType::Custom).is_empty());
        assert_eq!(AgentType::Codex.flag_list(), "--codex-home, --profile");
        assert_eq!(
            AgentType::Claude
                .field("permission_mode")
                .map(|spec| spec.kind),
            Some(FieldKind::Select(PERMISSION_MODES))
        );
        assert_eq!(
            AgentType::Pi.field("thinking").map(|spec| spec.kind),
            Some(FieldKind::Select(THINKING_LEVELS))
        );
        assert_eq!(AgentType::Codex.executable(), Some("codex"));
        assert_eq!(AgentType::Opencode.version_flag(), Some("--version"));
        assert_eq!(AgentType::Custom.version_flag(), None);
    }

    /// A field of another type and a value outside a select list fail.
    #[test]
    fn a_field_of_another_type_names_the_fields_of_the_type() {
        let mut fields = BTreeMap::new();
        fields.insert("config_dir".to_string(), "/x".to_string());
        let error = check_fields(&AgentType::Codex, &fields).expect_err("a foreign field");
        let detail = error.detail();
        assert!(detail.contains("config_dir"), "{detail}");
        assert!(detail.contains("codex"), "{detail}");
        assert!(detail.contains("--codex-home, --profile"), "{detail}");

        let mut fields = BTreeMap::new();
        fields.insert(
            "permission_mode".to_string(),
            "bypassPermissions".to_string(),
        );
        assert_eq!(
            check_fields(&AgentType::Claude, &fields),
            Err(ModelError::Field("permission_mode".to_string()))
        );
        for mode in PERMISSION_MODES {
            fields.insert("permission_mode".to_string(), (*mode).to_string());
            assert_eq!(check_fields(&AgentType::Claude, &fields), Ok(()));
        }
    }

    /// The bounds of the arguments and the environment.
    ///
    /// Each value over a bound fails with the name of its field.
    ///
    /// Falsification: raise `MAX_ARGS` to 65. The first check then
    /// passes and the test goes RED.
    #[test]
    fn the_bounds_of_args_and_env() {
        let args = vec!["a".to_string(); MAX_ARGS];
        assert_eq!(check_args(&args), Ok(()));
        let args = vec!["a".to_string(); MAX_ARGS + 1];
        assert_eq!(check_args(&args), Err(ModelError::Field("args".into())));
        let long = vec!["a".repeat(MAX_ARG_BYTES + 1)];
        assert_eq!(check_args(&long), Err(ModelError::Field("args".into())));
        assert_eq!(check_args(&["a".repeat(MAX_ARG_BYTES)]), Ok(()));

        let env: BTreeMap<String, String> = (0..MAX_ENV_KEYS)
            .map(|index| (format!("K{index}"), "v".to_string()))
            .collect();
        assert_eq!(check_env(&env), Ok(()));
        let env: BTreeMap<String, String> = (0..=MAX_ENV_KEYS)
            .map(|index| (format!("K{index}"), "v".to_string()))
            .collect();
        assert_eq!(check_env(&env), Err(ModelError::Field("env".into())));

        let key = format!("K{}", "a".repeat(MAX_ENV_KEY_BYTES));
        assert_eq!(key.len(), MAX_ENV_KEY_BYTES + 1);
        let env = BTreeMap::from([(key, "v".to_string())]);
        assert_eq!(check_env(&env), Err(ModelError::Field("env".into())));
        let env = BTreeMap::from([("K".to_string(), "v".repeat(MAX_ENV_VALUE_BYTES + 1))]);
        assert_eq!(check_env(&env), Err(ModelError::Field("env".into())));
        let env = BTreeMap::from([("K".to_string(), "a\0b".to_string())]);
        assert_eq!(check_env(&env), Err(ModelError::Field("env".into())));
        let env = BTreeMap::from([("K".to_string(), "x=y".to_string())]);
        assert_eq!(check_env(&env), Ok(()));

        for key in ["1BAD", "", "A-B", "A B"] {
            assert!(!check_env_key(key), "{key:?} fails");
        }
        for key in ["A", "_x", "OPENAI_BASE_URL", "a1"] {
            assert!(check_env_key(key), "{key} passes");
        }

        let spec = AgentType::Codex.field("home").expect("the home field");
        let path = "/".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(
            check_field_value(spec, &path),
            Err(ModelError::Field("home".into()))
        );
        let spec = AgentType::Codex
            .field("profile")
            .expect("the profile field");
        assert_eq!(
            check_field_value(spec, &"p".repeat(MAX_TEXT_CHARS + 1)),
            Err(ModelError::Field("profile".into()))
        );
        assert_eq!(check_field_value(spec, &"p".repeat(MAX_TEXT_CHARS)), Ok(()));
    }

    /// A whole entry over one frame body breaks the size rule.
    ///
    /// 64 arguments of 2 000 bytes pass each field bound, but the entry
    /// passes the frame body. The detail is `size`. 16 arguments of
    /// 2 000 bytes fit.
    ///
    /// Falsification: let `entry_fits` answer true. The large entry then
    /// passes, and the test goes RED.
    #[test]
    fn an_entry_over_one_frame_body_breaks_the_size_rule() {
        let entry = |count: usize| AgentEntry {
            id: "a-1".to_string(),
            agent_type: AgentType::Codex,
            name: "A".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args: vec!["a".repeat(2_000); count],
            env: BTreeMap::new(),
            created: 1,
        };
        assert_eq!(
            check_args(&entry(64).args),
            Ok(()),
            "each field bound holds"
        );
        assert_eq!(entry(64).check(), Err(ModelError::Size));
        assert_eq!(ModelError::Size.detail(), "size");
        assert_eq!(entry(16).check(), Ok(()));
        let env: BTreeMap<String, String> = (0..20)
            .map(|index| (format!("K{index}"), "v".repeat(4_000)))
            .collect();
        let large_env = AgentEntry { env, ..entry(0) };
        assert_eq!(check_env(&large_env.env), Ok(()));
        assert_eq!(
            large_env.check(),
            Err(ModelError::Size),
            "the env values count in the add request"
        );
    }

    /// The `Debug` form of an entry shows its ID, its counts, and its
    /// environment keys only.
    ///
    /// Falsification: derive `Debug` for `AgentEntry`. The name, the
    /// argument, and the value then show, and the test goes RED.
    #[test]
    fn the_debug_form_of_an_entry_hides_names_args_and_values() {
        let entry = AgentEntry {
            id: "codex-work".to_string(),
            agent_type: AgentType::Codex,
            name: "Secret Name".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args: vec!["secret-arg".to_string()],
            env: BTreeMap::from([("TOKEN".to_string(), "secret-env".to_string())]),
            created: 1,
        };
        let text = format!("{entry:?}");
        assert!(
            text.contains("codex-work") && text.contains("TOKEN"),
            "{text}"
        );
        for secret in ["Secret Name", "secret-arg", "secret-env"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    /// The display name rule and the executable rule.
    #[test]
    fn the_name_and_exec_rules() {
        assert_eq!(check_name("Codex (work)"), Ok(()));
        assert_eq!(check_name(&"名".repeat(64)), Ok(()));
        assert_eq!(check_name(""), Err(ModelError::Name));
        assert_eq!(check_name(&"n".repeat(65)), Err(ModelError::Name));
        assert_eq!(check_name("a\nb"), Err(ModelError::Name));

        assert_eq!(
            check_exec(&AgentType::Custom, None),
            Err(ModelError::ExecMissing)
        );
        assert_eq!(
            check_exec(&AgentType::Custom, Some("bin/agent")),
            Err(ModelError::ExecRelative)
        );
        assert_eq!(
            check_exec(&AgentType::Custom, Some("/usr/bin/true")),
            Ok(())
        );
        assert_eq!(check_exec(&AgentType::Codex, None), Ok(()));
        assert_eq!(ModelError::ExecRelative.detail(), "exec");
        assert!(same_name("Codex (work)", "codex (WORK)"));
    }

    /// A Pi provider needs a model, and the model takes 1 to 256 bytes.
    ///
    /// A Pi entry with `provider` and no `model` gives the detail `model`.
    /// A model alone passes, and so do both. The other types know no
    /// such rule. A model of 256 bytes passes, and one of 257 bytes fails.
    ///
    /// Falsification: let `check_dependent_fields` pass every entry. The
    /// provider alone then passes, and the test goes RED.
    #[test]
    fn a_pi_provider_needs_a_model() {
        let fields = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect()
        };
        let alone = fields(&[("provider", "anthropic")]);
        assert_eq!(
            check_fields(&AgentType::Pi, &alone),
            Err(ModelError::ModelMissing)
        );
        assert_eq!(ModelError::ModelMissing.detail(), "model");
        let both = fields(&[("provider", "anthropic"), ("model", "claude-sonnet")]);
        assert_eq!(check_fields(&AgentType::Pi, &both), Ok(()));
        let model = fields(&[("model", "claude-sonnet")]);
        assert_eq!(check_fields(&AgentType::Pi, &model), Ok(()));
        assert_eq!(check_dependent_fields(&AgentType::Codex, &alone), Ok(()));

        let spec = AgentType::Pi.field("model").expect("the model field");
        assert_eq!(spec.flag, "pi-model");
        assert_eq!(
            check_field_value(spec, &"m".repeat(MAX_PATTERN_BYTES)),
            Ok(())
        );
        assert_eq!(
            check_field_value(spec, &"m".repeat(MAX_PATTERN_BYTES + 1)),
            Err(ModelError::Field("model".into()))
        );
        assert_eq!(
            check_field_value(spec, "a\nb"),
            Err(ModelError::Field("model".into()))
        );
    }
}
