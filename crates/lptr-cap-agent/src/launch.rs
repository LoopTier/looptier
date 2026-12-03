//! The launch mapping, the resume form, and the key table of each type.
//!
//! An Agent session runs the executable of an Agent in a pane of the
//! session holder. [`start_form`] builds the program of a new session
//! from the entry: the path, the arguments, and the variables. A type can
//! put fixed words before the typed flags of every launch. Each typed
//! field maps to one flag or one variable of the agent. An unset field
//! adds nothing. The Advanced arguments follow the typed flags. The
//! Advanced variables come before the mapped ones, so a typed field wins
//! when both name one variable. [`resume_form`] builds the program that
//! opens a saved session of the agent again, with its native session ID.
//!
//! The holder joins the words with single quotes and runs them through
//! the login shell of the Service user. This module therefore quotes
//! nothing.
//!
//! The [`KeyTable`] of a type names the bytes of the Enter key, of the
//! bracketed paste markers, of the interrupt key, and of the stop key.
//! [`prompt_keys`] builds the key bytes of one prompt, and [`cut_blocks`]
//! cuts them into the blocks of the key-sequence input of the holder.
//!
//! Each cell of the key table rests on a check with the installed agent.
//! The four terminal UIs turn the bracketed paste mode on (`?2004`), so
//! a prompt of several lines arrives as one prompt. Codex, Claude Code,
//! and Pi stop a turn at one Esc. OpenCode stops a turn only at a second
//! Esc that arrives in a read of its own. Two Esc bytes in one write do
//! nothing there. Its interrupt key is thus two writes with a pause
//! between them (see [`InterruptKey`]).
//!
//! Codex reads a fast run of typed keys as a paste. An Enter inside that
//! run adds a new line and does not submit. Claude Code reads a long write
//! of typed keys as a paste too. From about 70 bytes on, the Enter key in
//! that write does not submit. The key tables of Codex and Claude Code
//! thus send every prompt in the paste form (see
//! [`KeyTable::paste_always`]).

use std::time::Duration;

use crate::model::{AgentEntry, AgentType};

/// The bytes of the Enter key: CR, the byte that a terminal sends.
pub const ENTER: &[u8] = b"\r";

/// The start marker of a bracketed paste: `ESC [ 200 ~`.
pub const PASTE_START: &[u8] = b"\x1b[200~";

/// The end marker of a bracketed paste: `ESC [ 201 ~`.
pub const PASTE_END: &[u8] = b"\x1b[201~";

/// The Esc key.
const ESC: &[u8] = b"\x1b";

/// The Ctrl+C key.
const CTRL_C: &[u8] = b"\x03";

/// The Ctrl+D key.
const CTRL_D: &[u8] = b"\x04";

/// The largest block of one key-sequence input, in bytes: the block bound
/// of the holder socket.
pub const MAX_BLOCK_BYTES: usize = 32_768;

/// The interrupt key of one Agent type.
///
/// Each write goes to the pane as one key-sequence input of the holder,
/// in order. The sender waits `pause` between two writes, so the agent
/// reads each write on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptKey {
    /// The writes, in order. The list is never empty.
    pub writes: &'static [&'static [u8]],
    /// The pause between two writes. A key of one write has no pause.
    pub pause: Duration,
}

impl InterruptKey {
    /// The bytes of every write, in order.
    pub fn bytes(&self) -> Vec<u8> {
        self.writes.concat()
    }
}

/// The interrupt key of one Esc.
const ESC_ONCE: InterruptKey = InterruptKey {
    writes: &[ESC],
    pause: Duration::ZERO,
};

/// The pause between the two Esc writes of OpenCode.
///
/// OpenCode takes the second Esc as the stop of the turn when it comes
/// within 5 s of the first. The checks with OpenCode passed at 100 ms,
/// at 300 ms, and at 4 s.
pub const OPENCODE_PAUSE: Duration = Duration::from_millis(300);

/// The key bytes of one Agent type.
///
/// `stop` is for reference: the stop of a session closes the pty and
/// never sends it. The fake agent of the tests and the live cases use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyTable {
    /// The Enter key.
    pub enter: &'static [u8],
    /// The start marker of the paste form.
    pub paste_start: &'static [u8],
    /// The end marker of the paste form.
    pub paste_end: &'static [u8],
    /// The interrupt key.
    pub interrupt: InterruptKey,
    /// The stop key of the agent; empty when the type has none.
    pub stop: &'static [u8],
    /// Every prompt that is not empty takes the paste form. The Enter key
    /// follows the end marker in the same write.
    pub paste_always: bool,
}

/// The form of the resume of one Agent type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeForm {
    /// A flag that takes the native session ID, before the launch flags:
    /// `--resume <id> <flags>`.
    Flag(&'static str),
    /// A subcommand before the launch flags, with the native session ID
    /// after them: `resume <flags> <id>`. The subcommand reads its options
    /// before its positional values.
    Subcommand(&'static str),
}

/// The launch table of one Agent type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeTable {
    /// The fixed words before the typed flags of every launch and every
    /// resume.
    pub launch_args: &'static [&'static str],
    /// The typed fields that map to a flag: the JSON name and the flag.
    /// They keep the order of the field table of the type.
    pub flags: &'static [(&'static str, &'static str)],
    /// The typed fields that map to a variable: the JSON name and the
    /// variable.
    pub vars: &'static [(&'static str, &'static str)],
    /// The flag that names a fresh native session ID at the start, when
    /// the type takes one.
    pub session_id_flag: Option<&'static str>,
    /// The resume form; none when the type has no resume form.
    pub resume: Option<ResumeForm>,
    /// The key table.
    pub keys: KeyTable,
}

/// The key table of the agents with a terminal UI of their own.
///
/// The interrupt key is one Esc.
const TUI_KEYS: KeyTable = KeyTable {
    enter: ENTER,
    paste_start: PASTE_START,
    paste_end: PASTE_END,
    interrupt: ESC_ONCE,
    stop: CTRL_D,
    paste_always: false,
};

/// The variable that names the home of Codex. Its `sessions` folder is
/// the store of the saved sessions.
pub const CODEX_HOME_VAR: &str = "CODEX_HOME";

/// The variable that names the config folder of Claude Code. Its
/// `projects` folder is the store of the saved sessions.
pub const CLAUDE_CONFIG_DIR_VAR: &str = "CLAUDE_CONFIG_DIR";

/// The variable that names the agent folder of Pi. Its `sessions` folder
/// is the default store of the saved sessions.
pub const PI_AGENT_DIR_VAR: &str = "PI_CODING_AGENT_DIR";

/// The JSON name of the Pi field that names a session folder.
pub const PI_SESSION_DIR_FIELD: &str = "session_dir";

/// The words that keep a Codex turn inside the process of its pane.
///
/// Without them an eligible launch starts a shared background server of
/// Codex and runs its turns there. A stop of the session closes the pty
/// of the pane. A turn could then run on in that server.
pub const CODEX_LAUNCH_ARGS: &[&str] = &["--disable", "daemon_auto_start"];

/// The table of `codex`: every prompt takes the paste form.
const CODEX: TypeTable = TypeTable {
    launch_args: CODEX_LAUNCH_ARGS,
    flags: &[("profile", "--profile")],
    vars: &[("home", CODEX_HOME_VAR)],
    session_id_flag: None,
    resume: Some(ResumeForm::Subcommand("resume")),
    keys: KeyTable {
        stop: b"/quit\r",
        paste_always: true,
        ..TUI_KEYS
    },
};

/// The table of `claude`: every prompt takes the paste form.
const CLAUDE: TypeTable = TypeTable {
    launch_args: &[],
    flags: &[("permission_mode", "--permission-mode")],
    vars: &[("config_dir", CLAUDE_CONFIG_DIR_VAR)],
    session_id_flag: Some("--session-id"),
    resume: Some(ResumeForm::Flag("--resume")),
    keys: KeyTable {
        stop: b"\x04\x04",
        paste_always: true,
        ..TUI_KEYS
    },
};

/// The table of `pi`.
const PI: TypeTable = TypeTable {
    launch_args: &[],
    flags: &[
        (PI_SESSION_DIR_FIELD, "--session-dir"),
        ("provider", "--provider"),
        ("model", "--model"),
        ("thinking", "--thinking"),
    ],
    vars: &[("agent_dir", PI_AGENT_DIR_VAR)],
    session_id_flag: None,
    resume: Some(ResumeForm::Flag("--session")),
    keys: TUI_KEYS,
};

/// The table of `opencode`: the interrupt key is two Esc writes with
/// [`OPENCODE_PAUSE`] between them.
const OPENCODE: TypeTable = TypeTable {
    launch_args: &[],
    flags: &[],
    vars: &[("config_file", "OPENCODE_CONFIG")],
    session_id_flag: None,
    resume: Some(ResumeForm::Flag("--session")),
    keys: KeyTable {
        interrupt: InterruptKey {
            writes: &[ESC, ESC],
            pause: OPENCODE_PAUSE,
        },
        ..TUI_KEYS
    },
};

/// The table of `custom`: no typed field, no resume form, and Ctrl+C as
/// the interrupt key.
const CUSTOM: TypeTable = TypeTable {
    launch_args: &[],
    flags: &[],
    vars: &[],
    session_id_flag: None,
    resume: None,
    keys: KeyTable {
        enter: ENTER,
        paste_start: PASTE_START,
        paste_end: PASTE_END,
        interrupt: InterruptKey {
            writes: &[CTRL_C],
            pause: Duration::ZERO,
        },
        stop: b"",
        paste_always: false,
    },
};

/// The value of the Pi thinking level that adds no flag.
const THINKING_DEFAULT: &str = "default";

/// The launch table of one type. A type that this build does not know
/// has none.
pub fn table(agent_type: &AgentType) -> Option<&'static TypeTable> {
    match agent_type {
        AgentType::Codex => Some(&CODEX),
        AgentType::Claude => Some(&CLAUDE),
        AgentType::Pi => Some(&PI),
        AgentType::Opencode => Some(&OPENCODE),
        AgentType::Custom => Some(&CUSTOM),
        AgentType::Unknown(_) => None,
    }
}

/// The program of one pane: the path, the arguments, and the variables.
///
/// The `Debug` form names the path and the counts. It never shows an
/// argument or a variable value: either can carry a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Launch {
    /// The absolute path of the executable.
    pub path: String,
    /// The arguments, in order.
    pub args: Vec<String>,
    /// The variables, in order. A later variable of one name wins.
    pub env: Vec<(String, String)>,
}

impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launch")
            .field("path", &self.path)
            .field("args", &self.args.len())
            .field(
                "env",
                &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Why a launch form did not build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaunchError {
    /// The type has no resume form: a custom Agent.
    #[error("the Agent type {0} has no resume form")]
    NoResumeForm(String),
    /// This build does not know the type.
    #[error("the Agent type {0} is unknown to this build")]
    UnknownType(String),
}

/// The fixed words and the typed flags of an entry, in the order of the
/// table.
fn typed_flags(table: &TypeTable, entry: &AgentEntry) -> Vec<String> {
    let mut args: Vec<String> = table
        .launch_args
        .iter()
        .map(|word| (*word).to_string())
        .collect();
    for (field, flag) in table.flags {
        let Some(value) = entry.fields.get(*field).filter(|value| !value.is_empty()) else {
            continue;
        };
        if *field == "thinking" && value == THINKING_DEFAULT {
            continue;
        }
        args.push((*flag).to_string());
        args.push(value.clone());
    }
    args
}

/// The variables of an entry: the Advanced ones first, then the mapped
/// ones, so a typed field wins.
fn variables(table: &TypeTable, entry: &AgentEntry) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = entry
        .env
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    for (field, var) in table.vars {
        if let Some(value) = entry.fields.get(*field).filter(|value| !value.is_empty()) {
            env.push(((*var).to_string(), value.clone()));
        }
    }
    env
}

/// The variables of every launch of an entry, in order.
///
/// A later variable of one name wins. A type that this build does not
/// know gives none.
pub fn environment(entry: &AgentEntry) -> Vec<(String, String)> {
    table(&entry.agent_type).map_or_else(Vec::new, |table| variables(table, entry))
}

/// The program of a new Agent session.
///
/// `path` is the executable that the probe found. `native_id` is the
/// fresh native session ID of a type with a session ID flag (see
/// [`fresh_native_id`]). The arguments start with the fixed words of the
/// type and the typed flags. The session ID flag and the Advanced
/// arguments follow.
pub fn start_form(
    entry: &AgentEntry,
    path: &str,
    native_id: Option<&str>,
) -> Result<Launch, LaunchError> {
    let table = table(&entry.agent_type)
        .ok_or_else(|| LaunchError::UnknownType(entry.agent_type.as_word().to_string()))?;
    let mut args = typed_flags(table, entry);
    if let (Some(flag), Some(id)) = (table.session_id_flag, native_id) {
        args.push(flag.to_string());
        args.push(id.to_string());
    }
    args.extend(entry.args.iter().cloned());
    Ok(Launch {
        path: path.to_string(),
        args,
        env: variables(table, entry),
    })
}

/// The program that opens the saved session `native_id` again.
///
/// The launch flags are the fixed words of the type, the typed flags,
/// and the Advanced arguments. A resume flag and the ID come before the
/// launch flags. A resume subcommand comes before them, and the ID comes
/// last. The variables are those of [`start_form`]. A custom Agent gives
/// [`LaunchError::NoResumeForm`].
pub fn resume_form(entry: &AgentEntry, path: &str, native_id: &str) -> Result<Launch, LaunchError> {
    let table = table(&entry.agent_type)
        .ok_or_else(|| LaunchError::UnknownType(entry.agent_type.as_word().to_string()))?;
    let form = table
        .resume
        .ok_or_else(|| LaunchError::NoResumeForm(entry.agent_type.as_word().to_string()))?;
    let mut flags = typed_flags(table, entry);
    flags.extend(entry.args.iter().cloned());
    let args = match form {
        ResumeForm::Flag(flag) => {
            let mut args = vec![flag.to_string(), native_id.to_string()];
            args.extend(flags);
            args
        }
        ResumeForm::Subcommand(word) => {
            let mut args = vec![word.to_string()];
            args.extend(flags);
            args.push(native_id.to_string());
            args
        }
    };
    Ok(Launch {
        path: path.to_string(),
        args,
        env: variables(table, entry),
    })
}

/// A fresh native session ID for a type that takes one at the start.
///
/// Claude Code takes `--session-id` with a UUID of version 4. Every other
/// type gives none: the Target reads its ID from the store of the agent.
/// A failed read of the random source gives none too.
pub fn fresh_native_id(agent_type: &AgentType) -> Option<String> {
    let table = table(agent_type)?;
    table.session_id_flag?;
    uuid_v4()
}

/// A random UUID of version 4 in its text form, lowercase.
///
/// The 16 bytes come from the random source of the system. The version
/// nibble is 4, and the variant bits are `10` (RFC 9562, section 5.4).
pub fn uuid_v4() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// The key bytes of one prompt.
///
/// A prompt without a line feed is its bytes and the Enter key. With
/// `paste` the bytes stand inside the paste markers, and the Enter key
/// follows. A prompt with a line feed takes the paste form too. So does
/// every prompt of a key table with `paste_always`. An empty prompt is
/// the Enter key alone, also with `paste` and with `paste_always`. The
/// agent then gets no markers.
pub fn prompt_keys(keys: &KeyTable, prompt: &[u8], paste: bool) -> Vec<u8> {
    let paste = !prompt.is_empty() && (paste || keys.paste_always || prompt.contains(&b'\n'));
    let mut bytes = Vec::with_capacity(prompt.len() + 16);
    if paste {
        bytes.extend_from_slice(keys.paste_start);
        bytes.extend_from_slice(prompt);
        bytes.extend_from_slice(keys.paste_end);
    } else {
        bytes.extend_from_slice(prompt);
    }
    bytes.extend_from_slice(keys.enter);
    bytes
}

/// Cut key bytes into blocks of at most `max` bytes, each on a UTF-8
/// character edge.
///
/// A cut never falls before a continuation byte of UTF-8, so no
/// character of a valid text spans two blocks. A run of more than three
/// continuation bytes is no UTF-8: the cut then falls at `max`. The
/// blocks join to the input in order. An empty input gives no block.
pub fn cut_blocks(bytes: &[u8], max: usize) -> Vec<&[u8]> {
    let max = max.max(4);
    let mut blocks = Vec::new();
    let mut rest = bytes;
    while rest.len() > max {
        let mut cut = max;
        let mut steps = 0;
        while cut > 0 && steps < 3 && is_continuation(rest[cut]) {
            cut -= 1;
            steps += 1;
        }
        if is_continuation(rest[cut]) || cut == 0 {
            cut = max;
        }
        let (block, tail) = rest.split_at(cut);
        blocks.push(block);
        rest = tail;
    }
    if !rest.is_empty() {
        blocks.push(rest);
    }
    blocks
}

/// Whether one byte continues a UTF-8 character.
fn is_continuation(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// One entry of a type with the given fields, Advanced arguments, and
    /// variables.
    fn entry(
        agent_type: AgentType,
        fields: &[(&str, &str)],
        args: &[&str],
        env: &[(&str, &str)],
    ) -> AgentEntry {
        AgentEntry {
            id: format!("{}-work", agent_type.as_word()),
            agent_type,
            name: "Work".to_string(),
            exec: None,
            fields: fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env: env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<BTreeMap<_, _>>(),
            created: 1_794_000_000,
        }
    }

    /// The words of a list of texts.
    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|word| word.to_string()).collect()
    }

    /// The variables of a list of name and value texts.
    fn vars(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    /// Each type maps its typed fields to its flags and variables.
    ///
    /// Codex gives `--disable daemon_auto_start` before every typed flag,
    /// then `--profile`, and `CODEX_HOME`. Claude Code gives
    /// `CLAUDE_CONFIG_DIR`, `--permission-mode`, and `--session-id` with
    /// the fresh UUID of version 4. Pi gives `PI_CODING_AGENT_DIR`,
    /// `--session-dir`, `--provider` with `--model`, and `--thinking`. A Pi
    /// model without a provider gives `--model` alone. OpenCode gives
    /// `OPENCODE_CONFIG`. The Advanced arguments follow the typed flags.
    /// The Advanced variable `MARK` stays, and a typed variable wins over
    /// an Advanced one of the same name.
    ///
    /// Falsification: put the Advanced variables after the mapped ones in
    /// `variables`. The Advanced `CODEX_HOME` then wins, and the test goes
    /// RED. Drop the fixed words of the Codex table. The Codex arguments
    /// then start with `--profile`, and the test goes RED.
    #[test]
    fn each_type_maps_its_fields() {
        let codex = entry(
            AgentType::Codex,
            &[("home", "/h/codex"), ("profile", "work")],
            &["--model", "gpt-5"],
            &[("CODEX_HOME", "/advanced"), ("MARK", "m")],
        );
        let launch = start_form(&codex, "/bin/codex", None).expect("the codex form");
        assert_eq!(launch.path, "/bin/codex");
        assert_eq!(
            launch.args,
            words(&[
                "--disable",
                "daemon_auto_start",
                "--profile",
                "work",
                "--model",
                "gpt-5"
            ])
        );
        assert_eq!(
            launch.env,
            vars(&[
                ("CODEX_HOME", "/advanced"),
                ("MARK", "m"),
                ("CODEX_HOME", "/h/codex")
            ]),
            "the typed variable comes last, so it wins"
        );

        let claude = entry(
            AgentType::Claude,
            &[("config_dir", "/h/claude"), ("permission_mode", "plan")],
            &["--verbose"],
            &[("MARK", "m")],
        );
        let id = fresh_native_id(&AgentType::Claude).expect("a UUID for claude");
        let launch = start_form(&claude, "/bin/claude", Some(&id)).expect("the claude form");
        assert_eq!(
            launch.args,
            words(&[
                "--permission-mode",
                "plan",
                "--session-id",
                &id,
                "--verbose"
            ])
        );
        assert_eq!(
            launch.env,
            vars(&[("MARK", "m"), ("CLAUDE_CONFIG_DIR", "/h/claude")])
        );
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12],
            "{id}"
        );
        assert!(parts[2].starts_with('4'), "version 4: {id}");
        assert!(
            matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
            "variant 10: {id}"
        );
        assert_ne!(fresh_native_id(&AgentType::Claude), Some(id));

        let pi = entry(
            AgentType::Pi,
            &[
                ("agent_dir", "/h/pi"),
                ("session_dir", "/h/pi/sessions"),
                ("provider", "anthropic"),
                ("model", "claude-sonnet"),
                ("thinking", "low"),
            ],
            &["--x"],
            &[],
        );
        let launch = start_form(&pi, "/bin/pi", None).expect("the pi form");
        assert_eq!(
            launch.args,
            words(&[
                "--session-dir",
                "/h/pi/sessions",
                "--provider",
                "anthropic",
                "--model",
                "claude-sonnet",
                "--thinking",
                "low",
                "--x"
            ])
        );
        assert_eq!(launch.env, vars(&[("PI_CODING_AGENT_DIR", "/h/pi")]));
        let model_alone = entry(AgentType::Pi, &[("model", "claude-sonnet")], &[], &[]);
        let launch = start_form(&model_alone, "/bin/pi", None).expect("the pi form");
        assert_eq!(launch.args, words(&["--model", "claude-sonnet"]));

        let opencode = entry(
            AgentType::Opencode,
            &[("config_file", "/h/oc.json")],
            &[],
            &[],
        );
        let launch = start_form(&opencode, "/bin/opencode", None).expect("the opencode form");
        assert!(launch.args.is_empty());
        assert_eq!(launch.env, vars(&[("OPENCODE_CONFIG", "/h/oc.json")]));
        for agent_type in [AgentType::Codex, AgentType::Pi, AgentType::Opencode] {
            assert_eq!(fresh_native_id(&agent_type), None, "{agent_type}");
        }
        assert_eq!(
            start_form(
                &entry(AgentType::Unknown("gemini".into()), &[], &[], &[]),
                "/x",
                None
            ),
            Err(LaunchError::UnknownType("gemini".to_string()))
        );
    }

    /// An empty optional field adds no flag and no variable, and
    /// `thinking: default` adds no flag.
    ///
    /// Falsification: drop the `default` check of `typed_flags`. The Pi
    /// entry then gives `--thinking default`, and the test goes RED.
    #[test]
    fn an_empty_optional_field_adds_no_flag() {
        for agent_type in [
            AgentType::Codex,
            AgentType::Claude,
            AgentType::Pi,
            AgentType::Opencode,
            AgentType::Custom,
        ] {
            let empty = entry(agent_type.clone(), &[], &[], &[]);
            let launch = start_form(&empty, "/bin/agent", None).expect("the form");
            let fixed = table(&agent_type).expect("a table").launch_args;
            assert_eq!(launch.args, words(fixed), "{agent_type}: {:?}", launch.args);
            assert!(launch.env.is_empty(), "{agent_type}");
        }
        let blank = entry(AgentType::Codex, &[("home", ""), ("profile", "")], &[], &[]);
        let launch = start_form(&blank, "/bin/codex", None).expect("the form");
        assert_eq!(launch.args, words(CODEX_LAUNCH_ARGS), "no typed flag");
        assert!(launch.env.is_empty());
        let pi = entry(AgentType::Pi, &[("thinking", "default")], &[], &[]);
        let launch = start_form(&pi, "/bin/pi", None).expect("the form");
        assert!(launch.args.is_empty(), "{:?}", launch.args);
        let claude = entry(AgentType::Claude, &[], &[], &[]);
        let launch = start_form(&claude, "/bin/claude", None).expect("the form");
        assert!(launch.args.is_empty(), "no ID gives no session ID flag");
    }

    /// The join of the holder keeps each word of a custom entry whole.
    ///
    /// The custom entry carries an argument with a space, a `'`, and
    /// non-ASCII characters. The program of the entry goes through the
    /// join of the holder. The text is `exec` and each word in single
    /// quotes, with `'` as `'\''`. `/bin/sh -c` of that text with `printf`
    /// in place of the path prints each word on its own line.
    ///
    /// Falsification: join with `spawn::join_words` in place of
    /// `pty::join_program`. The spaced argument then prints as two lines,
    /// and the test goes RED.
    #[test]
    fn the_join_quotes_each_word() {
        let custom = AgentEntry {
            exec: Some("/usr/local/bin/my-agent".to_string()),
            ..entry(AgentType::Custom, &[], &["two words", "it's", "é ü"], &[])
        };
        let launch = start_form(&custom, "/usr/local/bin/my-agent", None).expect("the form");
        let joined = lptr_cap_terminal::holder::pty::join_program(&launch.path, &launch.args);
        assert_eq!(
            joined,
            "exec '/usr/local/bin/my-agent' 'two words' 'it'\\''s' 'é ü'"
        );
        let printed = lptr_cap_terminal::holder::pty::join_program(
            "printf",
            &[vec!["%s\\n".to_string()], launch.args].concat(),
        );
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&printed)
            .output()
            .expect("the shell runs");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "two words\nit's\né ü\n",
            "each word arrives whole"
        );
    }

    /// Each type builds its resume form with the native ID.
    ///
    /// Codex: `resume`, `--disable daemon_auto_start`, its flags, and the ID
    /// last. Claude Code: `--resume <id>` and its flags, with no
    /// `--session-id`. Pi and OpenCode: `--session <id>`. The variables are
    /// those of the start form. A custom Agent has no resume form.
    ///
    /// Falsification: give Pi the resume words of Claude Code. The Pi
    /// form then reads `--resume`, and the test goes RED. Put the Codex ID
    /// right after `resume`. The Codex form then differs, and the test
    /// goes RED.
    #[test]
    fn each_type_builds_its_resume_form() {
        let cases = [
            (
                entry(AgentType::Codex, &[("profile", "work")], &["--a"], &[]),
                words(&[
                    "resume",
                    "--disable",
                    "daemon_auto_start",
                    "--profile",
                    "work",
                    "--a",
                    "019a",
                ]),
            ),
            (
                entry(AgentType::Claude, &[("permission_mode", "plan")], &[], &[]),
                words(&["--resume", "019a", "--permission-mode", "plan"]),
            ),
            (
                entry(AgentType::Pi, &[("provider", "openai")], &[], &[]),
                words(&["--session", "019a", "--provider", "openai"]),
            ),
            (
                entry(AgentType::Opencode, &[("config_file", "/c")], &[], &[]),
                words(&["--session", "019a"]),
            ),
        ];
        for (agent, expected) in cases {
            let launch = resume_form(&agent, "/bin/agent", "019a").expect("the resume form");
            assert_eq!(launch.args, expected, "{}", agent.agent_type);
            assert_eq!(
                launch.env,
                start_form(&agent, "/bin/agent", None)
                    .expect("the start form")
                    .env
            );
        }
        let custom = entry(AgentType::Custom, &[], &[], &[]);
        assert_eq!(
            resume_form(&custom, "/bin/agent", "019a"),
            Err(LaunchError::NoResumeForm("custom".to_string()))
        );
    }

    /// The key table of each type, and the key bytes of a prompt.
    ///
    /// Enter is CR for every type. The paste markers are `ESC [ 200 ~`
    /// and `ESC [ 201 ~`. The interrupt key is one write of Esc for Codex,
    /// Claude Code, and Pi. For OpenCode it is two writes of Esc with a
    /// pause of 300 ms. A custom Agent takes one write of Ctrl+C. A one-line
    /// prompt is its bytes and CR. A prompt with a line feed, and a prompt
    /// of the paste form, stand inside the markers. An empty prompt is CR
    /// alone. Codex and Claude Code take every prompt in the paste form.
    /// A one-line prompt of 91 bytes of these two types also stands inside
    /// the markers. An empty prompt of these two types is CR alone too.
    ///
    /// Falsification: give the custom type Esc as its interrupt key. The
    /// custom row then reads `1b`, and the test goes RED. Give OpenCode
    /// one Esc write. Its row then holds one write, and the test goes RED.
    /// Set `paste_always` of Codex or of Claude Code to false. The one-line
    /// prompt of that type then has no markers, and the test goes RED.
    /// Keep `paste_always` only for a prompt of at most 64 bytes. The
    /// prompt of 91 bytes then has no markers, and the test goes RED.
    #[test]
    fn the_key_table_of_each_type() {
        for agent_type in [
            AgentType::Codex,
            AgentType::Claude,
            AgentType::Pi,
            AgentType::Opencode,
        ] {
            let keys = table(&agent_type).expect("a table").keys;
            assert_eq!(keys.enter, b"\r");
            assert_eq!(keys.paste_start, b"\x1b[200~");
            assert_eq!(keys.paste_end, b"\x1b[201~");
        }
        for agent_type in [AgentType::Codex, AgentType::Claude, AgentType::Pi] {
            let interrupt = table(&agent_type).expect("a table").keys.interrupt;
            assert_eq!(interrupt.writes, [&b"\x1b"[..]], "{agent_type}");
            assert_eq!(interrupt.pause, Duration::ZERO, "{agent_type}");
        }
        let opencode = table(&AgentType::Opencode).expect("a table").keys.interrupt;
        assert_eq!(opencode.writes, [&b"\x1b"[..], &b"\x1b"[..]]);
        assert_eq!(opencode.pause, Duration::from_millis(300));
        assert_eq!(opencode.bytes(), b"\x1b\x1b");
        let custom = table(&AgentType::Custom).expect("a table").keys;
        assert_eq!(custom.interrupt.writes, [&b"\x03"[..]]);
        assert!(custom.stop.is_empty());
        assert_eq!(
            table(&AgentType::Claude).expect("a table").keys.stop,
            b"\x04\x04"
        );
        assert_eq!(
            table(&AgentType::Codex).expect("a table").keys.stop,
            b"/quit\r"
        );
        assert!(table(&AgentType::Unknown("x".into())).is_none());

        let keys = TUI_KEYS;
        assert_eq!(
            prompt_keys(&keys, b"run the tests", false),
            b"run the tests\r"
        );
        assert_eq!(
            prompt_keys(&keys, b"a\nb", false),
            b"\x1b[200~a\nb\x1b[201~\r"
        );
        assert_eq!(
            prompt_keys(&keys, b"one line", true),
            b"\x1b[200~one line\x1b[201~\r"
        );
        // One byte is the shortest prompt that takes the paste form.
        assert_eq!(
            prompt_keys(&keys, b"x", true),
            b"\x1b[200~x\x1b[201~\r",
            "a prompt of one byte with the paste flag"
        );
        assert_eq!(prompt_keys(&keys, b"\n", false), b"\x1b[200~\n\x1b[201~\r");
        assert_eq!(prompt_keys(&keys, b"x", false), b"x\r");
        assert_eq!(prompt_keys(&keys, b"", false), b"\r");
        assert_eq!(
            prompt_keys(&keys, b"", true),
            b"\r",
            "an empty prompt has no paste markers"
        );

        for agent_type in [AgentType::Pi, AgentType::Opencode, AgentType::Custom] {
            let keys = table(&agent_type).expect("a table").keys;
            assert!(!keys.paste_always, "{agent_type}");
            assert_eq!(
                prompt_keys(&keys, b"run the tests", false),
                b"run the tests\r",
                "{agent_type}"
            );
        }
        for agent_type in [AgentType::Codex, AgentType::Claude] {
            let keys = table(&agent_type).expect("a table").keys;
            assert!(keys.paste_always, "{agent_type}");
            assert_eq!(
                prompt_keys(&keys, b"run the tests", false),
                b"\x1b[200~run the tests\x1b[201~\r",
                "a one-line {agent_type} prompt takes the paste form"
            );
            assert_eq!(
                prompt_keys(&keys, b"a\nb", false),
                b"\x1b[200~a\nb\x1b[201~\r",
                "{agent_type}"
            );
            assert_eq!(
                prompt_keys(&keys, b"", false),
                b"\r",
                "an empty {agent_type} prompt is the Enter key alone"
            );
            assert_eq!(prompt_keys(&keys, b"", true), b"\r", "{agent_type}");
            let long = b"run the test suite of the agent crate, then write a short note on each failure that you see";
            assert_eq!(long.len(), 91);
            let bytes = prompt_keys(&keys, long, false);
            assert!(
                bytes.starts_with(b"\x1b[200~"),
                "a one-line {agent_type} prompt of 91 bytes starts with the start marker"
            );
            assert!(
                bytes.ends_with(b"\x1b[201~\r"),
                "a one-line {agent_type} prompt of 91 bytes ends with the end marker and Enter"
            );
        }
    }

    /// The cut keeps each character whole and every byte in order.
    ///
    /// Take a prompt of 70 000 bytes of three-byte characters in the
    /// paste form. It gives three blocks of at most 32 768 bytes. No block starts
    /// with a continuation byte, and each block is valid UTF-8. The
    /// blocks join to the input. The paste markers count in the first and
    /// the last block.
    ///
    /// Falsification: cut at the bound alone, with no step back. A block
    /// then starts inside a character, and the test goes RED.
    #[test]
    fn the_cut_keeps_a_character_whole() {
        let prompt = "あ".repeat(70_000 / 3);
        let bytes = prompt_keys(&TUI_KEYS, prompt.as_bytes(), true);
        let blocks = cut_blocks(&bytes, MAX_BLOCK_BYTES);
        assert_eq!(blocks.len(), 3, "70 000 bytes give three blocks");
        for block in &blocks {
            assert!(block.len() <= MAX_BLOCK_BYTES, "{}", block.len());
            assert!(!is_continuation(block[0]), "no block starts in a character");
            assert!(std::str::from_utf8(block).is_ok(), "each block is UTF-8");
        }
        assert!(blocks[0].starts_with(PASTE_START));
        assert!(blocks[2].ends_with(b"\x1b[201~\r"));
        assert_eq!(blocks.concat(), bytes, "the blocks join to the input");
        assert!(cut_blocks(b"", MAX_BLOCK_BYTES).is_empty());
        assert_eq!(cut_blocks(b"\r", MAX_BLOCK_BYTES), [&b"\r"[..]]);
        let noise = [0x80u8; 10];
        assert_eq!(cut_blocks(&noise, 4).concat(), noise, "no UTF-8 still cuts");
    }
}
