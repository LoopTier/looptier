//! The messages of the session protocol.
//!
//! The terminal stream of a linked Session carries these messages. The
//! socket of the session holder carries the same bodies. Every message
//! is one CBOR map in one body, and its `type` field names the message.
//!
//! The first message of a Controller on a stream is one request. The
//! Target answers it, and during an attach it sends events. The holder
//! socket adds six parts: [`SessionMsg::Hello`] opens every connection
//! in both directions, the Service fills the `controller` field of the
//! first request, [`SessionMsg::Watch`] starts the feed of the registry
//! mirror, [`SessionMsg::ChildEndSeen`] confirms the end line of one exec
//! child on that feed, [`SessionMsg::ChildStop`] ends one exec child by
//! its ID, and [`SessionMsg::SessionInput`] writes keys to a pane with no
//! client.
//!
//! Holder protocol version 3 adds the start form: a `session_new` with a
//! `program` runs that program in the pane in place of the login shell.
//! A message of version 3 never goes to a holder of an earlier version
//! (see [`SessionMsg::needs_version`]).
//!
//! Every field of a message comes from the peer. The decode checks the
//! size of the body first, and it checks every field bound after it
//! reads the map. The encode runs the same checks, so no message leaves
//! this end over a bound. The order of the messages is the work of the
//! two ends, not of this codec.

use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Serialize};

/// The largest body of one message, in bytes.
///
/// One body fills at most one DATA frame of the wire.
pub const MAX_BODY_BYTES: usize = MAX_FRAME_PAYLOAD;

/// The largest byte block of one `input`, `output`, or `exec_output`.
///
/// A holder reads the pipes of an exec child in blocks of this size. A
/// larger block never reaches the wire, and a larger block from a peer
/// is refused.
pub const MAX_DATA_BYTES: usize = 32_768;

/// The largest number of words of one command.
pub const MAX_WORDS: usize = 1024;

/// The largest joined command text, in bytes.
///
/// The words join with one space between two words.
pub const MAX_COMMAND_BYTES: usize = 16_384;

/// The largest path of a working directory or a shell, in bytes.
pub const MAX_PATH_BYTES: usize = 4_096;

/// The file descriptor number of the standard output of an exec child.
pub const FD_STDOUT: u8 = 1;

/// The file descriptor number of the standard error of an exec child.
pub const FD_STDERR: u8 = 2;

/// The largest number of characters of a session name.
pub const MAX_NAME_CHARS: usize = 64;

/// The first character of a selector that names a session by its ID.
///
/// A selector is the word that names one session in a request. A word
/// that starts with this character names a session by its ID, as in tmux.
/// Every other word is a session name, and it never matches an ID.
pub const ID_SELECTOR_PREFIX: char = '$';

/// The largest session name or display name, in bytes.
///
/// One character takes at most four bytes in UTF-8.
pub const MAX_NAME_BYTES: usize = 4 * MAX_NAME_CHARS;

/// The largest session selector of the protocol, in bytes, with its `$`.
///
/// This is the transport bound of the word. It holds the longest session
/// name. The name rules do not bound a selector that starts with
/// [`ID_SELECTOR_PREFIX`]. Every such word inside this bound goes to the
/// holder. A rest that is no ID then gives `session_not_found`.
pub const MAX_SELECTOR_BYTES: usize = MAX_NAME_BYTES;

/// The largest identifier, code, reason, or build text, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// The largest name of one variable of a pane program, in bytes.
///
/// The bound is the bound of a variable name of an Agent entry.
pub const MAX_ENV_NAME_BYTES: usize = 128;

/// The most variables of one pane program.
///
/// An Agent entry holds at most 64 variables, and the launch mapping adds
/// a few. The bound leaves room for both.
pub const MAX_PROGRAM_VARS: usize = 128;

/// The kind word of a terminal session of the `terminal` commands.
///
/// A summary without a kind reads as this kind: a holder before
/// protocol version 3 knows no other.
pub const KIND_TERMINAL: &str = "terminal";

/// The kind word of an Agent session: its pane runs the program of an
/// Agent.
pub const KIND_AGENT: &str = "agent";

/// The CBOR recursion limit of one message.
///
/// The deepest message holds a map in a map in a list in a map. The
/// limit leaves room for that and bounds the work of a malformed body.
const CBOR_RECURSION_LIMIT: usize = 8;

/// The error code of a session name or ID that does not exist.
pub const ERR_SESSION_NOT_FOUND: &str = "session_not_found";
/// The error code of a session name that another session holds.
pub const ERR_NAME_IN_USE: &str = "name_in_use";
/// The error code of a start directory that does not exist.
pub const ERR_CWD_MISSING: &str = "cwd_missing";
/// The error code of a start directory that the user cannot read.
pub const ERR_CWD_UNREADABLE: &str = "cwd_unreadable";
/// The error code of a shell that does not exist or cannot run.
pub const ERR_SHELL_INVALID: &str = "shell_invalid";
/// The error code of a pty that did not open.
pub const ERR_PTY_UNAVAILABLE: &str = "pty_unavailable";
/// The error code of a failed fork or a full descriptor table.
pub const ERR_RESOURCE_EXHAUSTED: &str = "resource_exhausted";
/// The error code of `input` from a control client.
pub const ERR_CONTROL_CLIENT: &str = "control_client";
/// The error code of a handle without a result.
pub const ERR_RESULT_NOT_FOUND: &str = "result_not_found";
/// The error code of an exec child whose shell did not start.
pub const ERR_SPAWN_FAILED: &str = "spawn_failed";
/// The error code of two holder protocol ranges that do not meet.
pub const ERR_HOLDER_VERSION: &str = "holder_version";
/// The error code of a holder that died.
pub const ERR_HOLDER_LOST: &str = "holder_lost";
/// The error code of a holder that did not start or does not answer.
pub const ERR_HOLDER_UNAVAILABLE: &str = "holder_unavailable";
/// The error code of a pane size outside the limits.
pub const ERR_SIZE_TOO_LARGE: &str = "size_too_large";
/// The error code of a `child_stop` whose ID names no running child.
pub const ERR_PROCESS_NOT_FOUND: &str = "process_not_found";
/// The error code of a watch feed that fell too far behind.
///
/// The holder sends it as the last message of the feed, and it then closes
/// the feed. Only a feed of holder protocol version 2 or later gets it.
pub const ERR_WATCH_LAGGED: &str = "watch_lagged";
/// The error code of a key-sequence input that the pty did not take in
/// time.
///
/// The holder waits [`crate::holder::INPUT_BOUND`] for room. The bytes
/// of earlier messages stay in the pty.
pub const ERR_INPUT_STALLED: &str = "input_stalled";
/// The error code of a watch feed that the holder could not set up.
///
/// The holder sends it in place of the list, and it then closes the feed.
/// Only a feed of holder protocol version 2 or later gets it.
pub const ERR_WATCH_FAILED: &str = "watch_failed";
/// The error code of a restart request to a holder whose protocol range
/// ends below [`RESTART_VERSION`](crate::holder::socket::RESTART_VERSION).
///
/// Such a holder cannot restart in place.
pub const ERR_RESTART_UNSUPPORTED: &str = "restart_unsupported";
/// The error code of a new binary that does not read the holder state.
///
/// The state check of the new binary failed. The binary printed another
/// range, failed, or passed the bound of the check. A binary of an
/// earlier build fails it too.
pub const ERR_STATE_VERSION: &str = "state_version";
/// The error code of a restart that failed before or at the exec.
///
/// The binary check, the quiesce, or the exec failed. The old holder
/// runs on with every session.
pub const ERR_RESTART_FAILED: &str = "restart_failed";
/// The error code of a restart or a stop while another restart of the
/// holder runs.
pub const ERR_RESTART_RUNNING: &str = "restart_running";
/// The error code of a holder stop with open sessions and no flag.
pub const ERR_SESSIONS_OPEN: &str = "sessions_open";

/// The smallest number of columns or rows of a pane.
pub const MIN_PANE_DIMENSION: u16 = 1;

/// The largest number of columns or rows of a pane, the limit of tmux.
pub const MAX_PANE_DIMENSION: u16 = 10_000;

/// The memory budget of one pane: its grid and its scrollback.
pub const PANE_BUDGET_BYTES: usize = 16 * 1024 * 1024;

/// The bytes of one compact cell of the pane grid.
pub const COMPACT_CELL_BYTES: usize = 5;

/// The longest colored text of one cell of a scrollback line, in bytes.
///
/// The text of one cell is at most one SGR sequence and one glyph. The
/// longest SGR sequence of the pane grid sets every attribute and three
/// direct colors: 90 bytes. The longest glyph takes 32 bytes.
pub const MAX_CELL_TEXT_BYTES: usize = 128;

/// The bytes after the cells of one scrollback line: the style reset
/// `ESC [ 0 m` and the line feed.
const LINE_END_BYTES: usize = 5;

/// The largest answer stream of one scrollback fetch, in bytes.
///
/// The scrollback of a pane holds at most
/// [`lptr_grid::MEMORY_BUDGET_BYTES`]. Each stored cell takes at least
/// [`COMPACT_CELL_BYTES`] of that budget and at most
/// [`MAX_CELL_TEXT_BYTES`] of the stream. Each of at most
/// [`lptr_grid::MAX_SCROLLBACK_LINES`] lines adds its end. The bound is
/// about 410 MiB. A client that joins one answer holds at most this many
/// bytes.
pub const MAX_SCROLLBACK_STREAM_BYTES: usize = lptr_grid::MEMORY_BUDGET_BYTES / COMPACT_CELL_BYTES
    * MAX_CELL_TEXT_BYTES
    + lptr_grid::MAX_SCROLLBACK_LINES * LINE_END_BYTES;

/// A pane size outside the limits.
///
/// Each dimension holds 1 to [`MAX_PANE_DIMENSION`]. The visible grid in
/// compact cells stays inside [`PANE_BUDGET_BYTES`]. The error code of
/// the refusal is [`ERR_SIZE_TOO_LARGE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the pane size {cols}x{rows} is outside the limits")]
pub struct SizeTooLarge {
    /// The number of columns that the peer asked for.
    pub cols: u16,
    /// The number of rows that the peer asked for.
    pub rows: u16,
}

impl SizeTooLarge {
    /// The error code of the session protocol.
    pub fn code(&self) -> &'static str {
        ERR_SIZE_TOO_LARGE
    }
}

/// Check one pane size against the limits.
///
/// The holder calls this before it creates a pane, before an attach
/// sets the size, and before a resize. A refused size changes nothing.
pub fn check_pane_size(cols: u16, rows: u16) -> Result<(), SizeTooLarge> {
    let dimensions = MIN_PANE_DIMENSION..=MAX_PANE_DIMENSION;
    let cells = usize::from(cols) * usize::from(rows);
    if !dimensions.contains(&cols)
        || !dimensions.contains(&rows)
        || cells * COMPACT_CELL_BYTES > PANE_BUDGET_BYTES
    {
        return Err(SizeTooLarge { cols, rows });
    }
    Ok(())
}

/// The identity of one Controller.
///
/// The Service fills it from the authenticated peer of the Session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerInfo {
    /// The full Device ID.
    pub id: String,
    /// The short Device ID.
    pub short_id: String,
    /// The display name that the record of the Controller holds.
    pub name: String,
}

impl ControllerInfo {
    /// Check every bound of this identity.
    fn check(&self) -> Result<(), SessionMsgError> {
        label("controller.id", &self.id)?;
        label("controller.short_id", &self.short_id)?;
        bound("controller.name", self.name.len(), MAX_NAME_BYTES)
    }
}

/// The cursor of a pane, counted from zero at the top left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// The column.
    pub col: u16,
    /// The row.
    pub row: u16,
}

/// How the shell of a stopped session ended.
///
/// The body carries one key: `{ signal }`, `{ code }`, or
/// `{ running_pid }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellEnd {
    /// A signal ended the shell.
    Signal(i32),
    /// The shell exited with this code.
    Code(i32),
    /// The shell still runs as this process.
    RunningPid(u32),
}

/// How an exec child ended.
///
/// The body carries one key: `{ code }` or `{ signal }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildEnd {
    /// The child exited with this code.
    Code(i32),
    /// A signal ended the child.
    Signal(i32),
}

/// The state of the session holder in a list answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderState {
    /// A holder answers, and its protocol range meets the range of the
    /// Service.
    Running,
    /// No holder runs.
    Absent,
    /// A holder runs, and its protocol range does not meet the range of
    /// the Service.
    NeedsRestart,
}

/// The kind of one attached client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// The client sends keys and takes part in the size rule.
    Interactive,
    /// The client reads events and sends no keys.
    Control,
}

/// The kind word of a summary that carries none.
fn default_kind() -> String {
    KIND_TERMINAL.to_string()
}

/// The program of a pane in the start form of holder protocol version 3.
///
/// The pane runs `<shell> -l -c <joined>`. `<joined>` is `exec`, the path,
/// and each argument, each word in single quotes. The variables apply
/// after the environment of the holder, in order.
///
/// The `Debug` form names the path and the counts. It never shows an
/// argument or a variable value: either can carry a secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneProgram {
    /// The absolute path of the executable.
    pub path: String,
    /// The arguments, in order.
    #[serde(default)]
    pub args: Vec<String>,
    /// The variables of the program, as name and value, in order.
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

impl std::fmt::Debug for PaneProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaneProgram")
            .field("path", &self.path)
            .field("args", &self.args.len())
            .field(
                "env",
                &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl PaneProgram {
    /// Check every bound of this program.
    ///
    /// The path holds at most [`MAX_PATH_BYTES`]. The arguments count at
    /// most [`MAX_WORDS`] with the path, and each one holds at most
    /// [`MAX_PATH_BYTES`]. A variable name holds 1 to
    /// [`MAX_ENV_NAME_BYTES`] bytes and no `=`. A value holds at most
    /// [`MAX_PATH_BYTES`]. No word holds a zero byte.
    fn check(&self) -> Result<(), SessionMsgError> {
        if self.path.is_empty() {
            return Err(SessionMsgError::NoWords);
        }
        bound("program.path", self.path.len(), MAX_PATH_BYTES)?;
        let words = self.args.len().saturating_add(1);
        if words > MAX_WORDS {
            return Err(SessionMsgError::TooManyWords { count: words });
        }
        for arg in &self.args {
            bound("program.args", arg.len(), MAX_PATH_BYTES)?;
        }
        if self.env.len() > MAX_PROGRAM_VARS {
            return Err(SessionMsgError::FieldTooLong {
                field: "program.env",
                len: self.env.len(),
                limit: MAX_PROGRAM_VARS,
            });
        }
        for (name, value) in &self.env {
            if name.is_empty() || name.contains('=') {
                return Err(SessionMsgError::VariableName);
            }
            bound("program.env", name.len(), MAX_ENV_NAME_BYTES)?;
            bound("program.env", value.len(), MAX_PATH_BYTES)?;
        }
        let words = std::iter::once(&self.path)
            .chain(&self.args)
            .chain(self.env.iter().flat_map(|(name, value)| [name, value]));
        for word in words {
            if word.contains('\0') {
                return Err(SessionMsgError::ZeroByte);
            }
        }
        Ok(())
    }

    /// The command text of the program: the path and the arguments,
    /// joined by one space, as the registry shows it.
    ///
    /// The text keeps at most [`MAX_COMMAND_BYTES`] bytes, cut at a
    /// character edge.
    pub fn command_text(&self) -> String {
        let mut text = self.path.clone();
        for arg in &self.args {
            text.push(' ');
            text.push_str(arg);
        }
        if text.len() > MAX_COMMAND_BYTES {
            let mut cut = MAX_COMMAND_BYTES;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
        text
    }
}

/// One terminal session in a list, a show answer, or the watch feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// The session ID (8 hex characters).
    pub id: String,
    /// The session name.
    pub name: String,
    /// The shell path. The pane of an Agent session runs its program
    /// through this shell.
    pub shell: String,
    /// The start directory.
    pub start_dir: String,
    /// The creation time, in milliseconds since the Unix epoch.
    pub created: u64,
    /// The Controller that created the session.
    pub creator: ControllerInfo,
    /// The process ID of the shell.
    pub shell_pid: u32,
    /// The number of attached clients.
    pub attached: u32,
    /// The state word of the session.
    pub state: String,
    /// The kind word: [`KIND_TERMINAL`] or [`KIND_AGENT`]. A summary of
    /// a holder before protocol version 3 carries none and reads as
    /// [`KIND_TERMINAL`].
    #[serde(default = "default_kind")]
    pub kind: String,
    /// The Agent ID of an Agent session, as opaque text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The command text of the pane program of an Agent session: the
    /// path and the arguments (see [`PaneProgram::command_text`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// One session in the answer of a holder stop on a `terminal` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRef {
    /// The session ID.
    pub id: String,
    /// The session name.
    pub name: String,
    /// The kind word of the session: `terminal` or `agent`.
    pub kind: String,
}

impl SessionRef {
    /// Check every bound of this reference.
    fn check(&self) -> Result<(), SessionMsgError> {
        label("id", &self.id)?;
        check_session_name(&self.name)?;
        label("kind", &self.kind)
    }
}

impl From<&SessionSummary> for SessionRef {
    fn from(summary: &SessionSummary) -> Self {
        Self {
            id: summary.id.clone(),
            name: summary.name.clone(),
            kind: summary.kind.clone(),
        }
    }
}

impl SessionSummary {
    /// Check every bound of this summary.
    fn check(&self) -> Result<(), SessionMsgError> {
        label("id", &self.id)?;
        check_session_name(&self.name)?;
        bound("shell", self.shell.len(), MAX_PATH_BYTES)?;
        bound("start_dir", self.start_dir.len(), MAX_PATH_BYTES)?;
        self.creator.check()?;
        label("state", &self.state)?;
        label("kind", &self.kind)?;
        if let Some(agent) = &self.agent {
            label("agent", agent)?;
        }
        if let Some(command) = &self.command {
            bound("command", command.len(), MAX_COMMAND_BYTES)?;
        }
        Ok(())
    }

    /// Report whether the session is an Agent session.
    pub fn is_agent(&self) -> bool {
        self.kind == KIND_AGENT
    }
}

/// One attached client of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    /// The client ID.
    pub client: u32,
    /// The Controller of the client.
    pub controller: ControllerInfo,
    /// The attach time, in milliseconds since the Unix epoch.
    pub attached: u64,
    /// The kind of the client.
    pub kind: ClientKind,
}

/// One exec child of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSummary {
    /// The child ID (8 hex characters), also its registry ID.
    pub id: String,
    /// The ID of the session of the child.
    pub session: String,
    /// The handle of an asynchronous child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// The Controller that started the child.
    pub controller: ControllerInfo,
    /// The command text.
    pub command: String,
    /// The working directory of the child.
    pub cwd: String,
    /// The process ID of the child.
    pub pid: u32,
    /// The start time, in milliseconds since the Unix epoch.
    pub created: u64,
    /// How the child ended. The field is absent while the child runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ChildEnd>,
    /// Whether the child runs in an ephemeral terminal session. That
    /// session is hidden, so the registry row of the child names no
    /// session. The field is absent for the child of a named session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
}

impl ChildSummary {
    /// Check every bound of this summary.
    fn check(&self) -> Result<(), SessionMsgError> {
        label("id", &self.id)?;
        label("session", &self.session)?;
        if let Some(handle) = &self.handle {
            split_handle(handle)?;
        }
        self.controller.check()?;
        bound("command", self.command.len(), MAX_COMMAND_BYTES)?;
        bound("cwd", self.cwd.len(), MAX_PATH_BYTES)
    }
}

/// One message of the session protocol.
///
/// The variants fall into five groups:
///
/// 1. the requests,
/// 2. the messages of the holder socket,
/// 3. the messages of a Controller during an attach or an exec,
/// 4. the answers and events of the Target,
/// 5. the events of the watch feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionMsg {
    // -- Requests: the first message of a Controller on a stream --
    /// Create a terminal session.
    SessionNew {
        /// The session name. The holder picks the first free number
        /// when the field is absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// The start directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// The shell path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<String>,
        /// The first number of columns.
        cols: u16,
        /// The first number of rows.
        rows: u16,
        /// Whether the attach flow follows the start.
        attach: bool,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
        /// The kind word of the session; [`KIND_TERMINAL`] when absent.
        /// Holder protocol version 3.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        /// The Agent ID of an Agent session, as opaque text. Holder
        /// protocol version 3.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// The program of the pane in place of the login shell. Holder
        /// protocol version 3.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program: Option<PaneProgram>,
    },
    /// Attach to a terminal session.
    SessionAttach {
        /// The selector: a session name, or `$` and a session ID.
        session: String,
        /// The number of columns of the client terminal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cols: Option<u16>,
        /// The number of rows of the client terminal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rows: Option<u16>,
        /// Whether the client is a control client.
        control: bool,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
        /// The client ID of the image before a restart. The attach takes
        /// the slot of that client back. Holder protocol version 4.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rejoin: Option<u32>,
    },
    /// List the terminal sessions.
    SessionList {
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// Show one terminal session in full.
    SessionShow {
        /// The selector: a session name, or `$` and a session ID.
        session: String,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// Stop one terminal session.
    SessionStop {
        /// The selector: a session name, or `$` and a session ID.
        session: String,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// Run one command as a child of the holder.
    ExecStart {
        /// The selector of the session: a name, or `$` and an ID. An
        /// absent selector asks for an ephemeral session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
        /// Whether the child runs on after the answer.
        #[serde(rename = "async")]
        run_async: bool,
        /// The words of the command. The holder joins them with one
        /// space.
        words: Vec<String>,
        /// The working directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// Read the result of an asynchronous child.
    ExecResult {
        /// The handle: `<session>:<n>`.
        handle: String,
        /// The Controller. The Service sets it on the holder socket.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },

    // -- Holder socket only --
    /// Open a holder connection, in both directions.
    Hello {
        /// The lowest holder protocol version of the sender.
        min: u32,
        /// The highest holder protocol version of the sender.
        max: u32,
        /// The build of the sender.
        build: String,
    },
    /// Start the feed of the registry mirror.
    Watch {},
    /// Confirm one end record of the holder. The Service alone sends it,
    /// on its watch connection.
    ///
    /// The holder keeps the summary of each ended exec child until this
    /// message names it. The Service sends it after it wrote the end line
    /// of the child. An ID that names no end record changes nothing.
    ChildEndSeen {
        /// The child ID.
        id: String,
    },
    /// End one running exec child by its ID. The Service alone sends it.
    ///
    /// The holder ends the child with the group rule of an exec child.
    /// It answers [`SessionMsg::ChildStopped`], or an `error` with
    /// [`ERR_PROCESS_NOT_FOUND`] when no running child holds the ID.
    ChildStop {
        /// The child ID.
        id: String,
    },
    /// The exec child of a `child_stop` ended.
    ChildStopped {
        /// The child ID.
        id: String,
        /// How the child ended: its own code, or the signal of its end.
        end: ChildEnd,
    },
    /// Write keys to the pty of one session with no client. The Service
    /// alone sends it. Holder protocol version 3.
    ///
    /// The holder writes the bytes unchanged. It answers
    /// [`SessionMsg::SessionInputDone`], or an `error` with
    /// [`ERR_INPUT_STALLED`] or [`ERR_SESSION_NOT_FOUND`]. More messages of
    /// this type may follow on the same connection, in order.
    SessionInput {
        /// The selector: a session name, or `$` and a session ID.
        session: String,
        /// The key bytes, at most [`MAX_DATA_BYTES`].
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
    },
    /// The bytes of one `session_input` reached the pane.
    SessionInputDone {
        /// The session ID.
        session: String,
    },
    /// Move the holder to a new binary in place. The Service alone sends
    /// it. Holder protocol version 4.
    ///
    /// The new image answers [`SessionMsg::HolderRestarted`] on the same
    /// connection. The old image answers an `error` with its code. With
    /// `force` after a failed check, it answers
    /// [`SessionMsg::HolderStopped`] and stops.
    HolderRestart {
        /// The absolute path of the new binary.
        exe: String,
        /// Whether a failed check stops the old holder.
        force: bool,
        /// Whether the holder runs the binary check and the state check
        /// alone, and changes nothing.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dry_run: bool,
    },
    /// The result of the checks of a dry run of `holder_restart`. Holder
    /// protocol version 4.
    ///
    /// The holder then sends `sessions` and `sessions_more` with the
    /// sessions of both kinds. On a `terminal` stream the Target answers
    /// with every field, and `holder_restart_checked_more` parts follow
    /// while `more` is true.
    HolderRestartChecked {
        /// Whether the checks passed.
        passed: bool,
        /// The code of the check that failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        /// Whether a holder ran when the request came. The stream form
        /// alone carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        running: Option<bool>,
        /// The build text of the running holder. The stream form alone
        /// carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<String>,
        /// The build text of the install path. The stream form alone
        /// carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        /// The sessions of the holder, of both kinds. The stream form
        /// alone carries them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<SessionRef>,
        /// Whether `holder_restart_checked_more` parts follow.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    /// The next part of a split `holder_restart_checked` of a `terminal`
    /// stream.
    HolderRestartCheckedMore {
        /// The next sessions.
        sessions: Vec<SessionRef>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The new image of the holder loaded the state. Holder protocol
    /// version 4.
    HolderRestarted {
        /// The build text of the old image.
        before: String,
        /// The build text of the new image.
        after: String,
        /// The number of sessions that moved.
        sessions: u32,
        /// The time from the end of the quiesce to this answer, in
        /// milliseconds.
        millis: u64,
        /// Whether a holder ran when the request came. The stream form
        /// alone carries it. A holder that ran not gives empty builds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        running: Option<bool>,
        /// Whether a forced restart stopped the old holder. The stream
        /// form alone carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forced: Option<bool>,
    },
    /// End the holder and every session. The Service alone sends it.
    /// Holder protocol version 4.
    ///
    /// The holder answers `sessions` and `sessions_more` with the sessions
    /// of both kinds, then [`SessionMsg::HolderStopped`].
    HolderStop {
        /// Whether open sessions end with the holder.
        force: bool,
        /// Whether the holder only lists its sessions and stops nothing.
        dry_run: bool,
    },
    /// The end of the answer to `holder_stop`. Holder protocol version 4.
    ///
    /// The holder sends `stopped` alone. On a `terminal` stream the Target
    /// answers with all four fields, and `holder_stopped_more` parts
    /// follow while `more` is true.
    HolderStopped {
        /// Whether the holder stops.
        stopped: bool,
        /// Whether a holder ran when the request came. The stream form
        /// alone carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        running: Option<bool>,
        /// The sessions of the holder, of both kinds. The stream form
        /// alone carries them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<SessionRef>,
        /// Whether `holder_stopped_more` parts follow.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    /// The next part of a split `holder_stopped` of a `terminal` stream.
    HolderStoppedMore {
        /// The next sessions.
        sessions: Vec<SessionRef>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The holder restarts: an event before the restart in place. Holder
    /// protocol version 4.
    ///
    /// The holder sends it on each attach connection, with the client ID
    /// of that connection. It sends it on each watch feed without one.
    HolderRestarting {
        /// The client ID of the attach connection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<u32>,
    },

    // -- A Controller during an attach or an exec --
    /// Keys for the pty of a pane.
    Input {
        /// The pane ID.
        pane: u32,
        /// The key bytes, unchanged.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
    },
    /// A new size of the client terminal.
    Resize {
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
    },
    /// Fetch lines of the scrollback.
    Scrollback {
        /// The request ID. The answer echoes it.
        id: u32,
        /// The pane ID.
        pane: u32,
        /// The first line, counted from zero at the oldest line.
        start: u32,
        /// The number of lines.
        count: u32,
    },
    /// Resume a paused client.
    Continue {},
    /// Leave the terminal session.
    Detach {},
    /// End the child of this exec stream.
    ExecStop {},

    // -- Answers and events of the Target --
    /// The terminal session started.
    SessionStarted {
        /// The session ID.
        session: String,
        /// The session name.
        name: String,
        /// The pane ID.
        pane: u32,
    },
    /// The client is attached.
    Attached {
        /// The session ID.
        session: String,
        /// The session name.
        name: String,
        /// The pane ID.
        pane: u32,
        /// The client ID.
        client: u32,
    },
    /// The answer to a list request, and the list at the start of a watch
    /// feed.
    Sessions {
        /// The state of the holder.
        holder: HolderState,
        /// The terminal sessions.
        list: Vec<SessionSummary>,
        /// The exec children of a watch list: every running child, and
        /// every end record that the Service has not confirmed. An end
        /// record carries its `end`. A list answer holds no child, and the
        /// field is then absent.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        children: Vec<ChildSummary>,
        /// Whether `sessions_more` messages follow.
        more: bool,
    },
    /// The next part of a split list answer.
    SessionsMore {
        /// The next terminal sessions.
        list: Vec<SessionSummary>,
        /// The next exec children of a watch list.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        children: Vec<ChildSummary>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The answer to a show request.
    SessionInfo {
        /// The terminal session.
        session: SessionSummary,
        /// The attached clients.
        clients: Vec<ClientInfo>,
        /// The exec children.
        children: Vec<ChildSummary>,
        /// Whether `session_info_more` messages follow.
        more: bool,
    },
    /// The next part of a split show answer.
    SessionInfoMore {
        /// The next attached clients.
        clients: Vec<ClientInfo>,
        /// The next exec children.
        children: Vec<ChildSummary>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The terminal session stopped.
    SessionStopped {
        /// The session ID.
        session: String,
        /// How the shell ended.
        shell_end: ShellEnd,
    },
    /// The exec child started.
    ExecStarted {
        /// The child ID.
        id: String,
        /// The handle of the child.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handle: Option<String>,
    },
    /// The asynchronous child started, and the stream closes.
    ExecQueued {
        /// The child ID.
        id: String,
        /// The handle of the child.
        handle: String,
    },
    /// A block of output of an exec child.
    ExecOutput {
        /// The file descriptor: 1 for the output, 2 for the error.
        fd: u8,
        /// The bytes, unchanged.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
    },
    /// The exec child ended.
    ExecExit {
        /// The exit code, when the child ended by itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i32>,
        /// The signal number, when a signal ended the child.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// Bytes of the pty of a pane.
    Output {
        /// The pane ID.
        pane: u32,
        /// The bytes, unchanged.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
    },
    /// The state of a pane grid.
    Snapshot {
        /// The pane ID.
        pane: u32,
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
        /// The cursor.
        cursor: Cursor,
        /// The mode bits of the pane grid. The constants of
        /// [`lptr_grid::mode`] name them.
        modes: u32,
        /// The bytes that rebuild the grid, or the first part of them.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
        /// Whether `snapshot_more` messages follow.
        more: bool,
    },
    /// The next part of a split snapshot.
    SnapshotMore {
        /// The pane ID.
        pane: u32,
        /// The next part of the bytes.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The size of a pane changed.
    Resized {
        /// The pane ID.
        pane: u32,
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
    },
    /// The holder paused this client.
    Pause {
        /// The pane ID.
        pane: u32,
    },
    /// The answer to a scrollback fetch, or its first part.
    ///
    /// The answer is one byte stream. It holds the colored text of each
    /// line, oldest first, and a line feed after each line. A part may end
    /// anywhere in the stream. [`split_scrollback`] makes the parts, and
    /// [`ScrollbackJoin`] joins them.
    ScrollbackLines {
        /// The request ID.
        id: u32,
        /// The pane ID.
        pane: u32,
        /// The first bytes of the stream.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
        /// Whether `scrollback_more` messages follow.
        more: bool,
    },
    /// The next part of a split scrollback answer.
    ScrollbackMore {
        /// The request ID.
        id: u32,
        /// The next bytes of the stream.
        #[serde(with = "strict_bytes")]
        data: Vec<u8>,
        /// Whether more parts follow.
        more: bool,
    },
    /// The shell of a pane ended.
    PaneExit {
        /// The pane ID.
        pane: u32,
        /// The exit code, when the shell ended by itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i32>,
        /// The signal number, when a signal ended the shell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// The terminal session ended.
    SessionExit {
        /// The session ID.
        session: String,
        /// The reason word.
        reason: String,
    },
    /// The client left the terminal session.
    Detached {
        /// The reason word.
        reason: String,
    },
    /// A request or a message failed.
    Error {
        /// The stable error code.
        code: String,
        /// The ID of the request that failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u32>,
    },

    // -- The watch feed of the holder socket --
    /// A terminal session started.
    SessionAdded {
        /// The terminal session.
        session: SessionSummary,
    },
    /// A terminal session ended.
    SessionRemoved {
        /// The session ID.
        session: String,
    },
    /// A client attached to a terminal session, or left it.
    ///
    /// The event carries the new summary of the session, with its new
    /// `attached` count. Only a feed of holder protocol version 2 or later
    /// carries it.
    SessionChanged {
        /// The terminal session after the change.
        session: SessionSummary,
    },
    /// An exec child started.
    ChildAdded {
        /// The exec child.
        child: ChildSummary,
    },
    /// An exec child left the feed.
    ///
    /// A child that ended carries its end: `{ code }` or `{ signal }`. A
    /// child that leaves before its end carries none. Its terminal session
    /// ended, and the group rule ends the child after the event.
    ChildRemoved {
        /// The child ID.
        id: String,
        /// How the child ended, when it ended before the event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end: Option<ChildEnd>,
    },
}

impl SessionMsg {
    /// The type word of this message for a log line.
    ///
    /// The word carries no field of the message.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SessionNew { .. } => "session_new",
            Self::SessionAttach { .. } => "session_attach",
            Self::SessionList { .. } => "session_list",
            Self::SessionShow { .. } => "session_show",
            Self::SessionStop { .. } => "session_stop",
            Self::ExecStart { .. } => "exec_start",
            Self::ExecResult { .. } => "exec_result",
            Self::Hello { .. } => "hello",
            Self::Watch {} => "watch",
            Self::ChildEndSeen { .. } => "child_end_seen",
            Self::ChildStop { .. } => "child_stop",
            Self::ChildStopped { .. } => "child_stopped",
            Self::SessionInput { .. } => "session_input",
            Self::SessionInputDone { .. } => "session_input_done",
            Self::HolderRestart { .. } => "holder_restart",
            Self::HolderRestarted { .. } => "holder_restarted",
            Self::HolderRestartChecked { .. } => "holder_restart_checked",
            Self::HolderRestartCheckedMore { .. } => "holder_restart_checked_more",
            Self::HolderStop { .. } => "holder_stop",
            Self::HolderStopped { .. } => "holder_stopped",
            Self::HolderStoppedMore { .. } => "holder_stopped_more",
            Self::HolderRestarting { .. } => "holder_restarting",
            Self::Input { .. } => "input",
            Self::Resize { .. } => "resize",
            Self::Scrollback { .. } => "scrollback",
            Self::Continue {} => "continue",
            Self::Detach {} => "detach",
            Self::ExecStop {} => "exec_stop",
            Self::SessionStarted { .. } => "session_started",
            Self::Attached { .. } => "attached",
            Self::Sessions { .. } => "sessions",
            Self::SessionsMore { .. } => "sessions_more",
            Self::SessionInfo { .. } => "session_info",
            Self::SessionInfoMore { .. } => "session_info_more",
            Self::SessionStopped { .. } => "session_stopped",
            Self::ExecStarted { .. } => "exec_started",
            Self::ExecQueued { .. } => "exec_queued",
            Self::ExecOutput { .. } => "exec_output",
            Self::ExecExit { .. } => "exec_exit",
            Self::Output { .. } => "output",
            Self::Snapshot { .. } => "snapshot",
            Self::SnapshotMore { .. } => "snapshot_more",
            Self::Resized { .. } => "resized",
            Self::Pause { .. } => "pause",
            Self::ScrollbackLines { .. } => "scrollback_lines",
            Self::ScrollbackMore { .. } => "scrollback_more",
            Self::PaneExit { .. } => "pane_exit",
            Self::SessionExit { .. } => "session_exit",
            Self::Detached { .. } => "detached",
            Self::Error { .. } => "error",
            Self::SessionAdded { .. } => "session_added",
            Self::SessionRemoved { .. } => "session_removed",
            Self::SessionChanged { .. } => "session_changed",
            Self::ChildAdded { .. } => "child_added",
            Self::ChildRemoved { .. } => "child_removed",
        }
    }

    /// Report whether this message is a request.
    ///
    /// A request is the first message of a Controller on a stream.
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            Self::SessionNew { .. }
                | Self::SessionAttach { .. }
                | Self::SessionList { .. }
                | Self::SessionShow { .. }
                | Self::SessionStop { .. }
                | Self::ExecStart { .. }
                | Self::ExecResult { .. }
                | Self::HolderStop { .. }
        )
    }

    /// The lowest holder protocol version that serves this message.
    ///
    /// The start form and the key-sequence input need
    /// [`PROGRAM_VERSION`](crate::holder::socket::PROGRAM_VERSION). The
    /// restart, the stop, the restart event, and an attach with `rejoin`
    /// need [`RESTART_VERSION`](crate::holder::socket::RESTART_VERSION).
    /// Every other message serves every version.
    pub fn needs_version(&self) -> u32 {
        use crate::holder::socket::{PROGRAM_VERSION, RESTART_VERSION};
        match self {
            Self::SessionNew {
                kind,
                agent,
                program,
                ..
            } if kind.is_some() || agent.is_some() || program.is_some() => PROGRAM_VERSION,
            Self::SessionInput { .. } | Self::SessionInputDone { .. } => PROGRAM_VERSION,
            Self::SessionAttach {
                rejoin: Some(_), ..
            } => RESTART_VERSION,
            Self::HolderRestart { .. }
            | Self::HolderRestarted { .. }
            | Self::HolderRestartChecked { .. }
            | Self::HolderRestartCheckedMore { .. }
            | Self::HolderStop { .. }
            | Self::HolderStopped { .. }
            | Self::HolderStoppedMore { .. }
            | Self::HolderRestarting { .. } => RESTART_VERSION,
            _ => 1,
        }
    }

    /// Drop the fields of the start form from a `session_new`.
    ///
    /// A `terminal` stream never carries the start form. The relay of the
    /// Service thus calls this on each request of the stream. The session
    /// then runs the login shell or the named shell, as before.
    pub fn strip_start_form(&mut self) {
        if let Self::SessionNew {
            kind,
            agent,
            program,
            ..
        } = self
        {
            *kind = None;
            *agent = None;
            *program = None;
        }
    }

    /// Set the Controller of a request.
    ///
    /// The Service calls this with the authenticated peer of the
    /// Session. A value that the Controller sent is replaced. The answer
    /// is false for a message that is no request, and the message then
    /// stays as it was.
    pub fn set_controller(&mut self, value: ControllerInfo) -> bool {
        match self {
            Self::SessionNew { controller, .. }
            | Self::SessionAttach { controller, .. }
            | Self::SessionList { controller }
            | Self::SessionShow { controller, .. }
            | Self::SessionStop { controller, .. }
            | Self::ExecStart { controller, .. }
            | Self::ExecResult { controller, .. } => {
                *controller = Some(value);
                true
            }
            _ => false,
        }
    }

    /// Check every bound of this message.
    ///
    /// The encode and the decode both run this check, so no message
    /// leaves or enters this crate over a bound.
    fn check(&self) -> Result<(), SessionMsgError> {
        match self {
            Self::SessionNew {
                name,
                cwd,
                shell,
                controller,
                kind,
                agent,
                program,
                ..
            } => {
                if let Some(name) = name {
                    check_session_name(name)?;
                }
                optional_path("cwd", cwd.as_deref())?;
                optional_path("shell", shell.as_deref())?;
                if let Some(kind) = kind {
                    label("kind", kind)?;
                }
                if let Some(agent) = agent {
                    label("agent", agent)?;
                }
                if let Some(program) = program {
                    program.check()?;
                }
                optional_controller(controller.as_ref())
            }
            Self::SessionInput { session, data } => {
                check_session_selector(session)?;
                bound("data", data.len(), MAX_DATA_BYTES)
            }
            Self::SessionInputDone { session } => label("session", session),
            Self::HolderRestart { exe, .. } => bound("exe", exe.len(), MAX_PATH_BYTES),
            Self::HolderRestartChecked {
                code,
                before,
                after,
                sessions,
                ..
            } => {
                for (field, text) in [("code", code), ("before", before), ("after", after)] {
                    if let Some(text) = text {
                        label(field, text)?;
                    }
                }
                sessions.iter().try_for_each(SessionRef::check)
            }
            Self::HolderRestartCheckedMore { sessions, .. } => {
                sessions.iter().try_for_each(SessionRef::check)
            }
            Self::HolderRestarted { before, after, .. } => {
                label("before", before)?;
                label("after", after)
            }
            Self::SessionAttach {
                session,
                controller,
                ..
            }
            | Self::SessionShow {
                session,
                controller,
            }
            | Self::SessionStop {
                session,
                controller,
            } => {
                check_session_selector(session)?;
                optional_controller(controller.as_ref())
            }
            Self::SessionList { controller } => optional_controller(controller.as_ref()),
            Self::ExecStart {
                session,
                run_async,
                words,
                cwd,
                controller,
            } => {
                match session {
                    Some(session) => check_session_selector(session)?,
                    // Only a named session keeps the result of an
                    // asynchronous child.
                    None if *run_async => return Err(SessionMsgError::AsyncWithoutSession),
                    None => {}
                }
                check_words(words)?;
                optional_path("cwd", cwd.as_deref())?;
                optional_controller(controller.as_ref())
            }
            Self::ExecResult { handle, controller } => {
                split_handle(handle)?;
                optional_controller(controller.as_ref())
            }
            Self::Hello { min, max, build } => {
                if min > max {
                    return Err(SessionMsgError::EmptyRange {
                        min: *min,
                        max: *max,
                    });
                }
                label("build", build)
            }
            Self::Input { data, .. } | Self::Output { data, .. } => {
                bound("data", data.len(), MAX_DATA_BYTES)
            }
            Self::ExecOutput { fd, data } => {
                if *fd != FD_STDOUT && *fd != FD_STDERR {
                    return Err(SessionMsgError::UnknownDescriptor { fd: *fd });
                }
                bound("data", data.len(), MAX_DATA_BYTES)
            }
            Self::ExecExit { code, signal } | Self::PaneExit { code, signal, .. } => {
                match (code, signal) {
                    (Some(_), None) | (None, Some(_)) => Ok(()),
                    // A process ends with one status: a code or a signal.
                    _ => Err(SessionMsgError::NoStatus),
                }
            }
            Self::SessionStarted { session, name, .. } | Self::Attached { session, name, .. } => {
                label("session", session)?;
                Ok(check_session_name(name)?)
            }
            Self::Sessions { list, children, .. } | Self::SessionsMore { list, children, .. } => {
                list.iter().try_for_each(SessionSummary::check)?;
                children.iter().try_for_each(ChildSummary::check)
            }
            Self::SessionInfo {
                session,
                clients,
                children,
                ..
            } => {
                session.check()?;
                check_members(clients, children)
            }
            Self::SessionInfoMore {
                clients, children, ..
            } => check_members(clients, children),
            Self::SessionStopped { session, .. } | Self::SessionRemoved { session } => {
                label("session", session)
            }
            Self::ExecStarted { id, handle } => {
                label("id", id)?;
                if let Some(handle) = handle {
                    split_handle(handle)?;
                }
                Ok(())
            }
            Self::ExecQueued { id, handle } => {
                label("id", id)?;
                split_handle(handle).map(|_| ())
            }
            Self::SessionExit { session, reason } => {
                label("session", session)?;
                label("reason", reason)
            }
            Self::Detached { reason } => label("reason", reason),
            Self::Error { code, .. } => label("code", code),
            Self::SessionAdded { session } | Self::SessionChanged { session } => session.check(),
            Self::ChildAdded { child } => child.check(),
            Self::ChildRemoved { id, .. }
            | Self::ChildEndSeen { id }
            | Self::ChildStop { id }
            | Self::ChildStopped { id, .. } => label("id", id),
            // The body bound covers the bytes of a snapshot and of the
            // scrollback stream. The other messages carry numbers only.
            Self::HolderStopped { sessions, .. } | Self::HolderStoppedMore { sessions, .. } => {
                sessions.iter().try_for_each(SessionRef::check)
            }
            Self::Watch {}
            | Self::HolderStop { .. }
            | Self::HolderRestarting { .. }
            | Self::Resize { .. }
            | Self::Scrollback { .. }
            | Self::Continue {}
            | Self::Detach {}
            | Self::ExecStop {}
            | Self::Snapshot { .. }
            | Self::SnapshotMore { .. }
            | Self::Resized { .. }
            | Self::Pause { .. }
            | Self::ScrollbackLines { .. }
            | Self::ScrollbackMore { .. } => Ok(()),
        }
    }
}

/// Encode one message as a CBOR body.
///
/// The call refuses a message over a bound, so no oversize body reaches
/// the wire or the holder socket.
pub fn encode(msg: &SessionMsg) -> Result<Vec<u8>, SessionMsgError> {
    msg.check()?;
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| SessionMsgError::Encode {
        detail: error.to_string(),
    })?;
    if body.len() > MAX_BODY_BYTES {
        return Err(SessionMsgError::BodyTooLong { len: body.len() });
    }
    Ok(body)
}

/// Decode one message from a CBOR body.
///
/// The body comes from the peer. The call checks the length of the body
/// before it reads, and it checks every field bound after it reads. The
/// body holds exactly one CBOR value: a byte after it fails the decode. A
/// body that fails a check is a protocol violation of the peer.
pub fn decode(body: &[u8]) -> Result<SessionMsg, SessionMsgError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(SessionMsgError::BodyTooLong { len: body.len() });
    }
    let mut reader = std::io::Cursor::new(body);
    let msg: SessionMsg =
        ciborium::de::from_reader_with_recursion_limit(&mut reader, CBOR_RECURSION_LIMIT).map_err(
            |error| SessionMsgError::Decode {
                detail: error.to_string(),
            },
        )?;
    let read = usize::try_from(reader.position()).unwrap_or(usize::MAX);
    if read != body.len() {
        return Err(SessionMsgError::Decode {
            detail: format!(
                "{} bytes follow the message",
                body.len().saturating_sub(read)
            ),
        });
    }
    msg.check()?;
    Ok(msg)
}

/// Why a session name breaks the name rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// The name holds no character.
    #[error("the name is empty")]
    Empty,
    /// The name holds too many characters.
    #[error("the name holds {chars} characters, the limit is {MAX_NAME_CHARS}")]
    TooLong {
        /// The number of characters.
        chars: usize,
    },
    /// The name starts with `-`.
    #[error("the name starts with '-'")]
    LeadingDash,
    /// The name starts with `$`, the first character of an ID selector.
    #[error("the name starts with '$'")]
    LeadingDollar,
    /// The name holds `:`.
    #[error("the name holds ':'")]
    Colon,
    /// The name holds `.`.
    #[error("the name holds '.'")]
    Dot,
    /// The name holds a control character.
    #[error("the name holds a control character")]
    Control,
    /// A selector passes the transport bound of the protocol.
    #[error("the selector holds {bytes} bytes, the limit is {MAX_SELECTOR_BYTES}")]
    SelectorTooLong {
        /// The number of bytes.
        bytes: usize,
    },
}

/// Check one session name against the name rules.
///
/// A name holds 1 to [`MAX_NAME_CHARS`] characters. It holds no `:`, no
/// `.`, and no control character. It does not start with `-` or `$`. The
/// handle `<session>:<n>` relies on the rule for `:`. A selector relies on
/// the rule for `$`: see [`ID_SELECTOR_PREFIX`].
pub fn check_session_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    let chars = name.chars().count();
    if chars > MAX_NAME_CHARS {
        return Err(NameError::TooLong { chars });
    }
    if name.starts_with('-') {
        return Err(NameError::LeadingDash);
    }
    if name.starts_with(ID_SELECTOR_PREFIX) {
        return Err(NameError::LeadingDollar);
    }
    for c in name.chars() {
        match c {
            ':' => return Err(NameError::Colon),
            '.' => return Err(NameError::Dot),
            c if c.is_control() => return Err(NameError::Control),
            _ => {}
        }
    }
    Ok(())
}

/// Check one session selector against the bounds of the protocol.
///
/// A selector that starts with [`ID_SELECTOR_PREFIX`] names a session by
/// its ID. Only the transport rules of the protocol bound it: at most
/// [`MAX_SELECTOR_BYTES`] bytes and no control character. The name rules
/// do not apply. A rest that is no ID thus passes this check, and the
/// holder answers `session_not_found` for it. Every other selector is a
/// session name and meets the name rules.
pub fn check_session_selector(selector: &str) -> Result<(), NameError> {
    let Some(id) = selector.strip_prefix(ID_SELECTOR_PREFIX) else {
        return check_session_name(selector);
    };
    if selector.len() > MAX_SELECTOR_BYTES {
        return Err(NameError::SelectorTooLong {
            bytes: selector.len(),
        });
    }
    if id.chars().any(char::is_control) {
        return Err(NameError::Control);
    }
    Ok(())
}

/// Build the selector that names a session by its ID.
pub fn id_selector(id: &str) -> String {
    format!("{ID_SELECTOR_PREFIX}{id}")
}

/// Split a handle into its session name and its number.
///
/// A handle is `<session>:<n>`. The session part meets the name rules.
/// The part `n` is a decimal number from 1, without a sign or a leading
/// zero.
pub fn split_handle(handle: &str) -> Result<(&str, u64), SessionMsgError> {
    let invalid = || SessionMsgError::HandleInvalid { len: handle.len() };
    let (session, number) = handle.split_once(':').ok_or_else(invalid)?;
    check_session_name(session).map_err(|_| invalid())?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    if number.starts_with('0') {
        return Err(invalid());
    }
    let value: u64 = number.parse().map_err(|_| invalid())?;
    Ok((session, value))
}

/// The fields of a snapshot besides its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotHead {
    /// The pane ID.
    pub pane: u32,
    /// The number of columns.
    pub cols: u16,
    /// The number of rows.
    pub rows: u16,
    /// The cursor.
    pub cursor: Cursor,
    /// The mode bits of the pane grid. The constants of
    /// [`lptr_grid::mode`] name them.
    pub modes: u32,
}

/// Split the bytes of a snapshot into messages that each fill one body.
///
/// The first message is a `snapshot`, and `snapshot_more` messages
/// follow. Every message but the last carries `more: true`. Bytes that
/// fit in one body give one `snapshot` with `more: false`.
pub fn split_snapshot(
    head: &SnapshotHead,
    data: &[u8],
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let first = |part: &[u8], more: bool| SessionMsg::Snapshot {
        pane: head.pane,
        cols: head.cols,
        rows: head.rows,
        cursor: head.cursor,
        modes: head.modes,
        data: part.to_vec(),
        more,
    };
    let next = |part: &[u8], more: bool| SessionMsg::SnapshotMore {
        pane: head.pane,
        data: part.to_vec(),
        more,
    };
    let first_room = byte_room(&first(&[], true))?;
    if data.len() <= first_room {
        return Ok(vec![first(data, false)]);
    }
    let (head_part, mut rest) = data.split_at(first_room);
    let mut messages = vec![first(head_part, true)];
    let next_room = byte_room(&next(&[], true))?;
    while !rest.is_empty() {
        let take = rest.len().min(next_room);
        let (part, tail) = rest.split_at(take);
        messages.push(next(part, !tail.is_empty()));
        rest = tail;
    }
    Ok(messages)
}

/// Split the answer of a scrollback fetch into messages of one body each.
///
/// The answer is one byte stream. It holds the colored text of each line,
/// oldest first, and a line feed after each line. The first message is a
/// `scrollback_lines`, and `scrollback_more` messages follow. Every
/// message but the last carries `more: true`, and every message but the
/// last is full. A cut thus falls where a body is full. It may fall inside
/// a line, a UTF-8 character, or an escape sequence. No line is too long
/// for the split. [`ScrollbackJoin`] joins the parts again.
pub fn split_scrollback(
    id: u32,
    pane: u32,
    lines: &[Vec<u8>],
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let first = |data: Vec<u8>, more: bool| SessionMsg::ScrollbackLines {
        id,
        pane,
        data,
        more,
    };
    let next = |data: Vec<u8>, more: bool| SessionMsg::ScrollbackMore { id, data, more };
    let first_room = byte_room(&first(Vec::new(), true))?;
    let next_room = byte_room(&next(Vec::new(), true))?;
    if first_room == 0 || next_room == 0 {
        return Err(SessionMsgError::BodyTooLong {
            len: MAX_BODY_BYTES,
        });
    }
    let mut full: Vec<Vec<u8>> = Vec::new();
    let mut current = Vec::new();
    let mut room = first_room;
    let stream = lines
        .iter()
        .flat_map(|line| [line.as_slice(), b"\n".as_slice()]);
    for piece in stream {
        let mut rest = piece;
        while !rest.is_empty() {
            if current.len() == room {
                full.push(std::mem::take(&mut current));
                room = next_room;
            }
            let (taken, tail) = rest.split_at((room - current.len()).min(rest.len()));
            current.extend_from_slice(taken);
            rest = tail;
        }
    }
    full.push(current);
    let count = full.len();
    let messages = full
        .into_iter()
        .enumerate()
        .map(|(index, data)| {
            let more = index + 1 < count;
            if index == 0 {
                first(data, more)
            } else {
                next(data, more)
            }
        })
        .collect();
    Ok(messages)
}

/// One whole scrollback answer after the join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrollbackAnswer {
    /// The request ID.
    pub id: u32,
    /// The pane ID.
    pub pane: u32,
    /// The colored text of each line, oldest first, without its line
    /// feed.
    pub lines: Vec<Vec<u8>>,
}

/// What one message did to a [`ScrollbackJoin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// The message is no part of a scrollback answer, and no answer is
    /// open.
    Other,
    /// The message is a part, and more parts follow.
    Waiting,
    /// The message is the last part. The answer is whole.
    Done(ScrollbackAnswer),
}

/// Why the parts of a scrollback answer do not join.
///
/// Each error is a protocol violation of the peer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScrollbackError {
    /// A `scrollback_more` came, and no answer was open.
    #[error("a scrollback_more of request {id} came without its scrollback_lines")]
    NoStart {
        /// The request ID of the part.
        id: u32,
    },
    /// Another message came while an answer was open.
    #[error("a {kind} message came inside the scrollback answer {open}")]
    Interrupted {
        /// The request ID of the open answer.
        open: u32,
        /// The type word of the message.
        kind: &'static str,
    },
    /// A part of another request came while an answer was open.
    #[error("a part of request {got} came inside the scrollback answer {open}")]
    OtherRequest {
        /// The request ID of the open answer.
        open: u32,
        /// The request ID of the part.
        got: u32,
    },
    /// The stream passed [`MAX_SCROLLBACK_STREAM_BYTES`].
    #[error("the scrollback answer {id} holds more than {limit} bytes")]
    TooLong {
        /// The request ID.
        id: u32,
        /// The most bytes of one stream.
        limit: usize,
    },
    /// The stream holds more lines than a scrollback keeps.
    #[error("the scrollback answer {id} holds {lines} lines, a scrollback keeps at most {limit}")]
    TooManyLines {
        /// The request ID.
        id: u32,
        /// The number of lines.
        lines: usize,
        /// The most lines of one scrollback.
        limit: usize,
    },
    /// The stream does not end with a line feed.
    #[error("the scrollback answer {id} does not end with a line feed")]
    Unterminated {
        /// The request ID.
        id: u32,
    },
}

/// The open answer of a [`ScrollbackJoin`].
#[derive(Debug)]
struct OpenAnswer {
    /// The request ID.
    id: u32,
    /// The pane ID.
    pane: u32,
    /// The stream so far.
    data: Vec<u8>,
}

/// The join of the parts of scrollback answers, one answer at a time.
///
/// A client gives it every message of an attach in order. The join keeps
/// the parts of one answer and checks their order. A `scrollback_lines`
/// opens an answer. `scrollback_more` messages of the same request follow
/// until `more: false`, and no other message comes between them. The join
/// then splits the stream at each line feed. The stream must end with a
/// line feed, or be empty.
///
/// The memory of the join is bounded. It holds one answer at most. The
/// holder cuts the range of a fetch to the scrollback, so one answer
/// holds at most [`lptr_grid::MAX_SCROLLBACK_LINES`] lines. The scrollback
/// budget bounds the stream to [`MAX_SCROLLBACK_STREAM_BYTES`]. A stream
/// past either bound fails the join, so a peer that never ends the stream
/// cannot grow it further.
#[derive(Debug)]
pub struct ScrollbackJoin {
    /// The answer that waits for its last part.
    open: Option<OpenAnswer>,
    /// The most bytes of one stream.
    limit: usize,
}

impl Default for ScrollbackJoin {
    fn default() -> Self {
        Self::new()
    }
}

impl ScrollbackJoin {
    /// Build a join with no open answer.
    pub fn new() -> Self {
        Self::with_limit(MAX_SCROLLBACK_STREAM_BYTES)
    }

    /// Build a join with another byte bound, for a test.
    fn with_limit(limit: usize) -> Self {
        Self { open: None, limit }
    }

    /// Report whether an answer waits for its last part.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Take one message of the peer.
    ///
    /// An error drops the open answer. The peer broke the protocol, so the
    /// caller ends the stream.
    pub fn take(&mut self, message: &SessionMsg) -> Result<Joined, ScrollbackError> {
        let open = self.open.take();
        let (answer, data, more) = match (open, message) {
            (
                None,
                SessionMsg::ScrollbackLines {
                    id,
                    pane,
                    data,
                    more,
                },
            ) => (
                OpenAnswer {
                    id: *id,
                    pane: *pane,
                    data: Vec::new(),
                },
                data,
                *more,
            ),
            (None, SessionMsg::ScrollbackMore { id, .. }) => {
                return Err(ScrollbackError::NoStart { id: *id });
            }
            (None, _) => return Ok(Joined::Other),
            (Some(answer), SessionMsg::ScrollbackMore { id, data, more }) => {
                if *id != answer.id {
                    return Err(ScrollbackError::OtherRequest {
                        open: answer.id,
                        got: *id,
                    });
                }
                (answer, data, *more)
            }
            (Some(answer), other) => {
                return Err(ScrollbackError::Interrupted {
                    open: answer.id,
                    kind: other.kind(),
                });
            }
        };
        let mut answer = answer;
        if answer.data.len().saturating_add(data.len()) > self.limit {
            return Err(ScrollbackError::TooLong {
                id: answer.id,
                limit: self.limit,
            });
        }
        answer.data.extend_from_slice(data);
        if more {
            self.open = Some(answer);
            return Ok(Joined::Waiting);
        }
        let lines = stream_lines(answer.id, &answer.data)?;
        Ok(Joined::Done(ScrollbackAnswer {
            id: answer.id,
            pane: answer.pane,
            lines,
        }))
    }
}

/// Split a whole scrollback stream at each line feed.
///
/// An empty stream holds no line. Every other stream ends with a line
/// feed and holds at most [`lptr_grid::MAX_SCROLLBACK_LINES`] lines.
fn stream_lines(id: u32, data: &[u8]) -> Result<Vec<Vec<u8>>, ScrollbackError> {
    let Some(body) = data.strip_suffix(b"\n") else {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        return Err(ScrollbackError::Unterminated { id });
    };
    let count = body.iter().filter(|byte| **byte == b'\n').count() + 1;
    if count > lptr_grid::MAX_SCROLLBACK_LINES {
        return Err(ScrollbackError::TooManyLines {
            id,
            lines: count,
            limit: lptr_grid::MAX_SCROLLBACK_LINES,
        });
    }
    Ok(body
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect())
}

/// Split a list answer into messages of one body each.
///
/// The first message is a `sessions`, and `sessions_more` messages
/// follow. Every message but the last carries `more: true`.
pub fn split_sessions(
    holder: HolderState,
    list: Vec<SessionSummary>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let first_base = encoded_len(&SessionMsg::Sessions {
        holder,
        list: Vec::new(),
        children: Vec::new(),
        more: true,
    })?;
    let next_base = encoded_len(&SessionMsg::SessionsMore {
        list: Vec::new(),
        children: Vec::new(),
        more: true,
    })?;
    let sizes = list.iter().map(item_len).collect::<Result<Vec<_>, _>>()?;
    let plan = pack(first_base, next_base, &[sizes]).map_err(item_too_long)?;
    let mut list = list.into_iter();
    let count = plan.len();
    let messages = plan
        .into_iter()
        .enumerate()
        .map(|(index, taken)| {
            let part: Vec<SessionSummary> = list.by_ref().take(taken[0]).collect();
            let more = index + 1 < count;
            if index == 0 {
                SessionMsg::Sessions {
                    holder,
                    list: part,
                    children: Vec::new(),
                    more,
                }
            } else {
                SessionMsg::SessionsMore {
                    list: part,
                    children: Vec::new(),
                    more,
                }
            }
        })
        .collect();
    Ok(messages)
}

/// Split the answer of a holder stop of a `terminal` stream into messages
/// of one body each.
///
/// The first message is a `holder_stopped` with all four fields, and
/// `holder_stopped_more` messages follow. Every message but the last
/// carries `more: true`.
pub fn split_holder_stopped(
    running: bool,
    stopped: bool,
    sessions: Vec<SessionRef>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    // A part without sessions leaves the field out. The plan counts the
    // field in every part: its key and the head of an empty list.
    let field = item_len(&"sessions")? + cbor_head_len(0);
    let first_base = encoded_len(&SessionMsg::HolderStopped {
        stopped,
        running: Some(running),
        sessions: Vec::new(),
        more: true,
    })? + field;
    let next_base = encoded_len(&SessionMsg::HolderStoppedMore {
        sessions: Vec::new(),
        more: true,
    })?;
    let sizes = sessions
        .iter()
        .map(item_len)
        .collect::<Result<Vec<_>, _>>()?;
    let plan = pack(first_base, next_base, &[sizes]).map_err(item_too_long)?;
    let mut sessions = sessions.into_iter();
    let count = plan.len();
    let messages = plan
        .into_iter()
        .enumerate()
        .map(|(index, taken)| {
            let part: Vec<SessionRef> = sessions.by_ref().take(taken[0]).collect();
            let more = index + 1 < count;
            if index == 0 {
                SessionMsg::HolderStopped {
                    stopped,
                    running: Some(running),
                    sessions: part,
                    more,
                }
            } else {
                SessionMsg::HolderStoppedMore {
                    sessions: part,
                    more,
                }
            }
        })
        .collect();
    Ok(messages)
}

/// Split the stream answer of a dry run of `holder_restart` into messages
/// of one body each.
///
/// The first message is `holder_restart_checked` with every field. The
/// sessions go into it and into `holder_restart_checked_more` parts, by
/// the split rule of [`split_holder_stopped`]. Every message but the last
/// carries `more: true`.
pub fn split_holder_restart_checked(
    running: bool,
    passed: bool,
    code: Option<String>,
    before: Option<String>,
    after: Option<String>,
    sessions: Vec<SessionRef>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let head = |sessions: Vec<SessionRef>, more: bool| SessionMsg::HolderRestartChecked {
        passed,
        code: code.clone(),
        running: Some(running),
        before: before.clone(),
        after: after.clone(),
        sessions,
        more,
    };
    // A part without sessions leaves the field out. The plan counts the
    // field in every part: its key and the head of an empty list.
    let field = item_len(&"sessions")? + cbor_head_len(0);
    let first_base = encoded_len(&head(Vec::new(), true))? + field;
    let next_base = encoded_len(&SessionMsg::HolderRestartCheckedMore {
        sessions: Vec::new(),
        more: true,
    })?;
    let sizes = sessions
        .iter()
        .map(item_len)
        .collect::<Result<Vec<_>, _>>()?;
    let plan = pack(first_base, next_base, &[sizes]).map_err(item_too_long)?;
    let mut sessions = sessions.into_iter();
    let count = plan.len();
    let messages = plan
        .into_iter()
        .enumerate()
        .map(|(index, taken)| {
            let part: Vec<SessionRef> = sessions.by_ref().take(taken[0]).collect();
            let more = index + 1 < count;
            if index == 0 {
                head(part, more)
            } else {
                SessionMsg::HolderRestartCheckedMore {
                    sessions: part,
                    more,
                }
            }
        })
        .collect();
    Ok(messages)
}

/// Split the list at the start of a watch feed into messages of one body
/// each.
///
/// The list holds every terminal session and the exec children of the
/// feed. The first message is a `sessions` of a running holder, and
/// `sessions_more` messages follow. The sessions go out first, then the
/// children. Every message but the last carries `more: true`. Without
/// children the parts equal those of [`split_sessions`].
pub fn split_watch_list(
    list: Vec<SessionSummary>,
    children: Vec<ChildSummary>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    if children.is_empty() {
        return split_sessions(HolderState::Running, list);
    }
    // A part without children leaves the field out. The plan counts the
    // field in every part: its key and the head of an empty list.
    let field = item_len(&"children")? + cbor_head_len(0);
    let first_base = encoded_len(&SessionMsg::Sessions {
        holder: HolderState::Running,
        list: Vec::new(),
        children: Vec::new(),
        more: true,
    })? + field;
    let next_base = encoded_len(&SessionMsg::SessionsMore {
        list: Vec::new(),
        children: Vec::new(),
        more: true,
    })? + field;
    let session_sizes = list.iter().map(item_len).collect::<Result<Vec<_>, _>>()?;
    let child_sizes = children
        .iter()
        .map(item_len)
        .collect::<Result<Vec<_>, _>>()?;
    let plan = pack(first_base, next_base, &[session_sizes, child_sizes]).map_err(item_too_long)?;
    let mut list = list.into_iter();
    let mut children = children.into_iter();
    let count = plan.len();
    let messages = plan
        .into_iter()
        .enumerate()
        .map(|(index, taken)| {
            let part: Vec<SessionSummary> = list.by_ref().take(taken[0]).collect();
            let part_children: Vec<ChildSummary> = children.by_ref().take(taken[1]).collect();
            let more = index + 1 < count;
            if index == 0 {
                SessionMsg::Sessions {
                    holder: HolderState::Running,
                    list: part,
                    children: part_children,
                    more,
                }
            } else {
                SessionMsg::SessionsMore {
                    list: part,
                    children: part_children,
                    more,
                }
            }
        })
        .collect();
    Ok(messages)
}

/// Split a show answer into messages of one body each.
///
/// The first message is a `session_info` with the session and the first
/// members. `session_info_more` messages carry the rest: the clients
/// first, then the children. Every message but the last carries
/// `more: true`.
pub fn split_session_info(
    session: SessionSummary,
    clients: Vec<ClientInfo>,
    children: Vec<ChildSummary>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let first_base = encoded_len(&SessionMsg::SessionInfo {
        session: session.clone(),
        clients: Vec::new(),
        children: Vec::new(),
        more: true,
    })?;
    let next_base = encoded_len(&SessionMsg::SessionInfoMore {
        clients: Vec::new(),
        children: Vec::new(),
        more: true,
    })?;
    let client_sizes = clients
        .iter()
        .map(item_len)
        .collect::<Result<Vec<_>, _>>()?;
    let child_sizes = children
        .iter()
        .map(item_len)
        .collect::<Result<Vec<_>, _>>()?;
    let plan = pack(first_base, next_base, &[client_sizes, child_sizes]).map_err(item_too_long)?;
    let mut clients = clients.into_iter();
    let mut children = children.into_iter();
    let count = plan.len();
    let mut session = Some(session);
    let mut messages = Vec::with_capacity(count);
    for (index, taken) in plan.into_iter().enumerate() {
        let part_clients: Vec<ClientInfo> = clients.by_ref().take(taken[0]).collect();
        let part_children: Vec<ChildSummary> = children.by_ref().take(taken[1]).collect();
        let more = index + 1 < count;
        match session.take() {
            Some(session) => messages.push(SessionMsg::SessionInfo {
                session,
                clients: part_clients,
                children: part_children,
                more,
            }),
            None => messages.push(SessionMsg::SessionInfoMore {
                clients: part_clients,
                children: part_children,
                more,
            }),
        }
    }
    Ok(messages)
}

/// Plan the split of one or more lists into bodies.
///
/// `first_base` and `next_base` are the lengths of the first and of a
/// later message with every list empty. An empty list takes a head of
/// one byte, and a longer list takes a longer head. `lists` holds the
/// encoded length of each item. The items go out in order: the whole
/// first list, then the next.
///
/// The answer holds, for each message, the number of items that it takes
/// from each list. The error holds the length of an item that fits in no
/// body.
fn pack(
    first_base: usize,
    next_base: usize,
    lists: &[Vec<usize>],
) -> Result<Vec<Vec<usize>>, usize> {
    let empty_heads = lists.len();
    let mut plan = Vec::new();
    let mut taken = vec![0usize; lists.len()];
    let mut items_bytes = 0usize;
    let size = |base: usize, taken: &[usize], items_bytes: usize| {
        base - empty_heads
            + taken
                .iter()
                .map(|count| cbor_head_len(*count))
                .sum::<usize>()
            + items_bytes
    };
    for (list, sizes) in lists.iter().enumerate() {
        for &item in sizes {
            let base = if plan.is_empty() {
                first_base
            } else {
                next_base
            };
            taken[list] += 1;
            if size(base, &taken, items_bytes + item) <= MAX_BODY_BYTES {
                items_bytes += item;
                continue;
            }
            taken[list] -= 1;
            // The item opens the next message. A message that holds no
            // item yet cannot take it at all.
            if taken.iter().all(|count| *count == 0) {
                return Err(item);
            }
            plan.push(std::mem::replace(&mut taken, vec![0usize; lists.len()]));
            taken[list] = 1;
            items_bytes = item;
            if size(next_base, &taken, items_bytes) > MAX_BODY_BYTES {
                return Err(item);
            }
        }
    }
    plan.push(taken);
    Ok(plan)
}

/// The encoded length of one list item.
fn item_len<T: Serialize>(item: &T) -> Result<usize, SessionMsgError> {
    let mut body = Vec::new();
    ciborium::into_writer(item, &mut body).map_err(|error| SessionMsgError::Encode {
        detail: error.to_string(),
    })?;
    Ok(body.len())
}

/// Map an item that fits in no body.
fn item_too_long(len: usize) -> SessionMsgError {
    SessionMsgError::BodyTooLong { len }
}

/// The number of data bytes that a message with empty data can take.
///
/// The empty byte string takes a head of one byte. A byte string of up
/// to 65 535 bytes takes a head of three bytes. The frame body holds
/// fewer bytes than that, so the room loses two bytes to the head.
fn byte_room(empty: &SessionMsg) -> Result<usize, SessionMsgError> {
    Ok(MAX_BODY_BYTES.saturating_sub(encoded_len(empty)? + 2))
}

/// The length of the CBOR body of a message.
fn encoded_len(msg: &SessionMsg) -> Result<usize, SessionMsgError> {
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| SessionMsgError::Encode {
        detail: error.to_string(),
    })?;
    Ok(body.len())
}

/// The length of the CBOR head of a byte string or a list of `len` items.
fn cbor_head_len(len: usize) -> usize {
    match len {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Check the clients and the children of a show answer.
fn check_members(clients: &[ClientInfo], children: &[ChildSummary]) -> Result<(), SessionMsgError> {
    clients
        .iter()
        .try_for_each(|client| client.controller.check())?;
    children.iter().try_for_each(ChildSummary::check)
}

/// Check the words of a command.
fn check_words(words: &[String]) -> Result<(), SessionMsgError> {
    if words.is_empty() {
        return Err(SessionMsgError::NoWords);
    }
    if words.len() > MAX_WORDS {
        return Err(SessionMsgError::TooManyWords { count: words.len() });
    }
    // The joined text carries one space between two words.
    let text: usize = words.iter().map(String::len).sum::<usize>() + words.len() - 1;
    bound("command", text, MAX_COMMAND_BYTES)
}

/// Check an optional path field.
fn optional_path(field: &'static str, path: Option<&str>) -> Result<(), SessionMsgError> {
    match path {
        Some(path) => bound(field, path.len(), MAX_PATH_BYTES),
        None => Ok(()),
    }
}

/// Check an optional Controller field.
fn optional_controller(controller: Option<&ControllerInfo>) -> Result<(), SessionMsgError> {
    match controller {
        Some(controller) => controller.check(),
        None => Ok(()),
    }
}

/// Check the bound of one label field.
fn label(field: &'static str, value: &str) -> Result<(), SessionMsgError> {
    bound(field, value.len(), MAX_LABEL_BYTES)
}

/// Check one length against its limit.
fn bound(field: &'static str, len: usize, limit: usize) -> Result<(), SessionMsgError> {
    if len > limit {
        return Err(SessionMsgError::FieldTooLong { field, len, limit });
    }
    Ok(())
}

/// Serde helper that reads and writes a byte vector as a CBOR byte
/// string.
///
/// The read takes a byte string only. A text or a list of numbers in a
/// byte field is a malformed body, so the decode refuses it.
mod strict_bytes {
    use serde::de::{Error, Visitor};
    use serde::{Deserializer, Serializer};

    /// Write the bytes as one byte string.
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    /// Read one byte string.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        deserializer.deserialize_byte_buf(BytesVisitor)
    }

    /// The visitor of one byte string.
    struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a byte string")
        }

        fn visit_bytes<E: Error>(self, value: &[u8]) -> Result<Self::Value, E> {
            Ok(value.to_vec())
        }

        fn visit_byte_buf<E: Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
            Ok(value)
        }
    }
}

/// Why one session message did not cross the codec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionMsgError {
    /// The body does not fit in one frame.
    #[error("the body is {len} bytes, one frame holds {MAX_BODY_BYTES}")]
    BodyTooLong {
        /// The length of the body.
        len: usize,
    },

    /// A field is longer than its bound.
    #[error("the field {field} is {len} bytes, the limit is {limit}")]
    FieldTooLong {
        /// The name of the field.
        field: &'static str,
        /// The length of the field.
        len: usize,
        /// The bound of the field.
        limit: usize,
    },

    /// A session name breaks the name rules.
    #[error("the session name is not valid: {0}")]
    Name(#[from] NameError),

    /// A handle is not of the form `<session>:<n>`.
    #[error("the handle of {len} bytes is not of the form <session>:<n>")]
    HandleInvalid {
        /// The length of the handle.
        len: usize,
    },

    /// The command carries no word.
    #[error("the command carries no word")]
    NoWords,

    /// An asynchronous exec names no terminal session.
    #[error("an asynchronous exec must name a terminal session")]
    AsyncWithoutSession,

    /// The command carries too many words.
    #[error("the command carries {count} words, the limit is {MAX_WORDS}")]
    TooManyWords {
        /// The number of words.
        count: usize,
    },

    /// An end message carries no status, or two.
    #[error("the end message must carry one code or one signal")]
    NoStatus,

    /// The file descriptor number names neither output.
    #[error("the file descriptor {fd} is neither the output nor the error")]
    UnknownDescriptor {
        /// The received descriptor number.
        fd: u8,
    },

    /// A version range holds no version.
    #[error("the version range {min}..={max} holds no version")]
    EmptyRange {
        /// The lowest version.
        min: u32,
        /// The highest version.
        max: u32,
    },

    /// A variable of a pane program has an empty name or a name with `=`.
    #[error("a variable of the program has an empty name or a name with '='")]
    VariableName,

    /// A word of a pane program holds a zero byte.
    #[error("a word of the program holds a zero byte")]
    ZeroByte,

    /// The message did not encode.
    #[error("the message did not encode: {detail}")]
    Encode {
        /// What the encoder reported.
        detail: String,
    },

    /// The body did not decode.
    #[error("the body did not decode: {detail}")]
    Decode {
        /// What the decoder reported.
        detail: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each message of holder protocol version 4 round-trips with its
    /// bounds, and each one needs version 4.
    ///
    /// The samples are the restart and its answer, and the stop and its
    /// answer. They also hold the restart event with and without a client,
    /// and an attach with `rejoin`. An `exe` over the path bound and a build text over the
    /// label bound fail the encode and the decode. An attach without
    /// `rejoin` keeps version 1.
    ///
    /// Falsification: map `HolderStop` to version 1 in `needs_version`.
    /// The version assertion goes RED. Drop the `exe` check of
    /// `HolderRestart` in `check`. The bound assertions go RED.
    #[test]
    fn each_holder_message_round_trips() {
        use crate::holder::socket::RESTART_VERSION;
        assert_eq!(RESTART_VERSION, 4);
        let attach = |rejoin| SessionMsg::SessionAttach {
            session: "build".to_string(),
            cols: Some(80),
            rows: Some(24),
            control: false,
            controller: None,
            rejoin,
        };
        let version_four = [
            SessionMsg::HolderRestart {
                exe: "/usr/local/bin/lptr".to_string(),
                force: false,
                dry_run: false,
            },
            SessionMsg::HolderRestarted {
                before: "build-a".to_string(),
                after: "build-b".to_string(),
                sessions: 2,
                millis: 40,
                running: None,
                forced: None,
            },
            SessionMsg::HolderStop {
                force: true,
                dry_run: false,
            },
            SessionMsg::HolderStopped {
                stopped: false,
                running: None,
                sessions: Vec::new(),
                more: false,
            },
            SessionMsg::HolderStoppedMore {
                sessions: Vec::new(),
                more: false,
            },
            SessionMsg::HolderRestartChecked {
                passed: true,
                code: None,
                running: None,
                before: None,
                after: None,
                sessions: Vec::new(),
                more: false,
            },
            SessionMsg::HolderRestartCheckedMore {
                sessions: Vec::new(),
                more: false,
            },
            SessionMsg::HolderRestarting { client: Some(9) },
            SessionMsg::HolderRestarting { client: None },
            attach(Some(9)),
        ];
        for msg in version_four {
            let body = encode(&msg).unwrap_or_else(|error| panic!("{msg:?}: {error}"));
            assert_eq!(
                decode(&body).as_ref(),
                Ok(&msg),
                "{} round-trips",
                msg.kind()
            );
            assert_eq!(msg.needs_version(), RESTART_VERSION, "{}", msg.kind());
        }
        assert_eq!(attach(None).needs_version(), 1, "a plain attach");

        let long_exe = SessionMsg::HolderRestart {
            exe: format!("/{}", "a".repeat(MAX_PATH_BYTES)),
            force: false,
            dry_run: false,
        };
        let long_build = SessionMsg::HolderRestarted {
            before: "b".repeat(MAX_LABEL_BYTES + 1),
            after: "build-b".to_string(),
            sessions: 0,
            millis: 0,
            running: None,
            forced: None,
        };
        for (msg, field) in [(long_exe, "exe"), (long_build, "before")] {
            match encode(&msg) {
                Err(SessionMsgError::FieldTooLong { field: got, .. }) => {
                    assert_eq!(got, field, "the encode names the field")
                }
                other => panic!("the encode of a long {field} must fail: {other:?}"),
            }
            // The decode runs the same check on a body that no check
            // built.
            let mut body = Vec::new();
            ciborium::into_writer(&msg, &mut body).expect("the raw body encodes");
            match decode(&body) {
                Err(SessionMsgError::FieldTooLong { field: got, .. }) => {
                    assert_eq!(got, field, "the decode names the field")
                }
                other => panic!("the decode of a long {field} must fail: {other:?}"),
            }
        }
    }

    /// The stream answer of a dry run splits by the bound of one body.
    ///
    /// 3000 sessions do not fit one body. The first part carries every
    /// field of the check, and the later parts carry sessions alone. Each
    /// part fits the bound, and only the last part ends the answer. The
    /// parts hold every session once, in order.
    ///
    /// Falsification: let the split put every session into the first
    /// part. That part then passes the bound, and the bound assertion
    /// goes RED.
    #[test]
    fn the_restart_check_answer_splits_by_the_body_bound() {
        let sessions: Vec<SessionRef> = (0..3000)
            .map(|index| SessionRef {
                id: format!("{index:08x}"),
                name: format!("session-{index}"),
                kind: "terminal".to_string(),
            })
            .collect();
        let parts = split_holder_restart_checked(
            true,
            false,
            Some(ERR_STATE_VERSION.to_string()),
            Some("build-a".to_string()),
            Some("build-b".to_string()),
            sessions.clone(),
        )
        .expect("the answer must split");
        assert!(parts.len() > 1, "3000 sessions need more than one part");
        let mut joined = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            let body = encode(part).unwrap_or_else(|error| panic!("part {index}: {error}"));
            assert!(body.len() <= MAX_BODY_BYTES, "part {index} fits one body");
            let last = index + 1 == parts.len();
            match part {
                SessionMsg::HolderRestartChecked {
                    passed,
                    code,
                    running,
                    before,
                    after,
                    sessions,
                    more,
                } if index == 0 => {
                    assert!(!passed);
                    assert_eq!(code.as_deref(), Some(ERR_STATE_VERSION));
                    assert_eq!(*running, Some(true));
                    assert_eq!(before.as_deref(), Some("build-a"));
                    assert_eq!(after.as_deref(), Some("build-b"));
                    assert_eq!(*more, !last);
                    joined.extend(sessions.iter().cloned());
                }
                SessionMsg::HolderRestartCheckedMore { sessions, more } if index > 0 => {
                    assert_eq!(*more, !last);
                    joined.extend(sessions.iter().cloned());
                }
                other => panic!("part {index} has the wrong type: {other:?}"),
            }
        }
        assert_eq!(joined, sessions, "every session once, in order");
    }

    /// A stream that never ends stops at the byte bound of the join.
    ///
    /// The join takes a bound of 10 bytes. A peer sends parts of 4 bytes
    /// with `more: true` and never ends the stream. The third part passes
    /// the bound and fails the join; the join then holds no answer. The
    /// real bound is the budget of the scrollback, about 410 MiB.
    ///
    /// Falsification: drop the bound check of `ScrollbackJoin::take`. The
    /// third part then joins, and the assertion goes RED.
    #[test]
    fn a_stream_that_never_ends_stops_at_the_bound() {
        let mut join = ScrollbackJoin::with_limit(10);
        let first = SessionMsg::ScrollbackLines {
            id: 4,
            pane: 1,
            data: b"abcd".to_vec(),
            more: true,
        };
        let next = SessionMsg::ScrollbackMore {
            id: 4,
            data: b"efgh".to_vec(),
            more: true,
        };
        assert_eq!(join.take(&first), Ok(Joined::Waiting));
        assert_eq!(join.take(&next), Ok(Joined::Waiting));
        assert_eq!(
            join.take(&next),
            Err(ScrollbackError::TooLong { id: 4, limit: 10 })
        );
        assert!(!join.is_open(), "the failed answer is gone");
        assert_eq!(MAX_SCROLLBACK_STREAM_BYTES, 429_546_704, "about 410 MiB");
    }
}
