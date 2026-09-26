//! The messages of the session protocol.
//!
//! The terminal stream of a linked Session carries these messages. The
//! socket of the session holder carries the same bodies. Every message
//! is one CBOR map in one body, and its `type` field names the message.
//!
//! The first message of a Controller on a stream is one request. The
//! Target answers it, and during an attach it sends events. The holder
//! socket adds three parts: [`SessionMsg::Hello`] opens every connection
//! in both directions, the Service fills the `controller` field of the
//! first request, and [`SessionMsg::Watch`] starts the feed of the
//! registry mirror.
//!
//! Every field of a message comes from the peer. The decode checks the
//! size of the body first, and it checks every field bound after it
//! reads the map. The encode runs the same checks, so no message leaves
//! this end over a bound. The order of the messages is the work of the
//! two ends, not of this codec.

use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Serialize};

use crate::wire::{FD_STDERR, FD_STDOUT, MAX_COMMAND_BYTES, MAX_OUTPUT_BYTES, MAX_PATH_BYTES};

pub use crate::wire::MAX_WORDS;

/// The largest body of one message, in bytes.
///
/// One body fills at most one DATA frame of the wire.
pub const MAX_BODY_BYTES: usize = MAX_FRAME_PAYLOAD;

/// The largest byte block of one `input`, `output`, or `exec_output`.
pub const MAX_DATA_BYTES: usize = MAX_OUTPUT_BYTES;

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

/// The largest identifier, code, reason, or build text, in bytes.
pub const MAX_LABEL_BYTES: usize = crate::wire::MAX_LABEL_BYTES;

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
/// The error code of two holder protocol ranges that do not meet.
pub const ERR_HOLDER_VERSION: &str = "holder_version";
/// The error code of a holder that died.
pub const ERR_HOLDER_LOST: &str = "holder_lost";
/// The error code of a holder that did not start or does not answer.
pub const ERR_HOLDER_UNAVAILABLE: &str = "holder_unavailable";
/// The error code of a pane size outside the limits.
pub const ERR_SIZE_TOO_LARGE: &str = "size_too_large";

/// The smallest number of columns or rows of a pane.
pub const MIN_PANE_DIMENSION: u16 = 1;

/// The largest number of columns or rows of a pane, the limit of tmux.
pub const MAX_PANE_DIMENSION: u16 = 10_000;

/// The memory budget of one pane: its grid and its scrollback.
pub const PANE_BUDGET_BYTES: usize = 16 * 1024 * 1024;

/// The bytes of one compact cell of the pane grid.
pub const COMPACT_CELL_BYTES: usize = 5;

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

/// One terminal session in a list, a show answer, or the watch feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// The session ID (8 hex characters).
    pub id: String,
    /// The session name.
    pub name: String,
    /// The shell path.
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
}

impl SessionSummary {
    /// Check every bound of this summary.
    fn check(&self) -> Result<(), SessionMsgError> {
        label("id", &self.id)?;
        check_session_name(&self.name)?;
        bound("shell", self.shell.len(), MAX_PATH_BYTES)?;
        bound("start_dir", self.start_dir.len(), MAX_PATH_BYTES)?;
        self.creator.check()?;
        label("state", &self.state)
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
    /// How the child ended. The field is absent while the child runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ChildEnd>,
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
    /// The answer to a list request.
    Sessions {
        /// The state of the holder.
        holder: HolderState,
        /// The terminal sessions.
        list: Vec<SessionSummary>,
        /// Whether `sessions_more` messages follow.
        more: bool,
    },
    /// The next part of a split list answer.
    SessionsMore {
        /// The next terminal sessions.
        list: Vec<SessionSummary>,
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
    /// The answer to a scrollback fetch.
    ScrollbackLines {
        /// The request ID.
        id: u32,
        /// The pane ID.
        pane: u32,
        /// The colored text of each line, oldest first.
        #[serde(with = "byte_lines")]
        lines: Vec<Vec<u8>>,
        /// Whether `scrollback_more` messages follow.
        more: bool,
    },
    /// The next part of a split scrollback answer.
    ScrollbackMore {
        /// The request ID.
        id: u32,
        /// The next lines.
        #[serde(with = "byte_lines")]
        lines: Vec<Vec<u8>>,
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
    /// An exec child started.
    ChildAdded {
        /// The exec child.
        child: ChildSummary,
    },
    /// An exec child ended.
    ChildRemoved {
        /// The child ID.
        id: String,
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
        )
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
                ..
            } => {
                if let Some(name) = name {
                    check_session_name(name)?;
                }
                optional_path("cwd", cwd.as_deref())?;
                optional_path("shell", shell.as_deref())?;
                optional_controller(controller.as_ref())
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
                words,
                cwd,
                controller,
                ..
            } => {
                if let Some(session) = session {
                    check_session_selector(session)?;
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
            Self::Sessions { list, .. } | Self::SessionsMore { list, .. } => {
                list.iter().try_for_each(SessionSummary::check)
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
            Self::SessionAdded { session } => session.check(),
            Self::ChildAdded { child } => child.check(),
            Self::ChildRemoved { id } => label("id", id),
            // The body bound covers the bytes of a snapshot and of the
            // scrollback lines. The other messages carry numbers only.
            Self::Watch {}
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
/// its ID. Its rest holds at most [`MAX_NAME_CHARS`] characters and no
/// control character. A rest that is no ID passes this check: the holder
/// finds no session for it and answers `session_not_found`. Every other
/// selector is a session name and meets the name rules.
pub fn check_session_selector(selector: &str) -> Result<(), NameError> {
    let Some(id) = selector.strip_prefix(ID_SELECTOR_PREFIX) else {
        return check_session_name(selector);
    };
    let chars = id.chars().count();
    if chars > MAX_NAME_CHARS {
        return Err(NameError::TooLong { chars });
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

/// Split the lines of a scrollback answer into messages of one body each.
///
/// The first message is a `scrollback_lines`, and `scrollback_more`
/// messages follow. Every message but the last carries `more: true`. A
/// line that does not fit in one body alone fails the split. The size
/// limits of a pane keep every line of a pane inside one body.
pub fn split_scrollback(
    id: u32,
    pane: u32,
    lines: Vec<Vec<u8>>,
) -> Result<Vec<SessionMsg>, SessionMsgError> {
    let first_base = encoded_len(&SessionMsg::ScrollbackLines {
        id,
        pane,
        lines: Vec::new(),
        more: true,
    })?;
    let next_base = encoded_len(&SessionMsg::ScrollbackMore {
        id,
        lines: Vec::new(),
        more: true,
    })?;
    let sizes = lines
        .iter()
        .map(|line| cbor_head_len(line.len()) + line.len())
        .collect::<Vec<_>>();
    let plan = pack(first_base, next_base, &[sizes]).map_err(|_| SessionMsgError::LineTooLong {
        len: lines.iter().map(Vec::len).max().unwrap_or(0),
        limit: MAX_BODY_BYTES.saturating_sub(first_base.max(next_base) + 5),
    })?;
    let mut lines = lines.into_iter();
    let count = plan.len();
    let messages = plan
        .into_iter()
        .enumerate()
        .map(|(index, taken)| {
            let part: Vec<Vec<u8>> = lines.by_ref().take(taken[0]).collect();
            let more = index + 1 < count;
            if index == 0 {
                SessionMsg::ScrollbackLines {
                    id,
                    pane,
                    lines: part,
                    more,
                }
            } else {
                SessionMsg::ScrollbackMore {
                    id,
                    lines: part,
                    more,
                }
            }
        })
        .collect();
    Ok(messages)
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
        more: true,
    })?;
    let next_base = encoded_len(&SessionMsg::SessionsMore {
        list: Vec::new(),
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
                    more,
                }
            } else {
                SessionMsg::SessionsMore { list: part, more }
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
    pub(super) struct BytesVisitor;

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

/// Serde helper that reads and writes a list of lines as CBOR byte
/// strings.
///
/// The default form of a byte vector is a list of numbers. The byte
/// string form keeps each line small on the wire.
mod byte_lines {
    use serde::de::{DeserializeSeed, SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};

    use super::strict_bytes::BytesVisitor;

    /// Write each line as one byte string.
    pub fn serialize<S: Serializer>(lines: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(lines.len()))?;
        for line in lines {
            seq.serialize_element(serde_bytes::Bytes::new(line))?;
        }
        seq.end()
    }

    /// The seed that reads one line as a strict byte string.
    struct Line;

    impl<'de> DeserializeSeed<'de> for Line {
        type Value = Vec<u8>;

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<u8>, D::Error> {
            deserializer.deserialize_byte_buf(BytesVisitor)
        }
    }

    /// Read a list of byte strings.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        deserializer.deserialize_seq(LinesVisitor)
    }

    /// The visitor of a list of byte strings.
    struct LinesVisitor;

    impl<'de> Visitor<'de> for LinesVisitor {
        type Value = Vec<Vec<u8>>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a list of byte strings")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            // The body bound limits the list, so the hint of the peer
            // does not size the vector.
            let mut lines = Vec::new();
            while let Some(line) = seq.next_element_seed(Line)? {
                lines.push(line);
            }
            Ok(lines)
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

    /// A scrollback line does not fit in one body.
    #[error("the line is {len} bytes, one body holds {limit}")]
    LineTooLong {
        /// The length of the line.
        len: usize,
        /// The largest line of one body.
        limit: usize,
    },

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
