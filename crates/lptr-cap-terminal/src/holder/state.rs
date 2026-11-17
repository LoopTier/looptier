//! The holder state document: the saved state of one holder for one
//! restart in place.
//!
//! Before a restart the old image writes its state into one document. The
//! new image reads it back and rebuilds every session. The document has a
//! format version of its own, apart from the holder protocol range. This
//! build writes format 1 and reads the formats of [`STATE_FORMATS`].
//!
//! The document is a header of [`HEADER_LEN`] bytes and one CBOR body.
//! The header holds the magic [`MAGIC`], the format, and the body length.
//! Both numbers are big-endian `u32` values. The decode refuses another
//! magic, another format, and a body over [`MAX_BODY_BYTES`], before it
//! takes memory of the body size. It refuses a writer build that is no
//! build text, a descriptor number below 3, a descriptor number that two
//! entries name, a process ID that two entries name, and an ID that two
//! entries of one kind hold.
//!
//! The document holds screen content, the scrollback, the keys that wait,
//! and the kept output of the exec children. It never touches a file. The
//! encode gives a buffer that overwrites itself with zeros at its drop.
//! The decode overwrites its input and its scratch memory with zeros. Each
//! byte field of the document is [`ScreenBytes`], which overwrites itself
//! with zeros at its drop. The debug form of the document shows no byte of
//! that content.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::session_msg::{
    ChildEnd, ChildSummary, ClientInfo, ClientKind, ERR_RESTART_FAILED, ERR_STATE_VERSION,
    MAX_LABEL_BYTES, SessionSummary,
};

/// The magic of a holder state document.
pub const MAGIC: [u8; 8] = *b"LPTRHST1";

/// The length of the header: the magic, the format, and the body length.
pub const HEADER_LEN: usize = 16;

/// The format that this build writes.
pub const STATE_FORMAT: u32 = 1;

/// The formats that this build reads, both ends included.
///
/// The state check of a restart reads this range from the new binary
/// (see [`formats_line`]).
pub const STATE_FORMATS: (u32, u32) = (1, 1);

/// The largest body of a document, in bytes.
///
/// A holder with 20 full panes of 5000 lines holds far less. The bound
/// keeps a bad header from a large allocation.
pub const MAX_BODY_BYTES: usize = 1 << 30;

/// The lowest descriptor number that a document may name.
///
/// Descriptors 0 to 2 are the standard streams of the holder.
pub const MIN_DESCRIPTOR: i32 = 3;

/// Report whether `text` has the form of a build text of a holder.
///
/// A release build names its package version (`socket::BUILD`). A test
/// build can name another text through its test variable, such as
/// `build-a`. Both forms are 1 to [`MAX_LABEL_BYTES`] bytes of ASCII
/// letters, digits, `.`, `+`, and `-`. The bound is the bound of a build
/// text of the session protocol. A text of this form holds no space, no
/// path, and no control byte. It thus cannot carry a command or an output
/// into a log line.
pub fn is_build_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_LABEL_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'))
}

/// The line of `holder formats`: the state formats and the holder range
/// of this binary.
///
/// The form is `state <min>-<max> holder <min>-<max>`. A test build takes
/// the holder range of the test variable of the protocol range.
pub fn formats_line() -> String {
    let (min, max) = STATE_FORMATS;
    let range = crate::holder::holder_protocol();
    format!("state {min}-{max} holder {}-{}", range.min, range.max)
}

/// Why a document did not encode or decode.
///
/// No message holds a byte of the screen content or a session name.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// The header does not start with [`MAGIC`].
    #[error("the holder state has another magic")]
    Magic,

    /// The header names a format that this build does not read.
    #[error("the holder state has format {0}, and this build reads {min} to {max}", min = STATE_FORMATS.0, max = STATE_FORMATS.1)]
    Format(u32),

    /// The body is larger than [`MAX_BODY_BYTES`].
    #[error("the holder state body of {0} bytes passes the bound of {MAX_BODY_BYTES} bytes")]
    TooLarge(u64),

    /// The body is shorter or longer than the header says.
    #[error("the holder state body has {found} bytes, and the header says {expected}")]
    Length {
        /// The length of the header.
        expected: usize,
        /// The length of the input after the header.
        found: usize,
    },

    /// The body is no document of this format.
    #[error("the holder state body does not decode")]
    Body,

    /// A descriptor number is below [`MIN_DESCRIPTOR`].
    #[error("the holder state names the descriptor {0}, below {MIN_DESCRIPTOR}")]
    Descriptor(i32),

    /// Two entries of one kind hold the same ID, or two entries name the
    /// same descriptor or the same process.
    #[error("the holder state names the {kind} {id} twice")]
    DuplicateId {
        /// The kind of the ID: session, pane, child, descriptor, or
        /// process.
        kind: &'static str,
        /// The ID.
        id: String,
    },

    /// A shell or a running child has the process ID 0.
    #[error("the holder state names the process ID {0}")]
    ProcessId(u32),

    /// A running child has a process group ID of 1 or less.
    #[error("the holder state names the process group {0}")]
    ProcessGroup(i32),

    /// The build text of the writer does not have the form of
    /// [`is_build_text`]. The message holds no byte of the text.
    #[error("the holder state names no build text of a holder")]
    Build,

    /// The document does not encode.
    #[error("the holder state does not encode")]
    Encode,

    /// The read of the document failed.
    #[error("read the holder state: {0}")]
    Io(#[source] io::Error),
}

impl StateError {
    /// The error code of spec § Error codes for this refusal.
    ///
    /// A document of another magic or another format gives
    /// [`ERR_STATE_VERSION`]: this build does not read it. Every other
    /// refusal gives [`ERR_RESTART_FAILED`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::Magic | Self::Format(_) => ERR_STATE_VERSION,
            _ => ERR_RESTART_FAILED,
        }
    }
}

/// Bytes of screen content in the document.
///
/// The bytes overwrite themselves with zeros at the drop. The debug form
/// shows the length alone. The decode allocates each one at its exact
/// length, so no growth leaves a copy behind.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ScreenBytes(Vec<u8>);

impl ScreenBytes {
    /// Hold `bytes` as screen content.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Take the bytes out. The caller then owns the memory and its wipe.
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    /// The number of bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Report whether no byte is held.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Overwrite the bytes with zeros now, and hold none after.
    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl From<Vec<u8>> for ScreenBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&[u8]> for ScreenBytes {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Drop for ScreenBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ScreenBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScreenBytes({} bytes)", self.0.len())
    }
}

impl Serialize for ScreenBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ScreenBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(ScreenBytesVisitor)
    }
}

/// The visitor of [`ScreenBytes`]: one byte string, copied once.
struct ScreenBytesVisitor;

impl<'de> serde::de::Visitor<'de> for ScreenBytesVisitor {
    type Value = ScreenBytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte string")
    }

    fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<ScreenBytes, E> {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(bytes);
        Ok(ScreenBytes(out))
    }

    fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<ScreenBytes, E> {
        Ok(ScreenBytes(bytes))
    }
}

/// The serde form of a path: the bytes of the path, so any path encodes.
mod path_bytes {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        path: &std::path::Path,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(path.as_os_str().as_bytes())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PathBuf, D::Error> {
        let bytes: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(
            bytes.into_vec(),
        )))
    }
}

/// The saved state of one holder.
///
/// The debug form shows counts and descriptor numbers only. It holds no
/// name, command, path, or screen text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDocument {
    /// The build text of the image that wrote the document.
    pub writer_build: String,
    /// The data directory of the holder.
    #[serde(with = "path_bytes")]
    pub data_dir: PathBuf,
    /// Whether the listening socket came from systemd. An activated
    /// holder keeps the socket file at its end.
    pub activated: bool,
    /// The descriptor of the listening socket.
    pub listener_fd: i32,
    /// The descriptor of the holder lock.
    pub lock_fd: i32,
    /// The descriptor of the connection of the restart request.
    pub request_fd: i32,
    /// The counters and the end records of the session table.
    pub table: TableState,
    /// The last client ID that the holder gave.
    pub last_client: u32,
    /// The terminal sessions, each with its pane and its children.
    pub sessions: Vec<SessionState>,
    /// The ephemeral sessions, each with its one child.
    pub ephemeral: Vec<EphemeralState>,
    /// The running exec children whose session ended.
    pub orphans: Vec<ChildState>,
    /// The process IDs of the shells of stopped sessions that run on.
    pub stopped_shells: Vec<u32>,
    /// The end of the quiesce, in milliseconds since the Unix epoch. The
    /// new image counts the time of the restart from it.
    #[serde(default)]
    pub quiesced_millis: u64,
}

impl fmt::Debug for StateDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let children: usize = self.sessions.iter().map(|s| s.children.len()).sum();
        f.debug_struct("StateDocument")
            .field("activated", &self.activated)
            .field("listener_fd", &self.listener_fd)
            .field("lock_fd", &self.lock_fd)
            .field("request_fd", &self.request_fd)
            .field("sessions", &self.sessions.len())
            .field("children", &children)
            .field("ephemeral", &self.ephemeral.len())
            .field("orphans", &self.orphans.len())
            .field("end_records", &self.table.ended.len())
            .field("handle_names", &self.table.handles.len())
            .field("stopped_shells", &self.stopped_shells.len())
            .finish_non_exhaustive()
    }
}

/// The counters and the end records of the session table.
///
/// The IDs in use are the IDs of the sessions, the children, and the end
/// records of the document. A start that holds an ID ends before the
/// export, so no reservation moves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableState {
    /// The last handle number of each session name.
    pub handles: BTreeMap<String, u64>,
    /// The last pane ID that the table gave.
    pub last_pane: u32,
    /// The end records that the Service has not confirmed, in the order
    /// of the ends.
    pub ended: Vec<ChildSummary>,
}

/// The saved state of one terminal session and its pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// The fields that a list answer shows.
    pub summary: SessionSummary,
    /// The attached clients of the table, in the order of their attach.
    pub clients: Vec<ClientInfo>,
    /// The pane.
    pub pane: PaneState,
    /// The exec children, in the order of their IDs.
    pub children: Vec<ChildState>,
}

/// The saved state of one pane: its pty, its shell, and its grid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneState {
    /// The pane ID.
    pub pane: u32,
    /// The descriptor of the master end of the pty.
    pub master_fd: i32,
    /// The process ID of the shell.
    pub shell_pid: u32,
    /// The number of columns.
    pub cols: u16,
    /// The number of rows.
    pub rows: u16,
    /// The snapshot of the grid. It rebuilds the screen in a new grid of
    /// the same size.
    pub snapshot: ScreenBytes,
    /// The scrollback lines, oldest first.
    pub history: Vec<HistoryState>,
    /// The count of the newest scrollback lines that a taller screen
    /// takes back.
    pub scrolled: u64,
    /// The output that waits for the rest of a UTF-8 character.
    pub pending: ScreenBytes,
    /// The keys and the answers of the grid that wait for the pty.
    pub input: ScreenBytes,
    /// The client slots of the pane, in the order of the pane.
    pub slots: Vec<SlotState>,
    /// The order of the next attach.
    pub next_order: u64,
}

impl PaneState {
    /// Overwrite every screen text of the pane state with zeros, and empty
    /// it. The texts are the snapshot, the scrollback, `pending`, and
    /// `input`.
    pub fn wipe_text(&mut self) {
        self.snapshot.wipe();
        for line in &mut self.history {
            line.text.wipe();
        }
        self.pending.wipe();
        self.input.wipe();
    }
}

/// One scrollback line with its wrap flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryState {
    /// The line ended by an automatic wrap.
    pub wrapped: bool,
    /// The colored text of the line.
    pub text: ScreenBytes,
}

/// One client slot of a pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotState {
    /// The client ID.
    pub client: u32,
    /// The kind of the client.
    pub kind: ClientKind,
    /// The size of the client terminal, for an interactive client.
    pub size: Option<(u16, u16)>,
    /// The order of the attach.
    pub order: u64,
    /// Whether the client is paused.
    pub paused: bool,
}

/// One ephemeral session with its one child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralState {
    /// The session ID.
    pub session: String,
    /// The child.
    pub child: ChildState,
}

/// The saved state of one exec child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildState {
    /// The fields that a show answer and the watch feed carry. The end is
    /// set for a child that ended.
    pub summary: ChildSummary,
    /// The process group and the pipes of a child that runs.
    pub running: Option<RunningChild>,
    /// The kept result of an asynchronous child.
    pub result: Option<ResultState>,
    /// The descriptor of the connection that streams a synchronous child.
    pub exec_fd: Option<i32>,
}

/// The process group and the pipes of one running exec child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningChild {
    /// The process group of the child. The shell leads it.
    pub pgid: i32,
    /// The descriptor of the standard output pipe.
    pub stdout_fd: i32,
    /// The descriptor of the standard error pipe.
    pub stderr_fd: i32,
}

/// The kept result of one asynchronous child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultState {
    /// The output blocks, in the order of the reads, each with its
    /// descriptor number. Nothing after the end of the session.
    pub blocks: Option<Vec<BlockState>>,
    /// The state of the result.
    pub state: ResultPhase,
}

/// One output block of an asynchronous child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockState {
    /// The descriptor number of the output: 1 or 2.
    pub fd: u8,
    /// The bytes.
    pub data: ScreenBytes,
}

/// The state of a kept result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultPhase {
    /// The child runs.
    Running,
    /// The child ended this way. Its output waits for one read.
    Ended(ChildEnd),
    /// The terminal session ended, and the result went with it.
    Gone,
}

/// A writer that counts the bytes and keeps none.
struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl StateDocument {
    /// Encode the document: the header and the CBOR body.
    ///
    /// A first pass counts the body. The buffer then takes its exact
    /// size, so no growth leaves a copy of the content behind. The buffer
    /// overwrites itself with zeros at its drop.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StateError> {
        let mut counter = Counter(0);
        ciborium::into_writer(self, &mut counter).map_err(|_| StateError::Encode)?;
        let body = counter.0;
        if body > MAX_BODY_BYTES {
            return Err(StateError::TooLarge(
                u64::try_from(body).unwrap_or(u64::MAX),
            ));
        }
        let length = u32::try_from(body).map_err(|_| StateError::Encode)?;
        let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + body));
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&STATE_FORMAT.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        ciborium::into_writer(self, &mut *out).map_err(|_| StateError::Encode)?;
        if out.len() != HEADER_LEN + body {
            return Err(StateError::Encode);
        }
        Ok(out)
    }

    /// Decode a document from a buffer, and overwrite the buffer with
    /// zeros.
    ///
    /// The wipe runs for every answer, a refusal too.
    pub fn load(buffer: &mut [u8]) -> Result<Self, StateError> {
        let answer = Self::decode(buffer);
        buffer.zeroize();
        answer
    }

    /// Read one document from `reader`: the header, then the body.
    ///
    /// The header check comes before any allocation of the body size. The
    /// body buffer overwrites itself with zeros after the decode. The call
    /// reads no byte past the body.
    pub fn read(reader: &mut impl Read) -> Result<Self, StateError> {
        let mut header = [0u8; HEADER_LEN];
        reader.read_exact(&mut header).map_err(StateError::Io)?;
        let length = check_header(&header)?;
        let mut body = Zeroizing::new(vec![0u8; length]);
        reader.read_exact(&mut body).map_err(StateError::Io)?;
        decode_body(&body)
    }

    /// Decode a document from a buffer that holds the header and the body.
    fn decode(buffer: &[u8]) -> Result<Self, StateError> {
        let (header, body) =
            buffer
                .split_first_chunk::<HEADER_LEN>()
                .ok_or(StateError::Length {
                    expected: HEADER_LEN,
                    found: buffer.len(),
                })?;
        let length = check_header(header)?;
        if body.len() != length {
            return Err(StateError::Length {
                expected: length,
                found: body.len(),
            });
        }
        decode_body(body)
    }

    /// Every descriptor number that the document names: the holder
    /// descriptors, the pty master ends, the pipes, and the streamed
    /// connections.
    pub fn descriptors(&self) -> Vec<i32> {
        let mut fds = vec![self.listener_fd, self.lock_fd, self.request_fd];
        for session in &self.sessions {
            fds.push(session.pane.master_fd);
            for child in &session.children {
                child.descriptors(&mut fds);
            }
        }
        for ephemeral in &self.ephemeral {
            ephemeral.child.descriptors(&mut fds);
        }
        for child in &self.orphans {
            child.descriptors(&mut fds);
        }
        fds
    }

    /// Refuse a document that names `fd`, the descriptor of its own pipe.
    ///
    /// The resume reads the document from `fd` and closes it. A document
    /// that names it would give the number a second owner.
    pub fn refuse_descriptor(&self, fd: i32) -> Result<(), StateError> {
        if self.descriptors().contains(&fd) {
            return Err(StateError::DuplicateId {
                kind: "descriptor",
                id: fd.to_string(),
            });
        }
        Ok(())
    }

    /// Every process ID that the document names. These are the shell of
    /// each pane, each stopped shell, and the leader of each running exec
    /// child.
    pub fn process_ids(&self) -> Vec<u32> {
        self.processes().pids
    }

    /// The leader and the stored process group of each running exec child.
    pub fn groups(&self) -> Vec<(u32, i32)> {
        self.processes().leaders
    }

    /// Refuse a document that names `pid`, the process ID of the state
    /// keeper.
    ///
    /// The resume reaps the keeper itself, and the reaper never holds it.
    /// A document that names it would make that reap take a process of the
    /// document, such as a pane shell.
    pub fn refuse_process(&self, pid: u32) -> Result<(), StateError> {
        if self.process_ids().contains(&pid) {
            return Err(StateError::DuplicateId {
                kind: "process",
                id: pid.to_string(),
            });
        }
        Ok(())
    }

    /// The process IDs and the groups of every entry, in document order.
    fn processes(&self) -> Processes {
        let mut processes = Processes::default();
        processes.pids.extend(&self.stopped_shells);
        for session in &self.sessions {
            processes.pids.push(session.pane.shell_pid);
            for child in &session.children {
                child.processes(&mut processes);
            }
        }
        for ephemeral in &self.ephemeral {
            ephemeral.child.processes(&mut processes);
        }
        for child in &self.orphans {
            child.processes(&mut processes);
        }
        processes
    }

    /// Check the build text, every descriptor number, and every ID of the
    /// document.
    fn check(&self) -> Result<(), StateError> {
        // The text reaches the answer of the restart and the log lines.
        if !is_build_text(&self.writer_build) {
            return Err(StateError::Build);
        }
        let mut fds = vec![self.listener_fd, self.lock_fd, self.request_fd];
        let mut sessions = Ids::new("session");
        let mut panes = Ids::new("pane");
        let mut children = Ids::new("child");
        for session in &self.sessions {
            sessions.add(&session.summary.id)?;
            panes.add(&session.pane.pane.to_string())?;
            fds.push(session.pane.master_fd);
            for child in &session.children {
                children.add(&child.summary.id)?;
                child.descriptors(&mut fds);
            }
        }
        for ephemeral in &self.ephemeral {
            sessions.add(&ephemeral.session)?;
            children.add(&ephemeral.child.summary.id)?;
            ephemeral.child.descriptors(&mut fds);
        }
        for child in &self.orphans {
            children.add(&child.summary.id)?;
            child.descriptors(&mut fds);
        }
        // A reap of process ID 0 would take any ended child of the group.
        // A signal to group 1 or lower reaches other owners.
        let processes = self.processes();
        if processes.pids.contains(&0) {
            return Err(StateError::ProcessId(0));
        }
        if let Some((_, pgid)) = processes.leaders.iter().find(|(_, pgid)| *pgid <= 1) {
            return Err(StateError::ProcessGroup(*pgid));
        }
        // Each process has one reaper after the load, so no process ID may
        // come twice.
        let mut pids = Ids::new("process");
        for pid in &processes.pids {
            pids.add(&pid.to_string())?;
        }
        if let Some(fd) = fds.iter().find(|fd| **fd < MIN_DESCRIPTOR) {
            return Err(StateError::Descriptor(*fd));
        }
        // Each descriptor has one owner after the load, so no number may
        // come twice.
        let mut descriptors = Ids::new("descriptor");
        for fd in fds {
            descriptors.add(&fd.to_string())?;
        }
        Ok(())
    }
}

impl ChildState {
    /// Add the descriptor numbers of this child to `fds`.
    fn descriptors(&self, fds: &mut Vec<i32>) {
        if let Some(running) = &self.running {
            fds.push(running.stdout_fd);
            fds.push(running.stderr_fd);
        }
        fds.extend(self.exec_fd);
    }

    /// Add the process ID and the process group of a running child.
    fn processes(&self, processes: &mut Processes) {
        if let Some(running) = &self.running {
            processes.pids.push(self.summary.pid);
            processes.leaders.push((self.summary.pid, running.pgid));
        }
    }
}

/// The process IDs and the process groups that a document names.
#[derive(Default)]
struct Processes {
    /// Every process ID of an entry.
    pids: Vec<u32>,
    /// The leader and the stored group of each running exec child.
    leaders: Vec<(u32, i32)>,
}

/// A set of the IDs of one kind, which refuses a second copy.
struct Ids {
    kind: &'static str,
    seen: BTreeSet<String>,
}

impl Ids {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            seen: BTreeSet::new(),
        }
    }

    fn add(&mut self, id: &str) -> Result<(), StateError> {
        if self.seen.insert(id.to_string()) {
            return Ok(());
        }
        Err(StateError::DuplicateId {
            kind: self.kind,
            id: id.to_string(),
        })
    }
}

/// Check the header and give the body length.
///
/// The order is the magic, the format, and the bound.
fn check_header(header: &[u8; HEADER_LEN]) -> Result<usize, StateError> {
    let (magic, rest) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(StateError::Magic);
    }
    let (format, length) = rest.split_at(4);
    let format = u32::from_be_bytes(format.try_into().map_err(|_| StateError::Magic)?);
    let (min, max) = STATE_FORMATS;
    if !(min..=max).contains(&format) {
        return Err(StateError::Format(format));
    }
    let length = u32::from_be_bytes(length.try_into().map_err(|_| StateError::Magic)?);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if length > MAX_BODY_BYTES {
        return Err(StateError::TooLarge(
            u64::try_from(length).unwrap_or(u64::MAX),
        ));
    }
    Ok(length)
}

/// Decode and check one body.
///
/// The scratch memory of the decoder is as large as the body. Each byte
/// string of the body thus passes through it once. It then lands in its
/// own buffer of its exact length. The scratch overwrites itself with zeros
/// after the decode.
fn decode_body(body: &[u8]) -> Result<StateDocument, StateError> {
    let mut scratch = Zeroizing::new(vec![0u8; body.len().max(1)]);
    let document: StateDocument =
        ciborium::de::from_reader_with_buffer(body, &mut scratch).map_err(|_| StateError::Body)?;
    document.check()?;
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::{ControllerInfo, FD_STDERR, FD_STDOUT, KIND_AGENT, KIND_TERMINAL};

    fn controller() -> ControllerInfo {
        ControllerInfo {
            id: "device-full-id".to_string(),
            short_id: "device".to_string(),
            name: "laptop".to_string(),
        }
    }

    fn summary(id: &str, name: &str, kind: &str) -> SessionSummary {
        SessionSummary {
            id: id.to_string(),
            name: name.to_string(),
            shell: "/bin/sh".to_string(),
            start_dir: "/home/user".to_string(),
            created: 1_700_000_000_000,
            creator: controller(),
            shell_pid: 4242,
            attached: 2,
            state: "running".to_string(),
            kind: kind.to_string(),
            agent: (kind == KIND_AGENT).then(|| "agent-7".to_string()),
            command: (kind == KIND_AGENT).then(|| "/usr/bin/agent --serve".to_string()),
        }
    }

    fn child(id: &str, session: &str, handle: Option<&str>) -> ChildSummary {
        ChildSummary {
            id: id.to_string(),
            session: session.to_string(),
            handle: handle.map(str::to_string),
            controller: controller(),
            command: "make test".to_string(),
            cwd: "/home/user/src".to_string(),
            pid: 5151,
            created: 1_700_000_000_500,
            end: None,
            ephemeral: false,
        }
    }

    fn client(client: u32, kind: ClientKind) -> ClientInfo {
        ClientInfo {
            client,
            controller: controller(),
            attached: 1_700_000_001_000,
            kind,
        }
    }

    fn pane(pane: u32, master_fd: i32) -> PaneState {
        PaneState {
            pane,
            master_fd,
            shell_pid: 4240 + pane,
            cols: 80,
            rows: 24,
            snapshot: b"\x1b[1;1Hprompt$ \x1b[0;31mred".as_slice().into(),
            history: vec![
                HistoryState {
                    wrapped: true,
                    text: "\x1b[0;32m中文 e\u{301}".as_bytes().into(),
                },
                HistoryState {
                    wrapped: false,
                    text: b"plain".as_slice().into(),
                },
            ],
            scrolled: 2,
            pending: vec![0xe4, 0xb8].into(),
            input: b"ls -l\r".as_slice().into(),
            slots: Vec::new(),
            next_order: 0,
        }
    }

    /// A document with two sessions and one asynchronous child with
    /// 70 000 result bytes. It also holds one end record and two client
    /// slots.
    fn document() -> StateDocument {
        let mut first = pane(1, 10);
        first.slots = vec![
            SlotState {
                client: 3,
                kind: ClientKind::Interactive,
                size: Some((120, 40)),
                order: 0,
                paused: false,
            },
            SlotState {
                client: 4,
                kind: ClientKind::Control,
                size: None,
                order: 1,
                paused: true,
            },
        ];
        first.next_order = 2;
        let mut ended = child("0000e0e0", "0a0a0a0a", None);
        ended.end = Some(ChildEnd::Signal(15));
        let result: Vec<u8> = (0..70_000_u32).map(|n| (n % 251) as u8).collect();
        let mut ephemeral = child("0000c0c0", "0e0e0e0e", None);
        ephemeral.ephemeral = true;
        ephemeral.pid = 6161;
        StateDocument {
            writer_build: "0.1.0".to_string(),
            data_dir: PathBuf::from("/home/user/.local/share/lptr"),
            activated: true,
            listener_fd: 3,
            lock_fd: 4,
            request_fd: 5,
            table: TableState {
                handles: BTreeMap::from([("work".to_string(), 7)]),
                last_pane: 2,
                ended: vec![ended],
            },
            last_client: 4,
            sessions: vec![
                SessionState {
                    summary: summary("0a0a0a0a", "work", KIND_TERMINAL),
                    clients: vec![
                        client(3, ClientKind::Interactive),
                        client(4, ClientKind::Control),
                    ],
                    pane: first,
                    children: vec![ChildState {
                        summary: child("0000a0a0", "0a0a0a0a", Some("work:7")),
                        running: Some(RunningChild {
                            pgid: 5151,
                            stdout_fd: 11,
                            stderr_fd: 12,
                        }),
                        result: Some(ResultState {
                            blocks: Some(vec![
                                BlockState {
                                    fd: FD_STDOUT,
                                    data: result.into(),
                                },
                                BlockState {
                                    fd: FD_STDERR,
                                    data: b"warning\n".as_slice().into(),
                                },
                            ]),
                            state: ResultPhase::Running,
                        }),
                        exec_fd: None,
                    }],
                },
                SessionState {
                    summary: summary("0b0b0b0b", "agent", KIND_AGENT),
                    clients: Vec::new(),
                    pane: pane(2, 13),
                    children: Vec::new(),
                },
            ],
            ephemeral: vec![EphemeralState {
                session: "0e0e0e0e".to_string(),
                child: ChildState {
                    summary: ephemeral,
                    running: Some(RunningChild {
                        pgid: 6161,
                        stdout_fd: 14,
                        stderr_fd: 15,
                    }),
                    result: None,
                    exec_fd: Some(16),
                },
            }],
            orphans: Vec::new(),
            stopped_shells: vec![7777],
            quiesced_millis: 1_700_000_002_000,
        }
    }

    /// A header with `magic`, `format`, and `length`.
    fn header(magic: &[u8; 8], format: u32, length: u32) -> Vec<u8> {
        let mut out = magic.to_vec();
        out.extend_from_slice(&format.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out
    }

    #[test]
    fn a_full_document_round_trips() {
        let source = document();
        let encoded = source.encode().expect("the document must encode");
        assert_eq!(&encoded[..8], b"LPTRHST1");
        assert_eq!(&encoded[8..12], &1u32.to_be_bytes());
        let length = u32::from_be_bytes(encoded[12..16].try_into().expect("four bytes"));
        assert_eq!(length as usize, encoded.len() - HEADER_LEN);
        assert_eq!(encoded.capacity(), encoded.len(), "the buffer never grew");

        let mut buffer = encoded.to_vec();
        let decoded = StateDocument::load(&mut buffer).expect("the document must decode");
        assert_eq!(decoded, source, "every field comes back");
        let result = decoded.sessions[0].children[0]
            .result
            .as_ref()
            .and_then(|result| result.blocks.as_ref())
            .expect("the result blocks");
        assert_eq!(result[0].data.len(), 70_000);
        assert_eq!(decoded.sessions[0].pane.slots.len(), 2);
        assert_eq!(decoded.table.ended.len(), 1);

        // The reader form gives the same document and reads no byte past
        // the body.
        let mut stream = encoded.to_vec();
        stream.extend_from_slice(b"next");
        let mut reader = stream.as_slice();
        let read = StateDocument::read(&mut reader).expect("the reader form must decode");
        assert_eq!(read, source);
        assert_eq!(reader, b"next");

        // The debug forms show no screen content, name, command, or path.
        let debug = format!("{decoded:?}");
        for word in [
            "prompt",
            "work",
            "make test",
            "/home/user",
            "laptop",
            "agent-7",
        ] {
            assert!(!debug.contains(word), "{word} in {debug}");
        }
        assert!(debug.contains("sessions: 2"), "{debug}");
        let blocks = format!("{:?}", decoded.sessions[0].children[0].result);
        assert!(blocks.contains("ScreenBytes(70000 bytes)"), "{blocks}");
    }

    #[test]
    fn the_decode_refuses_a_bad_document() {
        let good = document().encode().expect("the document must encode");
        let body = good[HEADER_LEN..].to_vec();
        let with_header = |head: Vec<u8>| -> Vec<u8> {
            let mut out = head;
            out.extend_from_slice(&body);
            out
        };
        let length = u32::try_from(body.len()).expect("a short body");

        let mut other_magic = with_header(header(b"LPTRHST9", 1, length));
        let refused = StateDocument::load(&mut other_magic).expect_err("another magic");
        assert!(matches!(refused, StateError::Magic), "{refused}");
        assert_eq!(refused.code(), ERR_STATE_VERSION);

        let mut format_two = with_header(header(&MAGIC, 2, length));
        let refused = StateDocument::load(&mut format_two).expect_err("format 2");
        assert!(matches!(refused, StateError::Format(2)), "{refused}");
        assert_eq!(refused.code(), ERR_STATE_VERSION);

        // A body over 1 GiB: the header alone gives the refusal. The
        // reader form reads the header and no byte more.
        let over = u32::try_from(MAX_BODY_BYTES + 1).expect("the bound fits");
        let mut too_large = header(&MAGIC, 1, over);
        let refused = StateDocument::load(&mut too_large).expect_err("a body over 1 GiB");
        assert!(
            matches!(refused, StateError::TooLarge(n) if n == u64::from(over)),
            "{refused}"
        );
        assert_eq!(refused.code(), ERR_RESTART_FAILED);
        let mut stream = header(&MAGIC, 1, over);
        stream.extend_from_slice(b"rest");
        let mut reader = stream.as_slice();
        let refused = StateDocument::read(&mut reader).expect_err("a body over 1 GiB");
        assert!(matches!(refused, StateError::TooLarge(_)), "{refused}");
        assert_eq!(reader, b"rest", "the reader stops after the header");

        let mut short = with_header(header(&MAGIC, 1, length + 1));
        let refused = StateDocument::load(&mut short).expect_err("a short body");
        assert!(matches!(refused, StateError::Length { .. }), "{refused}");

        let mut garbage = header(&MAGIC, 1, 3);
        garbage.extend_from_slice(&[0xff, 0x00, 0x01]);
        let refused = StateDocument::load(&mut garbage).expect_err("no CBOR document");
        assert!(matches!(refused, StateError::Body), "{refused}");

        let mut low_fd = document();
        low_fd.sessions[1].pane.master_fd = 2;
        let mut encoded = low_fd.encode().expect("the document must encode").to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("descriptor 2");
        assert!(matches!(refused, StateError::Descriptor(2)), "{refused}");
        assert_eq!(refused.code(), ERR_RESTART_FAILED);

        let mut twice = document();
        twice.sessions[1].summary.id = twice.sessions[0].summary.id.clone();
        let mut encoded = twice.encode().expect("the document must encode").to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("a duplicate session ID");
        assert!(
            matches!(&refused, StateError::DuplicateId { kind: "session", id } if id == "0a0a0a0a"),
            "{refused}"
        );

        let mut same_fd = document();
        same_fd.sessions[1].pane.master_fd = same_fd.lock_fd;
        let mut encoded = same_fd.encode().expect("the document must encode").to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("a duplicate descriptor");
        assert!(
            matches!(&refused, StateError::DuplicateId { kind: "descriptor", id } if id == "4"),
            "{refused}"
        );

        let mut no_pid = document();
        no_pid.sessions[1].pane.shell_pid = 0;
        let mut encoded = no_pid.encode().expect("the document must encode").to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("a process ID of 0");
        assert!(matches!(refused, StateError::ProcessId(0)), "{refused}");
        assert_eq!(refused.code(), ERR_RESTART_FAILED);

        let mut group_one = document();
        if let Some(running) = group_one.sessions[0].children[0].running.as_mut() {
            running.pgid = 1;
        }
        let mut encoded = group_one
            .encode()
            .expect("the document must encode")
            .to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("a process group of 1");
        assert!(matches!(refused, StateError::ProcessGroup(1)), "{refused}");

        // At the resume, the number of the pipe has its own owner.
        let own = document();
        let refused = own.refuse_descriptor(13).expect_err("the pipe number");
        assert!(
            matches!(&refused, StateError::DuplicateId { kind: "descriptor", id } if id == "13"),
            "{refused}"
        );
        own.refuse_descriptor(40).expect("a free number passes");

        let mut same_child = document();
        same_child.ephemeral[0].child.summary.id = "0000a0a0".to_string();
        let mut encoded = same_child
            .encode()
            .expect("the document must encode")
            .to_vec();
        let refused = StateDocument::load(&mut encoded).expect_err("a duplicate child ID");
        assert!(
            matches!(&refused, StateError::DuplicateId { kind: "child", .. }),
            "{refused}"
        );

        // A build text has the form of the package version or of a test
        // build. Any other text is refused, and the refusal shows no byte
        // of it.
        let long = "1".repeat(MAX_LABEL_BYTES + 1);
        for bad in [
            "",
            "0.1.0 /home/user/.ssh/id",
            "make test",
            "0.1.0\nsecret-text",
            "build\u{1b}[2J",
            "build_a",
            long.as_str(),
        ] {
            let mut other_build = document();
            other_build.writer_build = bad.to_string();
            let mut encoded = other_build
                .encode()
                .expect("the document must encode")
                .to_vec();
            let refused = StateDocument::load(&mut encoded).expect_err("no build text");
            assert!(matches!(refused, StateError::Build), "{bad:?}: {refused}");
            assert_eq!(refused.code(), ERR_RESTART_FAILED);
            assert_eq!(
                refused.to_string(),
                "the holder state names no build text of a holder"
            );
        }
        // One process has one reaper: no process ID comes twice. The
        // entries are the pane shells, the stopped shells, and the leaders
        // of the running children.
        let shell = document().sessions[0].pane.shell_pid;
        let leader = document().sessions[0].children[0].summary.pid;
        let stopped = document().stopped_shells[0];
        let mut shell_twice = document();
        shell_twice.sessions[1].pane.shell_pid = shell;
        let mut leader_is_shell = document();
        leader_is_shell.sessions[0].pane.shell_pid = leader;
        let mut stopped_is_leader = document();
        stopped_is_leader.ephemeral[0].child.summary.pid = stopped;
        for (twice, pid) in [
            (shell_twice, shell),
            (leader_is_shell, leader),
            (stopped_is_leader, stopped),
        ] {
            let mut encoded = twice.encode().expect("the document must encode").to_vec();
            let refused = StateDocument::load(&mut encoded).expect_err("a process ID twice");
            assert!(
                matches!(&refused, StateError::DuplicateId { kind: "process", id } if *id == pid.to_string()),
                "{refused}"
            );
            assert_eq!(refused.code(), ERR_RESTART_FAILED);
        }
        // The pid of an ended child is no entry: its shell was reaped.
        let mut ended = document();
        ended.table.ended[0].pid = shell;
        let mut encoded = ended.encode().expect("the document must encode").to_vec();
        StateDocument::load(&mut encoded).expect("an end record names no process");
        // At the resume, the keeper is an entry too.
        let refused = document()
            .refuse_process(leader)
            .expect_err("the keeper is the leader of a child");
        assert!(
            matches!(
                &refused,
                StateError::DuplicateId {
                    kind: "process",
                    ..
                }
            ),
            "{refused}"
        );
        document()
            .refuse_process(9999)
            .expect("a free process ID passes");

        let longest = "1".repeat(MAX_LABEL_BYTES);
        for good in [
            crate::holder::socket::BUILD,
            "build-a",
            "1.2.3-rc.1+git.abc",
            longest.as_str(),
        ] {
            let mut build = document();
            build.writer_build = good.to_string();
            let mut encoded = build.encode().expect("the document must encode").to_vec();
            let loaded = StateDocument::load(&mut encoded).expect("a build text passes");
            assert_eq!(loaded.writer_build, good);
        }
    }

    /// Falsification: let `StateDocument::load` skip the wipe. The buffer
    /// then holds the document, and the first assertion goes RED.
    #[test]
    fn the_load_buffer_is_zero_after_the_load() {
        let mut buffer = document()
            .encode()
            .expect("the document must encode")
            .to_vec();
        assert!(buffer.iter().any(|byte| *byte != 0));
        let loaded = StateDocument::load(&mut buffer).expect("the document must decode");
        assert!(
            buffer.iter().all(|byte| *byte == 0),
            "the load wiped its buffer"
        );
        assert_eq!(loaded.sessions.len(), 2);

        // A refusal wipes the buffer too.
        let mut refused = document()
            .encode()
            .expect("the document must encode")
            .to_vec();
        refused[9] = 9;
        assert!(StateDocument::load(&mut refused).is_err());
        assert!(
            refused.iter().all(|byte| *byte == 0),
            "a refusal wiped its buffer"
        );
    }

    #[test]
    fn the_formats_line_names_both_ranges() {
        assert_eq!(formats_line(), "state 1-1 holder 1-4");
    }
}
