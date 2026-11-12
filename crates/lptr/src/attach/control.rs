//! The control client of `terminal attach --control`.
//!
//! The control client reads a terminal session as data. It prints one JSON
//! line per session event on the standard output and sends no keys. It
//! never writes the bytes of the pane to the output as they are: output
//! bytes stand in the `data` key of a line, as UTF-8 text or as base64.
//! The command line hides the flag.
//!
//! Every line carries the keys `v`, `seq`, `time_ms`, `type`, `session`,
//! and `pane`. `v` is the version of the line shape. `seq` counts the
//! lines of one attach from 1. `time_ms` is the Unix time of the line in
//! milliseconds. `session` is the session ID. `pane` is the pane ID, or
//! null on an event of the whole session. The other keys are the fields of
//! the event. A split snapshot and a split scrollback answer each give one
//! line.
//!
//! A scrollback answer is one byte stream across messages, and a cut may
//! fall anywhere in it. The client joins the parts first and then splits
//! the lines at each line feed. Each line then takes the byte rule of the
//! output. An answer out of order ends the client as a protocol error:
//! a part without its start, a part of another request, another message
//! between two parts, a stream over its bound, or a stream without its
//! last line feed.
//!
//! The client reads requests as JSON lines on the standard input:
//! `scrollback`, `continue`, and `detach`. Each request carries an `id`,
//! and the line of its answer carries the same `id`. A line that is no
//! request gives an `error` line, and the client stays attached. A
//! `continue` while the client is not paused gets an `error` line too, and
//! it does not go to the holder. The first `continue` of a pause goes to
//! the holder, and the snapshot answers it. Each later `continue` before
//! that snapshot gets an `error` line, and it does not go to the holder.
//! The end of the standard input detaches.
//!
//! The client holds no event that it cannot print. While the standard
//! output takes no line, the client reads nothing of the Service. The
//! credit of the stream then holds the Target, and the pane pauses this
//! client by its age rule. The client prints `pause` and waits for a
//! `continue` request.

use std::collections::VecDeque;
use std::io::{self, BufRead, Read};
use std::path::Path;

use data_encoding::BASE64;
use lptr_cap_terminal::session_msg::{
    ERR_CONTROL_CLIENT, Joined, ScrollbackAnswer, ScrollbackError, ScrollbackJoin, SessionMsg,
};
use lptr_ipc::ServerMsg;
use serde_json::{Map, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::{
    DETACH_BOUND, EndSignals, Outbox, Outcome, Target, WriterTask, finish, report, stream_error,
    wait_attached, wait_resumed, write_messages,
};
use crate::client::{self, ClientError};
use crate::defaults::ResolvedPoint;
use crate::i18n::Catalog;
use crate::text::visible_one_line;

/// The version of the line shape. A rename or a removal of a key raises
/// it. A new key or a new type does not.
pub const LINE_VERSION: u64 = 1;

/// The `encoding` of bytes that are valid UTF-8. `data` is the text.
pub const ENCODING_UTF8: &str = "utf8";

/// The `encoding` of bytes that are no UTF-8. `data` is standard base64.
pub const ENCODING_BASE64: &str = "base64";

/// The error code of a request line that the client cannot read.
///
/// The word is the code of a request with invalid parameters on the IPC
/// socket of the Service.
pub const ERR_INVALID_PARAMS: &str = "invalid_params";

/// The error code of a `continue` request while the client is not paused.
///
/// Only the control client gives this code. A client is paused from its
/// `pause` line until the snapshot after it.
pub const ERR_NOT_PAUSED: &str = "not_paused";

/// The error code of a second `continue` request in one pause.
///
/// Only the control client gives this code. The first `continue` of a
/// pause waits for its snapshot, and each later one gets this code.
pub const ERR_CONTINUE_PENDING: &str = "continue_pending";

/// The longest request line of the standard input, in bytes.
///
/// A longer line gives an error line, and the client skips it.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The number of lines that wait for the writer of the standard output.
const PRINT_DEPTH: usize = 16;

/// The number of lines that the loop keeps for the writer, at most.
///
/// While this many lines wait, the loop reads no request. Each request
/// gives one error line at most, so the lines stay bounded.
const WAITING_BOUND: usize = 64;

/// The number of request lines that wait for the loop.
const REQUEST_DEPTH: usize = 16;

/// The most scrollback fetches that wait for their answer.
///
/// A fetch waits from its request line until the last part of its
/// answer. While this many wait, the loop reads no request line. The
/// messages that wait for the writer and the request IDs that wait for an
/// answer thus stay bounded. The next answer lets the loop read again.
pub const MAX_OPEN_FETCHES: usize = 8;

/// The type word of an error line.
const TYPE_ERROR: &str = "error";

/// The time now, in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A split snapshot that waits for its last part.
#[derive(Debug)]
struct SnapshotParts {
    /// The pane ID.
    pane: u32,
    /// The number of columns.
    cols: u16,
    /// The number of rows.
    rows: u16,
    /// The cursor column.
    col: u16,
    /// The cursor row.
    row: u16,
    /// The mode bits.
    modes: u32,
    /// The bytes of the parts so far.
    data: Vec<u8>,
}

/// Why a message of the Target breaks the order of an attach.
///
/// Each error is a protocol violation of the Target. The client ends
/// with the protocol error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrderError {
    /// The message names another pane than the pane of the attach.
    #[error("a {kind} message names pane {got}, the attach holds pane {pane}")]
    WrongPane {
        /// The type word of the message.
        kind: &'static str,
        /// The pane of the attach.
        pane: u32,
        /// The pane of the message.
        got: u32,
    },
    /// The message names a pane size outside the limits of a pane.
    #[error("a {kind} message names the pane size {cols}x{rows}, outside the limits")]
    SizeOutsideLimits {
        /// The type word of the message.
        kind: &'static str,
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
    },
    /// The parts of a snapshot pass the bound of its pane size.
    #[error("the snapshot holds more than {limit} bytes")]
    SnapshotTooLong {
        /// The most bytes of the snapshot.
        limit: usize,
    },
    /// A `snapshot_more` came, and no snapshot was open.
    #[error("a snapshot_more came without its snapshot")]
    NoSnapshotStart,
    /// Another message came between two parts of a split answer.
    #[error("a {kind} message came inside a split answer")]
    Interleaved {
        /// The type word of the message.
        kind: &'static str,
    },
    /// An answer names a request that the client did not send, or one
    /// that already has its answer.
    #[error("an answer names request {id}, which waits for no answer")]
    UnknownRequest {
        /// The request ID of the answer.
        id: u32,
    },
    /// The message is no event of an attach.
    #[error("a {kind} message is no event of an attach")]
    Unexpected {
        /// The type word of the message.
        kind: &'static str,
    },
}

/// A split snapshot of the Target that waits for its last part.
#[derive(Debug)]
struct OpenSnapshot {
    /// The most bytes of the whole snapshot.
    limit: usize,
    /// The bytes of the parts so far.
    len: usize,
}

/// The order of the messages of the Target during one attach.
///
/// Both attach clients give each message of the Target to this check
/// before they act on it. The Target sends only the events of an attach,
/// each of the pane of the attach. A size stays inside the limits of a
/// pane. A split snapshot or a split scrollback answer ends before any
/// other message comes. A snapshot holds at most
/// [`lptr_grid::max_snapshot_bytes`] of its size. A scrollback answer, and
/// an error with a request ID, answer a fetch that waits.
///
/// The memory of the check is bounded. It keeps the size of one open
/// snapshot and the IDs of at most [`MAX_OPEN_FETCHES`] fetches. The
/// scrollback join of the control client keeps its own bounds.
#[derive(Debug)]
pub struct TargetOrder {
    /// The pane of the attach.
    pane: u32,
    /// The split snapshot that waits for its last part.
    snapshot: Option<OpenSnapshot>,
    /// The request ID of the split scrollback answer that waits for its
    /// last part.
    scrollback: Option<u32>,
    /// The request IDs of the fetches that wait for an answer, oldest
    /// first.
    fetches: VecDeque<u32>,
}

impl TargetOrder {
    /// Build the check of one attach to one pane.
    pub fn new(pane: u32) -> Self {
        Self {
            pane,
            snapshot: None,
            scrollback: None,
            fetches: VecDeque::new(),
        }
    }

    /// Record one fetch that the client sends. Its answer may come.
    pub fn sent_fetch(&mut self, id: u32) {
        self.fetches.push_back(id);
    }

    /// The number of fetches that wait for their answer.
    pub fn open_fetches(&self) -> usize {
        self.fetches.len() + usize::from(self.scrollback.is_some())
    }

    /// Check one message of the Target, in the order of the stream.
    pub fn check(&mut self, message: &SessionMsg) -> Result<(), OrderError> {
        if let Some(open) = self.snapshot.as_mut() {
            let SessionMsg::SnapshotMore { pane, data, more } = message else {
                return Err(OrderError::Interleaved {
                    kind: message.kind(),
                });
            };
            same_pane(message, self.pane, *pane)?;
            open.len = open.len.saturating_add(data.len());
            if open.len > open.limit {
                return Err(OrderError::SnapshotTooLong { limit: open.limit });
            }
            if !more {
                self.snapshot = None;
            }
            return Ok(());
        }
        if let Some(open) = self.scrollback {
            return match message {
                SessionMsg::ScrollbackMore { id, more, .. } if *id == open => {
                    if !more {
                        self.scrollback = None;
                    }
                    Ok(())
                }
                SessionMsg::ScrollbackMore { id, .. } => {
                    Err(OrderError::UnknownRequest { id: *id })
                }
                other => Err(OrderError::Interleaved { kind: other.kind() }),
            };
        }
        match message {
            SessionMsg::Snapshot {
                pane,
                cols,
                rows,
                data,
                more,
                ..
            } => {
                same_pane(message, self.pane, *pane)?;
                in_limits(message, *cols, *rows)?;
                let limit = lptr_grid::max_snapshot_bytes(*cols, *rows);
                if data.len() > limit {
                    return Err(OrderError::SnapshotTooLong { limit });
                }
                if *more {
                    self.snapshot = Some(OpenSnapshot {
                        limit,
                        len: data.len(),
                    });
                }
                Ok(())
            }
            SessionMsg::SnapshotMore { .. } => Err(OrderError::NoSnapshotStart),
            SessionMsg::ScrollbackLines { id, pane, more, .. } => {
                same_pane(message, self.pane, *pane)?;
                self.answered(*id)?;
                if *more {
                    self.scrollback = Some(*id);
                }
                Ok(())
            }
            SessionMsg::ScrollbackMore { id, .. } => Err(OrderError::UnknownRequest { id: *id }),
            SessionMsg::Resized { pane, cols, rows } => {
                same_pane(message, self.pane, *pane)?;
                in_limits(message, *cols, *rows)
            }
            SessionMsg::Output { pane, .. }
            | SessionMsg::Pause { pane }
            | SessionMsg::PaneExit { pane, .. } => same_pane(message, self.pane, *pane),
            SessionMsg::Error { id: Some(id), .. } => self.answered(*id),
            SessionMsg::Error { id: None, .. }
            | SessionMsg::SessionExit { .. }
            | SessionMsg::Detached { .. } => Ok(()),
            other => Err(OrderError::Unexpected { kind: other.kind() }),
        }
    }

    /// Take the fetch that an answer names out of the fetches that wait.
    fn answered(&mut self, id: u32) -> Result<(), OrderError> {
        let index = self
            .fetches
            .iter()
            .position(|waiting| *waiting == id)
            .ok_or(OrderError::UnknownRequest { id })?;
        self.fetches.remove(index);
        Ok(())
    }
}

/// Check that a message names the pane of the attach.
fn same_pane(message: &SessionMsg, pane: u32, got: u32) -> Result<(), OrderError> {
    if got != pane {
        return Err(OrderError::WrongPane {
            kind: message.kind(),
            pane,
            got,
        });
    }
    Ok(())
}

/// Check that a message names a pane size inside the limits.
fn in_limits(message: &SessionMsg, cols: u16, rows: u16) -> Result<(), OrderError> {
    lptr_cap_terminal::session_msg::check_pane_size(cols, rows).map_err(|_| {
        OrderError::SizeOutsideLimits {
            kind: message.kind(),
            cols,
            rows,
        }
    })
}

/// Renders the session events of one attach as JSON lines.
///
/// The renderer counts the lines and keeps the session ID of `attached`.
/// It joins the parts of a split snapshot and of a split scrollback
/// answer into one line. It echoes the ID of a request in the line that
/// answers it. The snapshot that follows a `pause` answers the latest
/// `continue`, and `detached` answers the latest `detach`.
///
/// The renderer holds at most one scrollback answer while its parts come.
/// [`ScrollbackJoin`] bounds that answer. It holds at most 10 000 lines,
/// the most that a scrollback keeps. It also holds at most the bytes that
/// the scrollback budget allows.
#[derive(Debug, Default)]
pub struct LineRenderer {
    /// The number of the last line.
    seq: u64,
    /// The session ID, from `attached` on.
    session: String,
    /// A split snapshot that waits for its last part.
    snapshot: Option<SnapshotParts>,
    /// The join of the parts of a scrollback answer.
    scrollback: ScrollbackJoin,
    /// Whether a `pause` came, and no snapshot since.
    paused: bool,
    /// The ID of the `continue` request that the snapshot answers.
    continue_id: Option<u32>,
    /// The ID of the latest `detach` request.
    detach_id: Option<u32>,
}

impl LineRenderer {
    /// Build a renderer for one attach.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a `continue` request. The snapshot after a pause echoes its
    /// ID.
    pub fn asked_continue(&mut self, id: u32) {
        self.continue_id = Some(id);
    }

    /// Take one `continue` request.
    ///
    /// The first `continue` of a pause records the ID, and the answer is
    /// nothing. That request goes to the holder, and the snapshot answers
    /// it. Every other request gets the answer line at once, and it stays
    /// here. A later `continue` in the same pause gets an `error` line with
    /// `continue_pending` and its ID. A client that is not paused gets an
    /// `error` line with `not_paused` and the ID.
    pub fn continue_request(&mut self, id: u32, time_ms: u64) -> Option<String> {
        let code = match (self.paused, self.continue_id) {
            (true, None) => {
                self.asked_continue(id);
                return None;
            }
            (true, Some(_)) => ERR_CONTINUE_PENDING,
            (false, _) => ERR_NOT_PAUSED,
        };
        let refused = Refused { code, id: Some(id) };
        Some(self.refusal(refused, time_ms))
    }

    /// Record a `detach`. `detached` echoes its ID. The end of the input
    /// detaches without an ID.
    pub fn asked_detach(&mut self, id: Option<u32>) {
        self.detach_id = id;
    }

    /// Render one event as one line.
    ///
    /// The answer is nothing while a split event waits for its last part.
    /// A message that is no event of an attach also gives nothing. A
    /// scrollback answer out of order gives the error: the peer broke the
    /// protocol.
    pub fn event(
        &mut self,
        message: &SessionMsg,
        time_ms: u64,
    ) -> Result<Option<String>, ScrollbackError> {
        match self.scrollback.take(message)? {
            Joined::Waiting => return Ok(None),
            Joined::Done(answer) => return Ok(Some(self.scrollback_line(answer, time_ms))),
            Joined::Other => {}
        }
        Ok(self.other_event(message, time_ms))
    }

    /// Render one event that is no part of a scrollback answer.
    fn other_event(&mut self, message: &SessionMsg, time_ms: u64) -> Option<String> {
        let mut fields = Map::new();
        let pane = match message {
            SessionMsg::Attached {
                session,
                name,
                pane,
                client,
            } => {
                self.session.clone_from(session);
                fields.insert("name".into(), name.as_str().into());
                fields.insert("client".into(), (*client).into());
                Some(*pane)
            }
            SessionMsg::Output { pane, data } => {
                put_bytes(&mut fields, data);
                Some(*pane)
            }
            SessionMsg::Snapshot {
                pane,
                cols,
                rows,
                cursor,
                modes,
                data,
                more,
            } => {
                let parts = SnapshotParts {
                    pane: *pane,
                    cols: *cols,
                    rows: *rows,
                    col: cursor.col,
                    row: cursor.row,
                    modes: *modes,
                    data: data.clone(),
                };
                return self.snapshot_parts(parts, *more, time_ms);
            }
            SessionMsg::SnapshotMore { data, more, .. } => {
                // A part without its start goes nowhere.
                let mut parts = self.snapshot.take()?;
                parts.data.extend_from_slice(data);
                return self.snapshot_parts(parts, *more, time_ms);
            }
            SessionMsg::Resized { pane, cols, rows } => {
                fields.insert("cols".into(), (*cols).into());
                fields.insert("rows".into(), (*rows).into());
                Some(*pane)
            }
            SessionMsg::Pause { pane } => {
                self.paused = true;
                Some(*pane)
            }
            SessionMsg::PaneExit { pane, code, signal } => {
                if let Some(code) = code {
                    fields.insert("code".into(), (*code).into());
                }
                if let Some(signal) = signal {
                    fields.insert("signal".into(), (*signal).into());
                }
                Some(*pane)
            }
            SessionMsg::SessionExit { session, reason } => {
                if self.session.is_empty() {
                    self.session.clone_from(session);
                }
                fields.insert("reason".into(), reason.as_str().into());
                None
            }
            SessionMsg::Detached { reason } => {
                fields.insert("reason".into(), reason.as_str().into());
                if let Some(id) = self.detach_id {
                    fields.insert("id".into(), id.into());
                }
                None
            }
            SessionMsg::Error { code, id } => {
                fields.insert("code".into(), code.as_str().into());
                if let Some(id) = id {
                    fields.insert("id".into(), (*id).into());
                }
                None
            }
            _ => return None,
        };
        Some(self.line(message.kind(), pane, fields, time_ms))
    }

    /// Render the error line of a request that this client refused.
    pub fn refusal(&mut self, refused: Refused, time_ms: u64) -> String {
        let mut fields = Map::new();
        fields.insert("code".into(), refused.code.into());
        if let Some(id) = refused.id {
            fields.insert("id".into(), id.into());
        }
        self.line(TYPE_ERROR, None, fields, time_ms)
    }

    /// Keep a split snapshot, or render it when its last part came.
    ///
    /// A snapshot after a pause answers the latest `continue`.
    fn snapshot_parts(&mut self, parts: SnapshotParts, more: bool, time_ms: u64) -> Option<String> {
        if more {
            self.snapshot = Some(parts);
            return None;
        }
        let mut fields = Map::new();
        fields.insert("cols".into(), parts.cols.into());
        fields.insert("rows".into(), parts.rows.into());
        let mut cursor = Map::new();
        cursor.insert("col".into(), parts.col.into());
        cursor.insert("row".into(), parts.row.into());
        fields.insert("cursor".into(), Value::Object(cursor));
        fields.insert("modes".into(), parts.modes.into());
        put_bytes(&mut fields, &parts.data);
        if self.paused {
            self.paused = false;
            if let Some(id) = self.continue_id.take() {
                fields.insert("id".into(), id.into());
            }
        }
        Some(self.line("snapshot", Some(parts.pane), fields, time_ms))
    }

    /// Render one whole scrollback answer as one line.
    ///
    /// Each line of the answer takes the byte rule of the output.
    fn scrollback_line(&mut self, answer: ScrollbackAnswer, time_ms: u64) -> String {
        let lines: Vec<Value> = answer
            .lines
            .iter()
            .map(|line| {
                let mut fields = Map::new();
                put_bytes(&mut fields, line);
                Value::Object(fields)
            })
            .collect();
        let mut fields = Map::new();
        fields.insert("id".into(), answer.id.into());
        fields.insert("lines".into(), Value::Array(lines));
        self.line("scrollback_lines", Some(answer.pane), fields, time_ms)
    }

    /// Add the common keys to the fields of one event and give the line.
    fn line(
        &mut self,
        kind: &str,
        pane: Option<u32>,
        mut fields: Map<String, Value>,
        time_ms: u64,
    ) -> String {
        self.seq += 1;
        fields.insert("v".into(), LINE_VERSION.into());
        fields.insert("seq".into(), self.seq.into());
        fields.insert("time_ms".into(), time_ms.into());
        fields.insert("type".into(), kind.into());
        fields.insert("session".into(), self.session.as_str().into());
        fields.insert("pane".into(), pane.map_or(Value::Null, Value::from));
        Value::Object(fields).to_string()
    }
}

/// Put bytes into the fields of a line: `data` and `encoding`.
///
/// Bytes that are valid UTF-8 stand as the text. Every other byte string
/// stands as standard base64. The decoded `data` is thus always the exact
/// bytes. The JSON lines of `terminal exec` and `terminal result` use the
/// same rule.
pub fn put_bytes(fields: &mut Map<String, Value>, data: &[u8]) {
    let (text, encoding) = match std::str::from_utf8(data) {
        Ok(text) => (text.to_string(), ENCODING_UTF8),
        Err(_) => (BASE64.encode(data), ENCODING_BASE64),
    };
    fields.insert("data".into(), text.into());
    fields.insert("encoding".into(), encoding.into());
}

/// One request of the standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Fetch lines of the scrollback. `scrollback_lines` answers with the
    /// same ID.
    Scrollback {
        /// The request ID.
        id: u32,
        /// The pane ID. Without it the pane of the session serves.
        pane: Option<u32>,
        /// The first line, counted from zero at the oldest line.
        start: u32,
        /// The number of lines.
        count: u32,
    },
    /// Resume after a pause. The snapshot after the pause carries the ID.
    Continue {
        /// The request ID.
        id: u32,
    },
    /// Leave the session. `detached` carries the ID.
    Detach {
        /// The request ID.
        id: u32,
    },
}

/// A request line that the client refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// The error code of the line.
    pub code: &'static str,
    /// The ID of the request, when the line carries a valid one.
    pub id: Option<u32>,
}

/// Read one request line.
///
/// A blank line gives nothing. A request is a JSON object with `type` and
/// `id`. The ID is a whole number from 0 to 4 294 967 295. A `scrollback`
/// request also carries `start` and `count` in that range, and it may
/// carry `pane`. An `input` request gives `control_client`: a control
/// client sends no keys. Every other line gives `invalid_params`, with the
/// ID when the line carries a valid one.
pub fn parse_request(line: &str) -> Result<Option<Request>, Refused> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let invalid = |id| Refused {
        code: ERR_INVALID_PARAMS,
        id,
    };
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(line) else {
        return Err(invalid(None));
    };
    let id = fields.get("id").and_then(number);
    let kind = fields.get("type").and_then(Value::as_str);
    if kind == Some("input") {
        return Err(Refused {
            code: ERR_CONTROL_CLIENT,
            id,
        });
    }
    let Some(id) = id else {
        return Err(invalid(None));
    };
    match kind {
        Some("scrollback") => {
            let start = fields.get("start").and_then(number);
            let count = fields.get("count").and_then(number);
            let pane = match fields.get("pane") {
                None | Some(Value::Null) => Some(None),
                Some(value) => number(value).map(Some),
            };
            match (start, count, pane) {
                (Some(start), Some(count), Some(pane)) => Ok(Some(Request::Scrollback {
                    id,
                    pane,
                    start,
                    count,
                })),
                _ => Err(invalid(Some(id))),
            }
        }
        Some("continue") => Ok(Some(Request::Continue { id })),
        Some("detach") => Ok(Some(Request::Detach { id })),
        _ => Err(invalid(Some(id))),
    }
}

/// A number of a request: a whole number from 0 to `u32::MAX`.
fn number(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|number| u32::try_from(number).ok())
}

/// One line of the standard input.
#[derive(Debug)]
enum RequestLine {
    /// A line of text, without its line break.
    Text(String),
    /// A line over [`MAX_REQUEST_BYTES`], or one that is no UTF-8.
    Unreadable,
}

/// Read the lines of the standard input on a thread of their own.
///
/// The channel closes at the end of the input. The thread reads at most
/// [`MAX_REQUEST_BYTES`] of one line and skips the rest of a longer one.
fn read_requests() -> io::Result<mpsc::Receiver<RequestLine>> {
    let (lines_tx, lines) = mpsc::channel(REQUEST_DEPTH);
    let limit = u64::try_from(MAX_REQUEST_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    std::thread::Builder::new()
        .name("control-requests".to_string())
        .spawn(move || {
            let mut input = io::stdin().lock();
            loop {
                let mut line = Vec::new();
                match (&mut input).take(limit).read_until(b'\n', &mut line) {
                    Ok(0) => return,
                    Ok(_) => {
                        let whole = line.last() == Some(&b'\n');
                        if whole {
                            line.pop();
                        }
                        let item = if !whole && line.len() > MAX_REQUEST_BYTES {
                            // The rest of the long line goes unread.
                            let _ = input.skip_until(b'\n');
                            RequestLine::Unreadable
                        } else {
                            String::from_utf8(line)
                                .map_or(RequestLine::Unreadable, RequestLine::Text)
                        };
                        if lines_tx.blocking_send(item).is_err() {
                            return;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return,
                }
            }
        })?;
    Ok(lines)
}

/// Start the writer of the standard output on a thread of its own.
///
/// The thread writes and flushes each line of the channel. A write waits
/// while the reader of the output takes nothing, and the loop of the
/// client goes on meanwhile. The answer channel gives the end of the
/// thread. It holds nothing after the last line, or the error of a failed
/// write.
fn print_lines() -> io::Result<(mpsc::Sender<String>, oneshot::Receiver<io::Result<()>>)> {
    let (lines_tx, mut lines) = mpsc::channel::<String>(PRINT_DEPTH);
    let (end_tx, end) = oneshot::channel();
    std::thread::Builder::new()
        .name("control-lines".to_string())
        .spawn(move || {
            let mut result = Ok(());
            while let Some(line) = lines.blocking_recv() {
                if let Err(error) = crate::output::try_print_line(&line) {
                    result = Err(error);
                    break;
                }
            }
            let _ = end_tx.send(result);
        })?;
    Ok((lines_tx, end))
}

/// Run one control client and return the exit code of the command.
///
/// The client attaches without a size, so it never sets the size of the
/// pane. It needs no terminal. A detach, the end of the input, and the
/// end of the session give the exit code 0. A failure gives 1, a stopped
/// Service gives 3, and a signal gives 1. Every line that the client
/// rendered reaches the output before the end, unless a signal ends it.
///
/// `target` is a running terminal session or an Agent session. `point`
/// is none for an Agent session of the own Point.
pub async fn run(
    cat: &Catalog,
    data_dir: &Path,
    point: Option<&ResolvedPoint>,
    network: Option<String>,
    target: Target,
) -> i32 {
    let reads_resumed = target.reads_resumed();
    let end_lines = target.lines();
    let (cmd, params) = target.request(point.map(|point| point.value.clone()), network, None, true);
    let params = match params {
        Ok(params) => params,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    let (reader, mut writer) = match client::open_connection(data_dir).await {
        Ok(connection) => connection,
        Err(error) => return report(cat, &error),
    };
    if let Err(error) = client::send_request(&mut writer, cmd, &params).await {
        return report(cat, &error);
    }
    let mut server = client::spawn_server_reader(reader);
    let joined = async {
        let resumed = if reads_resumed {
            wait_resumed(&mut server).await?.resumed
        } else {
            false
        };
        Ok::<_, ClientError>((resumed, wait_attached(&mut server, |_| {}).await?))
    };
    let (resumed, joined) = match joined.await {
        Ok(joined) => joined,
        Err(error) => {
            let code = report(cat, &error);
            if let Some(point) = point {
                point.print_error_note(cat, &error);
            }
            return code;
        }
    };
    let shown_name = visible_one_line(&joined.name);
    // The resume line goes to the error output: the standard output holds
    // the JSON lines alone.
    if resumed {
        crate::output::eprint_line(cat.get1("msg-agent-session-resumed", "name", &shown_name));
    }
    let started = EndSignals::new().and_then(|signals| {
        let (lines, printed) = print_lines()?;
        Ok((signals, lines, printed, read_requests()?))
    });
    let (signals, lines, printed, requests) = match started {
        Ok(started) => started,
        Err(error) => return report(cat, &ClientError::Io(error)),
    };
    let mut renderer = LineRenderer::new();
    let mut waiting = VecDeque::new();
    // No scrollback answer is open yet, so the `attached` event joins.
    if let Ok(Some(line)) = renderer.event(&joined.message(), now_ms()) {
        waiting.push_back(line);
    }
    // The writer task owns the connection to the Service from here on.
    // Its drop closes the connection, and the Target lets the client go.
    let (to_writer, messages) = mpsc::channel(1);
    let writer_task = WriterTask(tokio::spawn(write_messages(messages, writer)));
    let mut control = Control {
        server,
        to_writer,
        renderer,
        order: TargetOrder::new(joined.pane),
        signals,
        requests,
        requests_open: true,
        lines,
        printed,
        printer_open: true,
        waiting,
        outbox: Outbox::default(),
        pane: joined.pane,
        exit: (None, None),
        detach_at: None,
    };
    let outcome = control.run().await;
    drop(writer_task);
    if control.printer_open && !matches!(outcome, Outcome::Signaled) {
        control.flush().await;
    }
    finish(cat, end_lines, outcome, &shown_name)
}

/// What one turn of the loop of a control client gives.
enum Step {
    /// The turn needs no more work.
    Nothing,
    /// A message of the Service, or the end of its stream.
    Server(Option<Result<ServerMsg, ClientError>>),
    /// A line of the standard input, or its end.
    Request(Option<RequestLine>),
    /// The client ends.
    End(Outcome),
}

/// The state of one control client.
struct Control {
    /// The messages of the Service.
    server: mpsc::Receiver<Result<ServerMsg, ClientError>>,
    /// The messages for the writer task.
    to_writer: mpsc::Sender<SessionMsg>,
    /// The renderer of the lines.
    renderer: LineRenderer,
    /// The order check of the messages of the Target.
    order: TargetOrder,
    /// The signals that end the client.
    signals: EndSignals,
    /// The lines of the standard input.
    requests: mpsc::Receiver<RequestLine>,
    /// Whether the standard input still gives lines.
    requests_open: bool,
    /// The lines for the writer of the standard output.
    lines: mpsc::Sender<String>,
    /// The end of the writer of the standard output.
    printed: oneshot::Receiver<io::Result<()>>,
    /// Whether the writer of the standard output still runs.
    printer_open: bool,
    /// The lines that wait for the writer, oldest first.
    waiting: VecDeque<String>,
    /// The messages that wait for the writer task.
    outbox: Outbox,
    /// The pane ID of the session.
    pane: u32,
    /// The exit of the shell: the code and the signal.
    exit: (Option<i32>, Option<i32>),
    /// The end of the wait for `detached`, after a detach.
    detach_at: Option<Instant>,
}

impl Control {
    /// The loop of one control client.
    ///
    /// The loop reads the Service only while no rendered line waits. A
    /// reader of the output that takes nothing thus holds the Service. The
    /// credit of the stream then holds the Target. The loop still reads the
    /// requests, so a `detach` and the end of the input go out.
    ///
    /// The loop reads no request while [`MAX_OPEN_FETCHES`] fetches wait
    /// for their answer. A flood of fetches thus waits in the pipe of the
    /// standard input. Some lines also wait in the bounded channel of its
    /// reader. The next
    /// answer lets the loop read again. A signal ends the client at any
    /// time.
    async fn run(&mut self) -> Outcome {
        loop {
            let detach_at = self.detach_at;
            let detach_wait = async move {
                match detach_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let step = tokio::select! {
                permit = self.lines.reserve(), if !self.waiting.is_empty() => {
                    match permit {
                        Ok(permit) => {
                            if let Some(line) = self.waiting.pop_front() {
                                permit.send(line);
                            }
                        }
                        // The writer thread ended; its end names the cause.
                        Err(_) => self.waiting.clear(),
                    }
                    Step::Nothing
                }
                message = self.server.recv(), if self.waiting.is_empty() => Step::Server(message),
                line = self.requests.recv(),
                    if self.requests_open
                        && self.detach_at.is_none()
                        && self.waiting.len() < WAITING_BOUND
                        && self.order.open_fetches() < MAX_OPEN_FETCHES => Step::Request(line),
                permit = self.to_writer.reserve(), if !self.outbox.is_empty() => {
                    match permit {
                        Ok(permit) => {
                            if let Some(message) = self.outbox.pop() {
                                permit.send(message);
                            }
                        }
                        // The writer task ended: the connection failed. The
                        // reply stream reports the end.
                        Err(_) => self.outbox.clear(),
                    }
                    Step::Nothing
                }
                printed = &mut self.printed, if self.printer_open => {
                    self.printer_open = false;
                    let error = match printed {
                        Ok(Err(error)) => error,
                        _ => io::Error::from(io::ErrorKind::BrokenPipe),
                    };
                    Step::End(Outcome::Failed(ClientError::Io(error)))
                }
                () = self.signals.ended() => Step::End(Outcome::Signaled),
                // No `detached` came in time. The client leaves without it.
                () = detach_wait => Step::End(Outcome::Detached),
            };
            match step {
                Step::Nothing => {}
                Step::Server(message) => {
                    if let Some(outcome) = self.take(message) {
                        return outcome;
                    }
                }
                Step::Request(Some(RequestLine::Text(text))) => self.request(parse_request(&text)),
                Step::Request(Some(RequestLine::Unreadable)) => self.request(Err(Refused {
                    code: ERR_INVALID_PARAMS,
                    id: None,
                })),
                // The end of the input detaches.
                Step::Request(None) => {
                    self.requests_open = false;
                    self.detach(None);
                }
                Step::End(outcome) => return outcome,
            }
        }
    }

    /// Take one message of the Service, and give the outcome at the end.
    fn take(&mut self, message: Option<Result<ServerMsg, ClientError>>) -> Option<Outcome> {
        let body = match message {
            Some(Ok(ServerMsg::Update { body })) => body,
            Some(Ok(ServerMsg::Final {
                error: Some(error), ..
            })) => return Some(Outcome::Failed(ClientError::IpcError(error))),
            // The Service ends the flow after the last event.
            Some(Ok(ServerMsg::Final { .. })) => return Some(Outcome::Detached),
            Some(Err(error)) => return Some(Outcome::Failed(stream_error(error))),
            None => return Some(Outcome::Failed(ClientError::ServiceStopped)),
        };
        let message = match lptr_cap_terminal::session_msg::decode(&body) {
            Ok(message) => message,
            Err(error) => return Some(Outcome::Failed(ClientError::Protocol(error.to_string()))),
        };
        // A message out of the order of an attach ends the client before
        // it holds any byte of that message.
        if let Err(error) = self.order.check(&message) {
            return Some(Outcome::Failed(ClientError::Protocol(error.to_string())));
        }
        match self.renderer.event(&message, now_ms()) {
            Ok(Some(line)) => self.waiting.push_back(line),
            Ok(None) => {}
            Err(error) => return Some(Outcome::Failed(ClientError::Protocol(error.to_string()))),
        }
        match message {
            SessionMsg::PaneExit { code, signal, .. } => {
                self.exit = (code, signal);
                None
            }
            SessionMsg::SessionExit { reason, .. } => {
                if reason == lptr_cap_terminal::holder::REASON_SHELL_EXIT {
                    Some(Outcome::ShellEnded {
                        code: self.exit.0,
                        signal: self.exit.1,
                    })
                } else {
                    Some(Outcome::Stopped)
                }
            }
            SessionMsg::Detached { .. } => Some(Outcome::Detached),
            _ => None,
        }
    }

    /// Act on one request line.
    fn request(&mut self, parsed: Result<Option<Request>, Refused>) {
        match parsed {
            Ok(None) => {}
            Ok(Some(Request::Scrollback {
                id,
                pane,
                start,
                count,
            })) => {
                self.order.sent_fetch(id);
                self.outbox.push(SessionMsg::Scrollback {
                    id,
                    pane: pane.unwrap_or(self.pane),
                    start,
                    count,
                });
            }
            Ok(Some(Request::Continue { id })) => {
                match self.renderer.continue_request(id, now_ms()) {
                    Some(line) => self.waiting.push_back(line),
                    None => self.outbox.push(SessionMsg::Continue {}),
                }
            }
            Ok(Some(Request::Detach { id })) => self.detach(Some(id)),
            Err(refused) => {
                let line = self.renderer.refusal(refused, now_ms());
                self.waiting.push_back(line);
            }
        }
    }

    /// Send `detach` once, and start the bound of the wait for its answer.
    fn detach(&mut self, id: Option<u32>) {
        self.renderer.asked_detach(id);
        if self.detach_at.is_none() {
            self.outbox.push(SessionMsg::Detach {});
            self.detach_at = Some(Instant::now() + DETACH_BOUND);
        }
    }

    /// Give every waiting line to the writer, and wait until it wrote
    /// them.
    ///
    /// The call drops the last sender of the lines, so the writer thread
    /// ends after the last line. A reader of the output that takes nothing
    /// holds the call. A signal that ends the client ends the wait.
    async fn flush(self) {
        let Self {
            lines,
            printed,
            waiting,
            mut signals,
            ..
        } = self;
        let written = async move {
            for line in waiting {
                if lines.send(line).await.is_err() {
                    return;
                }
            }
            drop(lines);
            let _ = printed.await;
        };
        tokio::select! {
            () = written => {}
            () = signals.ended() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_cap_terminal::session_msg::Cursor;

    /// Give the renderer the `attached` event of session `0a1b2c3d`.
    fn attach(renderer: &mut LineRenderer, time_ms: u64) {
        let attached = renderer.event(
            &SessionMsg::Attached {
                session: "0a1b2c3d".to_string(),
                name: "work".to_string(),
                pane: 3,
                client: 9,
            },
            time_ms,
        );
        assert!(matches!(attached, Ok(Some(_))), "attached gives a line");
    }

    /// Parse one rendered line.
    fn parsed(line: &str) -> Map<String, Value> {
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(fields)) => fields,
            other => panic!("a line must be one JSON object: {other:?}"),
        }
    }

    /// The decoded bytes of the `data` key of a line.
    fn data_of(fields: &Map<String, Value>) -> Vec<u8> {
        let data = fields["data"].as_str().unwrap_or_default();
        match fields["encoding"].as_str() {
            Some(ENCODING_UTF8) => data.as_bytes().to_vec(),
            Some(ENCODING_BASE64) => BASE64
                .decode(data.as_bytes())
                .expect("the data must be base64"),
            other => panic!("an unknown encoding: {other:?}"),
        }
    }

    /// Every line carries the common keys, and the bytes cross exactly.
    ///
    /// The renderer takes `attached`, two outputs, and a snapshot in two
    /// parts. It then takes `resized`, `pause`, and the snapshot after a
    /// `continue`. A scrollback answer in two parts follows. The last events
    /// are `pane_exit`, `error`, `detached`, and `session_exit`. Each line
    /// is one JSON object. It has `v` 1, a `seq` that counts from 1, the
    /// time, the type, and the session ID. `pane` is the pane ID, and null
    /// on an event of the whole session. UTF-8
    /// output stands as text, and the bytes `ff fe` stand as base64. Each
    /// decodes to the exact bytes. The split parts give one line each. The
    /// snapshot after the pause echoes the ID of the `continue`, and
    /// `detached` echoes the ID of the `detach`.
    ///
    /// Falsification: let `put_bytes` render every byte string as lossy
    /// UTF-8 text. The base64 assertion then goes RED.
    #[test]
    fn lines_carry_the_common_keys() {
        let mut renderer = LineRenderer::new();
        let snapshot = |data: &[u8], more| SessionMsg::Snapshot {
            pane: 3,
            cols: 80,
            rows: 24,
            cursor: Cursor { col: 2, row: 1 },
            modes: 5,
            data: data.to_vec(),
            more,
        };
        let messages = vec![
            SessionMsg::Attached {
                session: "0a1b2c3d".to_string(),
                name: "work".to_string(),
                pane: 3,
                client: 9,
            },
            SessionMsg::Output {
                pane: 3,
                data: "ascii 漢字\r\n".as_bytes().to_vec(),
            },
            SessionMsg::Output {
                pane: 3,
                data: vec![0xff, 0xfe, b'\r', b'\n'],
            },
            snapshot(b"\x1b[Hfirst ", true),
            SessionMsg::SnapshotMore {
                pane: 3,
                data: b"second".to_vec(),
                more: false,
            },
            SessionMsg::Resized {
                pane: 3,
                cols: 100,
                rows: 30,
            },
            SessionMsg::Pause { pane: 3 },
            snapshot(b"after", false),
            SessionMsg::ScrollbackLines {
                id: 12,
                pane: 3,
                data: b"one\n".to_vec(),
                more: true,
            },
            SessionMsg::ScrollbackMore {
                id: 12,
                data: vec![0xff, b'\n'],
                more: false,
            },
            SessionMsg::PaneExit {
                pane: 3,
                code: Some(4),
                signal: None,
            },
            SessionMsg::Error {
                code: "size_too_large".to_string(),
                id: None,
            },
            SessionMsg::Detached {
                reason: "detach".to_string(),
            },
            SessionMsg::SessionExit {
                session: "0a1b2c3d".to_string(),
                reason: "shell_exit".to_string(),
            },
        ];
        renderer.asked_continue(7);
        renderer.asked_detach(Some(8));
        let lines: Vec<Map<String, Value>> = messages
            .iter()
            .filter_map(|message| {
                renderer
                    .event(message, 1_790_000_000_123)
                    .expect("the events come in order")
            })
            .map(|line| parsed(&line))
            .collect();
        let types: Vec<&str> = lines
            .iter()
            .map(|line| line["type"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            types,
            [
                "attached",
                "output",
                "output",
                "snapshot",
                "resized",
                "pause",
                "snapshot",
                "scrollback_lines",
                "pane_exit",
                "error",
                "detached",
                "session_exit",
            ],
            "one line per event, split parts joined"
        );
        for (index, line) in lines.iter().enumerate() {
            assert_eq!(line["v"], 1);
            assert_eq!(line["seq"], index + 1, "seq counts from 1");
            assert_eq!(line["time_ms"], 1_790_000_000_123_u64);
            assert_eq!(line["session"], "0a1b2c3d");
            let whole_session = ["error", "detached", "session_exit"];
            if whole_session.contains(&line["type"].as_str().unwrap_or_default()) {
                assert!(line["pane"].is_null(), "an event of the session: {line:?}");
            } else {
                assert_eq!(line["pane"], 3, "an event of the pane: {line:?}");
            }
        }
        assert_eq!(lines[1]["encoding"], ENCODING_UTF8);
        assert_eq!(lines[1]["data"], "ascii 漢字\r\n");
        assert_eq!(
            lines[2]["encoding"], ENCODING_BASE64,
            "bytes that are no UTF-8"
        );
        assert_eq!(data_of(&lines[2]), [0xff, 0xfe, b'\r', b'\n']);
        assert_eq!(data_of(&lines[3]), b"\x1b[Hfirst second", "the parts join");
        assert_eq!(lines[3]["cursor"]["col"], 2);
        assert!(lines[3].get("id").is_none(), "no request asked for it");
        assert_eq!(lines[6]["id"], 7, "the snapshot after the pause answers");
        let scrollback = lines[7]["lines"].as_array().expect("the lines");
        assert_eq!(lines[7]["id"], 12);
        assert_eq!(scrollback.len(), 2);
        assert_eq!(data_of(scrollback[1].as_object().expect("a line")), [0xff]);
        assert_eq!(lines[8]["code"], 4);
        assert_eq!(lines[10]["id"], 8, "detached answers the detach");

        let refused = renderer.refusal(
            Refused {
                code: ERR_CONTROL_CLIENT,
                id: Some(5),
            },
            1,
        );
        let refused = parsed(&refused);
        assert_eq!(refused["type"], "error");
        assert_eq!(refused["code"], ERR_CONTROL_CLIENT);
        assert_eq!(refused["id"], 5);
        assert_eq!(refused["seq"], lines.len() + 1);
    }

    /// Requests parse, and every other line gets a refusal.
    ///
    /// A scrollback request with and without a pane, `continue`, and
    /// `detach` parse. A blank line gives nothing. Keys give
    /// `control_client` with their ID. A line that is no JSON object, an
    /// unknown type, and every bad ID give `invalid_params`. A bad ID is a
    /// missing one, a text, a negative number, a fraction, and a number
    /// over the range. A scrollback request without a count gives the
    /// refusal with its ID.
    ///
    /// Falsification: let `number` take the whole part of any number
    /// (`as_f64` cast to `u32`). The negative and the fraction then parse,
    /// and their assertions go RED.
    #[test]
    fn requests_parse_and_refuse() {
        assert_eq!(
            parse_request(r#"{"type":"scrollback","id":1,"start":0,"count":100}"#),
            Ok(Some(Request::Scrollback {
                id: 1,
                pane: None,
                start: 0,
                count: 100
            }))
        );
        assert_eq!(
            parse_request(r#"{"type":"scrollback","id":2,"pane":3,"start":5,"count":1}"#),
            Ok(Some(Request::Scrollback {
                id: 2,
                pane: Some(3),
                start: 5,
                count: 1
            }))
        );
        assert_eq!(
            parse_request(" {\"type\":\"continue\",\"id\":4294967295}\r"),
            Ok(Some(Request::Continue { id: u32::MAX }))
        );
        assert_eq!(
            parse_request(r#"{"type":"detach","id":0}"#),
            Ok(Some(Request::Detach { id: 0 }))
        );
        assert_eq!(parse_request("   "), Ok(None));
        assert_eq!(
            parse_request(r#"{"type":"input","id":9,"data":"x"}"#),
            Err(Refused {
                code: ERR_CONTROL_CLIENT,
                id: Some(9)
            })
        );
        let invalid = |id| {
            Err(Refused {
                code: ERR_INVALID_PARAMS,
                id,
            })
        };
        for line in [
            "not json",
            "[1, 2]",
            r#""continue""#,
            r#"{"type":"continue"}"#,
            r#"{"type":"continue","id":"7"}"#,
            r#"{"type":"continue","id":-1}"#,
            r#"{"type":"continue","id":1.5}"#,
            r#"{"type":"continue","id":4294967296}"#,
            r#"{"type":"detach","id":null}"#,
        ] {
            assert_eq!(parse_request(line), invalid(None), "{line}");
        }
        assert_eq!(
            parse_request(r#"{"type":"resize","id":3,"cols":80,"rows":24}"#),
            invalid(Some(3)),
            "a control client sets no size"
        );
        assert_eq!(
            parse_request(r#"{"type":"scrollback","id":6,"start":0}"#),
            invalid(Some(6))
        );
        assert_eq!(
            parse_request(r#"{"type":"scrollback","id":6,"start":0,"count":1,"pane":-2}"#),
            invalid(Some(6))
        );
    }

    /// A `continue` outside a pause gets `not_paused` with its ID.
    ///
    /// Before any `pause` a `continue` with ID 3 gives an `error` line at
    /// once. The line carries the code `not_paused`, the ID 3, and the
    /// common keys. The request stays in the client. After a `pause` line a
    /// `continue` with ID 7 gives no line: it goes to the holder. The
    /// snapshot after the pause echoes ID 7. A `continue` with ID 8 after
    /// that snapshot gives `not_paused` again.
    ///
    /// Falsification: let `continue_request` give nothing when the client
    /// is not paused. The request then gets no answer line, and the first
    /// assertion goes RED.
    #[test]
    fn continue_outside_a_pause_gets_not_paused() {
        let mut renderer = LineRenderer::new();
        let time_ms = 1_790_000_000_123;
        attach(&mut renderer, time_ms);
        let refused = renderer
            .continue_request(3, time_ms)
            .map(|line| parsed(&line))
            .expect("a continue outside a pause gets an answer line");
        assert_eq!(refused["type"], TYPE_ERROR);
        assert_eq!(refused["code"], ERR_NOT_PAUSED);
        assert_eq!(refused["id"], 3, "the line echoes the ID");
        assert_eq!(refused["v"], LINE_VERSION);
        assert_eq!(refused["seq"], 2);
        assert_eq!(refused["time_ms"], time_ms);
        assert_eq!(refused["session"], "0a1b2c3d");
        assert!(refused["pane"].is_null(), "{refused:?}");

        let paused = renderer.event(&SessionMsg::Pause { pane: 3 }, time_ms);
        assert!(matches!(paused, Ok(Some(_))), "the pause gives a line");
        assert_eq!(
            renderer.continue_request(7, time_ms),
            None,
            "a paused client sends the continue on"
        );
        let snapshot = renderer
            .event(
                &SessionMsg::Snapshot {
                    pane: 3,
                    cols: 80,
                    rows: 24,
                    cursor: Cursor { col: 0, row: 0 },
                    modes: 0,
                    data: b"after".to_vec(),
                    more: false,
                },
                time_ms,
            )
            .expect("the snapshot comes in order")
            .map(|line| parsed(&line))
            .expect("the snapshot gives a line");
        assert_eq!(snapshot["id"], 7, "the snapshot answers the continue");
        let again = renderer
            .continue_request(8, time_ms)
            .map(|line| parsed(&line))
            .expect("the snapshot ended the pause");
        assert_eq!(again["code"], ERR_NOT_PAUSED);
        assert_eq!(again["id"], 8);
    }
    /// The parts of a scrollback answer join before the lines split.
    ///
    /// The answer holds a line larger than one body: 2000 cells with a new
    /// direct color in every cell. It also holds a UTF-8 line, a line of
    /// bytes that are no UTF-8, and an empty line. The holder split cuts
    /// the stream across bodies. A second answer puts its only cut inside
    /// a character of three bytes and before an escape sequence. Each
    /// answer gives one line with the ID and the lines in order. Each
    /// line takes the byte rule of the output, and no byte is lost.
    ///
    /// Falsification: let `ScrollbackJoin::take` drop the data of a
    /// `scrollback_more`. The joined stream then misses bytes, and the
    /// test goes RED.
    #[test]
    fn scrollback_parts_join_before_the_lines_split() {
        let mut renderer = LineRenderer::new();
        let time_ms = 1_790_000_000_123;
        attach(&mut renderer, time_ms);
        let wide: Vec<u8> = (0..2000u32)
            .flat_map(|i| {
                format!(
                    "\x1b[0;38;2;{};{};200;48;2;200;{};{}mx",
                    100 + i % 150,
                    100 + i / 150,
                    100 + i % 150,
                    100 + i / 150
                )
                .into_bytes()
            })
            .collect();
        let lines = vec![
            "漢字 text".as_bytes().to_vec(),
            wide,
            vec![0xff, 0xfe],
            Vec::new(),
        ];
        let first = lptr_cap_terminal::session_msg::split_scrollback(21, 3, &lines)
            .expect("the split must pass");
        assert!(first.len() > 1, "the wide line needs more than one body");

        let probe = lptr_cap_terminal::session_msg::split_scrollback(22, 3, &[vec![b'a'; 70_000]])
            .expect("the split must pass");
        let room = match &probe[0] {
            SessionMsg::ScrollbackLines { data, .. } => data.len(),
            other => panic!("unexpected part {other:?}"),
        };
        let mut short = vec![b'a'; room - 1];
        short.extend_from_slice("字\x1b[31mred\x1b[0m".as_bytes());
        let cut = lptr_cap_terminal::session_msg::split_scrollback(22, 3, &[short.clone()])
            .expect("the split must pass");
        assert_eq!(cut.len(), 2, "one cut");

        let rendered: Vec<Map<String, Value>> = first
            .iter()
            .chain(&cut)
            .filter_map(|part| renderer.event(part, time_ms).expect("the parts join"))
            .map(|line| parsed(&line))
            .collect();
        assert_eq!(rendered.len(), 2, "one line per answer");
        let answer = &rendered[0];
        assert_eq!(answer["type"], "scrollback_lines");
        assert_eq!(answer["id"], 21);
        assert_eq!(answer["pane"], 3);
        let got: Vec<Map<String, Value>> = answer["lines"]
            .as_array()
            .expect("the lines")
            .iter()
            .map(|line| line.as_object().expect("a line").clone())
            .collect();
        assert_eq!(got.len(), 4);
        assert_eq!(got[0]["encoding"], ENCODING_UTF8);
        assert_eq!(got[2]["encoding"], ENCODING_BASE64);
        let bytes: Vec<Vec<u8>> = got.iter().map(data_of).collect();
        assert_eq!(bytes, lines, "every line comes back whole");
        assert_eq!(rendered[1]["id"], 22);
        let second = rendered[1]["lines"].as_array().expect("the lines");
        assert_eq!(second.len(), 1);
        assert_eq!(data_of(second[0].as_object().expect("a line")), short);
        assert_eq!(second[0]["encoding"], ENCODING_UTF8);
    }

    /// A scrollback answer out of order is a protocol error.
    ///
    /// A hostile peer sends four bad answers. One holds a part of another
    /// request, and one holds another message between two parts. One adds
    /// a part after `more: false`, and one has no last line feed. Each
    /// gives an error, which ends the client as a protocol error, and no
    /// line.
    ///
    /// Falsification: let `event` render a message whose join failed as
    /// another event. The part of another request then gives no error,
    /// and its assertion goes RED.
    #[test]
    fn scrollback_out_of_order_is_a_protocol_error() {
        let time_ms = 1_790_000_000_123;
        let start = |data: &[u8], more| SessionMsg::ScrollbackLines {
            id: 4,
            pane: 3,
            data: data.to_vec(),
            more,
        };
        let next = |id, data: &[u8], more| SessionMsg::ScrollbackMore {
            id,
            data: data.to_vec(),
            more,
        };
        let cases: Vec<(&str, Vec<SessionMsg>)> = vec![
            (
                "another request",
                vec![start(b"a", true), next(5, b"\n", false)],
            ),
            (
                "another message",
                vec![start(b"a", true), SessionMsg::Pause { pane: 3 }],
            ),
            (
                "a part after the end",
                vec![start(b"a\n", false), next(4, b"b\n", false)],
            ),
            (
                "no last line feed",
                vec![start(b"a\nb", true), next(4, b"c", false)],
            ),
        ];
        for (case, messages) in cases {
            let mut renderer = LineRenderer::new();
            attach(&mut renderer, time_ms);
            let (last, before) = messages.split_last().expect("a case has messages");
            for message in before {
                assert!(
                    renderer.event(message, time_ms).is_ok(),
                    "{case}: {message:?} is in order"
                );
            }
            assert!(renderer.event(last, time_ms).is_err(), "{case}: an error");
        }
    }

    /// The order check takes the events of an attach and refuses every
    /// answer out of order.
    ///
    /// An ordered stream passes. It holds a split snapshot, output, a size
    /// change, and a pause. A fetch answer in two parts, an error of a
    /// fetch, and the end follow. Each hostile answer then gives its
    /// error. A snapshot passes its bound at the first part over it. These
    /// fail: a part without its start, and an event inside a split answer.
    /// Another pane and a size outside the limits fail too. So do an
    /// unknown request ID and a second answer of one fetch. A message that
    /// is no event of an attach fails as well. The count of open fetches follows the requests and the
    /// answers.
    ///
    /// Falsification: let `TargetOrder::check` take a `snapshot_more`
    /// without the byte bound. The snapshot over its bound then passes,
    /// and its assertion goes RED.
    #[test]
    fn target_order_refuses_answers_out_of_order() {
        let snapshot = |cols, rows, data: Vec<u8>, more| SessionMsg::Snapshot {
            pane: 3,
            cols,
            rows,
            cursor: Cursor { col: 0, row: 0 },
            modes: 0,
            data,
            more,
        };
        let part = |pane, len, more| SessionMsg::SnapshotMore {
            pane,
            data: vec![b'a'; len],
            more,
        };
        let output = |pane| SessionMsg::Output {
            pane,
            data: b"x".to_vec(),
        };
        let lines = |id, more| SessionMsg::ScrollbackLines {
            id,
            pane: 3,
            data: b"a\n".to_vec(),
            more,
        };

        let mut order = TargetOrder::new(3);
        order.sent_fetch(5);
        order.sent_fetch(6);
        assert_eq!(order.open_fetches(), 2);
        let ordered = [
            snapshot(80, 24, b"a".to_vec(), true),
            part(3, 10, false),
            output(3),
            SessionMsg::Resized {
                pane: 3,
                cols: 100,
                rows: 30,
            },
            SessionMsg::Pause { pane: 3 },
            lines(5, true),
            SessionMsg::ScrollbackMore {
                id: 5,
                data: b"b\n".to_vec(),
                more: false,
            },
            SessionMsg::Error {
                code: "size_too_large".to_string(),
                id: Some(6),
            },
            SessionMsg::PaneExit {
                pane: 3,
                code: Some(0),
                signal: None,
            },
            SessionMsg::Error {
                code: "holder_lost".to_string(),
                id: None,
            },
            SessionMsg::Detached {
                reason: "detach".to_string(),
            },
        ];
        for message in &ordered {
            assert_eq!(order.check(message), Ok(()), "{message:?}");
        }
        assert_eq!(order.open_fetches(), 0, "every fetch has its answer");

        let limit = lptr_grid::max_snapshot_bytes(10, 5);
        let mut endless = TargetOrder::new(3);
        assert_eq!(
            endless.check(&snapshot(10, 5, vec![b'a'; 60_000], true)),
            Ok(())
        );
        let mut len = 60_000;
        loop {
            let result = endless.check(&part(3, 60_000, true));
            len += 60_000;
            if len > limit {
                assert_eq!(result, Err(OrderError::SnapshotTooLong { limit }));
                break;
            }
            assert_eq!(result, Ok(()), "{len} bytes stay inside {limit}");
        }

        let fresh = || {
            let mut order = TargetOrder::new(3);
            order.sent_fetch(5);
            order
        };
        let cases: Vec<(&str, Vec<SessionMsg>, OrderError)> = vec![
            (
                "a part without its start",
                vec![part(3, 1, false)],
                OrderError::NoSnapshotStart,
            ),
            (
                "an event inside a snapshot",
                vec![snapshot(80, 24, b"a".to_vec(), true), output(3)],
                OrderError::Interleaved { kind: "output" },
            ),
            (
                "an event inside a fetch answer",
                vec![lines(5, true), SessionMsg::Pause { pane: 3 }],
                OrderError::Interleaved { kind: "pause" },
            ),
            (
                "a part of another pane",
                vec![snapshot(80, 24, b"a".to_vec(), true), part(4, 1, false)],
                OrderError::WrongPane {
                    kind: "snapshot_more",
                    pane: 3,
                    got: 4,
                },
            ),
            (
                "output of another pane",
                vec![output(4)],
                OrderError::WrongPane {
                    kind: "output",
                    pane: 3,
                    got: 4,
                },
            ),
            (
                "a width of zero",
                vec![SessionMsg::Resized {
                    pane: 3,
                    cols: 0,
                    rows: 24,
                }],
                OrderError::SizeOutsideLimits {
                    kind: "resized",
                    cols: 0,
                    rows: 24,
                },
            ),
            (
                "a size over the pane budget",
                vec![snapshot(10_000, 10_000, Vec::new(), false)],
                OrderError::SizeOutsideLimits {
                    kind: "snapshot",
                    cols: 10_000,
                    rows: 10_000,
                },
            ),
            (
                "an answer of an unsent fetch",
                vec![lines(9, false)],
                OrderError::UnknownRequest { id: 9 },
            ),
            (
                "an error of an unsent fetch",
                vec![SessionMsg::Error {
                    code: "x".to_string(),
                    id: Some(9),
                }],
                OrderError::UnknownRequest { id: 9 },
            ),
            (
                "a part of another fetch",
                vec![
                    lines(5, true),
                    SessionMsg::ScrollbackMore {
                        id: 6,
                        data: Vec::new(),
                        more: false,
                    },
                ],
                OrderError::UnknownRequest { id: 6 },
            ),
            (
                "a second answer of one fetch",
                vec![lines(5, false), lines(5, false)],
                OrderError::UnknownRequest { id: 5 },
            ),
            (
                "a message of another flow",
                vec![SessionMsg::ExecStop {}],
                OrderError::Unexpected { kind: "exec_stop" },
            ),
        ];
        for (case, messages, error) in cases {
            let mut order = fresh();
            let (last, before) = messages.split_last().expect("a case has messages");
            for message in before {
                assert_eq!(order.check(message), Ok(()), "{case}: {message:?}");
            }
            assert_eq!(order.check(last), Err(error), "{case}");
        }
    }

    /// A second `continue` in one pause gets `continue_pending`.
    ///
    /// After a `pause` line the client takes a `continue` with ID 5 and one
    /// with ID 6. ID 5 gives no line: it goes to the holder. ID 6 gives an
    /// `error` line at once with the code `continue_pending` and the ID 6.
    /// The line has the common keys, and the request does not go to the
    /// holder. The snapshot after the pause then echoes ID 5. A `continue`
    /// with ID 7 after that snapshot gets `not_paused`.
    ///
    /// Falsification: let `continue_request` send every `continue` of a
    /// pause to the holder. ID 6 then gets no line, and its assertion goes
    /// RED.
    #[test]
    fn a_second_continue_in_one_pause_gets_continue_pending() {
        let mut renderer = LineRenderer::new();
        let time_ms = 1_790_000_000_123;
        attach(&mut renderer, time_ms);
        let paused = renderer.event(&SessionMsg::Pause { pane: 3 }, time_ms);
        assert!(matches!(paused, Ok(Some(_))), "the pause gives a line");
        assert_eq!(
            renderer.continue_request(5, time_ms),
            None,
            "the first continue goes to the holder"
        );
        let pending = renderer
            .continue_request(6, time_ms)
            .map(|line| parsed(&line))
            .expect("a second continue gets an answer line");
        assert_eq!(pending["type"], TYPE_ERROR);
        assert_eq!(pending["code"], ERR_CONTINUE_PENDING);
        assert_eq!(pending["id"], 6, "the line echoes its own ID");
        assert_eq!(pending["v"], LINE_VERSION);
        assert_eq!(pending["seq"], 3);
        assert_eq!(pending["session"], "0a1b2c3d");
        assert!(pending["pane"].is_null(), "{pending:?}");
        let snapshot = renderer
            .event(
                &SessionMsg::Snapshot {
                    pane: 3,
                    cols: 80,
                    rows: 24,
                    cursor: Cursor { col: 0, row: 0 },
                    modes: 0,
                    data: b"after".to_vec(),
                    more: false,
                },
                time_ms,
            )
            .expect("the snapshot comes in order")
            .map(|line| parsed(&line))
            .expect("the snapshot gives a line");
        assert_eq!(snapshot["id"], 5, "the snapshot answers the first continue");
        let after = renderer
            .continue_request(7, time_ms)
            .map(|line| parsed(&line))
            .expect("the snapshot ended the pause");
        assert_eq!(after["code"], ERR_NOT_PAUSED);
        assert_eq!(after["id"], 7);
    }
}
