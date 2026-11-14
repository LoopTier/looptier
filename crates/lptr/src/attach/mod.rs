//! The attach client of `terminal new` and `terminal attach`, and of
//! `agent session new` and `agent session attach`.
//!
//! An Agent session attach first reads one update: the `resumed` answer
//! of the Target. The attach flow of a terminal session then follows.
//!
//! The client puts the local terminal in raw mode, keeps a replica of the
//! pane grid, and draws each change from that replica. The keys of the
//! local terminal go to the pane, except the detach key sequence. A
//! change of the local terminal size goes to the pane as a resize. Each
//! bell of the pane output rings the local terminal once. A mouse report
//! of the local terminal moves by the offset of the view first.
//!
//! The client ends on a detach, at the end of the terminal session, and
//! on an error. It restores the local terminal on every path. A detach
//! and the end of the session give the exit code 0. So does a new Agent
//! session whose agent ended before the client joined. A lost Session and
//! a lost holder give 1, and a stopped Service gives 3.
//!
//! Each line of the client goes through [`crate::output`]. A terminal
//! that hung up refuses the line, and the client ignores the failed
//! write. The exit code thus stays the code of the path.
//!
//! The hidden control client of [`control`] reads the same events and
//! prints them as JSON lines.

pub mod control;
pub mod keys;
pub mod mouse;
pub mod raw;
pub mod render;

use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;

use lptr_cap_terminal::config::{KEY_DETACH_KEYS, TerminalConfig};
use lptr_cap_terminal::session_msg::{self, SessionMsg};
use lptr_ipc::{
    AgentSessionAttachParams, AgentSessionEntry, AgentSessionNewParams, AgentSessionParams,
    AgentSessionResumed, AgentSessionShowResult, CMD_AGENT_SESSION_ATTACH, CMD_AGENT_SESSION_NEW,
    CMD_AGENT_SESSION_SHOW, CMD_TERMINAL_ATTACH, CMD_TERMINAL_NEW, ERR_SESSION_ENDED,
    EXIT_CODE_ERROR, EXIT_CODE_STOPPED, ServerMsg, TerminalAttachParams, TerminalNewParams,
    decode_body, encode_body,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::client::{self, ClientError};
use crate::defaults::ResolvedPoint;
use crate::i18n::Catalog;
use crate::output::eprint_line;
use crate::text::visible_one_line;
use keys::{DETACH_KEYS_VAR, DetachKeys, KeyInput, KeyRouter, Matcher, Routed};
use raw::RawMode;
use render::Replica;

/// The number of columns of a terminal that reports no size.
pub const DEFAULT_COLS: u16 = 80;

/// The number of rows of a terminal that reports no size.
pub const DEFAULT_ROWS: u16 = 24;

/// The bound of the wait for the answer to a detach.
///
/// A detach returns to the local shell within one second. The client
/// sends `detach` and waits this long for `detached`. It then leaves
/// without the answer: it closes its connection, restores the terminal,
/// and prints the return line. A pane that reads no keys can hold the
/// detach behind a paste, so the answer may never come.
const DETACH_BOUND: Duration = Duration::from_millis(500);

/// The longest time between two frames while output streams in.
const FRAME_INTERVAL: Duration = Duration::from_millis(30);

/// The bound of the wait for the attach answer.
///
/// The Service may dial the Point and start the holder first. The bound
/// is the first-reply deadline of a terminal command.
fn attach_bound() -> Duration {
    let secs = client::first_reply_deadline(CMD_TERMINAL_ATTACH)
        .unwrap_or(client::TERMINAL_FIRST_READ_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// The variable that names the event log of a test build.
///
/// A test build of the attach client appends each event that it receives
/// to this file. Each line is the base64 form of one message body.
/// A test then compares the events of an interactive client with those of
/// a control client. The log shares no code with the control client. A
/// release build never reads the variable.
#[cfg(feature = "test-util")]
pub const EVENT_LOG_VAR: &str = "LPTR_TEST_ATTACH_EVENT_LOG";

/// The attach answer of the Target.
struct Joined {
    /// The session ID.
    session: String,
    /// The session name.
    name: String,
    /// The pane ID.
    pane: u32,
    /// The client ID.
    client: u32,
}

impl Joined {
    /// The `attached` message of this answer.
    fn message(&self) -> SessionMsg {
        SessionMsg::Attached {
            session: self.session.clone(),
            name: self.name.clone(),
            pane: self.pane,
            client: self.client,
        }
    }
}

/// The terminal session of one attach.
#[derive(Debug, Clone)]
pub enum Target {
    /// Create a terminal session and attach to it.
    New {
        /// The session name.
        name: Option<String>,
        /// The start directory on the Point.
        cwd: Option<String>,
        /// The shell on the Point.
        shell: Option<String>,
    },
    /// Attach to a running terminal session.
    Existing {
        /// The selector: a session name, or `$` and a session ID.
        session: String,
    },
    /// Start an Agent session and attach to it.
    AgentNew {
        /// The Agent ID.
        agent: String,
        /// The absolute session directory on the Point.
        cwd: String,
        /// The branch to check out first.
        branch: Option<String>,
        /// The LoopTier name.
        name: Option<String>,
    },
    /// Attach to an Agent session. An ended session starts again with
    /// the resume form of its type.
    AgentExisting {
        /// The selector: a name, `$` and the LoopTier ID, or `@` and a
        /// native session ID.
        session: String,
        /// The Agent of an `@` selector.
        agent: Option<String>,
    },
}

/// The catalog keys of the lines that one attach prints.
///
/// A terminal session and an Agent session each have their own words.
#[derive(Debug)]
pub(crate) struct Lines {
    /// The error of an attach without a terminal.
    not_a_terminal: &'static str,
    /// The hint of an attach with a detach key.
    hint: &'static str,
    /// The hint of an attach without a detach key.
    hint_off: &'static str,
    /// The line of a detach.
    detached: &'static str,
    /// The line of a process that ended with a code.
    ended_code: &'static str,
    /// The line of a process that ended with a signal.
    ended_signal: &'static str,
    /// The line of a session that a stop ended.
    stopped: &'static str,
}

/// The lines of the attach of a terminal session.
const TERMINAL_LINES: Lines = Lines {
    not_a_terminal: "error-not-a-terminal",
    hint: "msg-attach-hint",
    hint_off: "msg-attach-hint-off",
    detached: "msg-detached",
    ended_code: "msg-session-ended-code",
    ended_signal: "msg-session-ended-signal",
    stopped: "msg-session-stopped",
};

/// The lines of the attach of an Agent session.
const AGENT_LINES: Lines = Lines {
    not_a_terminal: "error-agent-not-a-terminal",
    hint: "msg-agent-attach-hint",
    hint_off: "msg-agent-attach-hint-off",
    detached: "msg-agent-session-detached",
    ended_code: "msg-agent-session-ended-code",
    ended_signal: "msg-agent-session-ended-signal",
    stopped: "msg-agent-session-closed",
};

impl Target {
    /// Whether the first update of the attach is the `resumed` answer of
    /// an Agent session.
    fn reads_resumed(&self) -> bool {
        matches!(self, Target::AgentNew { .. } | Target::AgentExisting { .. })
    }

    /// Whether the attach starts a new Agent session.
    fn starts_agent_session(&self) -> bool {
        matches!(self, Target::AgentNew { .. })
    }

    /// The lines of the attach of this target.
    fn lines(&self) -> &'static Lines {
        if self.reads_resumed() {
            &AGENT_LINES
        } else {
            &TERMINAL_LINES
        }
    }

    /// The command and the params of the attach request.
    ///
    /// `point` is the Point value; none names the own Point of an Agent
    /// session. A terminal command always names a Point.
    fn request(
        self,
        point: Option<String>,
        network: Option<String>,
        size: Option<(u16, u16)>,
        control: bool,
    ) -> (&'static str, Result<Vec<u8>, lptr_ipc::CodecError>) {
        let (cols, rows) = size.unwrap_or((DEFAULT_COLS, DEFAULT_ROWS));
        match self {
            Target::New { name, cwd, shell } => (
                CMD_TERMINAL_NEW,
                encode_body(&TerminalNewParams {
                    point: point.unwrap_or_default(),
                    name,
                    cwd,
                    shell,
                    cols,
                    rows,
                    attach: true,
                    network,
                }),
            ),
            Target::Existing { session } => (
                CMD_TERMINAL_ATTACH,
                encode_body(&TerminalAttachParams {
                    point: point.unwrap_or_default(),
                    session,
                    cols: size.map(|size| size.0),
                    rows: size.map(|size| size.1),
                    control,
                    network,
                }),
            ),
            Target::AgentNew {
                agent,
                cwd,
                branch,
                name,
            } => (
                CMD_AGENT_SESSION_NEW,
                encode_body(&AgentSessionNewParams {
                    point,
                    agent,
                    cwd,
                    branch,
                    name,
                    cols,
                    rows,
                    attach: true,
                    network,
                }),
            ),
            Target::AgentExisting { session, agent } => (
                CMD_AGENT_SESSION_ATTACH,
                encode_body(&AgentSessionAttachParams {
                    point,
                    session,
                    agent,
                    cols: size.map(|size| size.0),
                    rows: size.map(|size| size.1),
                    control,
                    network,
                }),
            ),
        }
    }
}

/// How an attach ended.
enum Outcome {
    /// The client left the session.
    Detached,
    /// The shell ended with this code or signal.
    ShellEnded {
        /// The exit code.
        code: Option<i32>,
        /// The signal number.
        signal: Option<i32>,
    },
    /// The holder closed the pty.
    Stopped,
    /// The Service or the Target refused or lost the attach.
    Failed(ClientError),
    /// A signal ended the client.
    Signaled,
}

/// Run one attach and return the exit code of the command.
///
/// `detach_keys` is the value of the `--detach-keys` flag. The command
/// line checked its format. `point` is none for an Agent session of the
/// own Point.
///
/// The agent of a new Agent session can end before the client joins. The
/// Service then answers `session_ended`. That session ran to its end. The
/// command prints the line of [`ended_early_line`] without the error
/// prefix and gives the code 0. An attach to an existing session keeps
/// the error and the code 1.
pub async fn run(
    cat: &Catalog,
    data_dir: &Path,
    point: Option<&ResolvedPoint>,
    network: Option<String>,
    target: Target,
    detach_keys: Option<String>,
) -> i32 {
    let lines = target.lines();
    if !raw::is_terminal(0) || !raw::is_terminal(1) {
        eprint_line(format_args!(
            "{}: {}",
            cat.error_prefix(),
            cat.get(lines.not_a_terminal)
        ));
        return EXIT_CODE_ERROR;
    }
    let (keys_text, keys) = match pick_keys(cat, data_dir, detach_keys) {
        Ok(picked) => picked,
        Err(code) => return code,
    };
    let (cols, rows) = raw::terminal_size(1).unwrap_or((DEFAULT_COLS, DEFAULT_ROWS));
    let reads_resumed = target.reads_resumed();
    let starts_agent_session = target.starts_agent_session();
    let point_value = point.map(|point| point.value.clone());
    // The line of an early end reads the session on the same Point.
    let show_route = (point_value.clone(), network.clone());
    let (cmd, params) = target.request(point_value, network, Some((cols, rows)), false);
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
    let mut replica = Replica::new();
    let mut log = EventLog::open();

    // The start of the attach: the session starts, then the client joins.
    let mut started_id = None;
    let joined = async {
        let resumed = if reads_resumed {
            let answer = wait_resumed(&mut server).await?;
            started_id = Some(answer.id);
            answer.resumed
        } else {
            false
        };
        let joined = wait_attached(&mut server, |message| {
            log.record(message);
            replica.take(message);
        })
        .await?;
        Ok::<_, ClientError>((resumed, joined))
    };
    let (resumed, joined) = match joined.await {
        Ok(joined) => joined,
        Err(error) => {
            if starts_agent_session && ended_before_join(&error) {
                let (point, network) = show_route;
                let line =
                    ended_early_line(cat, data_dir, point, network, started_id.as_deref()).await;
                eprint_line(line);
                return 0;
            }
            let code = report(cat, &error);
            if let Some(point) = point {
                point.print_error_note(cat, &error);
            }
            return code;
        }
    };
    log.record(&joined.message());
    let pane = joined.pane;

    let shown_name = visible_one_line(&joined.name);
    if resumed {
        eprint_line(cat.get1("msg-agent-session-resumed", "name", &shown_name));
    }
    let hint = match keys {
        DetachKeys::Off => cat.get1(lines.hint_off, "name", &shown_name),
        DetachKeys::Sequence(_) => cat.get2(lines.hint, "name", &shown_name, "keys", &keys_text),
    };
    eprint_line(&hint);
    // The handlers exist before raw mode. A signal then always ends the
    // loop, and the guard restores the terminal.
    let mut signals = match Signals::new() {
        Ok(signals) => signals,
        Err(error) => return report(cat, &ClientError::Io(error)),
    };
    let raw_mode = match RawMode::enter(0) {
        Ok(raw_mode) => raw_mode,
        Err(error) => return report(cat, &ClientError::Io(error)),
    };
    let pending_hint = cat.get1("msg-detach-pending", "keys", &keys_text);
    // The writer task owns the connection to the Service from here on.
    // The end of the loop stops it, so the connection closes before the
    // terminal comes back.
    let (to_writer, messages) = mpsc::channel(1);
    let writer_task = WriterTask(tokio::spawn(write_messages(messages, writer)));
    let outcome = attach_loop(
        &mut server,
        to_writer,
        &mut replica,
        &mut signals,
        KeyInput::new(KeyRouter::new(Matcher::new(keys))),
        &pending_hint,
        pane,
        (cols, rows),
        &mut log,
    )
    .await;
    drop(writer_task);
    drop(raw_mode);
    finish(cat, lines, outcome, &shown_name)
}

/// Wait for the `resumed` answer of an Agent session attach.
///
/// The answer is the first update. A refusal of the Service or the
/// Target gives its error. The wait has the bound [`attach_bound`].
pub(crate) async fn wait_resumed(
    server: &mut mpsc::Receiver<Result<ServerMsg, ClientError>>,
) -> Result<AgentSessionResumed, ClientError> {
    let bound = attach_bound();
    let message = tokio::time::timeout(bound, server.recv())
        .await
        .map_err(|_| ClientError::NoReply(bound.as_secs()))?;
    match message {
        Some(Ok(ServerMsg::Update { body })) => {
            decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))
        }
        Some(Ok(ServerMsg::Final {
            error: Some(error), ..
        })) => Err(ClientError::IpcError(error)),
        Some(Ok(ServerMsg::Final { .. })) => {
            Err(ClientError::Protocol("an empty reply".to_string()))
        }
        Some(Err(error)) => Err(stream_error(error)),
        None => Err(ClientError::ServiceStopped),
    }
}

/// Wait for the attach answer of the Target.
///
/// A new session answers `session_started` first. `early` takes each
/// message before `attached`. The wait has the bound [`attach_bound`]. A
/// refusal of the Service or the Target gives its error.
async fn wait_attached(
    server: &mut mpsc::Receiver<Result<ServerMsg, ClientError>>,
    mut early: impl FnMut(&SessionMsg),
) -> Result<Joined, ClientError> {
    let bound = attach_bound();
    let deadline = Instant::now() + bound;
    loop {
        let message = tokio::time::timeout_at(deadline, server.recv())
            .await
            .map_err(|_| ClientError::NoReply(bound.as_secs()))?;
        match message {
            Some(Ok(ServerMsg::Update { body })) => match session_msg::decode(&body) {
                Ok(SessionMsg::Attached {
                    session,
                    name,
                    pane,
                    client,
                }) => {
                    return Ok(Joined {
                        session,
                        name,
                        pane,
                        client,
                    });
                }
                Ok(other) => early(&other),
                Err(error) => return Err(ClientError::Protocol(error.to_string())),
            },
            Some(Ok(ServerMsg::Final {
                error: Some(error), ..
            })) => return Err(ClientError::IpcError(error)),
            Some(Ok(ServerMsg::Final { .. })) => {
                return Err(ClientError::Protocol("an empty reply".to_string()));
            }
            Some(Err(error)) => return Err(stream_error(error)),
            None => return Err(ClientError::ServiceStopped),
        }
    }
}

/// Print the last line of an attach and return its exit code.
///
/// A detach and the end of the session print their catalog line and give
/// the code 0. `lines` names the lines of the kind of the session. A
/// failure prints its error line. A signal prints nothing and gives the
/// code 1.
fn finish(cat: &Catalog, lines: &Lines, outcome: Outcome, shown_name: &str) -> i32 {
    match outcome {
        Outcome::Detached => {
            eprint_line(cat.get1(lines.detached, "name", shown_name));
            0
        }
        Outcome::ShellEnded { code, signal } => {
            let line = match (code, signal) {
                (_, Some(signal)) => cat.getn1(lines.ended_signal, "signal", i64::from(signal)),
                (code, None) => cat.getn1(lines.ended_code, "code", i64::from(code.unwrap_or(0))),
            };
            eprint_line(line);
            0
        }
        Outcome::Stopped => {
            eprint_line(cat.get1(lines.stopped, "name", shown_name));
            0
        }
        Outcome::Failed(error) => report(cat, &error),
        Outcome::Signaled => EXIT_CODE_ERROR,
    }
}

/// Pick the detach key sequence: the flag, the variable, the config key,
/// then the default.
///
/// A broken variable or config key gives the error line and the exit
/// code 1.
fn pick_keys(
    cat: &Catalog,
    data_dir: &Path,
    flag: Option<String>,
) -> Result<(String, DetachKeys), i32> {
    let variable = std::env::var(DETACH_KEYS_VAR).ok();
    let config = if flag.is_none() && variable.is_none() {
        match TerminalConfig::load(data_dir) {
            Ok(config) => config.detach_keys,
            Err(lptr_cap_terminal::config::ConfigError::Invalid { path, key }) => {
                eprint_line(format_args!(
                    "{}: {}",
                    cat.error_prefix(),
                    cat.get2(
                        "error-config-invalid",
                        "path",
                        &path.display().to_string(),
                        "key",
                        key
                    )
                ));
                return Err(EXIT_CODE_ERROR);
            }
            Err(error) => {
                eprint_line(format_args!("{}: {error}", cat.error_prefix()));
                return Err(EXIT_CODE_ERROR);
            }
        }
    } else {
        None
    };
    let text = keys::pick_detach_keys(flag.as_deref(), variable.as_deref(), config.as_deref());
    match keys::parse_detach_keys(text) {
        Ok(keys) => Ok((text.to_string(), keys)),
        Err(_) => {
            let line = if flag.is_none() && variable.is_none() {
                cat.get2(
                    "error-config-invalid",
                    "path",
                    &data_dir
                        .join(lptr_cap_terminal::config::CONFIG_NAME)
                        .display()
                        .to_string(),
                    "key",
                    KEY_DETACH_KEYS,
                )
            } else {
                cat.get1("error-detach-keys-invalid", "keys", &visible_one_line(text))
            };
            eprint_line(format_args!("{}: {line}", cat.error_prefix()));
            Err(EXIT_CODE_ERROR)
        }
    }
}

/// The signals of an attach.
///
/// The attach takes them before raw mode. A signal that ends the client
/// then ends the loop, and the raw mode guard restores the terminal.
struct Signals {
    /// A change of the local terminal size.
    resized: tokio::signal::unix::Signal,
    /// The signals that end the client.
    ends: EndSignals,
}

impl Signals {
    /// Install the handlers of every signal of an attach.
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            resized: signal(SignalKind::window_change())?,
            ends: EndSignals::new()?,
        })
    }
}

/// The signals that end an attach client.
struct EndSignals {
    /// SIGTERM.
    terminate: tokio::signal::unix::Signal,
    /// SIGHUP.
    hangup: tokio::signal::unix::Signal,
    /// SIGINT.
    interrupt: tokio::signal::unix::Signal,
    /// SIGQUIT.
    quit: tokio::signal::unix::Signal,
}

impl EndSignals {
    /// Install the handlers of the four signals.
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            interrupt: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
        })
    }

    /// Wait for a signal that ends the client: SIGTERM, SIGHUP, SIGINT,
    /// or SIGQUIT.
    async fn ended(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
            _ = self.interrupt.recv() => {}
            _ = self.quit.recv() => {}
        }
    }
}

/// The event log of a test build.
///
/// A test build with [`EVENT_LOG_VAR`] set appends each event that the
/// client receives to the file of the variable. Every other build logs
/// nothing. A failed write of the log is ignored.
struct EventLog {
    /// The open log file.
    #[cfg(feature = "test-util")]
    file: Option<std::fs::File>,
}

impl EventLog {
    /// Open the log that the variable names, when a test build has one.
    fn open() -> Self {
        Self {
            #[cfg(feature = "test-util")]
            file: std::env::var_os(EVENT_LOG_VAR).and_then(|path| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .ok()
            }),
        }
    }

    /// Append one received event to the log: the base64 form of its body.
    fn record(&mut self, message: &SessionMsg) {
        #[cfg(feature = "test-util")]
        if let Some(file) = self.file.as_mut()
            && let Ok(body) = session_msg::encode(message)
        {
            use std::io::Write;
            let _ = writeln!(file, "{}", data_encoding::BASE64.encode(&body));
        }
        #[cfg(not(feature = "test-util"))]
        let _ = message;
    }
}

/// The loop of one attach, in raw mode.
///
/// The loop never waits for a write. The messages for the Service wait
/// in an [`Outbox`], and the writer task takes them one by one. The loop
/// thus reads the keys, the events, the signals, and the timers also
/// while the Service takes nothing. The keys that wait have no limit. The
/// loop thus always reads the local terminal and always sees the detach
/// key.
///
/// Each event of the Target passes the order check of an attach first
/// (see [`control::TargetOrder`]). An event out of that order ends the
/// attach with the protocol error. The replica thus joins a split
/// snapshot only up to the bound of its pane size. This client sends no
/// fetch, so every scrollback answer is out of order.
#[allow(clippy::too_many_arguments)]
async fn attach_loop(
    server: &mut mpsc::Receiver<Result<ServerMsg, ClientError>>,
    to_writer: mpsc::Sender<SessionMsg>,
    replica: &mut Replica,
    signals: &mut Signals,
    mut input: KeyInput,
    pending_hint: &str,
    pane: u32,
    size: (u16, u16),
    log: &mut EventLog,
) -> Outcome {
    let mut keys = read_keys();
    let mut keys_open = true;
    let mut outbox = Outbox::default();
    let mut order = control::TargetOrder::new(pane);
    let mut size = size;
    let mut exit: (Option<i32>, Option<i32>) = (None, None);
    let mut detach_at: Option<Instant> = None;
    let mut last_frame = Instant::now();
    let mut redraw = false;
    loop {
        let detach_wait = async {
            match detach_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            message = server.recv() => {
                let message = match message {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => return Outcome::Failed(stream_error(error)),
                    None => return Outcome::Failed(ClientError::ServiceStopped),
                };
                let body = match message {
                    ServerMsg::Update { body } => body,
                    ServerMsg::Final { error: Some(error), .. } => {
                        return Outcome::Failed(ClientError::IpcError(error));
                    }
                    // The Service ends the flow after the last event.
                    ServerMsg::Final { .. } => return Outcome::Detached,
                };
                let message = session_msg::decode(&body);
                if let Ok(message) = &message {
                    log.record(message);
                }
                let message = message.map_err(|error| error.to_string()).and_then(|message| {
                    order.check(&message).map_err(|error| error.to_string())?;
                    Ok(message)
                });
                match message {
                    Ok(SessionMsg::Pause { .. }) => {
                        // This client reads again, so it asks for a new
                        // snapshot at once.
                        outbox.push(SessionMsg::Continue {});
                    }
                    Ok(SessionMsg::PaneExit { code, signal, .. }) => exit = (code, signal),
                    Ok(SessionMsg::SessionExit { reason, .. }) => {
                        if reason == lptr_cap_terminal::holder::REASON_SHELL_EXIT {
                            return Outcome::ShellEnded { code: exit.0, signal: exit.1 };
                        }
                        return Outcome::Stopped;
                    }
                    Ok(SessionMsg::Detached { .. }) => return Outcome::Detached,
                    Ok(other) => {
                        replica.take(&other);
                        ring(replica.take_bells());
                    }
                    Err(error) => return Outcome::Failed(ClientError::Protocol(error)),
                }
            }
            chunk = keys.recv(), if keys_open => {
                let routed = match chunk {
                    Some(chunk) => input.feed(&replica.mouse_view(), &chunk),
                    // The local terminal hung up. The client leaves as
                    // at the detach key.
                    None => {
                        keys_open = false;
                        Routed { detach: true, ..Routed::default() }
                    }
                };
                deliver(&mut outbox, pane, routed, &mut redraw, &mut detach_at);
            }
            _ = input.cut_due() => {
                let routed = input.release(&replica.mouse_view());
                deliver(&mut outbox, pane, routed, &mut redraw, &mut detach_at);
            }
            permit = to_writer.reserve(), if !outbox.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(message) = outbox.pop() {
                        permit.send(message);
                    }
                }
                // The writer task ended: the connection failed. The reply
                // stream reports the end, and no message goes out.
                Err(_) => outbox.clear(),
            },
            _ = signals.resized.recv() => {
                if let Some((cols, rows)) = raw::terminal_size(1) {
                    size = (cols, rows);
                    outbox.push(SessionMsg::Resize { cols, rows });
                    redraw = true;
                }
            }
            () = signals.ends.ended() => return Outcome::Signaled,
            // No `detached` came in time. The client leaves without it.
            _ = detach_wait => return Outcome::Detached,
        }
        // Draw when the events of the moment are in, or at the frame
        // interval while output streams in.
        let quiet = server.is_empty();
        if (replica.dirty() || redraw) && (quiet || last_frame.elapsed() >= FRAME_INTERVAL) {
            let hint = input.pending().then_some(pending_hint);
            if let Some(frame) = replica.frame(hint, size) {
                let _ = raw::write_all(&frame);
                last_frame = Instant::now();
                redraw = false;
            }
        }
    }
}

/// Put the keys of one routed read in the outbox, and the detach when it
/// came.
///
/// The bound of the wait for `detached` starts with the first detach.
fn deliver(
    outbox: &mut Outbox,
    pane: u32,
    routed: Routed,
    redraw: &mut bool,
    detach_at: &mut Option<Instant>,
) {
    outbox.push_keys(pane, &routed.send);
    *redraw |= routed.redraw;
    if routed.detach && detach_at.is_none() {
        outbox.push(SessionMsg::Detach {});
        *detach_at = Some(Instant::now() + DETACH_BOUND);
    }
}

/// The messages of the client that wait for the writer task, in order.
///
/// The keys of consecutive reads join into `input` messages of at most
/// [`session_msg::MAX_DATA_BYTES`]. A `resize` replaces a `resize` that
/// waits last, and a `continue` never waits twice. A Target that sends
/// `pause` without end thus adds no message.
///
/// The keys that wait have no limit, as in tmux. The tmux server always
/// reads the terminal of a client and keeps every key until the pane
/// takes it. The attach loop thus always reads the local terminal, and
/// it always sees the detach key. The attach refuses a standard input
/// that is not a terminal. Only the keys that a person types or pastes
/// can thus wait. The outbox holds each such key byte once, in messages
/// of one data bound. A paste thus uses about its own size in memory
/// until the Service takes it.
#[derive(Debug, Default)]
struct Outbox {
    /// The messages, oldest first.
    waiting: VecDeque<SessionMsg>,
}

impl Outbox {
    /// Add the keys of one read.
    fn push_keys(&mut self, pane: u32, mut keys: &[u8]) {
        while !keys.is_empty() {
            if let Some(SessionMsg::Input { pane: last, data }) = self.waiting.back_mut()
                && *last == pane
                && data.len() < session_msg::MAX_DATA_BYTES
            {
                let taken = keys.len().min(session_msg::MAX_DATA_BYTES - data.len());
                data.extend_from_slice(&keys[..taken]);
                keys = &keys[taken..];
                continue;
            }
            let taken = keys.len().min(session_msg::MAX_DATA_BYTES);
            self.waiting.push_back(SessionMsg::Input {
                pane,
                data: keys[..taken].to_vec(),
            });
            keys = &keys[taken..];
        }
    }

    /// Add one message that carries no keys.
    fn push(&mut self, message: SessionMsg) {
        if matches!(message, SessionMsg::Resize { .. })
            && let Some(last @ SessionMsg::Resize { .. }) = self.waiting.back_mut()
        {
            *last = message;
            return;
        }
        if matches!(message, SessionMsg::Continue {})
            && self
                .waiting
                .iter()
                .any(|waiting| matches!(waiting, SessionMsg::Continue {}))
        {
            return;
        }
        self.waiting.push_back(message);
    }

    /// Report whether no message waits.
    fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Take the oldest message.
    fn pop(&mut self) -> Option<SessionMsg> {
        self.waiting.pop_front()
    }

    /// Drop every message that waits.
    fn clear(&mut self) {
        self.waiting.clear();
    }
}

/// The writer task of one attach. The task stops when the value drops.
struct WriterTask(tokio::task::JoinHandle<()>);

impl Drop for WriterTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send the messages of the loop to the Service, in order.
///
/// A write waits while the Service takes nothing, and the loop of the
/// attach goes on meanwhile. A failed write ends the task: the reply
/// stream then reports the end. The end of the task drops the connection
/// half, so the Service reads the close.
async fn write_messages(
    mut messages: mpsc::Receiver<SessionMsg>,
    mut writer: tokio::net::unix::OwnedWriteHalf,
) {
    while let Some(message) = messages.recv().await {
        let Ok(body) = session_msg::encode(&message) else {
            continue;
        };
        if client::send_input(&mut writer, body).await.is_err() {
            return;
        }
    }
}

/// Ring the local terminal once for each bell.
fn ring(bells: u32) {
    if bells > 0 {
        let bells = usize::try_from(bells).unwrap_or(usize::MAX);
        let _ = raw::write_all(&vec![0x07; bells]);
    }
}

/// Read the keys of the local terminal on a thread of their own.
///
/// The thread reads the standard input until its end. The channel closes
/// then. In raw mode a terminal gives no end of input: `ctrl-d` is one
/// more key. The input ends when the terminal hangs up. A read then fails
/// with EIO on Linux and gives 0 bytes on macOS. The thread ends at both.
fn read_keys() -> mpsc::Receiver<Vec<u8>> {
    let (keys_tx, keys_rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        use std::io::Read;
        let mut input = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        loop {
            match input.read(&mut buf) {
                Ok(0) => return,
                Ok(read) => {
                    if keys_tx.blocking_send(buf[..read].to_vec()).is_err() {
                        return;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    });
    keys_rx
}

/// Map a failed read of the reply stream.
fn stream_error(error: ClientError) -> ClientError {
    match error {
        ClientError::LostConnection => ClientError::ServiceStopped,
        other => other,
    }
}

/// Whether the error says that the agent of the session ended before
/// the client joined.
fn ended_before_join(error: &ClientError) -> bool {
    matches!(error, ClientError::IpcError(error) if error.code == ERR_SESSION_ENDED)
}

/// The line of a new Agent session whose agent ended before the join.
///
/// A `show` of the session `id` on the same Point and network reads the
/// session. [`early_end_line`] then builds the line. A failed read gives
/// the line without a session. `point` is the Point that the person
/// named, or none for the own Point.
async fn ended_early_line(
    cat: &Catalog,
    data_dir: &Path,
    point: Option<String>,
    network: Option<String>,
    id: Option<&str>,
) -> String {
    let Some(id) = id else {
        return early_end_line(cat, point.as_deref(), None, None);
    };
    let params = AgentSessionParams {
        point: point.clone(),
        session: format!("${id}"),
        network,
    };
    let shown = async {
        let body = encode_body(&params).ok()?;
        let reply = client::call_with_params(data_dir, CMD_AGENT_SESSION_SHOW, &body)
            .await
            .ok()??;
        decode_body::<AgentSessionShowResult>(&reply).ok()
    };
    let shown = shown.await;
    early_end_line(
        cat,
        point.as_deref(),
        Some(id),
        shown.as_ref().map(|shown| &shown.session),
    )
}

/// The text of the line of an early end.
///
/// The line names `agent session show` for the exit status. It names
/// `attach` only when the type has a resume form and the session holds a
/// native session ID. Without that ID, `attach` would answer
/// `native_id_unknown`. Both commands name `point` before the session,
/// so they read the same session.
///
/// The name comes from `session`, made visible on one line: a remote
/// Point sends it. Without `session` the line uses the ID selector of
/// `id`, and without `id` the placeholder `<name>`.
fn early_end_line(
    cat: &Catalog,
    point: Option<&str>,
    id: Option<&str>,
    session: Option<&AgentSessionEntry>,
) -> String {
    let (name, resume) = match (session, id) {
        (Some(session), _) => (
            visible_one_line(&session.name),
            has_resume_form(&session.agent_type) && session.native_id.is_some(),
        ),
        (None, Some(id)) => (format!("'${id}'"), false),
        (None, None) => ("<name>".to_string(), false),
    };
    let args = match point {
        Some(point) => format!("{} {name}", visible_one_line(point)),
        None => name.clone(),
    };
    let key = if resume {
        ENDED_EARLY_RESUME
    } else {
        ENDED_EARLY
    };
    cat.get2(key, "name", &name, "args", &args)
}

/// The line of an early end for a type without a resume form.
const ENDED_EARLY: &str = "msg-agent-session-ended-early";

/// The line of an early end for a type with a resume form.
const ENDED_EARLY_RESUME: &str = "msg-agent-session-ended-early-resume";

/// Whether the Agent type of the word `agent_type` has a resume form.
///
/// A custom Agent and a type that this build does not know have none.
fn has_resume_form(agent_type: &str) -> bool {
    let agent_type = lptr_cap_agent::model::AgentType::from_word(agent_type);
    lptr_cap_agent::launch::table(&agent_type).is_some_and(|table| table.resume.is_some())
}

/// Print one failure and return its exit code.
///
/// A Service that stops under the attach gives the stopped code. Every
/// other failure gives the error code.
fn report(cat: &Catalog, error: &ClientError) -> i32 {
    eprint_line(format_args!(
        "{}: {}",
        cat.error_prefix(),
        cat.render_client_error(error)
    ));
    match error {
        ClientError::ServiceStopped => EXIT_CODE_STOPPED,
        _ => EXIT_CODE_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wait for the attach answer has the deadline of a terminal
    /// command.
    ///
    /// Falsification: let `attach_bound` take the deadline of a simple
    /// call. The assertion then goes RED.
    #[test]
    fn the_attach_wait_has_the_terminal_deadline() {
        assert_eq!(
            attach_bound().as_secs(),
            client::TERMINAL_FIRST_READ_TIMEOUT_SECS,
            "the attach wait covers the open phase of the Service"
        );
    }

    /// The early end of an agent is a success for a new Agent session
    /// alone.
    ///
    /// `agent session new` starts a session. Each other target does not:
    /// an attach to an Agent session, and both terminal targets. The
    /// `session_ended` error of the Service is the early end. Another
    /// error of the Service is not, and neither is a stopped Service.
    ///
    /// Falsification: let `starts_agent_session` take each Agent target.
    /// An attach to an ended session then exits 0, and the test goes RED.
    #[test]
    fn the_early_end_counts_for_a_new_agent_session_alone() {
        let new = Target::AgentNew {
            agent: "codex-work".to_string(),
            cwd: "/work".to_string(),
            branch: None,
            name: None,
        };
        let existing = Target::AgentExisting {
            session: "task-1".to_string(),
            agent: None,
        };
        let terminal_new = Target::New {
            name: None,
            cwd: None,
            shell: None,
        };
        let terminal = Target::Existing {
            session: "t1".to_string(),
        };
        assert!(new.starts_agent_session());
        for other in [existing, terminal_new, terminal] {
            assert!(!other.starts_agent_session(), "{other:?}");
        }

        let error = |code: &str| ClientError::IpcError(lptr_ipc::IpcError::simple(code, "a-key"));
        assert!(ended_before_join(&error("session_ended")));
        assert!(!ended_before_join(&error("session_not_found")));
        assert!(!ended_before_join(&error("holder_lost")));
        assert!(!ended_before_join(&ClientError::ServiceStopped));
    }

    /// The line of an early end names `attach` only for a type with a
    /// resume form.
    ///
    /// Codex, Claude Code, Pi, and OpenCode have a resume form. A custom
    /// Agent and a type word that this build does not know have none. The
    /// line without `attach` still names `show`.
    ///
    /// Falsification: let `has_resume_form` answer true for each known
    /// type table. The custom row then names `attach`, and the test goes
    /// RED.
    #[test]
    fn the_early_end_line_names_attach_for_a_resume_form_alone() {
        for word in ["codex", "claude", "pi", "opencode"] {
            assert!(has_resume_form(word), "{word}");
        }
        assert!(!has_resume_form("custom"));
        assert!(!has_resume_form("later-type"));
        let english = Catalog::load(&["en".parse().expect("a tag")]);
        let plain = english.get2(ENDED_EARLY, "name", "e1", "args", "e1");
        assert!(
            plain.contains("lptr agent session show e1") && !plain.contains("session attach"),
            "{plain}"
        );
        let resume = english.get2(ENDED_EARLY_RESUME, "name", "e1", "args", "e1");
        assert!(
            resume.contains("lptr agent session show e1")
                && resume.contains("lptr agent session attach e1"),
            "{resume}"
        );
    }

    /// A `show` entry of the session `name` of the type `agent_type`.
    fn shown_entry(name: &str, agent_type: &str, native_id: Option<&str>) -> AgentSessionEntry {
        AgentSessionEntry {
            id: "0a1b2c3d".to_string(),
            name: name.to_string(),
            agent: "work".to_string(),
            agent_name: "Work".to_string(),
            agent_type: agent_type.to_string(),
            directory: "/work".to_string(),
            branch: None,
            created: 1,
            creator_short_id: "cccccccc".to_string(),
            creator_name: "desk".to_string(),
            state: "ended".to_string(),
            session: None,
            pid: None,
            started: None,
            attached: 0,
            native_id: native_id.map(str::to_string),
        }
    }

    /// The line of an early end names `attach` only with a native ID, and
    /// both commands name the Point.
    ///
    /// A Codex and a Claude Code session with a native ID get the line
    /// with `attach`. A Codex session without one, and a custom session
    /// with one, get the line without `attach`. Each line with a Point
    /// names it in `show` and in `attach`; the own Point gives none. A name
    /// and a Point with control bytes appear in their visible one-line
    /// form. A failed read gives the quoted ID selector and no `attach`,
    /// and no ID gives the placeholder.
    ///
    /// Falsification: let the name skip `visible_one_line`. The escape byte
    /// of the hostile name then reaches the line, and the test goes RED.
    #[test]
    fn the_early_end_line_needs_a_native_id_and_names_the_point() {
        let english = Catalog::load(&["en".parse().expect("a tag")]);
        let head = |name: &str| {
            format!(
                "the agent of the session {name} ended before the attach; \
                 read its exit status with: lptr agent session show "
            )
        };
        let plain = |name: &str, args: &str| format!("{}{args}", head(name));
        let resume = |name: &str, args: &str| {
            format!(
                "{}{args}; start it again with: lptr agent session attach {args}",
                head(name)
            )
        };
        let point = Some("a1b2c3");
        let codex = shown_entry("task-1", "codex", Some("019a-native"));
        let line = |point, id, session| early_end_line(&english, point, id, session);
        assert_eq!(
            line(point, Some("0a1b2c3d"), Some(&codex)),
            resume("task-1", "a1b2c3 task-1")
        );
        assert_eq!(
            line(None, Some("0a1b2c3d"), Some(&codex)),
            resume("task-1", "task-1")
        );
        let claude = shown_entry("task-2", "claude", Some("5f1c-native"));
        assert_eq!(
            line(point, Some("0a1b2c3d"), Some(&claude)),
            resume("task-2", "a1b2c3 task-2")
        );
        let no_store = shown_entry("task-3", "codex", None);
        assert_eq!(
            line(point, Some("0a1b2c3d"), Some(&no_store)),
            plain("task-3", "a1b2c3 task-3")
        );
        let custom = shown_entry("task-4", "custom", Some("kept"));
        assert_eq!(
            line(point, Some("0a1b2c3d"), Some(&custom)),
            plain("task-4", "a1b2c3 task-4")
        );
        let hostile = shown_entry("evil\u{1b}[2Jname", "custom", None);
        let shown = visible_one_line(&hostile.name);
        let hostile_line = line(Some("a1\u{7}b2"), Some("0a1b2c3d"), Some(&hostile));
        assert!(!hostile_line.contains('\u{1b}'), "{hostile_line:?}");
        assert!(!hostile_line.contains('\u{7}'), "{hostile_line:?}");
        let shown_point = visible_one_line("a1\u{7}b2");
        assert_eq!(
            hostile_line,
            plain(&shown, &format!("{shown_point} {shown}"))
        );
        assert_eq!(
            line(point, Some("0a1b2c3d"), None),
            plain("'$0a1b2c3d'", "a1b2c3 '$0a1b2c3d'")
        );
        assert_eq!(line(None, None, None), plain("<name>", "<name>"));
    }

    /// The line of an early end after a failed `show` names no `attach`.
    ///
    /// The data folder holds no Service socket, so the `show` call fails
    /// at once. The line then names the quoted ID selector and the Point
    /// in `show`, and no `attach`.
    ///
    /// Falsification: let the line of a failed read take the key with
    /// `attach`. The line then names `attach`, and the test goes RED.
    #[tokio::test]
    async fn the_early_end_line_of_a_failed_show_names_no_attach() {
        let english = Catalog::load(&["en".parse().expect("a tag")]);
        let folder = tempfile::TempDir::new().expect("a data folder");
        let line = ended_early_line(
            &english,
            folder.path(),
            Some("a1b2c3".to_string()),
            None,
            Some("0a1b2c3d"),
        )
        .await;
        assert_eq!(
            line,
            "the agent of the session '$0a1b2c3d' ended before the attach; \
             read its exit status with: lptr agent session show a1b2c3 '$0a1b2c3d'"
        );
    }

    /// The attach wait on a silent Service ends at the terminal deadline.
    ///
    /// The reply channel stays open and carries nothing. The wait then
    /// ends with no reply, and the error names the terminal deadline.
    /// The clock of the test is paused, so the test takes no real time.
    ///
    /// Falsification: let `wait_attached` take the deadline of a simple
    /// call. The error then names 90 seconds, and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_attach_wait_ends_at_the_terminal_deadline() {
        let (_service, mut server) = mpsc::channel(1);
        let started = Instant::now();
        let waited = wait_attached(&mut server, |_| {}).await;
        match waited {
            Err(ClientError::NoReply(secs)) => assert_eq!(
                secs,
                client::TERMINAL_FIRST_READ_TIMEOUT_SECS,
                "the error names the terminal deadline"
            ),
            Err(error) => panic!("the wait must end with no reply: {error:?}"),
            Ok(_) => panic!("a silent Service sends no attach answer"),
        }
        assert!(
            started.elapsed() >= Duration::from_secs(client::TERMINAL_FIRST_READ_TIMEOUT_SECS),
            "the wait lasts the whole terminal deadline"
        );
    }

    /// The outbox keeps the order of the messages and every key.
    ///
    /// Keys of consecutive reads join into messages of at most one data
    /// bound, in order. A `resize` replaces the `resize` that waits last.
    /// A Target that sends `pause` without end adds one `continue` only.
    /// A paste of 12 MiB comes in reads of 4096 bytes, with pauses and
    /// resizes between the reads. It keeps every byte in order. Each key
    /// message holds one data bound at most, and the messages other than
    /// keys stay few.
    ///
    /// Falsification: let `push` add every `continue`. The flood of pauses
    /// then leaves many messages, and the order assertion goes RED. Let
    /// `push_keys` drop the keys past 8 MiB, and the paste assertion goes
    /// RED.
    #[test]
    fn outbox_keeps_every_key() {
        let mut outbox = Outbox::default();
        outbox.push_keys(1, b"ls");
        outbox.push_keys(1, b" -l\r");
        outbox.push(SessionMsg::Resize { cols: 80, rows: 24 });
        outbox.push(SessionMsg::Resize { cols: 90, rows: 30 });
        for _ in 0..10_000 {
            outbox.push(SessionMsg::Continue {});
        }
        outbox.push_keys(1, b"x");
        outbox.push(SessionMsg::Detach {});
        let mut sent = Vec::new();
        while let Some(message) = outbox.pop() {
            sent.push(message);
        }
        assert_eq!(
            sent,
            vec![
                SessionMsg::Input {
                    pane: 1,
                    data: b"ls -l\r".to_vec()
                },
                SessionMsg::Resize { cols: 90, rows: 30 },
                SessionMsg::Continue {},
                SessionMsg::Input {
                    pane: 1,
                    data: b"x".to_vec()
                },
                SessionMsg::Detach {},
            ]
        );
        assert!(outbox.is_empty());

        // A paste of 12 MiB, in the reads of a terminal. The bytes count
        // up, so a lost or moved byte shows.
        let paste: Vec<u8> = (0..12 * 1024 * 1024)
            .map(|index: usize| u8::try_from(index % 251).unwrap_or(0))
            .collect();
        for (index, read) in paste.chunks(4096).enumerate() {
            outbox.push_keys(1, read);
            outbox.push(SessionMsg::Continue {});
            if index % 64 == 0 {
                outbox.push(SessionMsg::Resize { cols: 80, rows: 24 });
            }
        }
        outbox.push(SessionMsg::Detach {});
        let mut keys = Vec::with_capacity(paste.len());
        let mut others = 0usize;
        let mut last = None;
        while let Some(message) = outbox.pop() {
            match &message {
                SessionMsg::Input { pane, data } => {
                    assert_eq!(*pane, 1);
                    assert!(
                        data.len() <= session_msg::MAX_DATA_BYTES,
                        "a key message holds one data bound at most"
                    );
                    keys.extend_from_slice(data);
                }
                _ => others += 1,
            }
            last = Some(message);
        }
        assert!(keys == paste, "every key of the paste waits, in order");
        assert_eq!(last, Some(SessionMsg::Detach {}), "the detach comes last");
        assert!(
            others < 2 * paste.len() / session_msg::MAX_DATA_BYTES,
            "the messages other than keys stay few: {others}"
        );
        assert!(outbox.is_empty());
    }
}
