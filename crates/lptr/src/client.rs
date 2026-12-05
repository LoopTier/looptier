//! IPC client connector.
//!
//! The client connects to the service over a Unix domain socket and
//! exchanges one command per connection.

use lptr_ipc::*;
use std::path::Path;
use tokio::net::UnixStream;
use tokio::time::Duration;

/// Reply deadline for a simple request/reply call, in seconds.
///
/// The deadline is a safety net against a service that accepts the
/// connection and then stalls. It stays above every legitimate
/// service-side bound of a simple call. `point ping` holds the longest
/// bound, because it dials and then measures. Its bounds are these:
///
/// - The wait at the dial gate of the Point: 10 seconds
///   (`DIAL_GATE_WAIT` in `lptr-daemon`).
/// - The dial: 55 seconds (`NAMED_DIAL_DEADLINE` in `lptr-daemon`).
///   That is the dial walk budget plus the handshake that follows the
///   walk. A dial for a named network can dial twice. Both dials share
///   this bound.
/// - The 4 probes (`PING_PROBE_COUNT`): a 5-second reply timeout each
///   (`PING_PROBE_TIMEOUT_SECS` in `lptr-daemon`), which is 20 seconds.
/// - The 3 intervals between the 4 probes: 1000 ms each
///   (`PING_INTERVAL_MS`), which is 3 seconds.
///
/// That is 88 seconds. The other simple calls stay below it.
/// `point paths` waits at the gate, dials, and sends one latency probe.
/// That is 70 seconds. The reverse path of `grant add` waits at the
/// gate and dials. Then it waits 20 seconds for the answer of the peer
/// (`GRANT_STREAM_ANSWER_SECS`). That is 85 seconds. `network add` runs
/// alone under the 25-second join deadline (`NETWORK_JOIN_DEADLINE`).
/// The remainder is the margin.
///
/// A terminal command reads its first reply under
/// [`TERMINAL_FIRST_READ_TIMEOUT_SECS`].
pub const CLIENT_REPLY_TIMEOUT_SECS: u64 = 90;

/// Read deadline for the first message of the link stream, in
/// seconds.
///
/// The first message arrives only after the service completes the whole
/// outbound link flow. The control request walks no candidate list, so the
/// dial walk budget does not apply. The flow bounds are the ones of the
/// link handler:
///
/// - The overlay path: the 30-second overlay dial
///   (`TAILSCALE_DIAL_TIMEOUT_SECS`), the 10-second handshake, the
///   30-second read of the target `link_info`, and the 120-second
///   pending window in which the human on the target runs
///   `lptr grant allow`. That is 190 seconds.
/// - The local path: the 3-second browse window, the 3-second TCP
///   connect, and the same handshake, read, and pending window. That is
///   166 seconds.
///
/// The remainder is the margin.
pub const LINK_STREAM_FIRST_READ_TIMEOUT_SECS: u64 = 240;

/// Read deadline for the first reply of a terminal command, in seconds.
///
/// The commands are `exec`, `new`, `attach`, `list`, `show`, and `stop`.
/// `clipboard get`, `clipboard set`, and `clipboard watch` open their
/// stream on the same path, so they take the same deadline.
/// `terminal result` has no deadline for its first reply. The Service
/// writes the first reply of an exec only after the Target answered.
/// The bounds of that phase are these:
///
/// - The settle of the Session: 120 seconds
///   (`TERMINAL_SETTLE_DEADLINE` in `lptr-daemon`). The gate waits, the
///   dials, and the wait for the Session of another dial share it.
/// - The reply of the Session to the stream open: 10 seconds
///   (`EXEC_ACK_BOUND` in `lptr-daemon`).
/// - The answer of the gate of the Target: 10 seconds, the same bound.
/// - The first answer of the Target to an exec: 10 seconds, the same
///   bound. A slow disk of the Target spends that bound, not this one.
///
/// That is 150 seconds. The remainder is the margin.
pub const TERMINAL_FIRST_READ_TIMEOUT_SECS: u64 = 180;

/// Read deadline for the first reply of a files command, in seconds.
///
/// A files command opens its stream as a terminal command does. Its
/// first reply also waits for the first message of the Target. The
/// bounds of that phase are these:
///
/// - The settle of the Session: 120 seconds
///   (`TERMINAL_SETTLE_DEADLINE` in `lptr-daemon`).
/// - The reply of the Session to the stream open: 10 seconds
///   (`EXEC_ACK_BOUND`).
/// - The answer of the gate of the Target: 10 seconds, the same bound.
/// - The first message of the Target: 10 seconds, the same bound.
///
/// That is 150 seconds. The remainder is the margin.
pub const FILES_FIRST_READ_TIMEOUT_SECS: u64 = 180;

/// The variable of a test build that holds the steps of a tree put.
///
/// With the variable set, the answer loop of `file put -r` takes no
/// progress step before the first answer of the Target. The queue of
/// the steps then has room for the whole tree. The steps of the first
/// file thus wait in the queue when its answer comes. The read of the
/// queued steps before the answer then keeps the events of the file
/// before its entry line. The queue holds 4096 steps. A tree with more
/// steps before its first answer waits for the bound of the Service.
/// A release build never reads the variable.
#[cfg(feature = "test-util")]
pub const PUT_TREE_HOLD_STEPS_VAR: &str = "LPTR_TEST_PUT_TREE_HOLD_STEPS";

/// Read deadline for one later message of the link stream, in
/// seconds.
///
/// The value comes from the pending window (120 seconds) plus the
/// verification window (30 seconds) plus a margin. The service-side
/// windows stay the primary guards. This deadline only stops a client
/// that waits forever on a service that never answers.
pub const LINK_STREAM_READ_TIMEOUT_SECS: u64 = 180;

/// The argument that the `no_provider` line takes.
///
/// The line names the capability that the Target serves with no
/// provider. The Service sends the wire name of that capability.
pub const CAPABILITY_ARG: &str = "capability";

/// One refusal of a capability request.
///
/// The Target answers a capability stream with a stable code. The
/// Service carries the code and the asked capability to the CLI. The
/// provider refusal names the capability, so the value holds it. The
/// type carries a capability of the six, so no refusal can render a
/// line without one.
///
/// The capability commands of a later feature build this value. This
/// feature holds the type and its test only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The peer holds no grant on the Target.
    NoGrant,
    /// The Target serves the capability with no provider.
    NoProvider {
        /// The capability that the command asked for.
        capability: lptr_daemon::Capability,
    },
}

impl Refusal {
    /// Read one refusal of the Target.
    ///
    /// `code` comes from the answer of the Target. `capability` is the
    /// capability that the command asked for. The caller always knows
    /// it, because it opened that stream. A code outside the two gives
    /// nothing: the caller then keeps its own error.
    pub fn from_code(code: &str, capability: lptr_daemon::Capability) -> Option<Self> {
        match code {
            ERR_NO_GRANT => Some(Refusal::NoGrant),
            ERR_NO_PROVIDER => Some(Refusal::NoProvider { capability }),
            _ => None,
        }
    }

    /// The stable code of this refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NoGrant => ERR_NO_GRANT,
            Refusal::NoProvider { .. } => ERR_NO_PROVIDER,
        }
    }

    /// The catalog key that renders this refusal.
    pub fn catalog_key(&self) -> &'static str {
        match self {
            Refusal::NoGrant => "error-no-grant",
            Refusal::NoProvider { .. } => "error-no-provider",
        }
    }

    /// The client error that the CLI prints.
    ///
    /// The CLI prints the catalog line and exits with
    /// [`lptr_ipc::EXIT_CODE_ERROR`], like every other client error.
    pub fn client_error(&self) -> ClientError {
        let mut args = std::collections::BTreeMap::new();
        if let Refusal::NoProvider { capability } = self {
            args.insert(CAPABILITY_ARG.to_string(), capability.as_wire().to_string());
        }
        ClientError::IpcError(IpcError::with_args(self.code(), self.catalog_key(), args))
    }
}

/// Errors from the IPC client.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No service is running. The error message names `lptr service run`.
    #[error("no service is running. Start one with: lptr service run")]
    NoService,

    /// The connection was lost while the client waited for a reply.
    #[error("lost connection to the service")]
    LostConnection,

    /// The service accepted the connection and sent no reply before the
    /// deadline. The value holds the deadline in seconds.
    #[error("the service did not answer within {0} seconds. Restart it with: lptr service run")]
    NoReply(u64),

    /// A service socket exists, and the connect to it failed at once.
    ///
    /// A full backlog (`EAGAIN`) and every connect error other than a
    /// missing socket or a refused connection give this error. A service
    /// may run, so a caller never reads this error as a stopped service.
    /// A `debug` line keeps the cause of the operating system.
    #[error("the service did not accept the connection. Restart it with: lptr service run")]
    Busy,

    /// The service closed a reply stream before the final message.
    ///
    /// A long command reads a stream of updates. The service can stop
    /// under that stream. The client then reports the stopped service
    /// and exits with [`lptr_ipc::EXIT_CODE_STOPPED`].
    #[error("the service stopped. Start one with: lptr service run")]
    ServiceStopped,

    /// The service returned a protocol or codec error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// The service returned an IPC error.
    #[error("service error")]
    IpcError(IpcError),

    /// An I/O error.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Connect to the service IPC socket.
///
/// Returns the connected stream. A socket that does not exist gives
/// [`ClientError::NoService`]. The connect itself runs under a bound of
/// [`CLIENT_CONNECT_TIMEOUT_SECS`], and [`connect_outcome`] reads its
/// result.
async fn connect(data_dir: &Path) -> Result<UnixStream, ClientError> {
    let sock_path = data_dir.join("lptr.sock");
    if !sock_path.exists() {
        return Err(ClientError::NoService);
    }
    let timeout = Duration::from_secs(CLIENT_CONNECT_TIMEOUT_SECS);
    connect_outcome(tokio::time::timeout(timeout, UnixStream::connect(&sock_path)).await)
}

/// Read the result of one bounded connect to the service socket.
///
/// Only a missing socket and a refused connection mean that no service
/// runs. Both give [`ClientError::NoService`]. A socket file without a
/// listener refuses the connection.
///
/// Every other result means that a service may run. A connect past the
/// bound gives [`ClientError::NoReply`] with the bound. A full backlog
/// (`EAGAIN`) and every other connect error give [`ClientError::Busy`].
/// The caller thus never reads a busy service as a stopped one. The
/// command prints the message of the catalog, not the text of the
/// operating system. A `debug` line keeps that text
/// ([`lptr_log::catalog::CLIENT_CONNECT_FAILED`]). A client process
/// writes that line to stderr only under `RUST_LOG`.
fn connect_outcome<T>(
    outcome: Result<std::io::Result<T>, tokio::time::error::Elapsed>,
) -> Result<T, ClientError> {
    use std::io::ErrorKind;
    match outcome {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error))
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Err(ClientError::NoService)
        }
        Ok(Err(error)) => {
            lptr_log::emit!(lptr_log::catalog::CLIENT_CONNECT_FAILED, error = error);
            Err(ClientError::Busy)
        }
        Err(_) => Err(ClientError::NoReply(CLIENT_CONNECT_TIMEOUT_SECS)),
    }
}

/// Send a command with no parameters and return the final result body.
///
/// Returns `Ok(None)` when the final has no result body (e.g. `point remove`).
pub async fn call_simple(data_dir: &Path, cmd: &str) -> Result<Option<Vec<u8>>, ClientError> {
    call_with_params(data_dir, cmd, &[]).await
}

/// The deadline for the first reply of a command, in seconds.
///
/// A terminal command gets [`TERMINAL_FIRST_READ_TIMEOUT_SECS`]. A
/// files command gets [`FILES_FIRST_READ_TIMEOUT_SECS`]. Every other
/// command gets
/// [`CLIENT_REPLY_TIMEOUT_SECS`]. `terminal result`
/// gets no deadline, because a result read waits for the end of a
/// remote command. [`call_stream`] then applies no deadline to its
/// first message.
///
/// The list is closed: a kind that no arm names gets the deadline of a
/// simple call. The test `every_request_kind_has_its_listed_deadline`
/// holds one row per kind of `REQUEST_KINDS`. A new kind therefore
/// enters this list and that test together.
pub fn first_reply_deadline(cmd: &str) -> Option<u64> {
    match cmd {
        CMD_TERMINAL_RESULT => None,
        CMD_TERMINAL_EXEC | CMD_TERMINAL_NEW | CMD_TERMINAL_ATTACH | CMD_TERMINAL_LIST
        | CMD_TERMINAL_SHOW | CMD_TERMINAL_STOP => Some(TERMINAL_FIRST_READ_TIMEOUT_SECS),
        // A holder command waits for the holder, as a terminal command
        // does.
        CMD_HOLDER_RESTART | CMD_HOLDER_STOP => Some(TERMINAL_FIRST_READ_TIMEOUT_SECS),
        // A clipboard command opens its stream on the path of a terminal
        // command. The same bounds therefore hold its first reply.
        CMD_CLIPBOARD_GET | CMD_CLIPBOARD_SET | CMD_CLIPBOARD_WATCH => {
            Some(TERMINAL_FIRST_READ_TIMEOUT_SECS)
        }
        CMD_FILE_LS | CMD_FILE_STAT | CMD_FILE_CAT | CMD_FILE_GET | CMD_FILE_PUT
        | CMD_FILE_MKDIR | CMD_FILE_TOUCH | CMD_FILE_MV | CMD_FILE_RM => {
            Some(FILES_FIRST_READ_TIMEOUT_SECS)
        }
        // An agent command opens its stream on the path of a files
        // command. The same bound thus holds its one reply.
        CMD_AGENT_LIST | CMD_AGENT_SHOW | CMD_AGENT_ADD | CMD_AGENT_SET | CMD_AGENT_REMOVE => {
            Some(FILES_FIRST_READ_TIMEOUT_SECS)
        }
        // An Agent session command opens its stream on the path of a
        // terminal command. Its start waits for the holder.
        CMD_AGENT_SESSION_NEW
        | CMD_AGENT_SESSION_ATTACH
        | CMD_AGENT_SESSION_LIST
        | CMD_AGENT_SESSION_SHOW
        | CMD_AGENT_SESSION_SEND
        | CMD_AGENT_SESSION_INTERRUPT
        | CMD_AGENT_SESSION_STOP => Some(TERMINAL_FIRST_READ_TIMEOUT_SECS),
        _ => Some(CLIENT_REPLY_TIMEOUT_SECS),
    }
}

/// Send a command with CBOR-encoded parameters and return the final result.
///
/// The wait for the reply is bounded by [`first_reply_deadline`]. A
/// service that accepts the connection and never answers produces
/// [`ClientError::NoReply`]. A simple call always has a deadline. A
/// command with no first-reply deadline is a stream command. A simple
/// call of it takes the deadline of a simple call.
pub async fn call_with_params(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
) -> Result<Option<Vec<u8>>, ClientError> {
    let stream = connect(data_dir).await?;
    bounded_exchange(stream, cmd, params).await
}

/// Send a command with CBOR-encoded parameters. Return the process ID of
/// the Service that took the connection, and the result of the exchange.
///
/// The process ID comes from the kernel credentials of the connection,
/// so a Service of any build gives it. The kernel keeps the credentials
/// of the process that called `listen` on the socket. The ID is `None`
/// when the kernel names no process. The ID stays known when the
/// exchange fails or passes `bound`. A failed connect is the outer error.
pub async fn call_with_peer(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    bound: Duration,
) -> Result<(Option<u32>, Result<Option<Vec<u8>>, ClientError>), ClientError> {
    let stream = connect(data_dir).await?;
    let pid = stream
        .peer_cred()
        .ok()
        .and_then(|credentials| credentials.pid())
        .and_then(|pid| u32::try_from(pid).ok());
    let body = match tokio::time::timeout(bound, exchange(stream, cmd, params)).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::NoReply(bound.as_secs())),
    };
    Ok((pid, body))
}

/// Run one request/reply exchange under the reply deadline of `cmd`
/// ([`first_reply_deadline`]).
async fn bounded_exchange(
    stream: UnixStream,
    cmd: &str,
    params: &[u8],
) -> Result<Option<Vec<u8>>, ClientError> {
    let secs = first_reply_deadline(cmd).unwrap_or(CLIENT_REPLY_TIMEOUT_SECS);
    let deadline = Duration::from_secs(secs);
    match tokio::time::timeout(deadline, exchange(stream, cmd, params)).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::NoReply(secs)),
    }
}

/// Run one request/reply exchange on a connected stream.
///
/// The caller applies the reply deadline.
async fn exchange(
    stream: UnixStream,
    cmd: &str,
    params: &[u8],
) -> Result<Option<Vec<u8>>, ClientError> {
    let (mut reader, mut writer) = stream.into_split();

    let request = ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: cmd.to_string(),
        params: params.to_vec(),
    };
    write_msg(&mut writer, &request)
        .await
        .map_err(|e| match e {
            CodecError::Io(io) if io.kind() == std::io::ErrorKind::BrokenPipe => {
                ClientError::LostConnection
            }
            other => ClientError::Protocol(other.to_string()),
        })?;

    // Read the reply. Skip any updates; return the final.
    loop {
        let msg = read_server(&mut reader).await.map_err(|e| match e {
            CodecError::ConnectionClosed => ClientError::LostConnection,
            CodecError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                ClientError::LostConnection
            }
            other => ClientError::Protocol(other.to_string()),
        })?;

        match msg {
            ServerMsg::Update { .. } => {
                // Skip updates for simple calls.
                continue;
            }
            ServerMsg::Final {
                ok: true, result, ..
            } => return Ok(result),
            ServerMsg::Final {
                ok: false,
                error: Some(e),
                ..
            } => return Err(ClientError::IpcError(e)),
            ServerMsg::Final {
                ok: false,
                error: None,
                ..
            } => {
                return Err(ClientError::Protocol(
                    "error final without error body".to_string(),
                ));
            }
        }
    }
}

/// How one reply stream ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEnd {
    /// The service sent its final message.
    ///
    /// The value holds the result body of that message.
    Final(Option<Vec<u8>>),
    /// The caller asked for the end of the command.
    ///
    /// The client sent the stop input and returned at once. It read no
    /// answer after that input.
    Stopped,
}

/// How a stoppable reply stream ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppableEnd {
    /// How the stream ended.
    pub end: StreamEnd,
    /// Whether the client sent the stop input before that end.
    ///
    /// The remote work can finish before the stop reaches it. Its final
    /// then carries no stop. The caller still reports a stopped command.
    pub stop_sent: bool,
}

/// Send a command and read its stream of updates and its final.
///
/// A long command answers with zero or more updates and one final
/// message. `on_update` reads the body of each update. The call
/// returns the result body of the final message.
///
/// The deadline of [`first_reply_deadline`] covers the first server
/// message alone. That message reports the start of the command,
/// or it refuses it. After it no deadline applies, because a silent
/// command can run for any time.
///
/// The service can stop under the stream. The connection then closes
/// with no final message, and the call returns
/// [`ClientError::ServiceStopped`].
///
/// `stop` carries the ask of the person to end the command. The call
/// then sends the stop input and returns [`StreamEnd::Stopped`] at
/// once.
pub async fn call_stream<F>(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    on_update: F,
    stop: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<StreamEnd, ClientError>
where
    F: FnMut(&[u8]) -> Result<(), ClientError>,
{
    let first_bound = first_reply_deadline(cmd);
    stream_with(data_dir, cmd, params, on_update, stop, first_bound, None)
        .await
        .map(|ended| ended.end)
}

/// Send a command and read its stream; a stop asks the Service and reads
/// on.
///
/// The call is [`call_stream`] with one change. After the stop the
/// call sends the stop input and reads on for at most `after_stop`. A
/// final in that time ends the call as usual: the remote work tells
/// what it did before it stopped. No final in that time gives
/// [`StreamEnd::Stopped`]. The answer tells whether the call sent the
/// stop input, so a final after the stop still counts as stopped.
pub async fn call_stream_stoppable<F>(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    on_update: F,
    stop: tokio::sync::oneshot::Receiver<()>,
    after_stop: Duration,
) -> Result<StoppableEnd, ClientError>
where
    F: FnMut(&[u8]) -> Result<(), ClientError>,
{
    let first_bound = first_reply_deadline(cmd);
    stream_with(
        data_dir,
        cmd,
        params,
        on_update,
        Some(stop),
        first_bound,
        Some(after_stop),
    )
    .await
}

/// Send a command and read its stream of updates and its final.
///
/// With `first_bound`, the first server message carries that deadline in
/// seconds. Without `after_stop` a stop ends the read at once. With it
/// the read goes on for that time after the stop input. The answer
/// tells whether the call sent the stop input.
///
/// The read of one message is one future for the whole message. A stop
/// that lands between the length and the payload of a frame therefore
/// never cuts the frame. The same read goes on after the stop input.
async fn stream_with<F>(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    on_update: F,
    stop: Option<tokio::sync::oneshot::Receiver<()>>,
    first_bound: Option<u64>,
    after_stop: Option<Duration>,
) -> Result<StoppableEnd, ClientError>
where
    F: FnMut(&[u8]) -> Result<(), ClientError>,
{
    let stream = connect(data_dir).await?;
    let (mut reader, mut writer) = stream.into_split();
    send_request(&mut writer, cmd, params).await?;
    read_stream(
        &mut reader,
        &mut writer,
        on_update,
        stop,
        first_bound,
        after_stop,
    )
    .await
}

/// Read the stream of a sent request (see [`stream_with`]).
///
/// The reader is any byte source, so a test can watch the progress of
/// a read. The stop input goes out on `writer`.
async fn read_stream<F>(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    mut on_update: F,
    mut stop: Option<tokio::sync::oneshot::Receiver<()>>,
    first_bound: Option<u64>,
    after_stop: Option<Duration>,
) -> Result<StoppableEnd, ClientError>
where
    F: FnMut(&[u8]) -> Result<(), ClientError>,
{
    let mut bound = first_bound;
    let mut stop_deadline = None;
    let mut stop_sent = false;
    loop {
        // One read per message. The stop below keeps this read, so a
        // frame that the stop cut in half reads on.
        let read = read_reply(reader, bound);
        tokio::pin!(read);
        let message = loop {
            match (stop.as_mut(), stop_deadline) {
                (Some(asked), _) => {
                    tokio::select! {
                        biased;
                        _ = &mut *asked => {
                            send_stop_input(writer).await?;
                            stop_sent = true;
                            let Some(after_stop) = after_stop else {
                                return Ok(StoppableEnd {
                                    end: StreamEnd::Stopped,
                                    stop_sent,
                                });
                            };
                            stop = None;
                            stop_deadline = Some(tokio::time::Instant::now() + after_stop);
                        }
                        message = &mut read => break message?,
                    }
                }
                (None, Some(deadline)) => {
                    match tokio::time::timeout_at(deadline, &mut read).await {
                        Ok(message) => break message?,
                        Err(_) => {
                            return Ok(StoppableEnd {
                                end: StreamEnd::Stopped,
                                stop_sent,
                            });
                        }
                    }
                }
                (None, None) => break read.as_mut().await?,
            }
        };
        bound = None;
        match message {
            ServerMsg::Update { body } => on_update(&body)?,
            ServerMsg::Final {
                ok: true, result, ..
            } => {
                return Ok(StoppableEnd {
                    end: StreamEnd::Final(result),
                    stop_sent,
                });
            }
            ServerMsg::Final {
                error: Some(error), ..
            } => return Err(ClientError::IpcError(error)),
            ServerMsg::Final { error: None, .. } => {
                return Err(ClientError::Protocol(
                    "error final without error body".to_string(),
                ));
            }
        }
    }
}

/// Ask the service to end the command of this stream.
async fn send_stop_input(writer: &mut tokio::net::unix::OwnedWriteHalf) -> Result<(), ClientError> {
    let body =
        encode_body(&StopInput { stop: true }).map_err(|e| ClientError::Protocol(e.to_string()))?;
    send_input(writer, body).await
}

/// The build text of the last `final` that this process read.
///
/// The outer `None` means that no `final` came. `Some(None)` is a `final`
/// with no build text: a Service of an earlier build sent it.
static LAST_FINAL_BUILD: std::sync::Mutex<Option<Option<String>>> = std::sync::Mutex::new(None);

/// Read one message of the Service, and keep the build text of a
/// `final`.
///
/// Each read of a [`ServerMsg`] in this module passes here.
async fn read_server(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<ServerMsg, CodecError> {
    let msg: ServerMsg = read_msg(reader).await?;
    if let ServerMsg::Final { build, .. } = &msg {
        *LAST_FINAL_BUILD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(build.as_deref().map(str::to_string));
    }
    Ok(msg)
}

/// The build text of the last `final` that this process read.
///
/// `None` means that no `final` came. `Some(None)` means that the last
/// `final` named no build: a Service of an earlier build sent it.
pub fn last_service_build() -> Option<Option<String>> {
    LAST_FINAL_BUILD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Read one message of a reply stream.
///
/// The first message carries the deadline `bound` in seconds. Every
/// later message carries none, so the caller passes nothing.
async fn read_reply(
    reader: &mut (impl tokio::io::AsyncReadExt + Unpin),
    bound: Option<u64>,
) -> Result<ServerMsg, ClientError> {
    let Some(secs) = bound else {
        return read_server(reader).await.map_err(stream_read_error);
    };
    match tokio::time::timeout(Duration::from_secs(secs), read_server(reader)).await {
        Ok(result) => result.map_err(stream_read_error),
        Err(_) => Err(ClientError::NoReply(secs)),
    }
}

/// Map one failed read of a reply stream to a client error.
///
/// A connection that ends carries the stopped service. Every other
/// failure keeps the protocol error.
fn stream_read_error(error: CodecError) -> ClientError {
    match error {
        CodecError::ConnectionClosed => ClientError::ServiceStopped,
        CodecError::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            ClientError::ServiceStopped
        }
        other => ClientError::Protocol(other.to_string()),
    }
}

/// Send a command and receive the update + final, with an input step.
///
/// This is used for `grant allow`: the service sends an update with the
/// verification cards, the client reads stdin for the pick, sends the
/// input, and receives the final.
pub async fn call_with_input(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), ClientError> {
    let stream = connect(data_dir).await?;
    let (mut reader, mut writer) = stream.into_split();

    let request = ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: cmd.to_string(),
        params: params.to_vec(),
    };
    write_msg(&mut writer, &request)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))?;

    // Read the first update (cards) or the final. The wait carries the
    // link stream deadline.
    let msg: ServerMsg = read_bounded(&mut reader, LINK_STREAM_READ_TIMEOUT_SECS).await?;

    match msg {
        ServerMsg::Update { body } => Ok((Some(body), None)),
        ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => Err(ClientError::IpcError(e)),
        ServerMsg::Final {
            ok: true, result, ..
        } => Ok((None, result)),
        ServerMsg::Final { .. } => Err(ClientError::Protocol(
            "unexpected final without error".to_string(),
        )),
    }
}

/// Send a command, then its inputs, and return the final result.
///
/// A writer task sends the inputs while the call reads the reply. A
/// Service that refuses the command early thus reaches the client, and
/// a full socket never blocks the read. The first reply carries the
/// deadline of [`first_reply_deadline`]. Updates are skipped.
pub async fn call_with_inputs(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    inputs: Vec<Vec<u8>>,
) -> Result<Option<Vec<u8>>, ClientError> {
    call_with_counted_inputs(data_dir, cmd, params, inputs, None).await
}

/// [`call_with_inputs`] that counts the bytes of the sent inputs.
///
/// After each input the writer task adds the length of its body to
/// `sent`. A progress line reads the counter while the call runs.
pub async fn call_with_counted_inputs(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    inputs: Vec<Vec<u8>>,
    sent: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
) -> Result<Option<Vec<u8>>, ClientError> {
    let stream = connect(data_dir).await?;
    let (mut reader, mut writer) = stream.into_split();
    send_request(&mut writer, cmd, params).await?;
    let sender = tokio::spawn(async move {
        for body in inputs {
            let length = u64::try_from(body.len()).unwrap_or(u64::MAX);
            if send_input(&mut writer, body).await.is_err() {
                return;
            }
            if let Some(sent) = &sent {
                sent.fetch_add(length, std::sync::atomic::Ordering::Relaxed);
            }
        }
        // The writer stays open until the final, so the Service reads
        // no early end of the connection.
        std::future::pending::<()>().await;
    });
    let mut bound = first_reply_deadline(cmd);
    let answer = loop {
        let message = match read_reply(&mut reader, bound).await {
            Ok(message) => message,
            Err(error) => break Err(error),
        };
        bound = None;
        match message {
            ServerMsg::Update { .. } => {}
            ServerMsg::Final {
                ok: true, result, ..
            } => break Ok(result),
            ServerMsg::Final {
                error: Some(error), ..
            } => break Err(ClientError::IpcError(error)),
            ServerMsg::Final { error: None, .. } => {
                break Err(ClientError::Protocol(
                    "error final without error body".to_string(),
                ));
            }
        }
    };
    sender.abort();
    answer
}

/// Send an input message (the verification pick) on an open connection.
pub async fn send_input_and_read_final(
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    input_body: Vec<u8>,
) -> Result<Option<Vec<u8>>, ClientError> {
    let input = ClientMsg::Input { body: input_body };
    write_msg(writer, &input)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))?;

    // Read the final. The wait carries the link stream deadline.
    let msg: ServerMsg = read_bounded(reader, LINK_STREAM_READ_TIMEOUT_SECS).await?;

    match msg {
        ServerMsg::Final {
            ok: true, result, ..
        } => Ok(result),
        ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => Err(ClientError::IpcError(e)),
        _ => Err(ClientError::Protocol("unexpected message".to_string())),
    }
}

/// Send one input message on an open connection.
///
/// The caller reads the answers of the stream itself. A command that
/// waits for the final message alone takes
/// [`send_input_and_read_final`].
pub async fn send_input(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    input_body: Vec<u8>,
) -> Result<(), ClientError> {
    let input = ClientMsg::Input { body: input_body };
    write_msg(writer, &input)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))
}

/// Open a raw IPC connection for commands that need interactive exchange.
///
/// Returns the split stream halves for manual message exchange.
pub async fn open_connection(
    data_dir: &Path,
) -> Result<
    (
        tokio::net::unix::OwnedReadHalf,
        tokio::net::unix::OwnedWriteHalf,
    ),
    ClientError,
> {
    let stream = connect(data_dir).await?;
    Ok(stream.into_split())
}

/// Send a request on an open connection.
pub async fn send_request(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    cmd: &str,
    params: &[u8],
) -> Result<(), ClientError> {
    let request = ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: cmd.to_string(),
        params: params.to_vec(),
    };
    write_msg(writer, &request)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))
}

/// Read one server message from an open connection.
///
/// The wait is bounded by [`LINK_STREAM_READ_TIMEOUT_SECS`]. A service
/// that holds the connection open and never answers produces
/// [`ClientError::NoReply`]. Use [`read_first_server_msg`] for the
/// first message of the link stream: that one waits for the whole
/// outbound flow and carries a longer deadline.
pub async fn read_server_msg(
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<ServerMsg, ClientError> {
    read_bounded(reader, LINK_STREAM_READ_TIMEOUT_SECS).await
}

/// Read the first server message of the link stream.
///
/// The wait is bounded by [`LINK_STREAM_FIRST_READ_TIMEOUT_SECS`].
pub async fn read_first_server_msg(
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<ServerMsg, ClientError> {
    read_bounded(reader, LINK_STREAM_FIRST_READ_TIMEOUT_SECS).await
}

/// Forward every message of one connection to the caller.
///
/// The task owns the read half of the connection. A caller can
/// therefore drop its wait on a message and lose no frame. A command
/// that races the terminal against the service needs that property.
///
/// The task applies no deadline. Each caller bounds its own wait with
/// [`next_server_msg`]. The channel closes when the service ends the
/// connection or sends a message that no decode reads.
pub fn spawn_server_reader(
    mut reader: tokio::net::unix::OwnedReadHalf,
) -> tokio::sync::mpsc::Receiver<Result<ServerMsg, ClientError>> {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        loop {
            let msg = read_server(&mut reader).await.map_err(|e| match e {
                CodecError::ConnectionClosed => ClientError::LostConnection,
                other => ClientError::Protocol(other.to_string()),
            });
            let ended = msg.is_err();
            if tx.send(msg).await.is_err() || ended {
                break;
            }
        }
    });
    rx
}

/// Read the next message of a [`spawn_server_reader`] channel.
///
/// The wait carries the deadline of the caller in seconds. A service
/// that holds the connection open and never answers gives
/// [`ClientError::NoReply`]. A closed channel gives
/// [`ClientError::LostConnection`].
pub async fn next_server_msg(
    messages: &mut tokio::sync::mpsc::Receiver<Result<ServerMsg, ClientError>>,
    deadline_secs: u64,
) -> Result<ServerMsg, ClientError> {
    match tokio::time::timeout(Duration::from_secs(deadline_secs), messages.recv()).await {
        Ok(Some(result)) => result,
        Ok(None) => Err(ClientError::LostConnection),
        Err(_) => Err(ClientError::NoReply(deadline_secs)),
    }
}

/// Read one server message with the given deadline in seconds.
async fn read_bounded(
    reader: &mut tokio::net::unix::OwnedReadHalf,
    deadline_secs: u64,
) -> Result<ServerMsg, ClientError> {
    let deadline = Duration::from_secs(deadline_secs);
    match tokio::time::timeout(deadline, read_server(reader)).await {
        Ok(result) => result.map_err(|e| match e {
            CodecError::ConnectionClosed => ClientError::LostConnection,
            other => ClientError::Protocol(other.to_string()),
        }),
        Err(_) => Err(ClientError::NoReply(deadline_secs)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Catalog;
    use tokio::net::UnixListener;

    /// One service that answers a reply stream on the client socket.
    ///
    /// The call binds the socket of the data directory and waits for
    /// one client. It sends one update, runs `after`, and returns.
    fn serve_stream<F, T>(dir: &Path, after: F) -> tokio::task::JoinHandle<()>
    where
        F: FnOnce(tokio::net::UnixStream) -> T + Send + 'static,
        T: std::future::Future<Output = ()> + Send,
    {
        let listener = UnixListener::bind(dir.join("lptr.sock")).expect("the socket must bind");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("the client must connect");
            let request: ClientMsg = read_msg(&mut stream).await.expect("the request must read");
            assert!(
                matches!(request, ClientMsg::Request { .. }),
                "the client must send a request first"
            );
            let body = encode_body(&"started").expect("the update must encode");
            write_msg(&mut stream, &ServerMsg::Update { body })
                .await
                .expect("the update must go out");
            after(stream).await;
        })
    }

    /// A stream that ends with no final reports the stopped service.
    ///
    /// The service sends one update and closes the connection. The
    /// client reads the update, meets the end, and names the stopped
    /// service. That error carries the exit code of a stopped service.
    ///
    /// Falsification: map the end of the connection to
    /// `ClientError::LostConnection` in `stream_read_error`. The error
    /// assertion then goes RED.
    #[tokio::test]
    async fn stream_reply_without_a_final_reports_the_stopped_service() {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let service = serve_stream(dir.path(), |stream| async move {
            drop(stream);
        });

        let mut updates = 0usize;
        let end = call_stream(
            dir.path(),
            "terminal_exec",
            &[],
            |_| {
                updates += 1;
                Ok(())
            },
            None,
        )
        .await;

        assert_eq!(updates, 1, "the client reads the update of the service");
        assert!(
            matches!(end, Err(ClientError::ServiceStopped)),
            "the end of the connection names the stopped service: {end:?}"
        );
        assert_eq!(
            lptr_ipc::EXIT_CODE_STOPPED,
            3,
            "a stopped service exits with code 3"
        );
        service.await.expect("the service task must finish");
    }

    /// The ask of the person sends the stop input and returns.
    ///
    /// The service sends one update and then stays silent. The caller
    /// asks for the end. The client sends the stop input and returns
    /// at once, with no answer of the service.
    ///
    /// Falsification: drop the `send_stop_input` call of `call_stream`.
    /// The read of the input then goes RED.
    #[tokio::test]
    async fn stream_reply_sends_the_stop_input_of_the_caller() {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let service = serve_stream(dir.path(), |mut stream| async move {
            let input: ClientMsg = read_msg(&mut stream).await.expect("the input must read");
            let ClientMsg::Input { body } = input else {
                panic!("the client must send an input message");
            };
            let stop: StopInput = decode_body(&body).expect("the input must decode");
            let _ = seen_tx.send(stop.stop);
            // The service holds the connection open. The client must
            // return without an answer.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let asked = tokio::spawn(async move {
            // The first update reaches the caller before the ask.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = stop_tx.send(());
        });
        let end = call_stream(dir.path(), "terminal_exec", &[], |_| Ok(()), Some(stop_rx)).await;

        assert_eq!(
            end.expect("the call must end"),
            StreamEnd::Stopped,
            "the ask of the person ends the call"
        );
        let stop = tokio::time::timeout(Duration::from_secs(5), seen_rx)
            .await
            .expect("the input must reach the service")
            .expect("the service must report the input");
        assert!(stop, "the input asks the service to end the command");
        asked.await.expect("the ask task must finish");
        service.abort();
    }

    /// The two refusal codes reach their catalog lines.
    ///
    /// The Target refuses a capability stream with a stable code. The
    /// CLI prints the line of that code and exits with code 1. The
    /// provider line names the capability and never the grant. The
    /// type carries a capability of the six, so no provider refusal
    /// can render a line without a capability.
    ///
    /// Falsification: give the provider refusal the grant key. The
    /// capability then leaves the line and the test goes RED.
    #[test]
    fn refusal_codes_reach_their_catalog_lines() {
        let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);

        let no_grant = Refusal::from_code(ERR_NO_GRANT, lptr_daemon::Capability::Terminal)
            .expect("the code must map");
        assert_eq!(
            no_grant,
            Refusal::NoGrant,
            "the grant refusal names no capability"
        );
        assert_eq!(no_grant.code(), ERR_NO_GRANT, "the code stays stable");
        assert_eq!(
            no_grant.catalog_key(),
            "error-no-grant",
            "the key names the line"
        );
        let error = no_grant.client_error();
        let ClientError::IpcError(body) = &error else {
            panic!("the refusal must be an IPC error: {error:?}");
        };
        assert!(
            body.args.is_empty(),
            "the grant line takes no argument: {:?}",
            body.args
        );
        let line = cat.render_client_error(&error);
        assert!(
            line.contains("no grant"),
            "the line must name the missing grant: {line}"
        );

        // Every capability renders its own name, and the line never
        // names the grant.
        for capability in lptr_daemon::Capability::ALL {
            let refusal =
                Refusal::from_code(ERR_NO_PROVIDER, capability).expect("the code must map");
            assert_eq!(refusal, Refusal::NoProvider { capability });
            assert_eq!(refusal.code(), ERR_NO_PROVIDER, "the code stays stable");
            assert_eq!(
                refusal.catalog_key(),
                "error-no-provider",
                "the key names the line"
            );
            let error = refusal.client_error();
            let ClientError::IpcError(body) = &error else {
                panic!("the refusal must be an IPC error: {error:?}");
            };
            assert_eq!(
                body.args.get(CAPABILITY_ARG).map(String::as_str),
                Some(capability.as_wire()),
                "the line takes the asked capability"
            );
            let line = cat.render_client_error(&error);
            assert!(
                line.contains(capability.as_wire()),
                "the line must name the capability: {line}"
            );
            assert!(
                !line.contains("grant"),
                "the provider line must not name the grant: {line}"
            );
            assert!(
                !line.contains('{'),
                "the line must hold no open placeholder: {line}"
            );
        }

        assert!(
            Refusal::from_code("dial_failed", lptr_daemon::Capability::Terminal).is_none(),
            "another code keeps its own error"
        );
        assert_eq!(
            lptr_ipc::EXIT_CODE_ERROR,
            1,
            "a refused command exits with code 1"
        );
    }

    /// The link stream deadline must stay at or above the sum of the
    /// two service-side windows. A shorter deadline would cut a
    /// legitimate link flow before the service closes it.
    ///
    /// Falsification: set `LINK_STREAM_READ_TIMEOUT_SECS` to 120 -> RED.
    #[test]
    fn link_stream_deadline_covers_the_service_windows() {
        let windows =
            lptr_trust::link::PENDING_WINDOW_SECS + lptr_trust::link::VERIFICATION_WINDOW_SECS;
        assert!(
            LINK_STREAM_READ_TIMEOUT_SECS >= windows,
            "the link stream deadline ({LINK_STREAM_READ_TIMEOUT_SECS} s) must cover \
             the pending window plus the verification window ({windows} s)"
        );
    }

    /// The first read of the link stream waits for the whole
    /// outbound link flow. The link handler walks no candidate list, so
    /// the deadline follows the bounds of the link paths, not the dial
    /// walk budget.
    ///
    /// The overlay path bounds are the overlay dial, the handshake,
    /// the read of the target `link_info`, and the pending window. The
    /// local path replaces the overlay dial with the browse window plus
    /// the TCP connect timeout. The deadline must cover the longer of
    /// the two. A shorter deadline would blame the service while the
    /// human on the target still decides.
    ///
    /// Falsification: set `LINK_STREAM_FIRST_READ_TIMEOUT_SECS` to the
    /// later-read value (180) -> RED. Raise
    /// `lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS` to 90 -> RED.
    #[test]
    fn link_stream_first_read_deadline_covers_the_whole_flow() {
        // The part that both link paths share: the handshake, the first
        // read of the target `link_info`, and the pending window.
        let after_dial = lptr_secure::HANDSHAKE_TIMEOUT_SECS
            + lptr_trust::wire::READ_TIMEOUT_SECS
            + lptr_trust::link::PENDING_WINDOW_SECS;
        // The overlay path: one bounded dial through the stack.
        let overlay = lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS + after_dial;
        // The local path: one browse window, then one TCP connect.
        let local =
            lptr_transport::BROWSE_WINDOW_SECS + lptr_transport::CONNECT_TIMEOUT_SECS + after_dial;
        let flow = overlay.max(local);
        assert!(
            LINK_STREAM_FIRST_READ_TIMEOUT_SECS >= flow,
            "the first-read deadline ({LINK_STREAM_FIRST_READ_TIMEOUT_SECS} s) must cover \
             the longer link path: the overlay path ({overlay} s) and the local path \
             ({local} s)"
        );
    }

    /// The simple call deadline must stay above the longest legitimate
    /// service-side wait of a simple command.
    ///
    /// `point ping` holds the longest path. It waits at the dial gate of
    /// the Point. Then it dials: the dial walk and the handshake on the
    /// connected stream. A dial for a named network can dial twice, and
    /// one bound covers both dials. Then the ping probes run.
    /// Each probe carries its own reply timeout, and the handler waits
    /// one interval between two probes. All four bounds add up.
    /// `point paths` runs the same dial path with one probe, so the ping
    /// path covers it. The reverse path of `grant add` waits at the same
    /// gate, dials, and then waits for the answer of the peer. A network
    /// join runs alone under its own deadline.
    ///
    /// Falsification: set `CLIENT_REPLY_TIMEOUT_SECS` to 20 -> RED.
    /// Raise `lptr_daemon::PING_PROBE_TIMEOUT_SECS` to 9, so the ping
    /// path sums to 104 -> RED. Raise `lptr_daemon::NAMED_DIAL_DEADLINE`
    /// to 110 s, the time of two dials -> RED. Raise
    /// `lptr_daemon::GRANT_STREAM_ANSWER_SECS` to 30, so the grant path
    /// sums to 95 -> RED. The reverse grant waits at the gate once and
    /// never waits again. `grant add` reads its first reply under the
    /// first-read deadline of the link stream. That deadline covers the
    /// grant path too.
    #[test]
    fn reply_deadline_stays_above_the_service_bounds() {
        let join = lptr_daemon::NETWORK_JOIN_DEADLINE.as_secs();
        assert!(
            CLIENT_REPLY_TIMEOUT_SECS > join,
            "the reply deadline ({CLIENT_REPLY_TIMEOUT_SECS} s) must stay above \
             the network join deadline ({join} s)"
        );
        let probes =
            u64::from(lptr_secure::PING_PROBE_COUNT) * lptr_daemon::PING_PROBE_TIMEOUT_SECS;
        let intervals =
            u64::from(lptr_secure::PING_PROBE_COUNT - 1) * lptr_secure::PING_INTERVAL_MS / 1000;
        // The dial bound covers the walk and the handshake of each dial.
        let dial = lptr_daemon::NAMED_DIAL_DEADLINE.as_secs();
        assert!(
            dial >= lptr_daemon::DIAL_WALK_DEADLINE.as_secs() + lptr_secure::HANDSHAKE_TIMEOUT_SECS,
            "the dial bound ({dial} s) must cover one walk and one handshake"
        );
        let ping = lptr_daemon::DIAL_GATE_WAIT.as_secs() + dial + probes + intervals;
        assert!(
            CLIENT_REPLY_TIMEOUT_SECS > ping,
            "the reply deadline ({CLIENT_REPLY_TIMEOUT_SECS} s) must stay above \
             the complete ping path: the gate wait, the dial bound, \
             the probe timeouts, and the probe intervals ({ping} s)"
        );
        let grant =
            lptr_daemon::DIAL_GATE_WAIT.as_secs() + dial + lptr_daemon::GRANT_STREAM_ANSWER_SECS;
        assert!(
            CLIENT_REPLY_TIMEOUT_SECS > grant,
            "the reply deadline ({CLIENT_REPLY_TIMEOUT_SECS} s) must stay above \
             the reverse grant path: the gate wait, the dial bound, \
             and the answer bound ({grant} s)"
        );
        assert!(
            LINK_STREAM_FIRST_READ_TIMEOUT_SECS > grant,
            "the first read of `grant add` ({LINK_STREAM_FIRST_READ_TIMEOUT_SECS} s) \
             must stay above the reverse grant path ({grant} s)"
        );
    }

    /// The first-reply deadline of a terminal command stays above the
    /// open phase of the Service.
    ///
    /// A terminal command gets its first reply after the Service opens
    /// the terminal stream. The settle bound covers the gate waits, the
    /// dials, and the wait for the Session of another dial. Then the
    /// Session answers the stream open, and the gate of the Target
    /// answers. Each of the two answers has its own bound. All three
    /// bounds add up. Without the settle bound, the waits and dials of
    /// the Service chain to more than the deadline.
    ///
    /// Falsification: set `TERMINAL_FIRST_READ_TIMEOUT_SECS` to 150 ->
    /// RED. Raise `lptr_daemon::TERMINAL_SETTLE_DEADLINE` to 150 s, so
    /// the phase sums to 180 -> RED.
    #[test]
    fn terminal_first_read_deadline_covers_the_open_phase() {
        let settle = lptr_daemon::TERMINAL_SETTLE_DEADLINE.as_secs();
        let stream_open = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let gate_answer = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let first_answer = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let open = settle + stream_open + gate_answer + first_answer;
        assert_eq!(open, 150, "120 + 10 + 10 + 10");
        assert!(
            TERMINAL_FIRST_READ_TIMEOUT_SECS > open,
            "the first-reply deadline of a terminal command \
             ({TERMINAL_FIRST_READ_TIMEOUT_SECS} s) must stay above the open phase \
             and the first answer of the Target ({open} s)"
        );
    }

    /// The first-reply deadline of a files command stays above the open
    /// phase and the first message of the Target.
    ///
    /// Falsification: set `FILES_FIRST_READ_TIMEOUT_SECS` to 150. The
    /// sum of the four bounds then reaches the deadline, and the test
    /// goes RED.
    #[test]
    fn files_first_read_deadline_covers_the_open_phase() {
        let settle = lptr_daemon::TERMINAL_SETTLE_DEADLINE.as_secs();
        let stream_open = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let gate_answer = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let first_message = lptr_daemon::EXEC_ACK_BOUND.as_secs();
        let open = settle + stream_open + gate_answer + first_message;
        assert_eq!(open, 150, "120 + 10 + 10 + 10");
        assert!(
            FILES_FIRST_READ_TIMEOUT_SECS > open,
            "the first-reply deadline of a files command \
             ({FILES_FIRST_READ_TIMEOUT_SECS} s) must stay above the open phase \
             and the first message of the Target ({open} s)"
        );
    }

    /// Every terminal command reads its first reply under the terminal
    /// deadline. Another command keeps the deadline of a simple call.
    ///
    /// Falsification: drop `CMD_TERMINAL_LIST` from the terminal arm of
    /// `first_reply_deadline`. The assertion then goes RED.
    #[test]
    fn terminal_commands_get_the_terminal_deadline() {
        for cmd in [
            CMD_TERMINAL_EXEC,
            CMD_TERMINAL_NEW,
            CMD_TERMINAL_ATTACH,
            CMD_TERMINAL_LIST,
            CMD_TERMINAL_SHOW,
            CMD_TERMINAL_STOP,
        ] {
            assert_eq!(
                first_reply_deadline(cmd),
                Some(TERMINAL_FIRST_READ_TIMEOUT_SECS),
                "{cmd} reads its first reply under the terminal deadline"
            );
        }
        assert_eq!(
            first_reply_deadline(CMD_NETWORK_LIST),
            Some(CLIENT_REPLY_TIMEOUT_SECS),
            "a simple call keeps its deadline"
        );
    }

    /// Every request kind of the IPC surface has its listed deadline.
    ///
    /// The table names each kind of `REQUEST_KINDS` with its deadline.
    /// A kind that joins the surface must enter the table. A stream
    /// command thus never keeps the deadline of a simple call by an
    /// omission.
    ///
    /// Falsification: move `CMD_FILE_LS` to the simple arm of
    /// `first_reply_deadline`. Its row goes RED. Add a kind to
    /// `REQUEST_KINDS` without a row here: the name check goes RED.
    #[test]
    fn every_request_kind_has_its_listed_deadline() {
        const SIMPLE: Option<u64> = Some(CLIENT_REPLY_TIMEOUT_SECS);
        const TERMINAL: Option<u64> = Some(TERMINAL_FIRST_READ_TIMEOUT_SECS);
        const FILES: Option<u64> = Some(FILES_FIRST_READ_TIMEOUT_SECS);
        let listed: &[(&str, Option<u64>)] = &[
            (CMD_STATUS, SIMPLE),
            (CMD_SERVICE_INFO, SIMPLE),
            (CMD_SELF, SIMPLE),
            (CMD_DISCOVER, SIMPLE),
            (CMD_PING, SIMPLE),
            (CMD_PATHS, SIMPLE),
            (CMD_CONTROL_REQUEST, SIMPLE),
            (CMD_CONTROL_STATUS, SIMPLE),
            (CMD_CONTROL_CANCEL, SIMPLE),
            (CMD_CONTROL_LIST, SIMPLE),
            (CMD_GRANT_REQUESTS, SIMPLE),
            (CMD_GRANT_ALLOW, SIMPLE),
            (CMD_GRANT_DENY, SIMPLE),
            (CMD_GRANT_LIST, SIMPLE),
            (CMD_GRANT_SHOW, SIMPLE),
            (CMD_GRANT_ADD, SIMPLE),
            (CMD_GRANT_REVOKE, SIMPLE),
            (CMD_POINT_REMOVE, SIMPLE),
            (CMD_NETWORK_LIST, SIMPLE),
            (CMD_NETWORK_LOCAL, SIMPLE),
            (CMD_NETWORK_SHOW, SIMPLE),
            (CMD_NETWORK_PEERS, SIMPLE),
            (CMD_NETWORK_ADD, SIMPLE),
            // The lifecycle commands wait for the join deadline, the
            // Session close, and the stack close: 38 seconds at most.
            (CMD_NETWORK_SET, SIMPLE),
            (CMD_NETWORK_UP, SIMPLE),
            (CMD_NETWORK_DOWN, SIMPLE),
            (CMD_NETWORK_RECONNECT, SIMPLE),
            (CMD_NETWORK_REMOVE, SIMPLE),
            // The login URL comes inside the join deadline, so the
            // first update of a login comes within 25 seconds. The
            // logout waits the join deadline too.
            (CMD_NETWORK_LOGIN, SIMPLE),
            (CMD_NETWORK_LOGOUT, SIMPLE),
            (CMD_TERMINAL_EXEC, TERMINAL),
            (CMD_TERMINAL_NEW, TERMINAL),
            (CMD_TERMINAL_ATTACH, TERMINAL),
            (CMD_TERMINAL_LIST, TERMINAL),
            (CMD_TERMINAL_SHOW, TERMINAL),
            (CMD_TERMINAL_STOP, TERMINAL),
            (CMD_TERMINAL_RESULT, None),
            (CMD_HOLDER_RESTART, TERMINAL),
            (CMD_HOLDER_STOP, TERMINAL),
            (CMD_PROCESS_LIST, SIMPLE),
            (CMD_PROCESS_SHOW, SIMPLE),
            (CMD_PROCESS_STOP, SIMPLE),
            (CMD_CLIPBOARD_GET, TERMINAL),
            (CMD_CLIPBOARD_SET, TERMINAL),
            (CMD_CLIPBOARD_WATCH, TERMINAL),
            (CMD_FILE_LS, FILES),
            (CMD_FILE_STAT, FILES),
            (CMD_FILE_CAT, FILES),
            (CMD_FILE_GET, FILES),
            (CMD_FILE_PUT, FILES),
            (CMD_FILE_MKDIR, FILES),
            (CMD_FILE_TOUCH, FILES),
            (CMD_FILE_MV, FILES),
            (CMD_FILE_RM, FILES),
            (CMD_AGENT_LIST, FILES),
            (CMD_AGENT_SHOW, FILES),
            (CMD_AGENT_ADD, FILES),
            (CMD_AGENT_SET, FILES),
            (CMD_AGENT_REMOVE, FILES),
            (CMD_AGENT_SESSION_NEW, TERMINAL),
            (CMD_AGENT_SESSION_ATTACH, TERMINAL),
            (CMD_AGENT_SESSION_LIST, TERMINAL),
            (CMD_AGENT_SESSION_SHOW, TERMINAL),
            (CMD_AGENT_SESSION_SEND, TERMINAL),
            (CMD_AGENT_SESSION_INTERRUPT, TERMINAL),
            (CMD_AGENT_SESSION_STOP, TERMINAL),
            // The snapshot of a watch is its first reply; no deadline follows it.
            (CMD_WATCH, SIMPLE),
        ];
        let mut surface: Vec<&str> = REQUEST_KINDS.to_vec();
        let mut names: Vec<&str> = listed.iter().map(|(cmd, _)| *cmd).collect();
        surface.sort_unstable();
        names.sort_unstable();
        assert_eq!(surface, names, "the table names each request kind once");
        for (cmd, deadline) in listed {
            assert_eq!(
                first_reply_deadline(cmd),
                *deadline,
                "the deadline of {cmd}"
            );
        }
    }

    /// Each terminal command of the IPC surface has its listed deadline.
    ///
    /// Six terminal commands wait 180 seconds for their first reply.
    /// `terminal result` has no deadline. `ping` keeps 90 seconds. A
    /// terminal command that the surface adds must enter this list.
    ///
    /// Falsification: give `terminal result` the deadline of a simple
    /// call in `first_reply_deadline`. The assertion then goes RED.
    #[test]
    fn every_terminal_command_has_its_listed_deadline() {
        let listed = [
            (CMD_TERMINAL_EXEC, Some(180)),
            (CMD_TERMINAL_NEW, Some(180)),
            (CMD_TERMINAL_ATTACH, Some(180)),
            (CMD_TERMINAL_LIST, Some(180)),
            (CMD_TERMINAL_SHOW, Some(180)),
            (CMD_TERMINAL_STOP, Some(180)),
            (CMD_TERMINAL_RESULT, None),
        ];
        let mut surface: Vec<&str> = REQUEST_KINDS
            .iter()
            .copied()
            .filter(|kind| kind.starts_with("terminal_"))
            .collect();
        let mut names: Vec<&str> = listed.iter().map(|(cmd, _)| *cmd).collect();
        surface.sort_unstable();
        names.sort_unstable();
        assert_eq!(surface, names, "the list names each terminal command");
        for (cmd, deadline) in listed {
            assert_eq!(first_reply_deadline(cmd), deadline, "the deadline of {cmd}");
        }
        assert_eq!(first_reply_deadline(CMD_PING), Some(90), "ping keeps 90 s");
    }

    /// Each clipboard command opens its stream on the path of a terminal
    /// command. It therefore reads its first reply under that deadline.
    ///
    /// Falsification: drop the clipboard arm of `first_reply_deadline`.
    /// The assertion goes RED with 90 s.
    ///
    /// The clipboard commands wait 180 seconds, as the terminal commands do.
    #[test]
    fn every_clipboard_command_has_the_terminal_deadline() {
        let mut surface: Vec<&str> = REQUEST_KINDS
            .iter()
            .copied()
            .filter(|kind| kind.starts_with("clipboard_"))
            .collect();
        surface.sort_unstable();
        assert_eq!(
            surface,
            [CMD_CLIPBOARD_GET, CMD_CLIPBOARD_SET, CMD_CLIPBOARD_WATCH]
        );
        for cmd in surface {
            assert_eq!(
                first_reply_deadline(cmd),
                Some(180),
                "the deadline of {cmd}"
            );
        }
    }

    /// Each files command of the IPC surface has its listed deadline.
    ///
    /// A files command opens its stream on the open path of a terminal
    /// command. Its first reply therefore waits 180 seconds. The bounds
    /// of the Service take 150 seconds of that, and 30 seconds are the
    /// margin. A files command that the surface adds must enter this
    /// list.
    ///
    /// Falsification: drop `CMD_FILE_STAT` from the files arm of
    /// `first_reply_deadline`. The assertion then goes RED.
    #[test]
    fn every_files_command_has_its_listed_deadline() {
        let listed = [
            (CMD_FILE_LS, Some(180)),
            (CMD_FILE_STAT, Some(180)),
            (CMD_FILE_CAT, Some(180)),
            (CMD_FILE_GET, Some(180)),
            (CMD_FILE_PUT, Some(180)),
            (CMD_FILE_MKDIR, Some(180)),
            (CMD_FILE_TOUCH, Some(180)),
            (CMD_FILE_MV, Some(180)),
            (CMD_FILE_RM, Some(180)),
        ];
        let mut surface: Vec<&str> = REQUEST_KINDS
            .iter()
            .copied()
            .filter(|kind| kind.starts_with("file_"))
            .collect();
        let mut names: Vec<&str> = listed.iter().map(|(cmd, _)| *cmd).collect();
        surface.sort_unstable();
        names.sort_unstable();
        assert_eq!(surface, names, "the list names each files command");
        for (cmd, deadline) in listed {
            assert_eq!(first_reply_deadline(cmd), deadline, "the deadline of {cmd}");
        }
    }

    /// One service that reads the request and then stays silent.
    ///
    /// The call binds the socket of the data directory and waits for
    /// one client. It holds the connection open and sends nothing.
    fn serve_silent(dir: &Path) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(dir.join("lptr.sock")).expect("the socket must bind");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("the client must connect");
            let _request: ClientMsg = read_msg(&mut stream).await.expect("the request must read");
            tokio::time::sleep(Duration::from_secs(3600)).await;
            drop(stream);
        })
    }

    /// Each call waits the deadline of its command for the first reply.
    ///
    /// A silent service holds a terminal list, a terminal exec, and a
    /// network list. The two terminal commands end at the terminal
    /// deadline. The network list ends at the deadline of a simple call.
    /// A simple call of `terminal result` ends at that deadline too: a
    /// simple call never waits with no bound. The error names the
    /// deadline that the call used. The clock of the test is paused, so
    /// the test takes no real time.
    ///
    /// Falsification: let `call_with_params` or `call_stream` take the
    /// deadline of a simple call. That call then names 90 seconds, and
    /// the test goes RED. Let `call_with_params` wait with no bound for
    /// a command with no first-reply deadline. The result case then
    /// ends with the lost connection, and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn each_call_waits_the_deadline_of_its_command() {
        let cases = [
            (CMD_TERMINAL_LIST, false, TERMINAL_FIRST_READ_TIMEOUT_SECS),
            (CMD_TERMINAL_EXEC, true, TERMINAL_FIRST_READ_TIMEOUT_SECS),
            (CMD_NETWORK_LIST, false, CLIENT_REPLY_TIMEOUT_SECS),
            (CMD_TERMINAL_RESULT, false, CLIENT_REPLY_TIMEOUT_SECS),
        ];
        for (cmd, stream, deadline) in cases {
            let dir = tempfile::TempDir::new().expect("the data directory must exist");
            let service = serve_silent(dir.path());
            let started = tokio::time::Instant::now();
            let waited = if stream {
                call_stream(dir.path(), cmd, &[], |_| Ok(()), None)
                    .await
                    .map(|_| ())
            } else {
                call_with_params(dir.path(), cmd, &[]).await.map(|_| ())
            };
            assert!(
                matches!(waited, Err(ClientError::NoReply(secs)) if secs == deadline),
                "{cmd} must wait {deadline} s for its first reply: {waited:?}"
            );
            assert!(
                started.elapsed() >= Duration::from_secs(deadline),
                "{cmd} waits its whole deadline"
            );
            service.abort();
        }
    }

    /// The first reply of a stream has a deadline, and a later reply has
    /// none.
    ///
    /// The service sends the first update at once. It then stays silent
    /// for longer than the first-reply deadline, and it sends the final.
    /// The client reads the final. The clock of the test is paused, so
    /// the test takes no real time.
    ///
    /// Falsification: apply the first-reply deadline to every read in
    /// `stream_with`. The silent wait then ends with no reply, and the
    /// test goes RED.
    #[tokio::test(start_paused = true)]
    async fn stream_reply_has_no_deadline_after_the_first_message() {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let silence = Duration::from_secs(TERMINAL_FIRST_READ_TIMEOUT_SECS * 2);
        let service = serve_stream(dir.path(), move |mut stream| async move {
            tokio::time::sleep(silence).await;
            let _ = write_msg(&mut stream, &ServerMsg::ok_empty()).await;
        });

        let end = call_stream(dir.path(), "terminal_exec", &[], |_| Ok(()), None).await;
        assert!(
            matches!(end, Ok(StreamEnd::Final(None))),
            "the client must wait for the final after the first update: {end:?}"
        );
        service.await.expect("the service task must finish");
    }

    /// A byte source that reports when its reads passed a mark.
    ///
    /// The wrapper counts the bytes that the reads of the client took.
    /// It sends its signal in the poll that reaches the mark. The signal
    /// thus proves that the read future holds those bytes.
    struct ReadProgress<R> {
        /// The real reader.
        inner: R,
        /// The bytes that the reads took so far.
        seen: usize,
        /// The count that sends the signal.
        mark: usize,
        /// The signal; it goes once.
        reached: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ReadProgress<R> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let polled = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            this.seen += buf.filled().len() - before;
            if this.seen >= this.mark
                && let Some(reached) = this.reached.take()
            {
                let _ = reached.send(());
            }
            polled
        }
    }

    /// A stop between the length and the payload of a frame keeps the
    /// frame.
    ///
    /// The service sends the first update, then the first two bytes of
    /// the final, and waits. The reader of the client signals when its
    /// reads took those two bytes. The stop comes only after that
    /// signal, so it always lands inside the frame. The client sends the
    /// stop input. The service writes the rest of the frame only after
    /// it read that input. The client reads on, so the final arrives
    /// whole. The end is the final with the stop sent. No fixed sleep
    /// orders the case.
    ///
    /// Falsification: in `read_stream`, create a new read after the stop
    /// input, as before. The new read then takes the payload bytes as a
    /// length, the final never decodes, and the assertion goes RED.
    #[tokio::test]
    async fn a_stop_between_the_parts_of_a_frame_keeps_the_frame() {
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let service = serve_stream(dir.path(), move |mut stream| async move {
            let frame = encode_frame(&ServerMsg::ok_empty()).expect("the final must encode");
            stream
                .write_all(&frame[..2])
                .await
                .expect("the first part must go out");
            // The rest of the frame follows the stop input of the client.
            let input: ClientMsg =
                tokio::time::timeout(Duration::from_secs(10), read_msg(&mut stream))
                    .await
                    .expect("the stop input must come")
                    .expect("the stop input must read");
            assert!(
                matches!(input, ClientMsg::Input { .. }),
                "the client sends the stop input"
            );
            stream
                .write_all(&frame[2..])
                .await
                .expect("the second part must go out");
            // The service keeps the connection open past the end of the
            // read. The end of the connection thus never ends the call.
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        // The mark is the whole first update and two bytes of the final.
        let update = ServerMsg::Update {
            body: encode_body(&"started").expect("the update must encode"),
        };
        let mark = encode_frame(&update).expect("the update must encode").len() + 2;
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if reached_rx.await.is_ok() {
                let _ = stop_tx.send(());
            }
        });
        let (reader, mut writer) = open_connection(dir.path())
            .await
            .expect("the client must connect");
        send_request(&mut writer, CMD_FILE_RM, &[])
            .await
            .expect("the request must go out");
        let mut reader = ReadProgress {
            inner: reader,
            seen: 0,
            mark,
            reached: Some(reached_tx),
        };
        let end = read_stream(
            &mut reader,
            &mut writer,
            |_| Ok(()),
            Some(stop_rx),
            first_reply_deadline(CMD_FILE_RM),
            Some(Duration::from_secs(10)),
        )
        .await;
        // The stop goes only after the signal, so a sent stop proves the
        // order.
        assert!(
            reader.reached.is_none(),
            "the reads took two bytes of the final before the stop"
        );
        assert!(
            matches!(
                end,
                Ok(StoppableEnd {
                    end: StreamEnd::Final(None),
                    stop_sent: true,
                })
            ),
            "the final reads whole after the stop: {end:?}"
        );
        service.abort();
    }

    /// A result read has no deadline, also for its first reply.
    ///
    /// The service reads the request of `terminal result`. It then stays
    /// silent for twice the terminal deadline, and it sends the final.
    /// The client reads that final. The clock of the test is paused, so
    /// the test takes no real time.
    ///
    /// Falsification: give `terminal result` the deadline of a simple
    /// call in `first_reply_deadline`. The read then ends with no reply,
    /// and the test goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_result_read_waits_for_a_silent_service() {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let silence = Duration::from_secs(TERMINAL_FIRST_READ_TIMEOUT_SECS * 2);
        let listener =
            UnixListener::bind(dir.path().join("lptr.sock")).expect("the socket must bind");
        let service = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("the client must connect");
            let _request: ClientMsg = read_msg(&mut stream).await.expect("the request must read");
            tokio::time::sleep(silence).await;
            let _ = write_msg(&mut stream, &ServerMsg::ok_empty()).await;
        });

        let started = tokio::time::Instant::now();
        let end = call_stream(dir.path(), CMD_TERMINAL_RESULT, &[], |_| Ok(()), None).await;
        assert!(
            matches!(end, Ok(StreamEnd::Final(None))),
            "the result read must wait for the final: {end:?}"
        );
        assert!(
            started.elapsed() >= silence,
            "the result read waits through the silence"
        );
        service.await.expect("the service task must finish");
    }

    /// Only a missing socket and a refused connection read as no
    /// service. A connect past its bound, a full backlog (`EAGAIN`), and
    /// another connect error read as a service that may run. A connect
    /// error gives `Busy` and keeps its cause in one `debug` line. A real socket
    /// file without a listener refuses the connection.
    ///
    /// The clock is paused, so the bound of the connect passes at once.
    ///
    /// Falsification: map `Err(_)` of the bound to `NoService` in
    /// `connect_outcome`. The timeout assertion goes RED. Map a connect
    /// error to `ClientError::Io` again. The busy assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn only_a_missing_or_refused_socket_reads_as_no_service() {
        use std::io::{Error, ErrorKind};
        let refused = connect_outcome::<()>(Ok(Err(Error::from(ErrorKind::ConnectionRefused))));
        assert!(
            matches!(refused, Err(ClientError::NoService)),
            "{refused:?}"
        );
        let missing = connect_outcome::<()>(Ok(Err(Error::from(ErrorKind::NotFound))));
        assert!(
            matches!(missing, Err(ClientError::NoService)),
            "{missing:?}"
        );

        for (case, error) in [
            ("a full backlog", Error::from_raw_os_error(libc::EAGAIN)),
            (
                "another connect error",
                Error::from(ErrorKind::PermissionDenied),
            ),
        ] {
            let cause = error.to_string();
            let (outcome, lines) =
                lptr_log::capture::lines(|| connect_outcome::<()>(Ok(Err(error))));
            assert!(
                matches!(outcome, Err(ClientError::Busy)),
                "{case} is a busy service: {outcome:?}"
            );
            let lines: Vec<(&str, String)> = lines
                .into_iter()
                .map(|(level, text)| (level.as_str(), text))
                .collect();
            assert_eq!(
                lines,
                [(
                    "DEBUG",
                    format!("connect to the service socket failed: {cause}")
                )],
                "{case} keeps its cause at debug"
            );
        }
        let elapsed = tokio::time::timeout(
            Duration::from_secs(CLIENT_CONNECT_TIMEOUT_SECS),
            std::future::pending::<std::io::Result<()>>(),
        )
        .await;
        let timed_out = connect_outcome(elapsed);
        assert!(
            matches!(timed_out, Err(ClientError::NoReply(secs)) if secs == CLIENT_CONNECT_TIMEOUT_SECS),
            "a connect past its bound is no stopped service: {timed_out:?}"
        );

        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        drop(std::os::unix::net::UnixListener::bind(dir.path().join("lptr.sock")).unwrap());
        let stale = connect(dir.path()).await;
        assert!(matches!(stale, Err(ClientError::NoService)), "{stale:?}");
    }
}
