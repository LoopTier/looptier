//! Unix domain socket IPC server.
//!
//! The server binds `<data-dir>/lptr.sock`, accepts one command per
//! connection, and routes to the handler. It enforces peer UID checks,
//! connection caps, pre-request timeouts, and bounded writes.

use crate::{
    Daemon, DaemonError, SessionCmd, StreamEvent, StreamHandle, StreamMsg, decode_stream_msg,
    router,
};
use lptr_cap_terminal::holder::socket::CloseWatch;
use lptr_ipc::*;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

/// The socket file name inside the data directory.
const SOCKET_NAME: &str = "lptr.sock";

/// The lock file name inside the data directory.
const LOCK_NAME: &str = "lptr.lock";

/// Acquire the exclusive service lock.
///
/// Opens `<data-dir>/lptr.lock` and takes an exclusive advisory lock.
/// Returns the open file handle (the lock is held for the handle lifetime).
/// When another instance holds the lock, returns `DaemonError::LockHeld`.
pub fn acquire_lock(data_dir: &Path) -> Result<fs::File, DaemonError> {
    let lock_path = data_dir.join(LOCK_NAME);
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| DaemonError::Io {
            context: format!("open lock file {}", lock_path.display()),
            source: e,
        })?;

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(e) => match e {
            std::fs::TryLockError::WouldBlock => Err(DaemonError::LockHeld),
            std::fs::TryLockError::Error(io_err) => Err(DaemonError::Io {
                context: format!("lock file {}", lock_path.display()),
                source: io_err,
            }),
        },
    }
}

/// Set the data directory permissions to 0700 (owner-only access).
pub fn ensure_dir_permissions(data_dir: &Path) -> Result<(), DaemonError> {
    fs::create_dir_all(data_dir).map_err(|e| DaemonError::Io {
        context: format!("create data directory {}", data_dir.display()),
        source: e,
    })?;
    fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)).map_err(|e| DaemonError::Io {
        context: format!("set permissions on {}", data_dir.display()),
        source: e,
    })
}

/// Bind the IPC socket.
///
/// Removes a stale socket file (safe only under the exclusive lock), then
/// binds the Unix listener and sets socket permissions to 0600.
pub fn bind_ipc_socket(data_dir: &Path) -> Result<UnixListener, DaemonError> {
    let sock_path = data_dir.join(SOCKET_NAME);

    // Remove a stale socket from a previous crash. This runs only after
    // the exclusive lock is acquired, so two racing starts cannot both
    // remove-and-bind.
    if sock_path.exists() {
        fs::remove_file(&sock_path).map_err(|e| DaemonError::Io {
            context: format!("remove stale socket {}", sock_path.display()),
            source: e,
        })?;
    }

    let listener = UnixListener::bind(&sock_path).map_err(|e| DaemonError::Io {
        context: format!("bind IPC socket {}", sock_path.display()),
        source: e,
    })?;

    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        DaemonError::Io {
            context: format!("set socket permissions {}", sock_path.display()),
            source: e,
        }
    })?;

    Ok(listener)
}

/// Remove the IPC socket file during shutdown.
pub fn remove_socket(data_dir: &Path) {
    let sock_path = data_dir.join(SOCKET_NAME);
    let _ = fs::remove_file(&sock_path);
}

/// Return the socket path for the given data directory.
pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SOCKET_NAME)
}

/// The IPC server state shared across connection tasks.
pub struct IpcServer {
    /// The daemon state.
    daemon: Arc<Daemon>,
    /// Connection semaphore (limits concurrent connections).
    semaphore: Arc<Semaphore>,
    /// Active connection count (for status reporting).
    active_connections: Arc<AtomicUsize>,
    /// The UID that the service runs as. Connections from a different UID
    /// are rejected.
    service_uid: u32,
    /// Pre-request timeout in seconds. Defaults to
    /// [`PRE_REQUEST_TIMEOUT_SECS`]. Override with
    /// [`with_pre_request_timeout`](Self::with_pre_request_timeout) for
    /// tests.
    pre_request_timeout_secs: u64,
}

impl IpcServer {
    /// Create a new IPC server.
    ///
    /// The `service_uid` parameter is the expected peer UID. Pass the real
    /// UID for production; inject a test UID for unit tests.
    pub fn new(daemon: Arc<Daemon>, service_uid: u32) -> Self {
        Self {
            daemon,
            semaphore: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            service_uid,
            pre_request_timeout_secs: PRE_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Override the pre-request timeout (for tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_pre_request_timeout(mut self, secs: u64) -> Self {
        self.pre_request_timeout_secs = secs;
        self
    }

    /// Handle one accepted IPC connection.
    ///
    /// Checks the peer UID, enforces the pre-request timeout, reads the
    /// request, routes to the handler, and sends the reply.
    pub async fn handle_connection(&self, stream: UnixStream) {
        // Check the peer UID.
        match stream.peer_cred() {
            Ok(cred) => {
                if cred.uid() != self.service_uid {
                    // Different UID: close the connection without a reply.
                    return;
                }
            }
            Err(_) => {
                // Cannot determine the peer UID: close the connection.
                return;
            }
        }

        // Acquire a connection permit.
        let permit = match self.semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                // Connection cap reached: close the connection.
                return;
            }
        };

        self.active_connections.fetch_add(1, Ordering::Relaxed);

        let daemon = Arc::clone(&self.daemon);
        let active = Arc::clone(&self.active_connections);
        let timeout_secs = self.pre_request_timeout_secs;

        tokio::spawn(async move {
            let result = handle_one_request(&daemon, stream, timeout_secs).await;
            if let Err(e) = result {
                lptr_log::emit!(lptr_log::catalog::IPC_CONNECTION_ERROR, error = e);
            }
            active.fetch_sub(1, Ordering::Relaxed);
            drop(permit);
        });
    }
}

/// Timeout for a single reply write in seconds. A stalled reader that
/// cannot accept data within this window causes that connection to close.
/// Other connections are unaffected.
///
/// The bound covers a one-reply command. A streaming reply carries no
/// such bound. A client that reads slowly holds the credit of the
/// Target instead. The connection then stays open.
pub const WRITE_STALL_TIMEOUT_SECS: u64 = 10;

/// Write one length-prefixed message to a writer with a per-write stall
/// timeout. The size cap is enforced by [`encode_frame`] (which rejects
/// payloads above [`MAX_MESSAGE_SIZE`]).
///
/// Returns `CodecError` when the message exceeds the protocol cap or
/// when the write stalls beyond [`WRITE_STALL_TIMEOUT_SECS`].
///
/// The frame comes from [`encode_server_frame`], so a `final` names the
/// build of this Service.
pub(crate) async fn timed_write_msg(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    value: &ServerMsg,
) -> Result<(), CodecError> {
    let frame = encode_server_frame(value)?;
    let timeout = tokio::time::Duration::from_secs(WRITE_STALL_TIMEOUT_SECS);
    match tokio::time::timeout(timeout, writer.write_all(&frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(CodecError::Io(e)),
        Err(_) => Err(CodecError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "write stall timeout: the client is not reading",
        ))),
    }
}

/// Write one message of the Service with no deadline.
///
/// The last message of a stream goes here, such as the `final` at the end
/// of a watch. A slow client then holds the credit of the Target, as the
/// stream did. The frame comes from [`encode_server_frame`], so a `final`
/// names the build of this Service.
pub(crate) async fn write_server_msg(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    value: &ServerMsg,
) -> Result<(), CodecError> {
    let frame = encode_server_frame(value)?;
    writer.write_all(&frame).await.map_err(CodecError::Io)
}

/// Encode one message of the Service as a frame.
///
/// A `final` gets the build text of this Service ([`service_build`]) when
/// it names none. The timed writer and the untimed writer both encode
/// here. Each `final` that the Service writes thus names the build.
fn encode_server_frame(value: &ServerMsg) -> Result<Vec<u8>, CodecError> {
    match value {
        ServerMsg::Final {
            ok,
            result,
            error,
            build: None,
        } => encode_frame(&ServerMsg::Final {
            ok: *ok,
            result: result.clone(),
            error: error.clone(),
            build: service_build().map(String::into_boxed_str),
        }),
        _ => encode_frame(value),
    }
}

/// The variable that sets the build text of the `final` messages in a
/// test build. An empty value sends no build text. Only a build with the
/// `test-util` feature reads it.
#[cfg(feature = "test-util")]
pub const SERVICE_BUILD_VAR: &str = "LPTR_TEST_SERVICE_BUILD";

/// The build text that each `final` of this Service names.
///
/// It is the build text of this binary. A test build can set another
/// text, or none, with [`SERVICE_BUILD_VAR`].
fn service_build() -> Option<String> {
    #[cfg(feature = "test-util")]
    if let Some(value) = std::env::var_os(SERVICE_BUILD_VAR) {
        let value = value.to_string_lossy();
        return (!value.is_empty()).then(|| value.into_owned());
    }
    Some(lptr_build::BUILD.to_string())
}

/// Wipe a borrowed buffer at the drop of the guard.
///
/// The guard stands for the whole handling of one request. A return, an
/// error, and the drop of the future all drop it. The bytes are thus
/// wiped on every path.
struct WipeOnDrop<'a>(&'a mut Vec<u8>);

impl Drop for WipeOnDrop<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.as_mut_slice().zeroize();
    }
}

/// Handle one request-reply exchange on an IPC connection.
async fn handle_one_request(
    daemon: &Arc<Daemon>,
    stream: UnixStream,
    timeout_secs: u64,
) -> Result<(), CodecError> {
    let (reader, writer) = stream.into_split();
    let mut frame = Vec::new();
    serve_request(daemon, &mut frame, reader, writer, timeout_secs).await
}

/// Read one request into `frame`, and serve it.
///
/// The frame holds the bytes of the request, and the params of a login
/// hold its key. A guard wipes the frame on every path ([`WipeOnDrop`]).
/// The decoded params get a `Zeroizing` owner at the decode. A partial
/// frame, a decode error, a version error, and the drop of the future
/// thus wipe both copies. After a good decode the frame is wiped and
/// released at once. A frame with an indefinite-length string is refused
/// before the decode ([`lptr_ipc::refuse_indefinite_strings`]).
async fn serve_request(
    daemon: &Arc<Daemon>,
    frame: &mut Vec<u8>,
    mut reader: tokio::net::unix::OwnedReadHalf,
    mut writer: tokio::net::unix::OwnedWriteHalf,
    timeout_secs: u64,
) -> Result<(), CodecError> {
    let frame = WipeOnDrop(frame);
    let timeout = tokio::time::Duration::from_secs(timeout_secs);
    match tokio::time::timeout(timeout, lptr_ipc::read_frame_into(&mut reader, frame.0)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(CodecError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pre-request timeout",
            )));
        }
    }
    // The decoder joins the chunks of an indefinite-length string in a
    // plain buffer. The frame is refused before the decode, as a
    // malformed frame is: the connection closes without a reply.
    lptr_ipc::refuse_indefinite_strings(frame.0)?;
    let request: ClientMsg = lptr_ipc::decode_body(frame.0)?;
    // The request lives on in its decoded form. The frame is wiped and
    // released now, so a long flow keeps no copy of it. The guard stays
    // for the early returns above.
    {
        use zeroize::Zeroize;
        frame.0.zeroize();
        frame.0.clear();
        frame.0.shrink_to_fit();
    }

    match request {
        ClientMsg::Request { v, cmd, params } => {
            let params = zeroize::Zeroizing::new(params);
            if let Some(err_msg) = router::check_version(v) {
                timed_write_msg(&mut writer, &err_msg).await?;
                return Ok(());
            }

            if cmd == CMD_GRANT_ALLOW {
                handle_grant_allow_flow(daemon, &params, &mut reader, &mut writer).await?;
            } else if cmd == CMD_CONTROL_REQUEST {
                handle_control_request_flow(daemon, &params, &mut reader, &mut writer).await?;
            } else if cmd == CMD_GRANT_ADD {
                handle_grant_add_flow(daemon, &params, &mut reader, &mut writer).await?;
            } else if cmd == CMD_TERMINAL_EXEC {
                handle_terminal_exec_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_CLIPBOARD_GET {
                crate::clipboard::handle_get_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_CLIPBOARD_SET {
                crate::clipboard::handle_set_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_CLIPBOARD_WATCH {
                crate::clipboard::handle_watch_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_TERMINAL_RESULT {
                handle_terminal_result_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_NETWORK_LOGIN {
                router::handle_network_login_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_WATCH {
                crate::watch::handle_watch_flow(daemon, &params, reader, &mut writer).await?;
            } else if cmd == CMD_FILE_LS
                || cmd == CMD_FILE_STAT
                || cmd == CMD_FILE_CAT
                || cmd == CMD_FILE_GET
                || cmd == CMD_FILE_PUT
                || cmd == CMD_FILE_MKDIR
                || cmd == CMD_FILE_TOUCH
                || cmd == CMD_FILE_MV
                || cmd == CMD_FILE_RM
            {
                handle_files_flow(daemon, &cmd, &params, reader, &mut writer).await?;
            } else if cmd == CMD_TERMINAL_NEW
                || cmd == CMD_TERMINAL_ATTACH
                || cmd == CMD_TERMINAL_LIST
                || cmd == CMD_TERMINAL_SHOW
                || cmd == CMD_TERMINAL_STOP
            {
                handle_terminal_session_flow(daemon, &cmd, &params, reader, &mut writer).await?;
            } else if cmd == CMD_HOLDER_STOP {
                let reply = handle_holder_stop(daemon, &params).await;
                timed_write_msg(&mut writer, &reply).await?;
            } else if cmd == CMD_HOLDER_RESTART {
                let reply = handle_holder_restart(daemon, &params).await;
                timed_write_msg(&mut writer, &reply).await?;
            } else if cmd == CMD_AGENT_LIST
                || cmd == CMD_AGENT_SHOW
                || cmd == CMD_AGENT_ADD
                || cmd == CMD_AGENT_SET
                || cmd == CMD_AGENT_REMOVE
            {
                handle_agent_flow(daemon, &cmd, &params, &mut writer).await?;
            } else if cmd == CMD_AGENT_SESSION_NEW
                || cmd == CMD_AGENT_SESSION_ATTACH
                || cmd == CMD_AGENT_SESSION_LIST
                || cmd == CMD_AGENT_SESSION_SHOW
                || cmd == CMD_AGENT_SESSION_SEND
                || cmd == CMD_AGENT_SESSION_INTERRUPT
                || cmd == CMD_AGENT_SESSION_STOP
            {
                handle_agent_session_flow(daemon, &cmd, &params, reader, &mut writer).await?;
            } else {
                let reply = router::route(daemon, &cmd, &params).await;
                timed_write_msg(&mut writer, &reply).await?;
            }
        }
        ClientMsg::Input { .. } => {
            return Err(CodecError::CborDecode {
                detail: "unexpected input message".to_string(),
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// The exec relay
// ---------------------------------------------------------------------------

/// How long the Service waits for the reason of an ended Session.
///
/// The task of a Session releases its streams before it records the
/// reason of its end. A command that loses its stream therefore reads
/// the Session again inside this bound.
const EXEC_END_REASON_BOUND: tokio::time::Duration = tokio::time::Duration::from_millis(500);

/// How long one read of the reason of a Session waits.
///
/// A Session that ended answers from its own record, without its task.
/// A Session that still runs answers its probe on the wire. This bound
/// keeps one read short, so the lookup can read again.
const EXEC_END_REASON_STEP: tokio::time::Duration = tokio::time::Duration::from_millis(25);

/// How long a command waits for the Session of another command.
///
/// The dial of the first command runs the handshake and the admission.
/// The bound covers that work on a slow host.
const EXEC_DIAL_WAIT: tokio::time::Duration = tokio::time::Duration::from_secs(30);

/// What the client of an exec asks for.
enum ExecClient {
    /// The client asks the Target to end the command.
    Stop,
    /// The client is gone.
    Gone,
}

/// Read the input messages of one exec client.
///
/// The task owns the read half of the connection. No message of the
/// client is lost between two turns. The task ends at the first stop.
/// It also ends at the end of the connection, and at a message that
/// does not decode.
async fn read_exec_client(
    mut reader: tokio::net::unix::OwnedReadHalf,
    actions: tokio::sync::mpsc::Sender<ExecClient>,
) {
    loop {
        let message: Result<ClientMsg, CodecError> = read_msg(&mut reader).await;
        let action = match message {
            Ok(ClientMsg::Input { body }) => match decode_body::<StopInput>(&body) {
                Ok(input) if input.stop => ExecClient::Stop,
                // Every other input body carries no ask of this flow.
                _ => continue,
            },
            // A request in the middle of a flow, and every failed read,
            // end the client of this flow.
            Ok(ClientMsg::Request { .. }) | Err(_) => ExecClient::Gone,
        };
        let stop = matches!(action, ExecClient::Stop);
        if actions.send(action).await.is_err() || stop {
            return;
        }
    }
}

/// The longest error code that a peer may name.
///
/// The codes of the protocol are short words. The bound holds every
/// one of them, with room for a code of a later version.
const MAX_PEER_CODE_LEN: usize = 64;

/// The detail of an error code that this Point cannot read.
const UNREADABLE_PEER_CODE: &str = "unreadable code";

/// Return the detail of an error code that a peer sent.
///
/// The Service of a peer names the code of a refusal. An honest peer
/// sends a word of the protocol: lowercase ASCII letters, digits, and
/// the underscore, up to [`MAX_PEER_CODE_LEN`] characters. The line of
/// the owner then names that word.
///
/// Every other value takes one fixed detail. A long value and a
/// control character therefore never leave this function.
pub(crate) fn peer_code_detail(code: &str) -> String {
    let readable = !code.is_empty()
        && code.len() <= MAX_PEER_CODE_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if readable {
        code.to_string()
    } else {
        UNREADABLE_PEER_CODE.to_string()
    }
}

/// Map the answer of the gate to a stream of one capability to the error
/// of the client.
///
/// The `no_provider` line names the capability that the command asked
/// for.
fn stream_refusal(code: &str, capability: crate::Capability) -> IpcError {
    match code {
        ERR_NO_GRANT => IpcError::simple(ERR_NO_GRANT, "error-no-grant"),
        // The retry met the drain again. The command reads a lost
        // Session, as for every other stream failure.
        ERR_SESSION_DRAINING => IpcError::simple(ERR_SESSION_LOST, "error-session-lost"),
        ERR_NO_PROVIDER => {
            let mut args = BTreeMap::new();
            args.insert("capability".to_string(), capability.as_wire().to_string());
            IpcError::with_args(ERR_NO_PROVIDER, "error-no-provider", args)
        }
        other => {
            // The peer names this code. The detail therefore takes the
            // word of an honest peer, or one fixed text.
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), peer_code_detail(other));
            IpcError::with_args("internal_error", "error-internal", args)
        }
    }
}

/// The error of a Session that ended under a running command.
pub(crate) fn exec_session_lost() -> ServerMsg {
    ServerMsg::err(IpcError::simple(ERR_SESSION_LOST, "error-session-lost"))
}

/// Map a failed stream of a Session to the error of the client.
///
/// A peer that holds no record of this Point refuses it after the
/// handshake. That refusal carries the line of the ping command, and
/// never the line of a lost connection.
async fn stream_error_msg(
    error: crate::StreamError,
    session: &crate::session_lifecycle::SessionRequest,
) -> ServerMsg {
    match error {
        crate::StreamError::PeerRejected => {
            router::dial_error_to_msg(crate::DialError::PeerRejected)
        }
        crate::StreamError::DialFailed { detail } => {
            router::dial_error_to_msg(crate::DialError::ConnectFailed(detail))
        }
        crate::StreamError::SessionEnded | crate::StreamError::Refused { .. } => {
            session_end_msg(session).await
        }
    }
}

/// What one Session reports about its own end.
enum SessionReason {
    /// The Session ended with this failure.
    Failure(crate::ProbeFailure),
    /// The Session still answers its probe.
    Alive,
    /// The Session carries no answer yet.
    Unknown,
}

/// Read the reason of the end of one Session.
///
/// The call waits [`EXEC_END_REASON_STEP`] for the answer, and no
/// longer. A Session that ended answers from its own record.
async fn session_reason(session: &crate::session_lifecycle::SessionRequest) -> SessionReason {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if session
        .try_send(SessionCmd::PingProbe { reply: reply_tx })
        .is_err()
    {
        return SessionReason::Unknown;
    }
    match tokio::time::timeout(EXEC_END_REASON_STEP, reply_rx).await {
        Ok(Ok(Err(failure))) => SessionReason::Failure(failure),
        Ok(Ok(Ok(_))) => SessionReason::Alive,
        // The task of the Session dropped the answer, or it did not
        // answer inside the bound.
        _ => SessionReason::Unknown,
    }
}

/// The error of a Session that ended before the command started.
///
/// The Session holds the reason of its end. A peer that refused this
/// Point after the handshake carries the line of the ping command. A
/// Session that ended for another reason carries the lost connection.
///
/// The task of the Session records that reason after it releases the
/// streams of the Session. The call therefore reads the Session again
/// inside [`EXEC_END_REASON_BOUND`]. The deadline holds the whole
/// lookup, so no step of it passes that bound.
pub(crate) async fn session_end_msg(
    session: &crate::session_lifecycle::SessionRequest,
) -> ServerMsg {
    let deadline = tokio::time::Instant::now() + EXEC_END_REASON_BOUND;
    let lookup = async {
        loop {
            match session_reason(session).await {
                SessionReason::Failure(failure) => return router::probe_failure_to_msg(failure),
                // A Session that answers carries no reason of an end.
                SessionReason::Alive => return exec_session_lost(),
                SessionReason::Unknown => {}
            }
            // A Session that took the probe and answered nothing gets
            // the time of this step. The loop therefore never runs
            // without a wait.
            tokio::time::sleep(EXEC_END_REASON_STEP).await;
        }
    };
    tokio::time::timeout_at(deadline, lookup)
        .await
        .unwrap_or_else(|_| exec_session_lost())
}

/// Handle the `terminal_exec` command with its streaming reply.
///
/// The command runs as a child of the session holder of the Target. With
/// a session it runs in that terminal session. Without one the holder runs
/// it in an ephemeral terminal session that ends with it. The flow resolves
/// the Point, opens one terminal stream of its Session, and relays the
/// answer (see [`handle_child_flow`]). The client reads one started
/// update, one update per block of output, and one final.
///
/// The client can send one stop input. The flow then asks the Target to
/// end the command and closes the stream. The loss of the client does
/// the same.
async fn handle_terminal_exec_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let ep: TerminalExecParams = match decode_body(params) {
        Ok(value) => value,
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
            return timed_write_msg(writer, &reply).await;
        }
    };
    if ep.run_async && ep.session.is_none() {
        // Only a terminal session keeps the result of an asynchronous
        // child. The command line checks it too, so this check covers
        // another client.
        let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
        return timed_write_msg(writer, &reply).await;
    }
    let request = lptr_cap_terminal::session_msg::SessionMsg::ExecStart {
        session: ep.session,
        run_async: ep.run_async,
        words: ep.words,
        cwd: ep.cwd,
        controller: None,
    };
    let network = ep.network.as_deref();
    handle_child_flow(daemon, &ep.point, network, &request, reader, writer).await
}

/// Handle the `terminal_result` command with its streaming reply.
///
/// The flow asks the Target for the result of one handle. The client
/// reads one update per block of output and one final with the exit
/// status. A stop of the client ends the read only. The stream closes,
/// and the child and its result stay on the Target.
async fn handle_terminal_result_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let Ok(rp) = decode_body::<TerminalResultParams>(params) else {
        let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
        return timed_write_msg(writer, &reply).await;
    };
    let request = lptr_cap_terminal::session_msg::SessionMsg::ExecResult {
        handle: rp.handle,
        controller: None,
    };
    let network = rp.network.as_deref();
    handle_child_flow(daemon, &rp.point, network, &request, reader, writer).await
}

/// Carry one exec child of a terminal session, or one result read.
///
/// The codec checks every bound of the request first, so a request over
/// a bound reaches no Target. The flow then opens one terminal stream to
/// the Point and relays the answer (see [`relay_child`]).
async fn handle_child_flow(
    daemon: &Arc<Daemon>,
    point: &str,
    network: Option<&str>,
    request: &lptr_cap_terminal::session_msg::SessionMsg,
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let Ok(body) = lptr_cap_terminal::session_msg::encode(request) else {
        let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
        return timed_write_msg(writer, &reply).await;
    };
    let (mut handle, peer) = match open_terminal_stream(daemon, point, network).await {
        Ok(opened) => opened,
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    if handle.send(body).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    let (actions_tx, mut actions_rx) = tokio::sync::mpsc::channel(4);
    let client = tokio::spawn(read_exec_client(reader, actions_tx));
    let result = relay_child(&mut handle, &mut actions_rx, writer, &peer, request).await;
    client.abort();
    result
}

/// The state of one exec flow of the Controller, by its request.
///
/// The Target answers each request in one order:
///
/// - A synchronous exec gets `exec_started`, `exec_output` messages, and
///   `exec_exit`.
/// - An asynchronous exec gets one `exec_queued`.
/// - A result read gets `exec_output` messages and `exec_exit`.
///
/// A request that fails gets one `error` in place of its first answer.
/// A holder can end during the flow. The Target then sends the error
/// `holder_lost`, at any time. Every other message breaks the order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildFlow {
    /// A synchronous exec before `exec_started`.
    Starting,
    /// A synchronous exec after `exec_started`.
    Running,
    /// An asynchronous exec before its answer.
    Queuing,
    /// A result read before its first output.
    Reading,
    /// A result read after its first output.
    Delivering,
}

impl ChildFlow {
    /// The flow of one request of the Controller.
    fn of(request: &lptr_cap_terminal::session_msg::SessionMsg) -> Self {
        use lptr_cap_terminal::session_msg::SessionMsg;
        match request {
            SessionMsg::ExecStart {
                run_async: true, ..
            } => Self::Queuing,
            SessionMsg::ExecStart { .. } => Self::Starting,
            _ => Self::Reading,
        }
    }

    /// Take one message of the Target.
    ///
    /// The answer is the next state, or nothing when the message breaks
    /// the order of the flow. After an end message the caller reads
    /// nothing more: `exec_exit`, `exec_queued`, and `error` end a flow.
    fn next(self, message: &lptr_cap_terminal::session_msg::SessionMsg) -> Option<Self> {
        use lptr_cap_terminal::session_msg::{ERR_HOLDER_LOST, SessionMsg};
        match (self, message) {
            (Self::Starting, SessionMsg::ExecStarted { .. }) => Some(Self::Running),
            (Self::Running, SessionMsg::ExecOutput { .. }) => Some(Self::Running),
            (Self::Reading | Self::Delivering, SessionMsg::ExecOutput { .. }) => {
                Some(Self::Delivering)
            }
            (Self::Running | Self::Reading | Self::Delivering, SessionMsg::ExecExit { .. })
            | (Self::Queuing, SessionMsg::ExecQueued { .. })
            | (Self::Starting | Self::Queuing | Self::Reading, SessionMsg::Error { .. }) => {
                Some(self)
            }
            (_, SessionMsg::Error { code, .. }) if code == ERR_HOLDER_LOST => Some(self),
            _ => None,
        }
    }

    /// Report whether a stop of the client ends the child too.
    ///
    /// A stop of an exec ends its child. A stop of a result read ends
    /// the read alone.
    fn stops_child(self) -> bool {
        !matches!(self, Self::Reading | Self::Delivering)
    }

    /// Report whether the first answer of the Target has a bound.
    ///
    /// An exec request gets `exec_started`, `exec_queued`, or an error
    /// from the state of the Target. That answer thus comes at once. A
    /// result read waits for the end of the child, with no bound.
    fn bounds_first_answer(self) -> bool {
        matches!(self, Self::Starting | Self::Queuing)
    }
}

/// Carry the messages of one exec child or one result read to the client.
///
/// `exec_started` becomes the started update, and each `exec_output`
/// becomes one output update. `exec_exit` becomes the final with the exit
/// status. `exec_queued` becomes the queued update and an empty final. An
/// error of the Target becomes the error final. The flow takes each
/// message only in the order of its request (see [`ChildFlow`]). Every
/// other message breaks the protocol: the Session closes, and the client
/// gets the lost Session.
///
/// The credit of one message returns after its update reaches the client.
/// A client that reads slowly therefore holds the Target. A stop of the
/// client, and its end, close the stream. A stop of an exec first sends
/// `exec_stop`, and the Target ends the child.
///
/// The first answer of the Target to an exec request has the bound
/// [`crate::EXEC_ACK_BOUND`]. A Target that sends nothing that long
/// ends the command with `target_silent`, and the stream closes. The
/// first answer of a result read has no bound (see
/// [`ChildFlow::bounds_first_answer`]).
async fn relay_child(
    handle: &mut StreamHandle,
    actions: &mut tokio::sync::mpsc::Receiver<ExecClient>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    peer: &lptr_identity::DeviceId,
    request: &lptr_cap_terminal::session_msg::SessionMsg,
) -> Result<(), CodecError> {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut flow = ChildFlow::of(request);
    let stops_child = flow.stops_child();
    let mut first = flow
        .bounds_first_answer()
        .then(|| tokio::time::Instant::now() + crate::EXEC_ACK_BOUND);
    loop {
        let next = async {
            match first {
                Some(deadline) => tokio::time::timeout_at(deadline, handle.recv()).await,
                None => Ok(handle.recv().await),
            }
        };
        let event = tokio::select! {
            event = next => event,
            _ = actions.recv() => {
                if stops_child
                    && let Ok(body) = lptr_cap_terminal::session_msg::encode(&SessionMsg::ExecStop {})
                {
                    let _ = handle.send(body).await;
                }
                handle.close().await;
                return Ok(());
            }
        };
        let body = match event {
            // The bound of the first answer ran out. The Session stands,
            // so the flow closes its one stream.
            Err(_) => {
                handle.close().await;
                let error = IpcError::simple(ERR_TARGET_SILENT, KEY_TARGET_SILENT);
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            Ok(Some(StreamEvent::Data(body))) => body,
            Ok(Some(StreamEvent::Credit(_))) => continue,
            Ok(Some(StreamEvent::Closed) | None) => {
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        first = None;
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let message = match lptr_cap_terminal::session_msg::decode(&body) {
            Ok(message) => message,
            Err(_) => {
                handle.report_violation().await;
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        let Some(next) = flow.next(&message) else {
            handle.report_violation().await;
            return timed_write_msg(writer, &exec_session_lost()).await;
        };
        flow = next;
        let update = match message {
            SessionMsg::ExecStarted { id, .. } => TerminalExecUpdate::Started {
                id,
                peer_short_id: peer.short(),
            },
            SessionMsg::ExecOutput { fd, data } => TerminalExecUpdate::Output { fd, data },
            SessionMsg::ExecQueued { id, handle: queued } => {
                let body = encode_body(&TerminalExecUpdate::Queued { id, handle: queued })?;
                write_msg(writer, &ServerMsg::Update { body }).await?;
                handle.close().await;
                return timed_write_msg(writer, &ServerMsg::ok_empty()).await;
            }
            SessionMsg::ExecExit { code, signal } => {
                let result = TerminalExecResult {
                    code,
                    signal,
                    signal_name: signal
                        .and_then(lptr_cap_terminal::spawn::signal_name)
                        .map(str::to_string),
                };
                let reply = ServerMsg::ok_result(encode_body(&result)?);
                handle.close().await;
                return timed_write_msg(writer, &reply).await;
            }
            SessionMsg::Error { code, .. } => {
                handle.close().await;
                let error = if stops_child {
                    terminal_error(&code)
                } else {
                    result_error(&code)
                };
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            _ => {
                handle.report_violation().await;
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        // The write carries no deadline. A client that reads slowly holds
        // this update, and the credit below waits with it.
        let body = encode_body(&update)?;
        write_msg(writer, &ServerMsg::Update { body }).await?;
        let _ = handle.grant_credit(taken).await;
    }
}

/// Open one terminal stream to a Point and read the answer of its gate.
///
/// The call resolves the Point and takes or dials its Session. A named
/// network applies the rules of [`router::get_or_dial`]. The call opens
/// one stream with the terminal purpose and reads the answer of the gate
/// of the Target. The answer is the admitted stream and the Device of the
/// Point. A failure gives the final reply for the client.
async fn open_terminal_stream(
    daemon: &Arc<Daemon>,
    point: &str,
    network: Option<&str>,
) -> Result<(StreamHandle, lptr_identity::DeviceId), ServerMsg> {
    let waits = TerminalWaits {
        first_gate: EXEC_DIAL_WAIT,
        settle: crate::TERMINAL_SETTLE_DEADLINE,
    };
    open_terminal_stream_after(daemon, point, network, waits).await
}

/// The bounds of the Session settle of one terminal command.
#[derive(Debug, Clone, Copy)]
struct TerminalWaits {
    /// The bound of the first wait at the dial gate.
    first_gate: tokio::time::Duration,
    /// The one bound of the gate waits, the dials, and the second wait.
    settle: tokio::time::Duration,
}

/// The step of the Session settle of one terminal command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettleStep {
    /// The command waits at the dial gate of its Point.
    Gate,
    /// The command holds the gate. It takes or dials its Session, or it
    /// waits for the Session of another dial.
    Dial,
}

impl SettleStep {
    /// The error of a settle bound that ends in this step.
    ///
    /// A wait at the gate gives the gate error. A dial gives the error
    /// of a dial that ran past the bound.
    fn ended(self, bound: tokio::time::Duration) -> crate::DialError {
        match self {
            Self::Gate => crate::DialError::GateBusy,
            Self::Dial => router::dial_ran_past(bound),
        }
    }
}

/// Take the dial gate of a Point, then take or dial its Session.
///
/// The call is [`router::dial_under_gate`] that marks its step. The
/// caller sets `step` to [`SettleStep::Gate`] before the wait. The call
/// sets it to [`SettleStep::Dial`] at the take of the hold. A wait that
/// runs out leaves it at the gate.
async fn dial_under_gate_marked(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
    network: Option<&crate::PathNetwork>,
    wait: tokio::time::Duration,
    step: &mut SettleStep,
) -> Option<(
    Result<crate::session_lifecycle::SessionRequest, crate::DialError>,
    router::GateHold,
)> {
    router::dial_under_gate_with(daemon, peer, network, wait, || *step = SettleStep::Dial).await
}

/// Open one terminal stream, with the bounds of the Session settle.
///
/// [`open_terminal_stream`] passes [`EXEC_DIAL_WAIT`] and
/// [`crate::TERMINAL_SETTLE_DEADLINE`]. A first wait that runs out goes
/// to [`settle_session`], which waits at the gate again. The settle
/// bound covers both waits and every dial. A bound that ends at the gate
/// gives the gate error. A bound that ends in a dial gives the error of
/// a dial that ran past the bound.
async fn open_terminal_stream_after(
    daemon: &Arc<Daemon>,
    point: &str,
    network: Option<&str>,
    waits: TerminalWaits,
) -> Result<(StreamHandle, lptr_identity::DeviceId), ServerMsg> {
    open_capability_stream_after(daemon, crate::Capability::Terminal, point, network, waits)
        .await
        .map(|(handle, peer, _session)| (handle, peer))
}

/// Open one capability stream to a Point and read the answer of its gate.
///
/// The stream takes the path of a terminal command. That path is the
/// dial gate of the Point, the Session settle, and the gate of the
/// Target. The bounds are those of [`open_terminal_stream`].
pub(crate) async fn open_capability_stream(
    daemon: &Arc<Daemon>,
    point: &str,
    network: Option<&str>,
    capability: crate::Capability,
) -> Result<(StreamHandle, lptr_identity::DeviceId), ServerMsg> {
    open_capability_stream_on_session(daemon, point, network, capability)
        .await
        .map(|(handle, peer, _session)| (handle, peer))
}

/// Open one capability stream to a Point, as [`open_capability_stream`]
/// does, and name the Session of the stream.
///
/// A flow that outlives its stream reads the end reason of that Session
/// with [`session_end_msg`]. It thus needs no new stream and no dial.
pub(crate) async fn open_capability_stream_on_session(
    daemon: &Arc<Daemon>,
    point: &str,
    network: Option<&str>,
    capability: crate::Capability,
) -> Result<
    (
        StreamHandle,
        lptr_identity::DeviceId,
        crate::session_lifecycle::SessionRequest,
    ),
    ServerMsg,
> {
    let waits = TerminalWaits {
        first_gate: EXEC_DIAL_WAIT,
        settle: crate::TERMINAL_SETTLE_DEADLINE,
    };
    open_capability_stream_after(daemon, capability, point, network, waits).await
}

/// Open one stream of a capability, with the bounds of the Session
/// settle, and name the Session of the stream.
///
/// The flow is the flow of a terminal command. It takes the dial gate
/// of the Point and settles the Session. Then it opens the stream and
/// reads the answer of the Target gate. The stream carries the purpose
/// of `capability`.
async fn open_capability_stream_after(
    daemon: &Arc<Daemon>,
    capability: crate::Capability,
    point: &str,
    network: Option<&str>,
    waits: TerminalWaits,
) -> Result<
    (
        StreamHandle,
        lptr_identity::DeviceId,
        crate::session_lifecycle::SessionRequest,
    ),
    ServerMsg,
> {
    let peer = match router::resolve_controlled_point(daemon, point) {
        Ok(peer) => peer,
        Err(error) => return Err(ServerMsg::err(error)),
    };
    let network = match router::resolve_network(daemon, network) {
        Ok(network) => network,
        Err(error) => return Err(ServerMsg::err(error)),
    };
    // The first open can meet the drain of its Session. It then retries
    // once on the active Session of the peer.
    let failed =
        match open_gated_stream(daemon, capability, &peer, network.as_ref(), waits, None).await {
            Ok((handle, session)) => return Ok((handle, peer, session)),
            Err(OpenEnd::Reply(reply)) => return Err(reply),
            Err(OpenEnd::Retry(failed, trigger)) => {
                log_retry(&peer, failed, trigger);
                failed
            }
        };
    match open_gated_stream(
        daemon,
        capability,
        &peer,
        network.as_ref(),
        waits,
        Some(failed),
    )
    .await
    {
        Ok((handle, session)) => Ok((handle, peer, session)),
        Err(OpenEnd::Reply(reply)) => Err(reply),
        // The retry reports each failure, so this arm takes no input.
        Err(OpenEnd::Retry(..)) => Err(exec_session_lost()),
    }
}

/// Why a stream open retries once on the active Session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryTrigger {
    /// The peer refused the open with `session_draining`.
    DrainRefusal,
    /// The Session lost the tie-break before the answer of the gate.
    TieBreakLost,
}

impl RetryTrigger {
    /// The stable log value of the trigger.
    fn as_str(self) -> &'static str {
        match self {
            Self::DrainRefusal => "session_draining",
            Self::TieBreakLost => "tie_break_lost",
        }
    }
}

/// Log the one retry of a stream open, with its trigger.
pub(crate) fn log_retry(
    peer: &lptr_identity::DeviceId,
    failed: lptr_secure::session::SessionId,
    trigger: RetryTrigger,
) {
    tracing::debug!(peer = %peer.short(), session_id = failed.as_u64(),
        trigger = trigger.as_str(),
        "a stream open on a losing session retries once on the active session");
}

/// The bound of the wait for another active Session before a retry.
///
/// The peer refused the open on a Session that it drains. This end then
/// admits the winner soon after.
const DRAIN_RETRY_WAIT: tokio::time::Duration = tokio::time::Duration::from_secs(10);

/// The end of one failed stream open of a command.
enum OpenEnd {
    /// The open met the drain of its Session. The values name that
    /// Session and the trigger of the retry.
    Retry(lptr_secure::session::SessionId, RetryTrigger),
    /// The final reply for the client.
    Reply(ServerMsg),
}

/// Settle the Session of a command and open its stream of `capability`.
///
/// One command of this Point dials a peer at a time. A second command
/// waits at the gate and then opens its own stream on the Session of
/// the first. The hold lasts until the Session holds the stream of this
/// command.
///
/// `retry_of` is nothing on the first attempt. That attempt answers
/// [`OpenEnd::Retry`] after two triggers. One is the refusal
/// `session_draining`. The other is the end of a Session that lost the
/// tie-break before the answer of the gate. The local Session state
/// gives the second trigger, not the text of an error.
///
/// The retry names the Session of the first attempt. While that Session
/// is still active here, the retry waits for another one. The retry
/// reports every failure as a normal stream failure.
async fn open_gated_stream(
    daemon: &Arc<Daemon>,
    capability: crate::Capability,
    peer: &lptr_identity::DeviceId,
    network: Option<&crate::PathNetwork>,
    waits: TerminalWaits,
    retry_of: Option<lptr_secure::session::SessionId>,
) -> Result<(StreamHandle, crate::session_lifecycle::SessionRequest), OpenEnd> {
    let mut step = SettleStep::Gate;
    let settled = tokio::time::timeout(waits.settle, async {
        let first =
            dial_under_gate_marked(daemon, peer, network, waits.first_gate, &mut step).await;
        let (session, hold) = settle_session(daemon, peer, first, network, &mut step).await?;
        let session = match retry_of {
            Some(failed) if session.id() == failed => other_active_session(daemon, peer, failed)
                .await
                .unwrap_or(session),
            _ => session,
        };
        Ok((session, hold))
    })
    .await;
    let (session, hold) = match settled {
        Ok(Ok(settled)) => settled,
        Ok(Err(error)) => return Err(OpenEnd::Reply(router::dial_error_to_msg(error))),
        // The settle bound ran out. A hold or a dial of that moment
        // ends with the timed-out future. The step of that moment
        // selects the error.
        Err(_) => {
            return Err(OpenEnd::Reply(router::dial_error_to_msg(
                step.ended(waits.settle),
            )));
        }
    };
    // A failure on a Session that lost the tie-break retries once.
    let first = retry_of.is_none();

    // One stream of that Session carries the command. The gate of the
    // Target answers on it before the command starts.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if session
        .try_send(SessionCmd::OpenStream {
            purpose: capability.as_wire().to_string(),
            reply: reply_tx,
        })
        .is_err()
    {
        if first && lost_to_the_other_dialer(daemon, peer, &session).await {
            return Err(OpenEnd::Retry(session.id(), RetryTrigger::TieBreakLost));
        }
        return Err(OpenEnd::Reply(session_end_msg(&session).await));
    }
    let mut handle = match tokio::time::timeout(crate::EXEC_ACK_BOUND, reply_rx).await {
        Ok(Ok(Ok(handle))) => handle,
        // The Session ended under the command. A peer that refused
        // this Point at the handshake carries its own line.
        Ok(Ok(Err(error))) => {
            if first && lost_to_the_other_dialer(daemon, peer, &session).await {
                return Err(OpenEnd::Retry(session.id(), RetryTrigger::TieBreakLost));
            }
            return Err(OpenEnd::Reply(stream_error_msg(error, &session).await));
        }
        _ => {
            if first && lost_to_the_other_dialer(daemon, peer, &session).await {
                return Err(OpenEnd::Retry(session.id(), RetryTrigger::TieBreakLost));
            }
            return Err(OpenEnd::Reply(session_end_msg(&session).await));
        }
    };
    // The Session holds the stream now, so the gate opens. A command
    // that waited reads the stream and keeps the Session. The answer of
    // the Target can take long, and the gate does not wait for it.
    drop(hold);

    // The answer of the gate comes first. A refusal ends the command
    // here, and the Target starts nothing.
    let answer = match tokio::time::timeout(crate::EXEC_ACK_BOUND, handle.recv()).await {
        Ok(Some(StreamEvent::Data(body))) => {
            let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
            let answer = decode_stream_msg(&body);
            // The answer of the gate spent credit of the Target. The
            // credit returns here, so the command starts with the whole
            // window. A closed stream takes no credit, and the call
            // then changes nothing.
            let _ = handle.grant_credit(taken).await;
            answer
        }
        // The Session ended before the answer of the gate. A peer that
        // refused this Point at the handshake carries its own line.
        _ => {
            if first && lost_to_the_other_dialer(daemon, peer, &session).await {
                return Err(OpenEnd::Retry(session.id(), RetryTrigger::TieBreakLost));
            }
            return Err(OpenEnd::Reply(session_end_msg(&session).await));
        }
    };
    match answer {
        Ok(StreamMsg::StreamAck { ok: true, .. }) => {}
        Ok(StreamMsg::StreamAck { code, .. }) => {
            let code = code.unwrap_or_else(|| ERR_NO_GRANT.to_string());
            if code == ERR_SESSION_DRAINING && first {
                return Err(OpenEnd::Retry(session.id(), RetryTrigger::DrainRefusal));
            }
            return Err(OpenEnd::Reply(ServerMsg::err(stream_refusal(
                &code, capability,
            ))));
        }
        Err(_) => return Err(OpenEnd::Reply(exec_session_lost())),
    }
    Ok((handle, session))
}

/// The bound of the wait for the winner of a tie-break.
///
/// The peer can close a losing Session before this end admits the
/// winner. The winner then becomes active here within this bound.
const TIE_BREAK_WAIT: tokio::time::Duration = tokio::time::Duration::from_secs(3);

/// Return whether a failed Session lost the tie-break to the other dialer.
///
/// The call reads the local Session state, not the text of an error.
/// The tie-break keeps the Session that the end with the smaller Device
/// ID dialed. The failed Session lost when the other end dialed it. At
/// the larger-ID end, the loser is a Session that this end dialed. At
/// the smaller-ID end, the loser is a Session that the peer dialed.
///
/// The winner can be active already: the failed Session then drained
/// here. The peer can also close the failed Session before this end
/// admits the winner. The call therefore waits up to [`TIE_BREAK_WAIT`]
/// for an active Session of the winning dialer.
///
/// A Session that recorded a refusal of the peer lost no tie-break. The
/// call then answers at once, so a refused dial costs no wait.
pub(crate) async fn lost_to_the_other_dialer(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
    session: &crate::session_lifecycle::SessionRequest,
) -> bool {
    // True when the winner is a Session that this end dialed.
    let local_wins =
        lptr_secure::session::tiebreak_keep_initiator(daemon.identity().device_id(), peer);
    if session.dialed_here() == local_wins {
        return false;
    }
    let deadline = tokio::time::Instant::now() + TIE_BREAK_WAIT;
    loop {
        // The task of the Session records its end soon after the
        // failure. Each turn therefore reads the record again.
        if session.peer_refused() {
            return false;
        }
        let won = daemon.sessions().lock().is_ok_and(|table| {
            table.get(peer).is_some_and(|active| {
                active.id() != session.id() && active.is_initiator() == local_wins
            })
        });
        if won {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }
}

/// Wait for an active Session of a peer other than `failed`.
///
/// The peer refused an open on `failed` because it drains there. This
/// end admits the winner soon after. The answer is nothing when no
/// other Session became active within [`DRAIN_RETRY_WAIT`].
pub(crate) async fn other_active_session(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
    failed: lptr_secure::session::SessionId,
) -> Option<crate::session_lifecycle::SessionRequest> {
    let deadline = tokio::time::Instant::now() + DRAIN_RETRY_WAIT;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(session)) = daemon.session_request(peer)
            && session.id() != failed
        {
            return Some(session);
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }
    None
}

// ---------------------------------------------------------------------------
// The files flows
// ---------------------------------------------------------------------------

/// How long a write waits for the `written` answer of the Target.
///
/// The Target writes the last chunk, syncs the file to its disk, and
/// renames it before it answers. A large file on a slow disk takes
/// longer than the bound of one message. A tree write also waits this
/// long for the next input of its client.
pub(crate) const FILES_WRITE_END_BOUND: tokio::time::Duration =
    tokio::time::Duration::from_secs(120);

/// What the client of a files flow sends.
enum FilesClient {
    /// The client is gone, or it sent a body that no flow takes.
    Gone,
    /// The client asks for the stop: the person pressed Ctrl-C. A
    /// removal forwards it to the Target. Every other flow ends.
    Stop,
    /// One chunk of the bytes of a write.
    Chunk(Vec<u8>),
    /// The end of the bytes of a write, with their SHA-256.
    End(Vec<u8>),
    /// One message of a tree write other than a chunk.
    Tree(lptr_cap_files::files_msg::FilesMsg),
}

/// Map one tree input of the client to its message of the files stream.
///
/// A kind that names no tree entry gives nothing.
fn tree_input(input: FilePutInput) -> Option<FilesClient> {
    use lptr_cap_files::files_msg::{EntryKind, FilesMsg, WireBytes};
    let message = match input {
        FilePutInput::Chunk { data } => return Some(FilesClient::Chunk(data)),
        FilePutInput::End { sha256 } => return Some(FilesClient::End(sha256)),
        FilePutInput::Entry {
            rel,
            kind,
            size,
            mode,
            mtime,
            target,
        } => {
            let kind = match kind.as_str() {
                "folder" => EntryKind::Folder,
                "file" => EntryKind::File,
                "link" => EntryKind::Link,
                _ => return None,
            };
            FilesMsg::TreeEntry {
                rel: WireBytes(rel),
                kind,
                size,
                mode,
                mtime,
                target: target.map(WireBytes),
            }
        }
        FilePutInput::EntryEnd { rel, sha256 } => FilesMsg::FileEnd {
            rel: WireBytes(rel),
            sha256,
        },
        FilePutInput::Done {} => FilesMsg::TreeDone {},
    };
    Some(FilesClient::Tree(message))
}

/// Read the input messages of one files client.
///
/// The task owns the read half of the connection. It reads one message
/// for each permit of `reads`, and it passes the message through a
/// bounded queue. A write gives one permit per input. A client that
/// writes faster than the Target reads thus waits on its socket. A stop, a
/// request, a message that does not decode, and the end of the
/// connection end the client.
///
/// Each input decodes as a put input first and as a stop second. A put
/// chunk, the common input of the hot path, thus decodes once. A stop
/// input has no `type` field, so it never decodes as a put input.
async fn read_files_client(
    mut reader: tokio::net::unix::OwnedReadHalf,
    inputs: tokio::sync::mpsc::Sender<FilesClient>,
    reads: Arc<Semaphore>,
) {
    loop {
        let Ok(permit) = reads.acquire().await else {
            return;
        };
        permit.forget();
        let message: Result<ClientMsg, CodecError> = read_msg(&mut reader).await;
        let input = match message {
            Ok(ClientMsg::Input { body }) => match decode_body::<FilePutInput>(&body) {
                Ok(input) => tree_input(input).unwrap_or(FilesClient::Gone),
                Err(_) => match decode_body::<StopInput>(&body) {
                    Ok(StopInput { stop: true }) => FilesClient::Stop,
                    // Every other body ends the client.
                    _ => FilesClient::Gone,
                },
            },
            Ok(ClientMsg::Request { .. }) | Err(_) => FilesClient::Gone,
        };
        let gone = matches!(input, FilesClient::Gone);
        if inputs.send(input).await.is_err() || gone {
            return;
        }
    }
}

/// Handle `file_ls`, `file_stat`, `file_cat`, `file_get`, `file_put`,
/// and the four manage commands.
///
/// The flow builds one request of the files protocol and opens one
/// `files` stream to the Point. The open follows a terminal command. It
/// takes the dial gate of the Point, settles the Session, and reads the
/// answer of the Target gate. A listing sends one update per part and
/// one final. A stat and a manage command send one final. A read sends
/// the head and each chunk as updates, then one final.
///
/// Each wait for a message of the Target ends after [`EXEC_ACK_BOUND`].
/// A Target that stays silent that long ends the command. The flow also
/// watches the client. A client that goes, or asks for the stop, ends
/// the flow and closes the stream.
async fn handle_files_flow(
    daemon: &Arc<Daemon>,
    cmd: &str,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let invalid = || ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
    let Some((point, network, request)) = files_request(cmd, params) else {
        return timed_write_msg(writer, &invalid()).await;
    };
    let tree = matches!(
        request,
        lptr_cap_files::files_msg::FilesMsg::TreeRead { .. }
            | lptr_cap_files::files_msg::FilesMsg::TreeWrite { .. }
    );
    let removal = matches!(
        request,
        lptr_cap_files::files_msg::FilesMsg::Remove { dry_run: false, .. }
    );
    // The codec checks every bound of the request.
    let Ok(body) = lptr_cap_files::files_msg::encode(&request) else {
        return timed_write_msg(writer, &invalid()).await;
    };
    let waits = TerminalWaits {
        first_gate: EXEC_DIAL_WAIT,
        settle: crate::TERMINAL_SETTLE_DEADLINE,
    };
    let opened = open_capability_stream_after(
        daemon,
        crate::Capability::Files,
        &point,
        network.as_deref(),
        waits,
    )
    .await;
    let (mut handle, _peer) = match opened {
        Ok((handle, peer, _session)) => (handle, peer),
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    let charge = lptr_proto::data_charge(body.len());
    if handle.send(body).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    // A write reads each input of the client only inside the credit of
    // the Target. Every other flow reads the client freely.
    let reads = if cmd == CMD_FILE_PUT {
        Semaphore::new(0)
    } else {
        Semaphore::new(Semaphore::MAX_PERMITS)
    };
    let reads = Arc::new(reads);
    // The watch reads no byte of the client. The task below reads every
    // message of it.
    let client_closed = CloseWatch::new(reader.as_ref());
    let (inputs_tx, mut inputs_rx) = tokio::sync::mpsc::channel(1);
    let client = tokio::spawn(read_files_client(reader, inputs_tx, Arc::clone(&reads)));
    let mut target = FilesTarget {
        handle: &mut handle,
        client: &mut inputs_rx,
        reads: &reads,
        client_closed: &client_closed,
        bound: crate::EXEC_ACK_BOUND,
        credit: lptr_proto::INITIAL_STREAM_CREDIT.saturating_sub(charge),
        put_ahead: daemon.files_put_ahead(),
        end_bound: daemon.files_write_end_bound(),
        #[cfg(any(test, feature = "test-util"))]
        input_hold: daemon.files_input_hold(),
        #[cfg(any(test, feature = "test-util"))]
        inputs: 0,
    };
    let result = match cmd {
        CMD_FILE_LS => relay_listing(&mut target, writer).await,
        CMD_FILE_STAT => relay_stat(&mut target, writer).await,
        CMD_FILE_RM if removal => relay_removal(&mut target, writer).await,
        CMD_FILE_MKDIR | CMD_FILE_TOUCH | CMD_FILE_MV | CMD_FILE_RM => {
            relay_manage(&mut target, writer).await
        }
        CMD_FILE_PUT if tree => relay_tree_write(&mut target, writer).await,
        CMD_FILE_PUT => relay_write(&mut target, writer).await,
        _ if tree => relay_tree_read(&mut target, writer).await,
        _ => relay_read(&mut target, writer).await,
    };
    client.abort();
    handle.close().await;
    result
}

/// Serve one agent command and write its one final.
///
/// The own Point reads its registry. A controlled Point gets one `agent`
/// stream; see [`crate::agent`].
async fn handle_agent_flow(
    daemon: &Arc<Daemon>,
    cmd: &str,
    params: &[u8],
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let reply = crate::agent::handle_command(daemon, cmd, params).await;
    timed_write_msg(writer, &reply).await
}

// ---------------------------------------------------------------------------
// The Agent session flows
// ---------------------------------------------------------------------------

/// What one Agent session command waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentSessionFlow {
    /// A list: the rows and their parts, then one final.
    List,
    /// A show: the record, its clients in parts, then one final.
    Show,
    /// A stop: the end of the process, then one final.
    Stop,
    /// A start without an attach: the start, then one final.
    Start,
    /// A send: the byte count, then one final.
    Send,
    /// An interrupt: one answer, then one final.
    Interrupt,
    /// An attach, also after a start: one `resumed` update, then every
    /// event of the session as one update.
    Attach,
}

/// One Agent session command of the IPC surface.
struct AgentSessionCommand {
    /// The Point of the command; absent for the own Point.
    point: Option<String>,
    /// The network of the Session.
    network: Option<String>,
    /// The request in its wire form.
    request: lptr_cap_agent::agent_msg::AgentMsg,
    /// What the command waits for.
    flow: AgentSessionFlow,
    /// The size and the kind of the client of an attach.
    attach: Option<(Option<u16>, Option<u16>, bool)>,
}

/// Read the params of one Agent session command.
///
/// A body that does not decode gives nothing. The rules of the session
/// are the work of the Target.
fn agent_session_command(cmd: &str, params: &[u8]) -> Option<AgentSessionCommand> {
    use lptr_cap_agent::agent_msg::AgentMsg;
    let command = |point, network, request, flow| AgentSessionCommand {
        point,
        network,
        request,
        flow,
        attach: None,
    };
    match cmd {
        CMD_AGENT_SESSION_NEW => {
            let p: AgentSessionNewParams = decode_body(params).ok()?;
            let flow = if p.attach {
                AgentSessionFlow::Attach
            } else {
                AgentSessionFlow::Start
            };
            let mut command = command(
                p.point,
                p.network,
                AgentMsg::AgentSessionNew {
                    agent: p.agent,
                    cwd: p.cwd,
                    branch: p.branch,
                    name: p.name,
                    cols: p.cols,
                    rows: p.rows,
                    attach: p.attach,
                },
                flow,
            );
            command.attach = p.attach.then_some((Some(p.cols), Some(p.rows), false));
            Some(command)
        }
        CMD_AGENT_SESSION_ATTACH => {
            let p: AgentSessionAttachParams = decode_body(params).ok()?;
            let mut command = command(
                p.point,
                p.network,
                AgentMsg::AgentSessionAttach {
                    session: p.session,
                    agent: p.agent,
                    cols: p.cols,
                    rows: p.rows,
                    control: p.control,
                },
                AgentSessionFlow::Attach,
            );
            command.attach = Some((p.cols, p.rows, p.control));
            Some(command)
        }
        CMD_AGENT_SESSION_LIST => {
            let p: AgentSessionListParams = if params.is_empty() {
                AgentSessionListParams::default()
            } else {
                decode_body(params).ok()?
            };
            Some(command(
                p.point,
                p.network,
                AgentMsg::AgentSessionList {
                    agent: p.agent,
                    all: p.all,
                },
                AgentSessionFlow::List,
            ))
        }
        CMD_AGENT_SESSION_SHOW | CMD_AGENT_SESSION_INTERRUPT | CMD_AGENT_SESSION_STOP => {
            let p: AgentSessionParams = decode_body(params).ok()?;
            let (request, flow) = match cmd {
                CMD_AGENT_SESSION_SHOW => (
                    AgentMsg::AgentSessionShow { session: p.session },
                    AgentSessionFlow::Show,
                ),
                CMD_AGENT_SESSION_INTERRUPT => (
                    AgentMsg::AgentSessionInterrupt { session: p.session },
                    AgentSessionFlow::Interrupt,
                ),
                _ => (
                    AgentMsg::AgentSessionStop { session: p.session },
                    AgentSessionFlow::Stop,
                ),
            };
            Some(command(p.point, p.network, request, flow))
        }
        CMD_AGENT_SESSION_SEND => {
            let p: AgentSessionSendParams = decode_body(params).ok()?;
            Some(command(
                p.point,
                p.network,
                AgentMsg::AgentSessionSend {
                    session: p.session,
                    data: p.data,
                    more: false,
                    paste: p.paste,
                },
                AgentSessionFlow::Send,
            ))
        }
        _ => None,
    }
}

/// The `invalid_params` reply of an Agent session command, with a detail.
fn agent_session_invalid(detail: &str) -> ServerMsg {
    ServerMsg::err(lptr_cap_agent::error::ipc_error(
        ERR_INVALID_PARAMS,
        Some(detail),
        None,
    ))
}

/// Map the error of one Agent session request to the error of the
/// client.
///
/// A code of the Agent sessions gets its message key with the detail.
/// It also gets the Agent ID of the request, when the request names one.
/// `session_not_found`, `name_in_use`, `holder_version`, and
/// `holder_lost` get the lines of an Agent session. Every other code of
/// the session protocol takes the terminal line. Every code of the
/// registry takes the line of the registry.
pub(crate) fn agent_session_error(
    code: &str,
    detail: Option<&str>,
    agent: Option<&str>,
) -> IpcError {
    use lptr_cap_terminal::session_msg as msg;
    let args = |detail: Option<&str>| {
        let mut args = BTreeMap::new();
        if let Some(detail) = detail {
            args.insert("detail".to_string(), detail.to_string());
        }
        args
    };
    if let Some(key) = agent_session_error_key_for(code, detail) {
        let mut args = args(detail);
        if let Some(agent) = agent {
            args.insert("agent".to_string(), agent.to_string());
        }
        return IpcError::with_args(code, key, args);
    }
    match code {
        msg::ERR_SESSION_NOT_FOUND => {
            IpcError::with_args(code, "error-agent-session-not-found", args(detail))
        }
        msg::ERR_NAME_IN_USE => IpcError::with_args(code, "error-agent-name-in-use", args(detail)),
        // The holder runs a version without the start form of an Agent
        // session. Its terminal sessions still work.
        msg::ERR_HOLDER_VERSION => IpcError::simple(code, "error-agent-holder-version"),
        // The records of the Agent sessions stay after the end of the
        // holder. An attach starts an ended session again.
        msg::ERR_HOLDER_LOST => IpcError::simple(code, "error-agent-holder-lost"),
        msg::ERR_CWD_MISSING
        | msg::ERR_CWD_UNREADABLE
        | msg::ERR_SHELL_INVALID
        | msg::ERR_PTY_UNAVAILABLE
        | msg::ERR_RESOURCE_EXHAUSTED
        | msg::ERR_SIZE_TOO_LARGE
        | msg::ERR_HOLDER_UNAVAILABLE
        | msg::ERR_CONTROL_CLIENT => terminal_error(code),
        _ => lptr_cap_agent::error::ipc_error(code, detail, agent),
    }
}

/// Map an error of the session protocol in an Agent session attach to
/// the error of the client.
///
/// A lost holder and a holder of another version get the lines of an
/// Agent session. The attach names the holder session of a record that
/// the Target just read. A holder that does not hold that session gives
/// `session_ended` with its line: the agent ended in between. Every
/// other code takes the terminal line.
fn agent_attach_error(code: &str) -> IpcError {
    use lptr_cap_terminal::session_msg as msg;
    match code {
        msg::ERR_HOLDER_LOST | msg::ERR_HOLDER_VERSION => agent_session_error(code, None, None),
        msg::ERR_SESSION_NOT_FOUND => agent_session_error(ERR_SESSION_ENDED, None, None),
        _ => terminal_error(code),
    }
}

/// Open the agent stream of one Agent session command.
///
/// A command without a Point runs on this Point through two local
/// stream ends. So does a command with a prefix of the own Device ID.
/// `--network` is then an error: the own Point takes no network. Every
/// other Point gets one `agent` stream on its linked Session.
async fn open_agent_session_stream(
    daemon: &Arc<Daemon>,
    point: Option<&str>,
    network: Option<&str>,
) -> Result<StreamHandle, ServerMsg> {
    if is_own_point(daemon, point) {
        if network.is_some() {
            return Err(agent_session_invalid(lptr_cap_agent::DETAIL_NETWORK));
        }
        return Ok(daemon.open_local_agent_stream());
    }
    open_capability_stream(
        daemon,
        point.unwrap_or_default(),
        network,
        crate::Capability::Agent,
    )
    .await
    .map(|(handle, _peer)| handle)
}

/// Read the next message of the Target on an agent stream.
///
/// The call gives the credit of the message back at once. A body that
/// does not decode breaks the protocol, and the Session closes. So does
/// a request in the place of an answer. A wait passes no bound. A start
/// waits for the holder and the probe, within the first-reply deadline
/// of the client.
async fn next_agent_answer(
    handle: &mut StreamHandle,
) -> Result<lptr_cap_agent::agent_msg::AgentMsg, ServerMsg> {
    next_agent_part(handle).await.map(|(message, _)| message)
}

/// Read the next message of the Target on an agent stream, with its body.
///
/// The rules of [`next_agent_answer`] apply. A join of a split answer
/// counts the body with [`part_fits`].
async fn next_agent_part(
    handle: &mut StreamHandle,
) -> Result<(lptr_cap_agent::agent_msg::AgentMsg, Vec<u8>), ServerMsg> {
    loop {
        let body = match handle.recv().await {
            Some(StreamEvent::Data(body)) => body,
            Some(StreamEvent::Credit(_)) => continue,
            Some(StreamEvent::Closed) | None => return Err(exec_session_lost()),
        };
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let _ = handle.grant_credit(taken).await;
        return match lptr_cap_agent::agent_msg::decode(&body) {
            Ok(message) if !message.is_request() => Ok((message, body)),
            _ => {
                handle.report_violation().await;
                Err(exec_session_lost())
            }
        };
    }
}

/// The reply of one result body.
fn agent_session_reply<T: serde::Serialize>(result: &T) -> ServerMsg {
    match encode_body(result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(_) => exec_session_lost(),
    }
}

/// Handle the seven Agent session commands.
///
/// The flow opens one agent stream to the Point and sends the request. A
/// list, a show, a stop, a start, a send, and an interrupt end with one
/// final. An attach first writes one update with the `resumed` answer.
/// It then carries every message of the session to the client, as the
/// terminal attach does.
async fn handle_agent_session_flow(
    daemon: &Arc<Daemon>,
    cmd: &str,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_agent::agent_msg::{self, AgentMsg};
    let Some(command) = agent_session_command(cmd, params) else {
        return timed_write_msg(writer, &agent_session_invalid("params")).await;
    };
    // The codec checks every bound of the request before the dial. A
    // prompt crosses the stream as one send and its parts.
    let bodies = match &command.request {
        AgentMsg::AgentSessionSend {
            session,
            data,
            paste,
            ..
        } => agent_msg::split_send(session, data, *paste),
        request => agent_msg::encode(request).map(|body| vec![body]),
    };
    let bodies = match bodies {
        Ok(bodies) => bodies,
        Err(error) => {
            let reply = agent_session_invalid(error.field().unwrap_or("params"));
            return timed_write_msg(writer, &reply).await;
        }
    };
    let agent = match &command.request {
        AgentMsg::AgentSessionNew { agent, .. } => Some(agent.clone()),
        AgentMsg::AgentSessionAttach { agent, .. } | AgentMsg::AgentSessionList { agent, .. } => {
            agent.clone()
        }
        _ => None,
    };
    let opened =
        open_agent_session_stream(daemon, command.point.as_deref(), command.network.as_deref())
            .await;
    let mut handle = match opened {
        Ok(handle) => handle,
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    for (index, body) in bodies.into_iter().enumerate() {
        if handle.send(body).await.is_err() {
            if index == 0 {
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
            // The Target ended the stream after a part. Its answer, if it
            // sent one, waits in the stream.
            break;
        }
    }
    let failed = |code: String, detail: Option<String>| {
        ServerMsg::err(agent_session_error(
            &code,
            detail.as_deref(),
            agent.as_deref(),
        ))
    };
    let reply = match command.flow {
        AgentSessionFlow::Attach => {
            return attach_agent_session(&mut handle, &command, reader, writer, failed).await;
        }
        AgentSessionFlow::List => collect_agent_sessions(&mut handle).await,
        AgentSessionFlow::Show => collect_agent_session_info(&mut handle).await,
        flow => match (flow, next_agent_answer(&mut handle).await) {
            (_, Err(reply)) => reply,
            (_, Ok(AgentMsg::Error { code, detail })) => failed(code, detail),
            (
                AgentSessionFlow::Start,
                Ok(AgentMsg::AgentSessionStarted {
                    id,
                    name,
                    session,
                    pane,
                    native_id,
                }),
            ) => agent_session_reply(&AgentSessionNewResult {
                id,
                name,
                session,
                pane,
                native_id,
            }),
            (AgentSessionFlow::Stop, Ok(AgentMsg::AgentSessionStopped { id, session, end })) => {
                agent_session_reply(&AgentSessionStopResult {
                    id,
                    session,
                    end: end.map(crate::agent_session::process_end),
                })
            }
            (AgentSessionFlow::Send, Ok(AgentMsg::AgentSessionSent { id, bytes })) => {
                agent_session_reply(&AgentSessionSendResult { id, bytes })
            }
            (AgentSessionFlow::Interrupt, Ok(AgentMsg::AgentSessionInterrupted { id })) => {
                agent_session_reply(&AgentSessionActionResult { id })
            }
            _ => {
                handle.report_violation().await;
                exec_session_lost()
            }
        },
    };
    handle.close().await;
    timed_write_msg(writer, &reply).await
}

/// Collect a session list and its parts into one final.
///
/// The parts together hold at most one IPC reply ([`part_fits`]). A
/// longer answer gives the lost Session.
async fn collect_agent_sessions(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_agent::agent_msg::AgentMsg;
    let mut result: Option<AgentSessionListResult> = None;
    let mut joined = 0_usize;
    loop {
        let message = match next_agent_part(handle).await {
            Ok((message, body)) if part_fits(&mut joined, &body) => message,
            Ok(_) => return exec_session_lost(),
            Err(reply) => return reply,
        };
        let more = match (message, result.as_mut()) {
            (
                AgentMsg::AgentSessions {
                    holder,
                    list,
                    saved,
                    warnings,
                    more,
                },
                None,
            ) => {
                result = Some(AgentSessionListResult {
                    holder,
                    sessions: list,
                    saved,
                    warnings,
                });
                more
            }
            (AgentMsg::AgentSessionsMore { list, saved, more }, Some(result)) => {
                result.sessions.extend(list);
                result.saved.extend(saved);
                more
            }
            (AgentMsg::Error { code, detail }, None) => {
                return ServerMsg::err(agent_session_error(&code, detail.as_deref(), None));
            }
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        if !more {
            break;
        }
    }
    match result {
        Some(result) => agent_session_reply(&result),
        None => exec_session_lost(),
    }
}

/// Collect a show answer and its parts into one final.
///
/// The parts together hold at most one IPC reply ([`part_fits`]). A
/// longer answer gives the lost Session.
async fn collect_agent_session_info(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_agent::agent_msg::AgentMsg;
    let mut result: Option<AgentSessionShowResult> = None;
    let mut joined = 0_usize;
    loop {
        let message = match next_agent_part(handle).await {
            Ok((message, body)) if part_fits(&mut joined, &body) => message,
            Ok(_) => return exec_session_lost(),
            Err(reply) => return reply,
        };
        let more = match (message, result.as_mut()) {
            (
                AgentMsg::AgentSessionInfo {
                    record,
                    clients,
                    more,
                },
                None,
            ) => {
                result = Some(AgentSessionShowResult {
                    session: record,
                    clients,
                });
                more
            }
            (AgentMsg::AgentSessionInfoMore { clients, more }, Some(result)) => {
                result.clients.extend(clients);
                more
            }
            (AgentMsg::Error { code, detail }, None) => {
                return ServerMsg::err(agent_session_error(&code, detail.as_deref(), None));
            }
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        if !more {
            break;
        }
    }
    match result {
        Some(result) => agent_session_reply(&result),
        None => exec_session_lost(),
    }
}

/// Carry one Agent session attach between the Target and the client.
///
/// The first answer of the Target is the start of a new session or the
/// `resumed` answer of an attach. It reaches the client as one update of
/// [`AgentSessionResumed`]. The messages of the session protocol then
/// follow as the terminal attach carries them.
async fn attach_agent_session(
    handle: &mut StreamHandle,
    command: &AgentSessionCommand,
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    failed: impl Fn(String, Option<String>) -> ServerMsg,
) -> Result<(), CodecError> {
    use lptr_cap_agent::agent_msg::AgentMsg;
    let resumed = match next_agent_answer(handle).await {
        Ok(AgentMsg::AgentSessionStarted {
            id, session, pane, ..
        }) => AgentSessionResumed {
            id,
            session,
            pane,
            resumed: false,
        },
        Ok(AgentMsg::AgentSessionResumed {
            id,
            session,
            pane,
            resumed,
        }) => AgentSessionResumed {
            id,
            session,
            pane,
            resumed,
        },
        Ok(AgentMsg::Error { code, detail }) => {
            handle.close().await;
            return timed_write_msg(writer, &failed(code, detail)).await;
        }
        Ok(_) => {
            handle.report_violation().await;
            return timed_write_msg(writer, &exec_session_lost()).await;
        }
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    let Ok(body) = encode_body(&resumed) else {
        handle.close().await;
        return timed_write_msg(writer, &exec_session_lost()).await;
    };
    write_msg(writer, &ServerMsg::Update { body }).await?;
    let (cols, rows, control) = command.attach.unwrap_or((None, None, false));
    let request = lptr_cap_terminal::session_msg::SessionMsg::SessionAttach {
        session: lptr_cap_terminal::session_msg::id_selector(&resumed.session),
        cols,
        rows,
        control,
        controller: None,
        rejoin: None,
    };
    // The watch reads no byte of the client. The task below reads every
    // message of it.
    let client_closed = CloseWatch::new(reader.as_ref());
    let (actions_tx, mut actions_rx) = tokio::sync::mpsc::channel(4);
    let client = tokio::spawn(read_session_client(reader, actions_tx));
    let result = relay_attach(
        handle,
        &mut actions_rx,
        writer,
        &request,
        &client_closed,
        agent_attach_error,
    )
    .await;
    client.abort();
    result
}

/// Build the request of one files command.
fn files_request(
    cmd: &str,
    params: &[u8],
) -> Option<(String, Option<String>, lptr_cap_files::files_msg::FilesMsg)> {
    use lptr_cap_files::files_msg::FilesMsg;
    match cmd {
        CMD_FILE_LS => {
            let p: FileLsParams = decode_body(params).ok()?;
            let request = FilesMsg::DirList {
                controller: None,
                path: p.path,
                all: p.all,
            };
            Some((p.point, p.network, request))
        }
        CMD_FILE_STAT => {
            let p: FileStatParams = decode_body(params).ok()?;
            Some((
                p.point,
                p.network,
                FilesMsg::Stat {
                    controller: None,
                    path: p.path,
                },
            ))
        }
        CMD_FILE_MKDIR | CMD_FILE_TOUCH => {
            let p: FilePathParams = decode_body(params).ok()?;
            let request = if cmd == CMD_FILE_MKDIR {
                FilesMsg::Mkdir {
                    controller: None,
                    path: p.path,
                }
            } else {
                FilesMsg::Touch {
                    controller: None,
                    path: p.path,
                }
            };
            Some((p.point, p.network, request))
        }
        CMD_FILE_MV => {
            let p: FileMvParams = decode_body(params).ok()?;
            let request = FilesMsg::Rename {
                controller: None,
                from: p.from,
                to: p.to,
                overwrite: p.overwrite,
                dry_run: p.dry_run,
            };
            Some((p.point, p.network, request))
        }
        CMD_FILE_RM => {
            let p: FileRmParams = decode_body(params).ok()?;
            let request = FilesMsg::Remove {
                controller: None,
                path: p.path,
                recursive: p.recursive,
                dry_run: p.dry_run,
            };
            Some((p.point, p.network, request))
        }
        CMD_FILE_CAT | CMD_FILE_GET => {
            let p: FileReadParams = decode_body(params).ok()?;
            let request = if p.recursive && cmd == CMD_FILE_GET {
                FilesMsg::TreeRead {
                    controller: None,
                    path: p.path,
                }
            } else {
                FilesMsg::Read {
                    controller: None,
                    path: p.path,
                }
            };
            Some((p.point, p.network, request))
        }
        CMD_FILE_PUT => {
            let p: FilePutParams = decode_body(params).ok()?;
            if p.recursive {
                let request = FilesMsg::TreeWrite {
                    controller: None,
                    path: p.path,
                    name: p.name.as_str().into(),
                    overwrite: p.overwrite,
                };
                return Some((p.point, p.network, request));
            }
            let request = FilesMsg::Write {
                controller: None,
                path: p.path,
                name: p.name.as_str().into(),
                overwrite: p.overwrite,
                size: p.size,
                mode: p.mode,
                mtime: p.mtime,
            };
            Some((p.point, p.network, request))
        }
        _ => None,
    }
}

/// The files stream of one flow and the client that waits for it.
struct FilesTarget<'a> {
    /// The admitted stream.
    handle: &'a mut StreamHandle,
    /// The inputs of the client: the chunks of a write, or its end.
    client: &'a mut tokio::sync::mpsc::Receiver<FilesClient>,
    /// The read permits of the client task.
    reads: &'a Semaphore,
    /// The watch on the close of the client.
    client_closed: &'a CloseWatch,
    /// The longest wait for one message of the Target.
    bound: tokio::time::Duration,
    /// The bytes that the Target lets this end send now.
    credit: u32,
    /// The most bytes of write input that a relay held ahead of the
    /// credit of its Target.
    put_ahead: &'a std::sync::atomic::AtomicU64,
    /// The longest wait of a write for the next input of its client. The
    /// final answer of the Target has the same bound.
    end_bound: tokio::time::Duration,
    /// The hold of a tree write before the send of one input. Test use
    /// only.
    #[cfg(any(test, feature = "test-util"))]
    input_hold: Option<Arc<FilesInputHold>>,
    /// The inputs of the client that a tree write read, counted from
    /// one. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    inputs: u64,
}

/// What a held tree write reported so far.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FilesInputHoldState {
    /// The relay did not reach the input.
    Waiting,
    /// The relay holds the input before its send.
    Held,
    /// The stream of the held relay is closed at this end. The send of
    /// the input fails for certain.
    Closed,
}

/// The hold of a tree `file put` relay before the send of one input.
/// Test use only.
///
/// The relay counts the inputs of its client from one. At the set
/// input it stops before the send and reports the hold. It then reports
/// the close of its stream, when the Target ends the stream under the
/// hold. The send follows the release, or the close of the client.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub struct FilesInputHold {
    /// The number of the input that holds, counted from one.
    input: u64,
    /// What the relay reported.
    state: tokio::sync::watch::Sender<FilesInputHoldState>,
    /// Whether the test released the send.
    release: tokio::sync::watch::Sender<bool>,
}

#[cfg(any(test, feature = "test-util"))]
impl FilesInputHold {
    /// A hold before the send of the `input`-th input.
    pub(crate) fn new(input: u64) -> Self {
        let (state, _) = tokio::sync::watch::channel(FilesInputHoldState::Waiting);
        let (release, _) = tokio::sync::watch::channel(false);
        Self {
            input,
            state,
            release,
        }
    }

    /// Wait until the relay holds the input.
    pub async fn held(&self) {
        self.wait_for(FilesInputHoldState::Held).await;
    }

    /// Wait until the stream of the held relay is closed at this end.
    ///
    /// The Target ended the stream, and the session task dropped it.
    /// The send of the held input now fails for certain.
    pub async fn closed(&self) {
        self.wait_for(FilesInputHoldState::Closed).await;
    }

    /// Let the held relay send its input.
    pub fn release(&self) {
        self.release.send_replace(true);
    }

    /// Wait until the relay reported `state` or a later one.
    async fn wait_for(&self, state: FilesInputHoldState) {
        let mut reports = self.state.subscribe();
        let _ = reports.wait_for(|report| *report >= state).await;
    }

    /// Hold `target` before the send of its input, when the count of its
    /// inputs is the set one.
    ///
    /// The hold ends at the release, or when the client of the relay
    /// goes. The close of the stream under the hold goes to the test.
    async fn hold(&self, target: &FilesTarget<'_>) {
        if target.inputs != self.input {
            return;
        }
        let mut released = self.release.subscribe();
        self.state.send_replace(FilesInputHoldState::Held);
        let send_closed = target.handle.send_closed();
        tokio::pin!(send_closed);
        let mut closed = false;
        loop {
            tokio::select! {
                _ = released.wait_for(|release| *release) => return,
                () = &mut send_closed, if !closed => {
                    closed = true;
                    self.state.send_replace(FilesInputHoldState::Closed);
                }
                () = target.client_closed.closed() => return,
            }
        }
    }
}

/// What one wait for the credit of the Target gave.
enum CreditWait {
    /// The credit covers the bytes.
    Ready,
    /// The Target sent a message, or the stream ended.
    Early(Option<StreamEvent>),
    /// The client went.
    ClientGone,
}

/// What one wait of a files flow gave.
enum FilesNext {
    /// One message of the Target, and the credit that its body took.
    Message(lptr_cap_files::files_msg::FilesMsg, u32),
    /// The stream ended, or the Target broke the protocol.
    Ended,
    /// The Target sent nothing inside the bound.
    Silent,
    /// The client went, or it asked for the stop.
    ClientGone,
}

impl FilesTarget<'_> {
    /// Wait for the next message of the Target.
    ///
    /// The wait ends after the bound, at the end of the stream, and when
    /// the client goes. Any input of the client during this wait ends
    /// the client too: no flow waits for an input here. A body that does not decode breaks the protocol:
    /// the Session closes. The caller gives the credit of the message
    /// back with [`FilesTarget::grant`].
    async fn next(&mut self) -> FilesNext {
        loop {
            let event = tokio::select! {
                event = tokio::time::timeout(self.bound, self.handle.recv()) => event,
                _ = self.client.recv() => return FilesNext::ClientGone,
                () = self.client_closed.closed() => return FilesNext::ClientGone,
            };
            let body = match event {
                Err(_) => return FilesNext::Silent,
                Ok(Some(StreamEvent::Data(body))) => body,
                Ok(Some(StreamEvent::Credit(bytes))) => {
                    self.add_credit(bytes);
                    continue;
                }
                Ok(Some(StreamEvent::Closed) | None) => return FilesNext::Ended,
            };
            let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
            return match lptr_cap_files::files_msg::decode(&body) {
                Ok(message) => FilesNext::Message(message, taken),
                Err(_) => {
                    self.handle.report_violation().await;
                    FilesNext::Ended
                }
            };
        }
    }

    /// Apply one credit grant of the Target.
    fn add_credit(&mut self, bytes: u32) {
        self.credit = self
            .credit
            .saturating_add(bytes)
            .min(lptr_proto::INITIAL_STREAM_CREDIT);
    }

    /// Wait until the credit of the Target covers `needed` bytes.
    ///
    /// A message of the Target, the end of the stream, and the close of
    /// the client end the wait early.
    async fn wait_credit(&mut self, needed: u32) -> CreditWait {
        while self.credit < needed {
            tokio::select! {
                event = self.handle.recv() => match event {
                    Some(StreamEvent::Credit(bytes)) => self.add_credit(bytes),
                    other => return CreditWait::Early(other),
                },
                () = self.client_closed.closed() => return CreditWait::ClientGone,
            }
        }
        CreditWait::Ready
    }

    /// Send one body of a write inside the credit of the Target.
    ///
    /// The answer is [`CreditWait::Ready`] after the send. A send that
    /// fails gives the next event of the stream as an early end.
    async fn send_within_credit(&mut self, body: Vec<u8>) -> CreditWait {
        let charge = lptr_proto::data_charge(body.len());
        match self.wait_credit(charge).await {
            CreditWait::Ready => {}
            other => return other,
        }
        self.credit -= charge;
        let sent = tokio::select! {
            sent = self.handle.send(body) => sent,
            () = self.client_closed.closed() => return CreditWait::ClientGone,
        };
        if sent.is_err() {
            return CreditWait::Early(self.next_event_within_end_bound().await);
        }
        CreditWait::Ready
    }

    /// Wait for the next event of the stream, inside the end bound.
    ///
    /// A Target that closed its stream left its last messages in the
    /// queue, so the wait ends at once. A bound that passes is the end
    /// of the stream.
    async fn next_event_within_end_bound(&mut self) -> Option<StreamEvent> {
        tokio::time::timeout(self.end_bound, self.handle.recv())
            .await
            .unwrap_or(None)
    }

    /// Count one input of the client of a tree write. Hold before its
    /// send when a test set a hold at it. Test use only.
    #[cfg(any(test, feature = "test-util"))]
    async fn hold_input(&mut self) {
        self.inputs += 1;
        if let Some(hold) = self.input_hold.as_ref() {
            hold.hold(self).await;
        }
    }

    /// Give the credit of one message back to the Target.
    ///
    /// A closed stream takes no credit, and the call then changes
    /// nothing.
    async fn grant(&mut self, taken: u32) {
        let _ = self.handle.grant_credit(taken).await;
    }

    /// Report a message out of the order of the flow.
    async fn violation(&mut self) -> ServerMsg {
        self.handle.report_violation().await;
        exec_session_lost()
    }
}

/// Write the final of a wait that gave no message.
///
/// A client that went gets nothing. A silent Target gets its own error:
/// the flow closes one stream, and the Session stays. Every other end
/// is the lost Session.
async fn files_wait_end(
    next: &FilesNext,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    match next {
        FilesNext::ClientGone => Ok(()),
        FilesNext::Silent => {
            let error = IpcError::simple(ERR_TARGET_SILENT, KEY_TARGET_SILENT);
            timed_write_msg(writer, &ServerMsg::err(error)).await
        }
        _ => timed_write_msg(writer, &exec_session_lost()).await,
    }
}

/// Relay the parts of a listing to the client.
///
/// Each part of the Target becomes one update. The final names the
/// absolute path of the folder. An error of the Target becomes the
/// final error with its catalog key.
async fn relay_listing(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    let mut folder = None;
    loop {
        let (message, taken) = match target.next().await {
            FilesNext::Message(message, taken) => (message, taken),
            other => return files_wait_end(&other, writer).await,
        };
        target.grant(taken).await;
        let (entries, more) = match (message, folder.is_some()) {
            (
                FilesMsg::DirEntries {
                    path,
                    entries,
                    more,
                },
                false,
            ) => {
                folder = Some(path.0);
                (entries, more)
            }
            (FilesMsg::DirEntriesMore { entries, more }, true) => (entries, more),
            (FilesMsg::Error { code, path, errno }, false) => {
                let error = file_error(&code, path.map(|path| path.0), errno);
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            // Every other message breaks the order of a listing.
            _ => {
                let reply = target.violation().await;
                return timed_write_msg(writer, &reply).await;
            }
        };
        let update = FileLsUpdate {
            entries: entries.into_iter().map(file_entry).collect(),
        };
        let body = encode_body(&update)?;
        timed_write_msg(writer, &ServerMsg::Update { body }).await?;
        if !more {
            break;
        }
    }
    let result = FileLsResult {
        path: folder.unwrap_or_default(),
    };
    match encode_body(&result) {
        Ok(body) => timed_write_msg(writer, &ServerMsg::ok_result(body)).await,
        Err(_) => timed_write_msg(writer, &exec_session_lost()).await,
    }
}

/// Relay the answer of a stat request to the client.
async fn relay_stat(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    let message = match target.next().await {
        FilesNext::Message(message, taken) => {
            target.grant(taken).await;
            message
        }
        other => return files_wait_end(&other, writer).await,
    };
    let reply = match message {
        FilesMsg::StatInfo {
            path,
            kind,
            size,
            mtime,
            mode,
            hidden,
            target: link,
            children,
        } => {
            let result = FileStatResult {
                path: path.0,
                kind: kind.as_word().to_string(),
                size,
                mtime,
                mode,
                hidden,
                target: link.map(|link| link.0),
                children,
            };
            match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            }
        }
        FilesMsg::Error { code, path, errno } => {
            ServerMsg::err(file_error(&code, path.map(|path| path.0), errno))
        }
        _ => target.violation().await,
    };
    timed_write_msg(writer, &reply).await
}

/// Relay the one answer of a manage request to the client.
///
/// `done` and `plan` become the final result. An error of the Target
/// becomes the final error. A removal that is no dry run takes
/// [`relay_removal`].
async fn relay_manage(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    let message = match target.next().await {
        FilesNext::Message(message, taken) => {
            target.grant(taken).await;
            message
        }
        other => return files_wait_end(&other, writer).await,
    };
    let bytes = |path: lptr_cap_files::files_msg::WireBytes| path.0;
    let result = match message {
        FilesMsg::Done { path, from, to } => FileManageResult::Done {
            path: path.map(bytes),
            from: from.map(bytes),
            to: to.map(bytes),
        },
        FilesMsg::Plan { entries, more } => FileManageResult::Plan {
            entries: entries.into_iter().map(bytes).collect(),
            more,
        },
        FilesMsg::Error { code, path, errno } => {
            let error = file_error(&code, path.map(|path| path.0), errno);
            return timed_write_msg(writer, &ServerMsg::err(error)).await;
        }
        _ => {
            let reply = target.violation().await;
            return timed_write_msg(writer, &reply).await;
        }
    };
    let reply = match encode_body(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(_) => exec_session_lost(),
    };
    timed_write_msg(writer, &reply).await
}

/// Relay a removal that is no dry run to the client.
///
/// The Target answers `removing` at once. The flow then sends the
/// removing update, and the first-reply bound of this flow and of the
/// client ends there. The wait for `removed` or `error` has no fixed
/// limit: a large tree takes long. A stop of the client goes to the
/// Target as `stop {}`, once, and the flow waits on for the answer. A
/// client that goes closes the stream, and the Target stops too. A lost
/// Session ends the wait with its error. Each `skipped` of the Target
/// becomes one skipped update.
async fn relay_removal(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    let first = tokio::time::Instant::now() + target.bound;
    let mut removing = false;
    let mut stop_sent = false;
    loop {
        let deadline = if removing {
            // No fixed limit: the wait ends with the answer, the end of
            // the stream, or the client.
            None
        } else {
            Some(first)
        };
        let next = async {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, target.handle.recv()).await,
                None => Ok(target.handle.recv().await),
            }
        };
        let event = tokio::select! {
            event = next => event,
            input = target.client.recv(), if !stop_sent => {
                if !matches!(input, Some(FilesClient::Stop)) {
                    return Ok(());
                }
                stop_sent = true;
                let Ok(body) = lptr_cap_files::files_msg::encode(&FilesMsg::Stop {}) else {
                    return timed_write_msg(writer, &exec_session_lost()).await;
                };
                match target.send_within_credit(body).await {
                    CreditWait::Ready => continue,
                    CreditWait::ClientGone => return Ok(()),
                    CreditWait::Early(event) => Ok(event),
                }
            }
            () = target.client_closed.closed() => return Ok(()),
        };
        let body = match event {
            Err(_) => return files_wait_end(&FilesNext::Silent, writer).await,
            Ok(Some(StreamEvent::Data(body))) => body,
            Ok(Some(StreamEvent::Credit(bytes))) => {
                target.add_credit(bytes);
                continue;
            }
            Ok(Some(StreamEvent::Closed) | None) => {
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let Ok(message) = lptr_cap_files::files_msg::decode(&body) else {
            let reply = target.violation().await;
            return timed_write_msg(writer, &reply).await;
        };
        target.grant(taken).await;
        match (message, removing) {
            (FilesMsg::Removing {}, false) => {
                removing = true;
                let body = encode_body(&FileRmUpdate::Removing {})?;
                timed_write_msg(writer, &ServerMsg::Update { body }).await?;
            }
            (FilesMsg::Skipped { rel, reason }, true) => {
                let body = encode_body(&FileRmUpdate::Skipped { rel: rel.0, reason })?;
                timed_write_msg(writer, &ServerMsg::Update { body }).await?;
            }
            (
                FilesMsg::Removed {
                    path,
                    count,
                    stopped,
                },
                true,
            ) => {
                let result = FileManageResult::Removed {
                    path: path.0,
                    count,
                    stopped,
                };
                let reply = match encode_body(&result) {
                    Ok(body) => ServerMsg::ok_result(body),
                    Err(_) => exec_session_lost(),
                };
                return timed_write_msg(writer, &reply).await;
            }
            (FilesMsg::Error { code, path, errno }, _) => {
                let error = file_error(&code, path.map(|path| path.0), errno);
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            // Every other message breaks the order of a removal.
            _ => {
                let reply = target.violation().await;
                return timed_write_msg(writer, &reply).await;
            }
        }
    }
}

/// Relay a read of one file to the client.
///
/// `read_begin` becomes the begin update, and each `chunk` becomes one
/// chunk update. `read_end` becomes the final with the size and the
/// hash. An error of the Target becomes the final error, at any point.
///
/// The credit of one message returns after its update reaches the
/// client. A client that reads slowly therefore holds the Target, and
/// the write carries no deadline.
async fn relay_read(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    let mut begun = false;
    loop {
        let (message, taken) = match target.next().await {
            FilesNext::Message(message, taken) => (message, taken),
            other => return files_wait_end(&other, writer).await,
        };
        let update = match (message, begun) {
            (FilesMsg::ReadBegin { size, mtime, mode }, false) => {
                begun = true;
                FileReadUpdate::Begin { size, mtime, mode }
            }
            (FilesMsg::Chunk { data }, true) => FileReadUpdate::Chunk { data },
            (FilesMsg::ReadEnd { size, sha256 }, true) => {
                target.grant(taken).await;
                let result = FileReadResult { size, sha256 };
                let reply = match encode_body(&result) {
                    Ok(body) => ServerMsg::ok_result(body),
                    Err(_) => exec_session_lost(),
                };
                return timed_write_msg(writer, &reply).await;
            }
            (FilesMsg::Error { code, path, errno }, _) => {
                let error = file_error(&code, path.map(|path| path.0), errno);
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            // Every other message breaks the order of a read.
            _ => {
                let reply = target.violation().await;
                return timed_write_msg(writer, &reply).await;
            }
        };
        let body = encode_body(&update)?;
        write_msg(writer, &ServerMsg::Update { body }).await?;
        target.grant(taken).await;
    }
}

/// Relay a read of one folder tree to the client.
///
/// Each `entry` becomes one entry update, and each `chunk` one chunk
/// update. Each `skipped` becomes one skipped update, and each
/// `file_end` one entry end update. `tree_end` becomes the final with the counts. An error of the
/// Target becomes the final error, at any point. The credit of one
/// message returns after its update reaches the client, as in a read.
async fn relay_tree_read(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::FilesMsg;
    // A chunk belongs to the file of the last entry.
    let mut in_file = false;
    loop {
        let (message, taken) = match target.next().await {
            FilesNext::Message(message, taken) => (message, taken),
            other => return files_wait_end(&other, writer).await,
        };
        let update = match (message, in_file) {
            (
                FilesMsg::TreeEntry {
                    rel,
                    kind,
                    size,
                    mode,
                    mtime,
                    target: link,
                },
                false,
            ) => {
                in_file = kind == lptr_cap_files::files_msg::EntryKind::File;
                FileReadUpdate::Entry {
                    rel: rel.0,
                    kind: kind.as_word().to_string(),
                    size,
                    mode,
                    mtime,
                    target: link.map(|link| link.0),
                }
            }
            (FilesMsg::Chunk { data }, true) => FileReadUpdate::Chunk { data },
            (FilesMsg::FileEnd { rel, sha256 }, true) => {
                in_file = false;
                FileReadUpdate::EntryEnd { rel: rel.0, sha256 }
            }
            (FilesMsg::Skipped { rel, reason }, false) => {
                FileReadUpdate::Skipped { rel: rel.0, reason }
            }
            (FilesMsg::TreeEnd { files, skipped }, false) => {
                target.grant(taken).await;
                let result = FileTreeResult { files, skipped };
                let reply = match encode_body(&result) {
                    Ok(body) => ServerMsg::ok_result(body),
                    Err(_) => exec_session_lost(),
                };
                return timed_write_msg(writer, &reply).await;
            }
            (FilesMsg::Error { code, path, errno }, _) => {
                let error = file_error(&code, path.map(|path| path.0), errno);
                return timed_write_msg(writer, &ServerMsg::err(error)).await;
            }
            // Every other message breaks the order of a tree read.
            _ => {
                let reply = target.violation().await;
                return timed_write_msg(writer, &reply).await;
            }
        };
        let body = encode_body(&update)?;
        write_msg(writer, &ServerMsg::Update { body }).await?;
        target.grant(taken).await;
    }
}

/// Relay a write of one folder tree from the client to the Target.
///
/// The client gets the ready update at once. As for one file, the relay
/// reads the next input only after the Target took every sent byte. Each input becomes its messages of the files stream,
/// sent inside the credit. Each `entry_result` of the Target becomes
/// one update as it comes. `tree_written` becomes the final with the
/// counts. An error of the Target becomes the final error, at any
/// point.
async fn relay_tree_write(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::{FilesMsg, MAX_CHUNK_BYTES, decode, encode};
    let body = encode_body(&FilePutUpdate::Ready {})?;
    timed_write_msg(writer, &ServerMsg::Update { body }).await?;
    let mut outbox: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let (mut asked, mut done) = (false, false);
    loop {
        // Send what the credit allows.
        while let Some(front) = outbox.front() {
            let charge = lptr_proto::data_charge(front.len());
            if target.credit < charge {
                break;
            }
            let Some(body) = outbox.pop_front() else {
                break;
            };
            target.credit -= charge;
            let sent = tokio::select! {
                sent = target.handle.send(body) => sent,
                () = target.client_closed.closed() => return Ok(()),
            };
            // The Target closed the stream. Its last messages wait in
            // the queue, so the final comes from them.
            if sent.is_err() {
                return relay_tree_write_early(target, writer).await;
            }
        }
        if !asked
            && !done
            && outbox.is_empty()
            && target.credit >= lptr_proto::INITIAL_STREAM_CREDIT
        {
            target.reads.add_permits(1);
            asked = true;
        }
        // The Target may take long for its final after `tree_done`. A
        // client that sends no input inside the same bound ends the
        // write: its walk failed, or it hangs.
        let bound = if (done && outbox.is_empty()) || asked {
            target.end_bound
        } else {
            tokio::time::Duration::MAX
        };
        tokio::select! {
            input = target.client.recv(), if asked => {
                asked = false;
                let messages = match input {
                    Some(FilesClient::Chunk(data)) => {
                        let spent = lptr_proto::INITIAL_STREAM_CREDIT.saturating_sub(target.credit);
                        let ahead = u64::from(spent).saturating_add(data.len() as u64);
                        target.put_ahead.fetch_max(ahead, Ordering::Relaxed);
                        data.chunks(MAX_CHUNK_BYTES)
                            .map(|part| FilesMsg::Chunk { data: part.to_vec() })
                            .collect()
                    }
                    Some(FilesClient::Tree(message)) => {
                        done = matches!(message, FilesMsg::TreeDone {});
                        vec![message]
                    }
                    // The end of one file belongs to a plain write.
                    Some(FilesClient::End(_)) => {
                        let reply = target.violation().await;
                        return timed_write_msg(writer, &reply).await;
                    }
                    // The client went: the close of the stream cancels
                    // the write.
                    Some(FilesClient::Gone | FilesClient::Stop) | None => return Ok(()),
                };
                #[cfg(any(test, feature = "test-util"))]
                target.hold_input().await;
                for message in messages {
                    let Ok(body) = encode(&message) else {
                        let reply = ServerMsg::err(IpcError::simple(
                            "invalid_params",
                            "error-invalid-params",
                        ));
                        return timed_write_msg(writer, &reply).await;
                    };
                    outbox.push_back(body);
                }
            }
            event = tokio::time::timeout(bound, target.handle.recv()) => {
                let body = match event {
                    // The client sent no input inside the bound. The
                    // close of the stream cancels the write.
                    Err(_) if asked => return Ok(()),
                    Err(_) => return files_wait_end(&FilesNext::Silent, writer).await,
                    Ok(Some(StreamEvent::Credit(bytes))) => {
                        target.add_credit(bytes);
                        continue;
                    }
                    Ok(Some(StreamEvent::Data(body))) => body,
                    Ok(Some(StreamEvent::Closed) | None) => {
                        return timed_write_msg(writer, &exec_session_lost()).await;
                    }
                };
                let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
                let reply = match decode(&body) {
                    Ok(FilesMsg::EntryResult { rel, status, reason }) => {
                        let update = FilePutUpdate::EntryResult {
                            rel: rel.0,
                            status,
                            reason,
                        };
                        let body = encode_body(&update)?;
                        write_msg(writer, &ServerMsg::Update { body }).await?;
                        target.grant(taken).await;
                        continue;
                    }
                    Ok(FilesMsg::TreeWritten { files, skipped, rejected }) if done => {
                        target.grant(taken).await;
                        let result = FileTreeWritten {
                            files,
                            skipped,
                            rejected,
                        };
                        match encode_body(&result) {
                            Ok(body) => ServerMsg::ok_result(body),
                            Err(_) => exec_session_lost(),
                        }
                    }
                    Ok(FilesMsg::Error { code, path, errno }) => {
                        ServerMsg::err(file_error(&code, path.map(|path| path.0), errno))
                    }
                    _ => target.violation().await,
                };
                return timed_write_msg(writer, &reply).await;
            }
            () = target.client_closed.closed() => return Ok(()),
        }
    }
}

/// Write the final of a tree write whose send to the Target failed.
///
/// The Target closed the stream. Its last messages wait in the queue of
/// the stream: the entry results that it still answered, and its
/// error. Each entry result becomes its update. The error becomes the
/// final error. A queue without an error, and a queue that gives
/// nothing inside the end bound, are the lost Session.
async fn relay_tree_write_early(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::{FilesMsg, decode};
    loop {
        let body = match target.next_event_within_end_bound().await {
            Some(StreamEvent::Credit(_)) => continue,
            Some(StreamEvent::Data(body)) => body,
            Some(StreamEvent::Closed) | None => {
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        let reply = match decode(&body) {
            Ok(FilesMsg::EntryResult {
                rel,
                status,
                reason,
            }) => {
                let update = FilePutUpdate::EntryResult {
                    rel: rel.0,
                    status,
                    reason,
                };
                let body = encode_body(&update)?;
                write_msg(writer, &ServerMsg::Update { body }).await?;
                continue;
            }
            Ok(FilesMsg::Error { code, path, errno }) => {
                ServerMsg::err(file_error(&code, path.map(|path| path.0), errno))
            }
            _ => exec_session_lost(),
        };
        return timed_write_msg(writer, &reply).await;
    }
}

/// Relay a write of one file from the client to the Target.
///
/// The Target answers `write_ready`, and the client gets the ready
/// update. Each chunk of the client then goes out in parts. One part
/// holds at most one chunk of the protocol and waits for credit. The end
/// of the client becomes `write_end`. `written` becomes the final with
/// the path, the size, and the hash. An error of the Target at any
/// point becomes the final error. A client that goes closes the
/// stream, and the Target then deletes its temporary file.
async fn relay_write(
    target: &mut FilesTarget<'_>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::{FilesMsg, MAX_CHUNK_BYTES, encode};
    match target.next().await {
        FilesNext::Message(FilesMsg::WriteReady {}, taken) => target.grant(taken).await,
        FilesNext::Message(FilesMsg::Error { code, path, errno }, _) => {
            let error = file_error(&code, path.map(|path| path.0), errno);
            return timed_write_msg(writer, &ServerMsg::err(error)).await;
        }
        FilesNext::Message(..) => {
            let reply = target.violation().await;
            return timed_write_msg(writer, &reply).await;
        }
        other => return files_wait_end(&other, writer).await,
    }
    let body = encode_body(&FilePutUpdate::Ready {})?;
    timed_write_msg(writer, &ServerMsg::Update { body }).await?;
    loop {
        // The next input waits until the Target took every sent byte.
        // The relay thus holds at most one window ahead of the Target.
        match target.wait_credit(lptr_proto::INITIAL_STREAM_CREDIT).await {
            CreditWait::Ready => {}
            CreditWait::Early(event) => return relay_write_early(target, event, writer).await,
            CreditWait::ClientGone => return Ok(()),
        }
        target.reads.add_permits(1);
        let input = loop {
            tokio::select! {
                input = target.client.recv() => break input,
                // The Target speaks only at the end of a write. A message
                // now is its error, or a break of the protocol.
                event = target.handle.recv() => match event {
                    Some(StreamEvent::Credit(bytes)) => target.add_credit(bytes),
                    other => return relay_write_early(target, other, writer).await,
                },
                () = target.client_closed.closed() => return Ok(()),
            }
        };
        let sha256 = match input {
            Some(FilesClient::Chunk(data)) => {
                let spent = lptr_proto::INITIAL_STREAM_CREDIT.saturating_sub(target.credit);
                let ahead = u64::from(spent).saturating_add(data.len() as u64);
                target.put_ahead.fetch_max(ahead, Ordering::Relaxed);
                for part in data.chunks(MAX_CHUNK_BYTES) {
                    let message = FilesMsg::Chunk {
                        data: part.to_vec(),
                    };
                    let Ok(body) = encode(&message) else {
                        return timed_write_msg(writer, &exec_session_lost()).await;
                    };
                    match target.send_within_credit(body).await {
                        CreditWait::Ready => {}
                        CreditWait::Early(event) => {
                            return relay_write_early(target, event, writer).await;
                        }
                        CreditWait::ClientGone => return Ok(()),
                    }
                }
                continue;
            }
            Some(FilesClient::End(sha256)) => sha256,
            // A tree input breaks the order of a plain write.
            Some(FilesClient::Tree(_)) => {
                let reply = target.violation().await;
                return timed_write_msg(writer, &reply).await;
            }
            // The client went: the close of the stream cancels the write.
            Some(FilesClient::Gone | FilesClient::Stop) | None => return Ok(()),
        };
        let Ok(body) = encode(&FilesMsg::WriteEnd { sha256 }) else {
            let reply = target.violation().await;
            return timed_write_msg(writer, &reply).await;
        };
        match target.send_within_credit(body).await {
            CreditWait::Ready => break,
            CreditWait::Early(event) => return relay_write_early(target, event, writer).await,
            CreditWait::ClientGone => return Ok(()),
        }
    }
    target.bound = target.end_bound;
    let reply = match target.next().await {
        FilesNext::Message(FilesMsg::Written { path, size, sha256 }, taken) => {
            target.grant(taken).await;
            let result = FilePutResult {
                path: path.0,
                size,
                sha256,
            };
            match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            }
        }
        FilesNext::Message(FilesMsg::Error { code, path, errno }, _) => {
            ServerMsg::err(file_error(&code, path.map(|path| path.0), errno))
        }
        FilesNext::Message(..) => target.violation().await,
        other => return files_wait_end(&other, writer).await,
    };
    timed_write_msg(writer, &reply).await
}

/// Write the final of a message of the Target during the chunks.
///
/// An error of the Target ends the write with that error. A closed
/// stream is the lost Session. Every other message breaks the protocol.
async fn relay_write_early(
    target: &mut FilesTarget<'_>,
    event: Option<StreamEvent>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    use lptr_cap_files::files_msg::{FilesMsg, decode};
    let mut event = event;
    // A credit grant carries no message. The next event decides.
    while let Some(StreamEvent::Credit(_)) = event {
        event = target.handle.recv().await;
    }
    let reply = match event {
        Some(StreamEvent::Data(body)) => match decode(&body) {
            Ok(FilesMsg::Error { code, path, errno }) => {
                ServerMsg::err(file_error(&code, path.map(|path| path.0), errno))
            }
            _ => target.violation().await,
        },
        _ => exec_session_lost(),
    };
    timed_write_msg(writer, &reply).await
}

/// Map one entry of the files protocol to the entry of the IPC reply.
fn file_entry(entry: lptr_cap_files::files_msg::Entry) -> FileEntry {
    FileEntry {
        name: entry.name.0,
        kind: entry.kind.as_word().to_string(),
        size: entry.size,
        mtime: entry.mtime,
        mode: entry.mode,
        hidden: entry.hidden,
        target: entry.target.map(|target| target.0),
    }
}

/// Map one error of the files protocol to the error of the client.
///
/// A code of the files protocol gets its catalog key, the path, and the
/// error number of an `io_error`. Every other code is the word of the
/// peer, as for a refusal of the gate.
fn file_error(code: &str, path: Option<Vec<u8>>, errno: Option<i32>) -> IpcError {
    let Some(key) = file_error_key(code) else {
        let mut args = BTreeMap::new();
        args.insert("detail".to_string(), peer_code_detail(code));
        return IpcError::with_args("internal_error", "error-internal", args);
    };
    let mut args = BTreeMap::new();
    if let Some(path) = path {
        args.insert(
            FILE_ARG_PATH.to_string(),
            String::from_utf8_lossy(&path).into_owned(),
        );
    }
    if let Some(errno) = errno {
        args.insert(FILE_ARG_ERRNO.to_string(), errno.to_string());
    }
    IpcError::with_args(code, key, args)
}

// ---------------------------------------------------------------------------
// The terminal session flows
// ---------------------------------------------------------------------------

/// What one terminal session command waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionFlow {
    /// A list: the sessions and their parts, then one final.
    List,
    /// A show: the session, its clients and children in parts, then one
    /// final.
    Show,
    /// A stop: the end of the shell, then one final.
    Stop,
    /// A new session without an attach: the start, then one final.
    Start,
    /// An attach: every event goes to the client as one update.
    Attach,
}

/// Handle `terminal_new`, `terminal_attach`, `terminal_list`,
/// `terminal_show`, and `terminal_stop`.
///
/// The flow builds one request of the session protocol, opens one
/// terminal stream to the Point, and sends the request. A list, a show,
/// a stop, and a start end with one final. An attach carries every message of the
/// Target to the client as one update, with the body unchanged. The
/// inputs of the client go to the Target in the same way.
async fn handle_terminal_session_flow(
    daemon: &Arc<Daemon>,
    cmd: &str,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let Some((point, network, request, flow)) = session_request(cmd, params) else {
        let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
        return timed_write_msg(writer, &reply).await;
    };
    // The codec checks the name and every bound of the request. The
    // command line checks them too, so this check covers another client.
    let Ok(body) = lptr_cap_terminal::session_msg::encode(&request) else {
        let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
        return timed_write_msg(writer, &reply).await;
    };
    let (mut handle, _peer) = match open_terminal_stream(daemon, &point, network.as_deref()).await {
        Ok(opened) => opened,
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    if handle.send(body).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    match flow {
        SessionFlow::List => {
            let reply = collect_list(&mut handle).await;
            handle.close().await;
            timed_write_msg(writer, &reply).await
        }
        SessionFlow::Show => {
            let reply = collect_show(&mut handle).await;
            handle.close().await;
            timed_write_msg(writer, &reply).await
        }
        SessionFlow::Stop => {
            let reply = read_stop(&mut handle).await;
            handle.close().await;
            timed_write_msg(writer, &reply).await
        }
        SessionFlow::Start => {
            let reply = read_start(&mut handle).await;
            handle.close().await;
            timed_write_msg(writer, &reply).await
        }
        SessionFlow::Attach => {
            // The watch reads no byte of the client. The task below reads
            // every message of it.
            let client_closed = CloseWatch::new(reader.as_ref());
            let (actions_tx, mut actions_rx) = tokio::sync::mpsc::channel(4);
            let client = tokio::spawn(read_session_client(reader, actions_tx));
            let result = relay_attach(
                &mut handle,
                &mut actions_rx,
                writer,
                &request,
                &client_closed,
                terminal_error,
            )
            .await;
            client.abort();
            result
        }
    }
}

/// Handle `holder_stop` and give its one final.
///
/// The own Point runs the stop with its own holder (see
/// [`crate::process::terminal::TerminalService::stop_holder`]). So does a
/// command without a Point. `--network` is then an error: the own Point
/// takes no network. Every other Point gets one `terminal` stream with
/// the `holder_stop` request. The gate of the Target needs the terminal
/// grant for it. A dry run with `force` is an error of the params.
async fn handle_holder_stop(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    use lptr_cap_terminal::session_msg::{self, SessionMsg};
    let Ok(p) = decode_body::<HolderStopParams>(params) else {
        return ServerMsg::err(IpcError::simple(ERR_INVALID_PARAMS, "error-invalid-params"));
    };
    if p.force && p.dry_run {
        return ServerMsg::err(invalid_params_detail("dry_run"));
    }
    if is_own_point(daemon, p.point.as_deref()) {
        if p.network.is_some() {
            return ServerMsg::err(invalid_params_detail("network"));
        }
        return match daemon.terminal().stop_holder(p.force, p.dry_run).await {
            Ok(result) => match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            },
            Err(code) => ServerMsg::err(terminal_error(&code)),
        };
    }
    let point = p.point.unwrap_or_default();
    let request = SessionMsg::HolderStop {
        force: p.force,
        dry_run: p.dry_run,
    };
    let Ok(body) = session_msg::encode(&request) else {
        return ServerMsg::err(IpcError::simple(ERR_INVALID_PARAMS, "error-invalid-params"));
    };
    let (mut handle, _peer) = match open_terminal_stream(daemon, &point, p.network.as_deref()).await
    {
        Ok(opened) => opened,
        Err(reply) => return reply,
    };
    if handle.send(body).await.is_err() {
        return exec_session_lost();
    }
    let reply = collect_holder_stopped(&mut handle).await;
    handle.close().await;
    reply
}

/// Serve the IPC `holder_restart` command.
///
/// The own Point restarts its holder at once. A remote Point gets one
/// `terminal` stream with the request. Its Target runs the restart with
/// its own holder and its own install path.
async fn handle_holder_restart(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    use lptr_cap_terminal::session_msg::{self, SessionMsg};
    let Ok(p) = decode_body::<lptr_ipc::HolderRestartParams>(params) else {
        return ServerMsg::err(IpcError::simple(ERR_INVALID_PARAMS, "error-invalid-params"));
    };
    if p.force && p.dry_run {
        return ServerMsg::err(invalid_params_detail("dry_run"));
    }
    if is_own_point(daemon, p.point.as_deref()) {
        if p.network.is_some() {
            return ServerMsg::err(invalid_params_detail("network"));
        }
        let terminal = daemon.terminal();
        let answer = if p.dry_run {
            terminal.check_holder_restart().await
        } else {
            terminal.restart_holder(p.force, p.only_other_build).await
        };
        return match answer {
            Ok(result) => match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            },
            Err(code) => ServerMsg::err(terminal_error(&code)),
        };
    }
    let point = p.point.unwrap_or_default();
    let request = SessionMsg::HolderRestart {
        exe: String::new(),
        force: p.force,
        dry_run: p.dry_run,
    };
    let Ok(body) = session_msg::encode(&request) else {
        return ServerMsg::err(IpcError::simple(ERR_INVALID_PARAMS, "error-invalid-params"));
    };
    let (mut handle, _peer) = match open_terminal_stream(daemon, &point, p.network.as_deref()).await
    {
        Ok(opened) => opened,
        Err(reply) => return reply,
    };
    if handle.send(body).await.is_err() {
        return exec_session_lost();
    }
    if p.dry_run {
        let reply = collect_holder_restart_checked(&mut handle).await;
        handle.close().await;
        return reply;
    }
    let reply = match next_session_msg(&mut handle).await {
        Some(Ok((
            SessionMsg::HolderRestarted {
                before,
                after,
                sessions,
                millis,
                running,
                forced,
            },
            _,
        ))) => {
            let running = running.unwrap_or(true);
            let forced = forced.unwrap_or(false);
            let present = |text: String| (!text.is_empty()).then_some(text);
            let result = lptr_ipc::HolderRestartResult {
                running,
                restarted: running && !forced,
                forced,
                before: present(before),
                after: present(after),
                sessions: running.then_some(sessions),
                millis: (running && !forced).then_some(millis),
                check: None,
            };
            match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            }
        }
        Some(Ok((SessionMsg::Error { code, .. }, _))) => ServerMsg::err(terminal_error(&code)),
        Some(Ok(_)) => {
            handle.report_violation().await;
            exec_session_lost()
        }
        _ => exec_session_lost(),
    };
    handle.close().await;
    reply
}

/// Count the bytes of one more part of a split answer of the Target.
///
/// The join goes to the client in one IPC reply, and one reply holds at
/// most [`lptr_ipc::MAX_MESSAGE_SIZE`] bytes. The answer is false when the
/// parts so far hold more. Each part holds at least its message head, so
/// a Target that sends parts without end also meets this bound.
fn part_fits(joined: &mut usize, body: &[u8]) -> bool {
    *joined = joined.saturating_add(body.len());
    *joined <= usize::try_from(lptr_ipc::MAX_MESSAGE_SIZE).unwrap_or(usize::MAX)
}

/// Collect the answer of a dry run of a holder restart on a `terminal`
/// stream into one final. The parts are `holder_restart_checked` and its
/// `holder_restart_checked_more` parts.
async fn collect_holder_restart_checked(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut result: Option<lptr_ipc::HolderRestartResult> = None;
    let mut joined = 0_usize;
    loop {
        let (message, body) = match next_session_msg(handle).await {
            Some(Ok(item)) => item,
            _ => return exec_session_lost(),
        };
        if !part_fits(&mut joined, &body) {
            return exec_session_lost();
        }
        let (sessions, more) = match (message, result.as_mut()) {
            (
                SessionMsg::HolderRestartChecked {
                    passed,
                    code,
                    running,
                    before,
                    after,
                    sessions,
                    more,
                },
                None,
            ) => {
                let running = running.unwrap_or(true);
                result = Some(lptr_ipc::HolderRestartResult {
                    running,
                    before,
                    after,
                    check: running.then_some(lptr_ipc::HolderRestartCheck {
                        passed,
                        code,
                        sessions: Vec::new(),
                    }),
                    ..Default::default()
                });
                (sessions, more)
            }
            (SessionMsg::HolderRestartCheckedMore { sessions, more }, Some(_)) => (sessions, more),
            (SessionMsg::Error { code, .. }, None) => {
                return ServerMsg::err(terminal_error(&code));
            }
            // Every other message breaks the order of a dry-run answer.
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        if let Some(check) = result.as_mut().and_then(|result| result.check.as_mut()) {
            check
                .sessions
                .extend(sessions.into_iter().map(|session| HolderSessionRef {
                    id: session.id,
                    name: session.name,
                    kind: session.kind,
                }));
        }
        if !more {
            break;
        }
    }
    if let Some(result) = result.as_mut()
        && let Some(check) = &result.check
    {
        result.sessions = Some(u32::try_from(check.sessions.len()).unwrap_or(u32::MAX));
    }
    match result.map(|result| encode_body(&result)) {
        Some(Ok(body)) => ServerMsg::ok_result(body),
        _ => exec_session_lost(),
    }
}

/// Collect the answer of a holder stop of a `terminal` stream into one
/// final: `holder_stopped` and its `holder_stopped_more` parts.
async fn collect_holder_stopped(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut result: Option<HolderStopResult> = None;
    let mut joined = 0_usize;
    loop {
        let (message, body) = match next_session_msg(handle).await {
            Some(Ok(item)) => item,
            _ => return exec_session_lost(),
        };
        if !part_fits(&mut joined, &body) {
            return exec_session_lost();
        }
        let (sessions, more) = match (message, result.as_mut()) {
            (
                SessionMsg::HolderStopped {
                    stopped,
                    running,
                    sessions,
                    more,
                },
                None,
            ) => {
                result = Some(HolderStopResult {
                    running: running.unwrap_or(true),
                    stopped,
                    sessions: Vec::new(),
                });
                (sessions, more)
            }
            (SessionMsg::HolderStoppedMore { sessions, more }, Some(_)) => (sessions, more),
            (SessionMsg::Error { code, .. }, None) => {
                return ServerMsg::err(terminal_error(&code));
            }
            // Every other message breaks the order of a stop answer.
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        if let Some(result) = result.as_mut() {
            result
                .sessions
                .extend(sessions.into_iter().map(|session| HolderSessionRef {
                    id: session.id,
                    name: session.name,
                    kind: session.kind,
                }));
        }
        if !more {
            break;
        }
    }
    match result.map(|result| encode_body(&result)) {
        Some(Ok(body)) => ServerMsg::ok_result(body),
        _ => exec_session_lost(),
    }
}

/// The `invalid_params` error that names one field.
fn invalid_params_detail(detail: &str) -> IpcError {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail.to_string());
    IpcError::with_args(ERR_INVALID_PARAMS, "error-invalid-params-detail", args)
}

/// Report whether a command runs on this Point.
///
/// A command without a Point does. So does a command with a prefix of the
/// own Device ID.
fn is_own_point(daemon: &Daemon, point: Option<&str>) -> bool {
    point.is_none_or(|point| {
        lptr_identity::DeviceId::resolve_prefix(
            point,
            std::slice::from_ref(daemon.identity().device_id()),
        )
        .is_ok()
    })
}

/// Build the request of one terminal session command.
fn session_request(
    cmd: &str,
    params: &[u8],
) -> Option<(
    String,
    Option<String>,
    lptr_cap_terminal::session_msg::SessionMsg,
    SessionFlow,
)> {
    use lptr_cap_terminal::session_msg::SessionMsg;
    match cmd {
        CMD_TERMINAL_NEW => {
            let p: TerminalNewParams = decode_body(params).ok()?;
            let flow = if p.attach {
                SessionFlow::Attach
            } else {
                SessionFlow::Start
            };
            let request = SessionMsg::SessionNew {
                name: p.name,
                cwd: p.cwd,
                shell: p.shell,
                cols: p.cols,
                rows: p.rows,
                attach: p.attach,
                controller: None,
                kind: None,
                agent: None,
                program: None,
            };
            Some((p.point, p.network, request, flow))
        }
        CMD_TERMINAL_ATTACH => {
            let p: TerminalAttachParams = decode_body(params).ok()?;
            let request = SessionMsg::SessionAttach {
                session: p.session,
                cols: p.cols,
                rows: p.rows,
                control: p.control,
                controller: None,
                rejoin: None,
            };
            Some((p.point, p.network, request, SessionFlow::Attach))
        }
        CMD_TERMINAL_LIST => {
            let p: PointParams = decode_body(params).ok()?;
            let request = SessionMsg::SessionList { controller: None };
            Some((p.point, p.network, request, SessionFlow::List))
        }
        CMD_TERMINAL_SHOW => {
            let p: TerminalSessionParams = decode_body(params).ok()?;
            let request = SessionMsg::SessionShow {
                session: p.session,
                controller: None,
            };
            Some((p.point, p.network, request, SessionFlow::Show))
        }
        CMD_TERMINAL_STOP => {
            let p: TerminalSessionParams = decode_body(params).ok()?;
            let request = SessionMsg::SessionStop {
                session: p.session,
                controller: None,
            };
            Some((p.point, p.network, request, SessionFlow::Stop))
        }
        _ => None,
    }
}

/// Read one message of the Target on a terminal stream.
///
/// The call gives the credit of the message back at once, because the
/// flow keeps no queue. A body that does not decode breaks the protocol:
/// the Session closes. The answer is nothing when the stream ends.
async fn next_session_msg(
    handle: &mut StreamHandle,
) -> Option<Result<(lptr_cap_terminal::session_msg::SessionMsg, Vec<u8>), ()>> {
    loop {
        match handle.recv().await {
            Some(StreamEvent::Data(body)) => {
                let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
                let message = lptr_cap_terminal::session_msg::decode(&body);
                let _ = handle.grant_credit(taken).await;
                return Some(match message {
                    Ok(message) => Ok((message, body)),
                    Err(_) => {
                        handle.report_violation().await;
                        Err(())
                    }
                });
            }
            Some(StreamEvent::Credit(_)) => continue,
            Some(StreamEvent::Closed) | None => return None,
        }
    }
}

/// Collect a list answer and its parts into one final.
async fn collect_list(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut holder = None;
    let mut sessions = Vec::new();
    let mut joined = 0_usize;
    loop {
        let (message, body) = match next_session_msg(handle).await {
            Some(Ok(item)) => item,
            _ => return exec_session_lost(),
        };
        if !part_fits(&mut joined, &body) {
            return exec_session_lost();
        }
        let (list, more) = match (message, holder) {
            (
                SessionMsg::Sessions {
                    holder: state,
                    list,
                    more,
                    ..
                },
                None,
            ) => {
                holder = Some(state);
                (list, more)
            }
            (SessionMsg::SessionsMore { list, more, .. }, Some(_)) => (list, more),
            (SessionMsg::Error { code, .. }, None) => {
                return ServerMsg::err(terminal_error(&code));
            }
            // Every other message breaks the order of a list answer.
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        sessions.extend(list.into_iter().map(session_entry));
        if !more {
            break;
        }
    }
    let Some(holder) = holder else {
        return exec_session_lost();
    };
    let result = TerminalListResult {
        holder: holder_word(holder).to_string(),
        sessions,
    };
    match encode_body(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(_) => exec_session_lost(),
    }
}

/// The word of one holder state in the `terminal_list` reply.
pub(crate) fn holder_word(state: lptr_cap_terminal::session_msg::HolderState) -> &'static str {
    use lptr_cap_terminal::session_msg::HolderState;
    match state {
        HolderState::Running => "running",
        HolderState::Absent => "absent",
        HolderState::NeedsRestart => "needs_restart",
    }
}

/// Map one session of a list answer to the entry of the IPC reply.
pub(crate) fn session_entry(
    summary: lptr_cap_terminal::session_msg::SessionSummary,
) -> TerminalSessionEntry {
    TerminalSessionEntry {
        id: summary.id,
        name: summary.name,
        shell: summary.shell,
        start_dir: summary.start_dir,
        created: summary.created,
        creator_short_id: summary.creator.short_id,
        creator_name: summary.creator.name,
        shell_pid: summary.shell_pid,
        attached: summary.attached,
        state: summary.state,
    }
}

/// Collect a show answer and its parts into one final.
///
/// The first message is `session_info`, and `session_info_more` parts
/// follow until one carries `more: false`. An error first ends the flow
/// with that error. Every other message breaks the order of the answer:
/// the Session closes, and the client gets the lost Session. The parts
/// together hold at most one IPC reply ([`part_fits`]). A longer answer
/// gives the lost Session too.
async fn collect_show(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut session = None;
    let mut clients = Vec::new();
    let mut children = Vec::new();
    let mut joined = 0_usize;
    loop {
        let (message, body) = match next_session_msg(handle).await {
            Some(Ok(item)) => item,
            _ => return exec_session_lost(),
        };
        if !part_fits(&mut joined, &body) {
            return exec_session_lost();
        }
        let (part_clients, part_children, more) = match (message, session.is_some()) {
            (
                SessionMsg::SessionInfo {
                    session: summary,
                    clients,
                    children,
                    more,
                },
                false,
            ) => {
                session = Some(session_entry(summary));
                (clients, children, more)
            }
            (
                SessionMsg::SessionInfoMore {
                    clients,
                    children,
                    more,
                },
                true,
            ) => (clients, children, more),
            (SessionMsg::Error { code, .. }, false) => {
                return ServerMsg::err(terminal_error(&code));
            }
            _ => {
                handle.report_violation().await;
                return exec_session_lost();
            }
        };
        clients.extend(part_clients.into_iter().map(client_entry));
        children.extend(part_children.into_iter().map(child_entry));
        if !more {
            break;
        }
    }
    let Some(session) = session else {
        return exec_session_lost();
    };
    let result = TerminalShowResult {
        session,
        clients,
        children,
    };
    match encode_body(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(_) => exec_session_lost(),
    }
}

/// Map one attached client of a show answer to the entry of the reply.
fn client_entry(info: lptr_cap_terminal::session_msg::ClientInfo) -> TerminalClientEntry {
    use lptr_cap_terminal::session_msg::ClientKind;
    TerminalClientEntry {
        client: info.client,
        short_id: info.controller.short_id,
        name: info.controller.name,
        attached: info.attached,
        kind: match info.kind {
            ClientKind::Interactive => "interactive",
            ClientKind::Control => "control",
        }
        .to_string(),
    }
}

/// Map one exec child of a show answer to the entry of the reply.
fn child_entry(child: lptr_cap_terminal::session_msg::ChildSummary) -> TerminalChildEntry {
    use lptr_cap_terminal::session_msg::ChildEnd;
    let (code, signal) = match child.end {
        Some(ChildEnd::Code(code)) => (Some(code), None),
        Some(ChildEnd::Signal(signal)) => (None, Some(signal)),
        None => (None, None),
    };
    TerminalChildEntry {
        id: child.id,
        handle: child.handle,
        controller_short_id: child.controller.short_id,
        controller_name: child.controller.name,
        command: child.command,
        cwd: child.cwd,
        pid: child.pid,
        code,
        signal,
    }
}

/// Read the answer of a stop.
///
/// The answer is one `session_stopped` or one error. Every other message
/// breaks the order of the answer: the Session closes, and the client
/// gets the lost Session.
async fn read_stop(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    match next_session_msg(handle).await {
        Some(Ok((SessionMsg::SessionStopped { session, shell_end }, _))) => {
            let result = TerminalStopResult {
                session,
                end: crate::process::terminal::process_end(shell_end),
            };
            match encode_body(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            }
        }
        Some(Ok((SessionMsg::Error { code, .. }, _))) => ServerMsg::err(terminal_error(&code)),
        Some(Ok(_)) => {
            handle.report_violation().await;
            exec_session_lost()
        }
        _ => exec_session_lost(),
    }
}

/// Read the answer of a start without an attach.
async fn read_start(handle: &mut StreamHandle) -> ServerMsg {
    use lptr_cap_terminal::session_msg::SessionMsg;
    match next_session_msg(handle).await {
        Some(Ok((
            SessionMsg::SessionStarted {
                session,
                name,
                pane,
            },
            _,
        ))) => {
            match encode_body(&TerminalNewResult {
                session,
                name,
                pane,
            }) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(_) => exec_session_lost(),
            }
        }
        Some(Ok((SessionMsg::Error { code, .. }, _))) => ServerMsg::err(terminal_error(&code)),
        Some(Ok(_)) => {
            handle.report_violation().await;
            exec_session_lost()
        }
        _ => exec_session_lost(),
    }
}

/// What the client of an attach asks for.
enum AttachClient {
    /// Send this body of the session protocol to the Target.
    Forward(Vec<u8>),
    /// The client is gone.
    Gone,
}

/// Read the inputs of one attach client.
///
/// Each input carries one body of the session protocol that a Controller
/// may send during an attach. A stop input of the exec form asks for a
/// detach. Every other input, and the end of the connection, end the
/// client.
async fn read_session_client(
    mut reader: tokio::net::unix::OwnedReadHalf,
    actions: tokio::sync::mpsc::Sender<AttachClient>,
) {
    use lptr_cap_terminal::session_msg::SessionMsg;
    loop {
        let message: Result<ClientMsg, CodecError> = read_msg(&mut reader).await;
        let action = match message {
            Ok(ClientMsg::Input { body }) => match lptr_cap_terminal::session_msg::decode(&body) {
                Ok(
                    SessionMsg::Input { .. }
                    | SessionMsg::Resize { .. }
                    | SessionMsg::Scrollback { .. }
                    | SessionMsg::Continue {}
                    | SessionMsg::Detach {},
                ) => AttachClient::Forward(body),
                _ => match decode_body::<StopInput>(&body) {
                    Ok(input) if input.stop => {
                        match lptr_cap_terminal::session_msg::encode(&SessionMsg::Detach {}) {
                            Ok(detach) => AttachClient::Forward(detach),
                            Err(_) => AttachClient::Gone,
                        }
                    }
                    _ => AttachClient::Gone,
                },
            },
            Ok(ClientMsg::Request { .. }) | Err(_) => AttachClient::Gone,
        };
        let gone = matches!(action, AttachClient::Gone);
        if actions.send(action).await.is_err() || gone {
            return;
        }
    }
}

/// Carry the messages of one attach between the Target and the client.
///
/// Each message of the Target reaches the client as one update, with the
/// body unchanged. The credit of a message returns after the update
/// reaches the client. A client that reads slowly therefore holds the
/// Target.
/// An error before the attach, and a lost holder, end the flow with that
/// error. `error` maps its code to the line of the kind of the session.
/// A detach and the end of the session end it with a success.
///
/// A message of the client waits for the credit of the Target. A paste
/// into a pane that reads no keys holds it without a time bound. The
/// relay reads no message of the client in that wait. `client_closed`
/// therefore watches the end of the client connection in the wait. At
/// that end the stream closes at once, and the Target lets the client
/// go.
///
/// A stream that ends in that wait can still hold its last messages,
/// such as `holder_lost`. The relay then reads them, and the client gets
/// the real end of the flow.
async fn relay_attach(
    handle: &mut StreamHandle,
    actions: &mut tokio::sync::mpsc::Receiver<AttachClient>,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    request: &lptr_cap_terminal::session_msg::SessionMsg,
    client_closed: &CloseWatch,
    error: fn(&str) -> IpcError,
) -> Result<(), CodecError> {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut flow = crate::process::terminal::Flow::new(request);
    // Whether the stream still takes the messages of the client.
    let mut open = true;
    loop {
        let event = tokio::select! {
            event = handle.recv() => event,
            action = actions.recv(), if open => {
                match action {
                    Some(AttachClient::Forward(body)) => {
                        tokio::select! {
                            biased;
                            sent = handle.send(body) => {
                                // The stream is gone. Its last messages
                                // still wait in the events of the stream.
                                open = sent.is_ok();
                            }
                            // The client left while its message waited
                            // for credit. The send drops the message.
                            () = client_closed.closed() => {
                                handle.close().await;
                                return Ok(());
                            }
                        }
                        continue;
                    }
                    // The client is gone. The stream closes, and the
                    // Target ends the attach of this client.
                    Some(AttachClient::Gone) | None => {
                        handle.close().await;
                        return Ok(());
                    }
                }
            }
        };
        let body = match event {
            Some(StreamEvent::Data(body)) => body,
            Some(StreamEvent::Credit(_)) => continue,
            Some(StreamEvent::Closed) | None => {
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let message = match lptr_cap_terminal::session_msg::decode(&body) {
            Ok(message) => message,
            Err(_) => {
                handle.report_violation().await;
                return timed_write_msg(writer, &exec_session_lost()).await;
            }
        };
        flow.observe(&message);
        if flow.finished
            && let SessionMsg::Error { code, .. } = &message
        {
            handle.close().await;
            return timed_write_msg(writer, &ServerMsg::err(error(code))).await;
        }
        // The write carries no deadline. A client that reads slowly holds
        // this update, and the credit below waits with it.
        write_msg(writer, &ServerMsg::Update { body }).await?;
        let _ = handle.grant_credit(taken).await;
        if flow.finished {
            handle.close().await;
            return timed_write_msg(writer, &ServerMsg::ok_empty()).await;
        }
    }
}

/// Map an error code of the session protocol to the error of the client.
///
/// The code crosses unchanged. A code that this build does not name gets
/// the internal error with the word of an honest peer.
pub(crate) fn terminal_error(code: &str) -> IpcError {
    use lptr_cap_terminal::session_msg as msg;
    let key = match code {
        msg::ERR_SESSION_NOT_FOUND => "error-session-not-found",
        msg::ERR_NAME_IN_USE => "error-name-in-use",
        msg::ERR_CWD_MISSING => "error-cwd-missing",
        msg::ERR_CWD_UNREADABLE => "error-cwd-unreadable",
        msg::ERR_SHELL_INVALID => "error-shell-invalid",
        msg::ERR_PTY_UNAVAILABLE => "error-pty-unavailable",
        msg::ERR_RESOURCE_EXHAUSTED => "error-resource-exhausted",
        msg::ERR_SIZE_TOO_LARGE => "error-size-too-large",
        msg::ERR_HOLDER_VERSION => "error-holder-version",
        msg::ERR_HOLDER_LOST => "error-holder-lost",
        msg::ERR_HOLDER_UNAVAILABLE => "error-holder-unavailable",
        msg::ERR_CONTROL_CLIENT => "error-control-client",
        msg::ERR_RESULT_NOT_FOUND => "error-result-not-found",
        crate::process::terminal::ERR_HOLDER_LOCK => "error-holder-lock",
        msg::ERR_RESTART_UNSUPPORTED => "error-restart-unsupported",
        msg::ERR_STATE_VERSION => "error-state-version",
        msg::ERR_RESTART_FAILED => "error-restart-failed",
        msg::ERR_RESTART_RUNNING => "error-restart-running",
        // Only a restart of the holder gives this code on a terminal
        // command. The input of an Agent session maps it on its own path.
        msg::ERR_INPUT_STALLED => "error-restart-input-stalled",
        other => return exec_error(other),
    };
    IpcError::simple(code, key)
}

/// Map an error code of a result read to the error of the client.
///
/// A restart of the holder keeps the connection of the first reader of a
/// result only. Each later reader gets `restart_running` at the restart
/// event. Its line names the restart, not a lost holder. The restart can
/// still fail after the event, so the line says only that a restart ran.
/// Every other code maps as [`terminal_error`] maps it.
pub(crate) fn result_error(code: &str) -> IpcError {
    if code == lptr_cap_terminal::session_msg::ERR_RESTART_RUNNING {
        return IpcError::simple(code, "error-result-restarted");
    }
    terminal_error(code)
}

/// A Session of a terminal command with the hold of the dial gate.
///
/// The command opens its stream under the hold. Another command reads
/// that stream before it closes an unused Session.
type HeldSession = (crate::session_lifecycle::SessionRequest, router::GateHold);

/// Settle the Session of a terminal command after the gate.
///
/// The call returns a Session only with a hold of the dial gate. The
/// command then opens its stream under that hold.
///
/// `first` is the answer of the first gate wait with its hold. With no
/// answer, that wait ran out. The call then waits at the gate once more,
/// and it takes or dials the Session under the new hold. A second wait
/// that runs out gives [`crate::DialError::GateBusy`].
///
/// A busy admission means that another dial of the peer runs. The
/// Session of that dial then carries this command. That Session can run
/// over another network, so the wait comes first. The named network
/// then applies to the Session that the command uses. A close and a
/// redial run under the hold, because the gate is not re-entrant.
///
/// `step` reads the step of the call, for a settle bound that ends it.
async fn settle_session(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
    first: Option<(
        Result<crate::session_lifecycle::SessionRequest, crate::DialError>,
        router::GateHold,
    )>,
    network: Option<&crate::PathNetwork>,
    step: &mut SettleStep,
) -> Result<HeldSession, crate::DialError> {
    let (opened, hold) = match first {
        Some(first) => first,
        None => dial_under_gate_marked(daemon, peer, network, EXEC_DIAL_WAIT, step)
            .await
            .ok_or(crate::DialError::GateBusy)?,
    };
    let session = match opened {
        Err(crate::DialError::AdmissionBusy) => wait_for_session(daemon, peer)
            .await
            .ok_or(crate::DialError::AdmissionBusy)?,
        opened => opened?,
    };
    let Some(wanted) = network else {
        return Ok((session, hold));
    };
    if let Some(session) = router::keep_without_close(daemon, session, wanted)? {
        return Ok((session, hold));
    }
    // The Session runs over another network with no stream, or it
    // closed. The dial under the hold reads the Session again.
    let session = router::get_or_dial(daemon, peer, Some(wanted)).await?;
    Ok((session, hold))
}

/// Wait for the Session that another command of this Point opens.
///
/// One dial of this end runs the admission of a peer at a time. A
/// second command of the same Point waits here. It then opens its own stream
/// on that one Session.
async fn wait_for_session(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
) -> Option<crate::session_lifecycle::SessionRequest> {
    let deadline = tokio::time::Instant::now() + EXEC_DIAL_WAIT;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(session)) = daemon.session_request(peer) {
            return Some(session);
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }
    None
}

/// Map the refusal code of the Target to the error of the client.
fn exec_error(code: &str) -> IpcError {
    match code {
        ERR_CWD_MISSING => IpcError::simple(ERR_CWD_MISSING, "error-cwd-missing"),
        ERR_CWD_UNREADABLE => IpcError::simple(ERR_CWD_UNREADABLE, "error-cwd-unreadable"),
        ERR_SPAWN_FAILED => IpcError::simple(ERR_SPAWN_FAILED, "error-spawn-failed"),
        other => {
            // The peer names this code. The detail therefore takes the
            // word of an honest peer, or one fixed text.
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), peer_code_detail(other));
            IpcError::with_args("internal_error", "error-internal", args)
        }
    }
}

/// Handle the `grant_allow` command with the card/pick exchange.
///
/// The flow bridges the IPC client (the CLI) and the wire responder
/// task through the inbound decision registry:
///
/// 1. Decode the params (request ID).
/// 2. Send `Allow` to the wire responder via the registry.
/// 3. Receive the cards from the wire responder (without the true index).
/// 4. Send the cards as an IPC update to the CLI.
/// 5. Read the pick from the CLI.
/// 6. Send the pick to the wire responder.
/// 7. Wait for the result and send the IPC final.
async fn handle_grant_allow_flow(
    daemon: &Daemon,
    params: &[u8],
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let ip: IdParams = match decode_body(params) {
        Ok(v) => v,
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // The flow answers a request of either kind. The kind selects the
    // marker that the wire responder writes, and the exchange below is
    // the same for both.
    //
    // Resolve Allow via the decision registry. This sends the Allow
    // signal to the wire responder and returns the card/pick/result
    // channel handles. When the entry does not exist (unknown or
    // expired request), the user sees "request not found". When the
    // decision was already consumed (a second allow on a mid-flow
    // request), the user sees "wrong state".
    let handles = match daemon.decision_registry().resolve_allow(&ip.id) {
        Ok(h) => h,
        Err(e) => {
            let reply = match &e {
                crate::RegistryError::AlreadyInProgress { id } => {
                    // Look up the actual request state from the link
                    // manager for an accurate error message.
                    let state = daemon
                        .link_manager()
                        .lock()
                        .ok()
                        .and_then(|mgr| mgr.find(id).map(|r| r.state.to_string()))
                        .unwrap_or_else(|| "verifying".to_string());
                    let mut args = BTreeMap::new();
                    args.insert("id".to_string(), id.clone());
                    args.insert("state".to_string(), state);
                    args.insert("expected".to_string(), "pending".to_string());
                    ServerMsg::err(IpcError::with_args(
                        lptr_ipc::ERR_WRONG_STATE,
                        "error-wrong-state",
                        args,
                    ))
                }
                _ => {
                    let mut args = BTreeMap::new();
                    args.insert("id".to_string(), ip.id.clone());
                    ServerMsg::err(IpcError::with_args(
                        lptr_ipc::ERR_REQUEST_NOT_FOUND,
                        "error-request-not-found",
                        args,
                    ))
                }
            };
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Wait for the view of this end. A request of the control kind
    // sends the cards. An offer of the grant kind sends the symbols.
    let view_timeout = tokio::time::Duration::from_secs(lptr_trust::link::VERIFICATION_WINDOW_SECS);
    let mut view_rx = handles.view_rx;
    let view = match tokio::time::timeout(view_timeout, view_rx.recv()).await {
        Ok(Some(view)) => view,
        Ok(None) => {
            // The wire task exited before the view. Check why:
            // a cancel of the requester is not an error.
            if let Ok(outcome) = handles.result_rx.await
                && outcome.cancelled_by_requester()
            {
                return send_cancelled_final(writer, &ip.id).await;
            }
            let reply = ServerMsg::err(IpcError::simple(
                "internal_error",
                "error-wire-responder-exited",
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple(
                ERR_VERIFICATION_TIMEOUT,
                "error-verification-timeout",
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    let payload = match view {
        crate::AllowView::Cards(payload) => payload,
        // The offer of the grant kind takes no pick at this end. The
        // handler shows the symbols and reports the result of the
        // pick of the dialer.
        crate::AllowView::Symbols(symbols) => {
            drop(handles.pick_tx);
            return send_offer_symbols_and_result(
                daemon,
                writer,
                &ip.id,
                symbols,
                handles.result_rx,
            )
            .await;
        }
    };

    // Send the cards as an update (no true-card marker).
    let card_result = GrantAllowResult {
        id: payload.request_id.clone(),
        cards: payload.cards,
        remaining_secs: payload.remaining_secs,
    };
    let body = match encode_body(&card_result) {
        Ok(b) => b,
        Err(e) => {
            let reply = ServerMsg::err(IpcError::simple(
                "internal_error",
                &format!("encode cards: {e}"),
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };
    timed_write_msg(writer, &ServerMsg::Update { body }).await?;

    // Read the pick from the CLI with a timeout (verification window).
    let pick_timeout = tokio::time::Duration::from_secs(lptr_trust::link::VERIFICATION_WINDOW_SECS);
    let input: ClientMsg = match tokio::time::timeout(pick_timeout, read_msg(reader)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(_)) | Err(_) => {
            // Drop pick_tx so the wire side gets a RecvError. This end
            // validates the pick, so the wire responder counts one
            // failure and tells the peer. A client that ends here
            // therefore follows the rule of the dialer of a grant
            // flow. The window of the request tells an expiry apart.
            drop(handles.pick_tx);
            let reply = ServerMsg::err(IpcError::simple(
                ERR_VERIFICATION_TIMEOUT,
                "error-verification-timeout",
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    let pick = match input {
        ClientMsg::Input { body } => match decode_body::<PickInput>(&body) {
            Ok(p) => p.pick,
            Err(_) => {
                drop(handles.pick_tx);
                let reply =
                    ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        },
        _ => {
            drop(handles.pick_tx);
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-expected-input"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Send the pick to the wire responder. When the send fails, the
    // wire task already exited. Read the outcome to distinguish a
    // requester cancel from an internal failure.
    if handles.pick_tx.send(pick).is_err() {
        if let Ok(outcome) = handles.result_rx.await
            && outcome.cancelled_by_requester()
        {
            return send_cancelled_final(writer, &ip.id).await;
        }
        let reply = ServerMsg::err(IpcError::simple(
            "internal_error",
            "error-wire-responder-exited",
        ));
        timed_write_msg(writer, &reply).await?;
        return Ok(());
    }

    // Wait for the result from the wire responder.
    let result_timeout =
        tokio::time::Duration::from_secs(lptr_trust::link::VERIFICATION_WINDOW_SECS);
    let wire_outcome = match tokio::time::timeout(result_timeout, handles.result_rx).await {
        Ok(Ok(o)) => o,
        _ => crate::ResponderOutcome {
            linked: false,
            end: lptr_trust::wire::FlowEnd::Failed,
        },
    };

    // A cancel of the requester gets a normal final, not an error. The
    // CLI then prints it without the error prefix. A closed stream of the
    // requester reads as a failed link.
    if wire_outcome.cancelled_by_requester() {
        return send_cancelled_final(writer, &ip.id).await;
    }

    // Look up the peer short ID from the link manager. The CLI then
    // prints "linked with <peer>" instead of the request ID.
    let peer_short_id = daemon
        .link_manager()
        .lock()
        .ok()
        .and_then(|mgr| mgr.find(&ip.id).map(|r| r.peer.short()))
        .unwrap_or_else(|| ip.id.clone());

    let result = GrantPickResult {
        correct: wire_outcome.linked,
        id: peer_short_id,
        state: None,
    };
    match encode_body(&result) {
        Ok(body) => {
            timed_write_msg(writer, &ServerMsg::ok_result(body)).await?;
        }
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(
                "internal_error",
                "error-internal",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
        }
    }

    Ok(())
}

/// Show the symbols of a grant offer and report the result.
///
/// The dialer of a grant flow writes the grant, so the dialer
/// validates the pick. This end shows the three symbols and waits. The
/// person at the dialer reads them from this screen and picks the
/// card that carries them.
///
/// The stream carries one update with the symbols, and then the final
/// result of the flow. The client of this end sends no input.
async fn send_offer_symbols_and_result<W>(
    daemon: &Daemon,
    writer: &mut W,
    request_id: &str,
    symbols: crate::SymbolsPayload,
    result_rx: tokio::sync::oneshot::Receiver<crate::ResponderOutcome>,
) -> Result<(), CodecError>
where
    W: tokio::io::AsyncWriteExt + Unpin,
{
    let peer_short_id = daemon
        .link_manager()
        .lock()
        .ok()
        .and_then(|mgr| mgr.find(request_id).map(|req| req.peer.short()));

    let update = ControlRequestUpdate {
        id: symbols.request_id.clone(),
        phase: "verifying".to_string(),
        triple: Some(symbols.triple),
        remaining_secs: symbols.remaining_secs,
        peer_short_id: peer_short_id.clone(),
    };
    match encode_body(&update) {
        Ok(body) => timed_write_msg(writer, &ServerMsg::Update { body }).await?,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(
                "internal_error",
                "error-internal",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    }

    // The wire task always sends its outcome, inside its own safety
    // bound. This bound has the same length and starts later, at the
    // symbols. It also sits above the longest wait of the responder. The
    // handler therefore never answers from a tie with that wait. A wire
    // task that ends without a result gives the failed state.
    let result_timeout =
        tokio::time::Duration::from_secs(lptr_trust::link::RESPONDER_FLOW_BOUND_SECS);
    let outcome = match tokio::time::timeout(result_timeout, result_rx).await {
        Ok(Ok(outcome)) => outcome,
        _ => crate::ResponderOutcome {
            linked: false,
            end: lptr_trust::wire::FlowEnd::Failed,
        },
    };

    let state = if outcome.linked {
        "linked"
    } else if outcome.cancelled_by_requester() {
        "cancelled"
    } else {
        "failed"
    };
    let result = ControlRequestResult {
        id: request_id.to_string(),
        peer_short_id: peer_short_id.unwrap_or_else(|| request_id.to_string()),
        linked: outcome.linked,
        state: state.to_string(),
    };
    match encode_body(&result) {
        Ok(body) => timed_write_msg(writer, &ServerMsg::ok_result(body)).await?,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(
                "internal_error",
                "error-internal",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
        }
    }
    Ok(())
}

/// Deliver a requester-cancelled message as a normal `ok_result` final
/// so the CLI prints it without the error prefix.
async fn send_cancelled_final<W>(writer: &mut W, request_id: &str) -> Result<(), CodecError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let result = GrantPickResult {
        correct: false,
        id: request_id.to_string(),
        state: Some("cancelled".to_string()),
    };
    match encode_body(&result) {
        Ok(body) => {
            timed_write_msg(writer, &ServerMsg::ok_result(body)).await?;
        }
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(
                "internal_error",
                "error-internal",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
        }
    }
    Ok(())
}

/// Cancel exactly the outbound link slot identified by `id` on a
/// client disconnect. When `id` is `None` (no outbound was registered
/// yet), this function does nothing. It never uses `current_or_recent`
/// so it cannot hit an unrelated inbound request.
fn cancel_on_disconnect(
    mgr: &Arc<std::sync::Mutex<lptr_trust::link::LinkManager>>,
    id: Option<&str>,
) {
    if let Some(id) = id
        && let Ok(mut m) = mgr.lock()
    {
        let _ = m.cancel(id);
    }
}

// ---------------------------------------------------------------------------
// The overlay candidate of a network command
// ---------------------------------------------------------------------------

/// One resolved overlay candidate of a network command.
///
/// The candidate carries reachability, and never identity. The overlay
/// peer list holds an address and a host name alone. A dialer learns
/// the key of the peer at the handshake.
struct OverlayCandidate {
    /// The identifier of the network profile that holds the candidate.
    profile_id: String,
    /// The stack of that profile.
    stack: Arc<dyn lptr_transport::stack::NetworkStack>,
    /// The overlay address of the candidate.
    address: String,
}

/// Refuse a link command over a Tailcat network.
///
/// A Tailcat network carries no link. Two Points link over Local,
/// Tailscale, or EasyTier first. The refusal comes before any resolve
/// and before any dial. A name that the registry does not know passes
/// here, and its resolve gives the unknown-network error.
fn refuse_tailcat_link(daemon: &Daemon, network: &str) -> Result<(), IpcError> {
    let tailcat = daemon
        .network_registry()
        .lock()
        .map_err(|_| router::internal_ipc_error("lock poisoned"))?
        .find_by_name(network)
        .is_some_and(|profile| profile.network_type == crate::network::NetworkType::Tailcat);
    if !tailcat {
        return Ok(());
    }
    let mut args = BTreeMap::new();
    args.insert("name".to_string(), network.to_string());
    Err(IpcError::with_args(
        ERR_NETWORK_TYPE_UNSUPPORTED,
        "error-network-type-unsupported",
        args,
    ))
}

/// Resolve the overlay candidate of `--network <name> <peer>`.
///
/// The link request and the grant offer share this function, so one
/// argument gives one answer on both commands. The lookup runs in three
/// steps. The name must match a network profile. That profile must run
/// a stack. The peer must match a row of the peer list of that stack,
/// by address or by host name.
///
/// A failed step gives the error of the step. The unknown-network error
/// names the profile that the command asked for, and every profile that
/// the Service knows. The target error names the peer argument.
///
/// `point` holds the positional argument. The command line sends the
/// same text in `peer` on the overlay path. An empty `peer` is the
/// answer of an older client, and it gives the target error.
async fn resolve_overlay_candidate(
    daemon: &Daemon,
    network: &str,
    peer: Option<&str>,
    point: &str,
) -> Result<OverlayCandidate, IpcError> {
    let (profile, known) = {
        let reg = daemon
            .network_registry()
            .lock()
            .map_err(|_| router::internal_ipc_error("lock poisoned"))?;
        (reg.find_by_name(network), reg.known_names().join(", "))
    };
    let unknown_network = || {
        let mut args = BTreeMap::new();
        args.insert("name".to_string(), network.to_string());
        args.insert("known".to_string(), known.clone());
        IpcError::with_args(ERR_UNKNOWN_NETWORK, "error-unknown-network-name", args)
    };
    let profile = profile.ok_or_else(unknown_network)?;

    let target_not_found = |wanted: &str| {
        let mut args = BTreeMap::new();
        args.insert("prefix".to_string(), wanted.to_string());
        IpcError::with_args(ERR_TARGET_NOT_FOUND, "error-target-not-found", args)
    };
    let wanted = peer.unwrap_or_default();
    if wanted.is_empty() {
        return Err(target_not_found(point));
    }

    let stack = daemon
        .overlay_state()
        .lock()
        .ok()
        .and_then(|os| os.stacks.get(&profile.id).cloned())
        .ok_or_else(unknown_network)?;

    // The peer list call blocks, so it runs on a blocking thread.
    let query = Arc::clone(&stack);
    let peers = tokio::task::spawn_blocking(move || query.peers_sync())
        .await
        .unwrap_or_default();
    let address = peers
        .iter()
        .find(|row| row.address == wanted || row.name == wanted)
        .map(|row| row.address.clone())
        .ok_or_else(|| target_not_found(wanted))?;

    Ok(OverlayCandidate {
        profile_id: profile.id,
        stack,
        address,
    })
}

/// Resolve the Device ID behind an overlay candidate.
///
/// The overlay gives an address, and the address alone names no Point.
/// Two local sources bind an address to an identity. An open Session
/// through the profile holds the address that it connected through. The
/// hint store holds the last working address of every Point that this
/// Point reached through the profile.
///
/// The answer is `None` when neither source knows the address. The
/// caller then treats the candidate as a new Point.
pub(crate) fn resolve_overlay_device(
    daemon: &Daemon,
    profile_id: &str,
    address: &str,
) -> Option<lptr_identity::DeviceId> {
    let from_session = daemon.sessions().lock().ok().and_then(|table| {
        table
            .iter()
            .find(|session| {
                session.connected_profile() == Some(profile_id)
                    && session.connected_addr().map(|(a, _)| a) == Some(address)
            })
            .map(|session| session.peer().clone())
    });
    if from_session.is_some() {
        return from_session;
    }

    let data_dir = daemon
        .network_registry()
        .lock()
        .ok()
        .map(|reg| reg.data_dir().to_path_buf())?;
    let hints = crate::network::hints::HintStore::load(&data_dir);
    let device = hints.device_for_address(profile_id, address)?;
    lptr_identity::DeviceId::parse(device).ok()
}

/// Handle the `control_request` command.
///
/// The service drives the full outbound link flow:
///
/// 1. Resolve the target from discovery (blocking browse on a thread).
/// 2. Connect to the target over TCP (with a timeout).
/// 3. Run the handshake with the identity of the service.
/// 4. Drive `run_initiator` in a `select!` loop, streaming the emoji
///    triple as an update the moment it arrives and detecting client
///    disconnect.
/// 5. Send the final result (linked, denied, failed, timed out).
async fn handle_control_request_flow(
    daemon: &Daemon,
    params: &[u8],
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let pp: ControlRequestParams = match decode_body(params) {
        Ok(v) => v,
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Check whether this Point already controls the target. The stop
    // applies per direction, so only a record with the control-link
    // marker stops the command. A record of the other direction runs the
    // full flow. The overlay path sends a hostname or address in
    // pp.point, and not a Device ID prefix. The precheck therefore
    // applies only to the LAN form.
    if pp.network.is_none() {
        let link_exists = {
            daemon
                .trust_store()
                .lock()
                .ok()
                .map(|ts| {
                    let controlled: Vec<lptr_identity::DeviceId> =
                        ts.control_links().map(|p| p.device_id.clone()).collect();
                    lptr_identity::DeviceId::resolve_prefix(&pp.point, &controlled).is_ok()
                })
                .unwrap_or(false)
        };
        if link_exists {
            let reply = ServerMsg::err(IpcError::simple(ERR_LINK_EXISTS, "error-link-exists"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    }

    // When a network is specified, dial through the overlay stack
    // instead of DNS-SD browse + direct TCP.
    if let Some(ref net_name) = pp.network {
        if let Err(error) = refuse_tailcat_link(daemon, net_name) {
            timed_write_msg(writer, &ServerMsg::err(error)).await?;
            return Ok(());
        }
        let wanted = pp.peer.as_deref();
        let resolved = resolve_overlay_candidate(daemon, net_name, wanted, &pp.point).await;
        let candidate = match resolved {
            Ok(candidate) => candidate,
            Err(error) => {
                timed_write_msg(writer, &ServerMsg::err(error)).await?;
                return Ok(());
            }
        };
        let profile_id = candidate.profile_id.clone();
        let peer_addr = candidate.address.clone();
        let stack = candidate.stack;
        let port = lptr_transport::DEFAULT_PORT;
        // Bound the dial. The link request walks no candidate list, so
        // this one dial carries the whole wait of the client. The
        // Tailscale stack also bounds the dial inside the FFI call;
        // this timeout covers every stack kind.
        let dial_deadline =
            tokio::time::Duration::from_secs(lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS);
        let dial_result =
            match tokio::time::timeout(dial_deadline, stack.dial(&peer_addr, port)).await {
                Ok(r) => r,
                Err(_) => {
                    let mut args = BTreeMap::new();
                    args.insert(
                        "detail".to_string(),
                        format!(
                            "dial {peer_addr}:{port}: timed out after {}s",
                            lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS
                        ),
                    );
                    let reply = ServerMsg::err(IpcError::with_args(
                        "transport_error",
                        "error-transport",
                        args,
                    ));
                    timed_write_msg(writer, &reply).await?;
                    return Ok(());
                }
            };
        let overlay_stream = match dial_result {
            Ok(s) => s,
            Err(e) => {
                let mut args = BTreeMap::new();
                args.insert("detail".to_string(), e.to_string());
                let reply = ServerMsg::err(IpcError::with_args(
                    "transport_error",
                    "error-transport",
                    args,
                ));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        };
        // Run the handshake over the overlay stream. The dialer learns the
        // key of the listener; the card comparison authenticates the peer.
        let config = match lptr_secure::client_config(
            daemon.identity().signer(),
            lptr_secure::ClientPolicy::Learn,
        ) {
            Ok(c) => c,
            Err(e) => {
                let mut args = BTreeMap::new();
                args.insert("detail".to_string(), e.to_string());
                let reply = ServerMsg::err(IpcError::with_args(
                    "handshake_error",
                    "error-handshake",
                    args,
                ));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        };
        let (mut overlay_stream, outcome) =
            match lptr_secure::connect(overlay_stream, config, lptr_secure::DialKind::Link).await {
                Ok(streams) => streams,
                Err(e) => {
                    // The shared mapper of every dial path names the failure.
                    let reply = crate::router::dial_secure_error_to_msg(e);
                    timed_write_msg(writer, &reply).await?;
                    return Ok(());
                }
            };

        // The learned Device ID from the overlay handshake. The card
        // ceremony authenticates this identity.
        let target_id = outcome.peer_device_id().clone();

        // Run the initiator link flow over the overlay stream.
        let local_name = daemon.identity().display_name().to_string();
        let mgr = Arc::clone(daemon.link_manager());

        let (triple_tx, mut triple_rx) = tokio::sync::mpsc::channel::<(String, [u8; 3])>(1);

        let outbound_request_id: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let id_holder = Arc::clone(&outbound_request_id);

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel_reg = Arc::clone(daemon.outbound_cancel_registry());

        let flow_fut = lptr_trust::wire::run_initiator(
            &mut overlay_stream,
            outcome,
            &target_id,
            &local_name,
            lptr_trust::link::LinkKind::Control,
            &mgr,
            cancel_rx,
            move |request_id: &str| {
                if let Ok(mut h) = id_holder.lock() {
                    *h = Some(request_id.to_string());
                }
                cancel_reg.register(request_id, cancel_tx);
            },
            |request_id, triple| {
                let _ = triple_tx.try_send((request_id.to_string(), *triple));
            },
        );
        tokio::pin!(flow_fut);

        let mut eof_buf = [0u8; 1];
        let mut triple_closed = false;

        let initiator_result: Option<
            Result<lptr_trust::wire::InitiatorResult, lptr_trust::TrustError>,
        > = loop {
            tokio::select! {
                biased;
                msg = triple_rx.recv(), if !triple_closed => {
                    match msg {
                        Some((req_id, triple)) => {
                            let update = ControlRequestUpdate {
                                id: req_id,
                                phase: "verifying".to_string(),
                                triple: Some(triple.to_vec()),
                                remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
                                peer_short_id: Some(target_id.short()),
                            };
                            if let Ok(body) = encode_body(&update) {
                                let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
                            }
                        }
                        None => {
                            triple_closed = true;
                        }
                    }
                }
                result = &mut flow_fut => {
                    break Some(result);
                }
                read_result = tokio::io::AsyncReadExt::read(reader, &mut eof_buf) => {
                    match read_result {
                        Ok(0) | Err(_) => {
                            lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_LEFT_OVERLAY_LINK);
                            break None;
                        }
                        Ok(_) => {
                            lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_DATA_IN_OVERLAY_LINK);
                            break None;
                        }
                    }
                }
            }
        };

        // Clean up the cancel registry entry.
        if let Some(id) = outbound_request_id.lock().ok().and_then(|h| h.clone()) {
            daemon.outbound_cancel_registry().remove(&id);
        }

        let initiator_result = match initiator_result {
            Some(r) => r,
            None => {
                let id = outbound_request_id.lock().ok().and_then(|h| h.clone());
                cancel_on_disconnect(&mgr, id.as_deref());
                return Ok(());
            }
        };

        // Record the address hint after a successful overlay link. The
        // link stands without the hint, so a failed record only costs
        // the next peer list.
        if let Ok(ref r) = initiator_result
            && r.linked
            && let Err(error) = daemon
                .record_overlay_peer(&profile_id, &target_id, &peer_addr, port)
                .await
        {
            lptr_log::emit!(lptr_log::catalog::OVERLAY_HINT_SAVE_FAILED, error = error);
        }

        // Send the final result. The peer_short_id uses the Device ID
        // learned from the overlay handshake.
        match initiator_result {
            Ok(result) => {
                send_control_request_final(writer, &result, target_id.short()).await?;
            }
            Err(e) => {
                let reply = ServerMsg::err(crate::trust_error_to_ipc(e));
                timed_write_msg(writer, &reply).await?;
            }
        }

        return Ok(());
    }

    // Local path: Discover the target on a separate thread (browse_once
    // creates its own runtime).
    let device_id = daemon.identity().device_id().clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let dur = std::time::Duration::from_secs(lptr_transport::BROWSE_WINDOW_SECS);
        let result = lptr_transport::dnssd::browse_once(&device_id, dur);
        let _ = tx.send(result);
    });
    let browse_result = rx.await;

    let discovered = match browse_result {
        Ok(Ok(points)) => points,
        Ok(Err(e)) => {
            let info = crate::transport_error_to_info(&e);
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), info.detail);
            args.insert("kind".to_string(), format!("{:?}", info.kind));
            let reply = ServerMsg::err(IpcError::with_args(
                "transport_error",
                "error-transport",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("internal_error", "error-internal"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Resolve the target prefix.
    let target_ids: Vec<lptr_identity::DeviceId> = discovered
        .iter()
        .filter(|p| p.target_capable)
        .map(|p| p.device_id.clone())
        .collect();
    let idx = match lptr_identity::DeviceId::resolve_prefix(&pp.point, &target_ids) {
        Ok(i) => i,
        Err(_) => {
            let mut args = BTreeMap::new();
            args.insert("prefix".to_string(), pp.point);
            let reply = ServerMsg::err(IpcError::with_args(
                ERR_TARGET_NOT_FOUND,
                "error-target-not-found",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };
    let target_point = match discovered.iter().filter(|p| p.target_capable).nth(idx) {
        Some(p) => p,
        None => {
            let reply = ServerMsg::err(IpcError::simple(
                ERR_TARGET_NOT_FOUND,
                "error-target-not-found",
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };
    let target_id = target_point.device_id.clone();
    let target_addrs = lptr_transport::local::order_addresses(&target_point.addrs);
    let target_port = target_point.port;

    if target_addrs.is_empty() {
        let reply = ServerMsg::err(IpcError::simple(
            ERR_TARGET_NOT_FOUND,
            "error-target-not-found",
        ));
        timed_write_msg(writer, &reply).await?;
        return Ok(());
    }

    // Connect to the target with the transport-layer timeout.
    let addr = std::net::SocketAddr::new(target_addrs[0], target_port);
    let connect_timeout = tokio::time::Duration::from_secs(lptr_transport::CONNECT_TIMEOUT_SECS);
    let tcp_stream =
        match tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let mut args = BTreeMap::new();
                args.insert("detail".to_string(), format!("connect to {addr}: {e}"));
                let reply = ServerMsg::err(IpcError::with_args(
                    "transport_error",
                    "error-transport",
                    args,
                ));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
            Err(_) => {
                let mut args = BTreeMap::new();
                args.insert(
                    "detail".to_string(),
                    format!("connect to {addr}: timed out"),
                );
                let reply = ServerMsg::err(IpcError::with_args(
                    "transport_error",
                    "error-transport",
                    args,
                ));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        };

    // Run the handshake with the identity of the service. The policy pins
    // the key of the discovered target.
    let config = match lptr_secure::client_config(
        daemon.identity().signer(),
        lptr_secure::ClientPolicy::Target(target_id.clone()),
    ) {
        Ok(c) => c,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(
                "handshake_error",
                "error-handshake",
                args,
            ));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };
    let (mut tcp_stream, outcome) =
        match lptr_secure::connect(tcp_stream, config, lptr_secure::DialKind::Link).await {
            Ok(streams) => streams,
            Err(e) => {
                // The shared mapper of every dial path names the failure.
                let reply = crate::router::dial_secure_error_to_msg(e);
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        };

    // Run the initiator link flow. Use an mpsc channel so the triple
    // update can be delivered to the IPC client while the flow is still
    // running (the old oneshot + try_recv delivered it only after the
    // flow completed, defeating the live emoji comparison).
    let local_name = daemon.identity().display_name().to_string();
    let mgr = Arc::clone(daemon.link_manager());

    let (triple_tx, mut triple_rx) = tokio::sync::mpsc::channel::<(String, [u8; 3])>(1);

    // The request ID received from the initiator flow. Set by the
    // on_request_created callback, which fires at create_outbound
    // time. Used to cancel exactly that outbound slot on disconnect
    // and to register the outbound cancel channel.
    let outbound_request_id: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));
    let id_holder = Arc::clone(&outbound_request_id);

    // Cancel channel: `control cancel` over IPC sends on this channel
    // so the flow sends LinkCancel on the wire.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_reg = Arc::clone(daemon.outbound_cancel_registry());

    let flow_fut = lptr_trust::wire::run_initiator(
        &mut tcp_stream,
        outcome,
        &target_id,
        &local_name,
        lptr_trust::link::LinkKind::Control,
        &mgr,
        cancel_rx,
        move |request_id: &str| {
            if let Ok(mut h) = id_holder.lock() {
                *h = Some(request_id.to_string());
            }
            cancel_reg.register(request_id, cancel_tx);
        },
        |request_id, triple| {
            let _ = triple_tx.try_send((request_id.to_string(), *triple));
        },
    );
    tokio::pin!(flow_fut);

    // A one-byte read buffer to detect client disconnect.
    let mut eof_buf = [0u8; 1];

    // Today the closure captures `triple_tx` by shared reference (no
    // `move`), so the Sender stays alive in this frame and `recv()`
    // returns Pending after the single message. The guard protects
    // against a future move-capture refactor: a `move` closure would
    // drop the Sender, close the channel, and make the biased arm
    // spin on `Ready(None)`.
    let mut triple_closed = false;

    // Drive the initiator flow in a select! loop. Three arms:
    // (a) the triple arrives -> write the update immediately, keep looping
    // (b) the flow future completes -> break with the result
    // (c) the IPC reader returns EOF/error -> client vanished: cancel
    //     exactly the registered outbound slot (if any).
    //
    // The triple arm is first (biased) so a pending triple is always
    // drained before the flow result is taken. This makes the
    // update-before-final ordering structurally guaranteed.
    let initiator_result: Option<
        Result<lptr_trust::wire::InitiatorResult, lptr_trust::TrustError>,
    > = loop {
        tokio::select! {
            biased;
            msg = triple_rx.recv(), if !triple_closed => {
                match msg {
                    Some((req_id, triple)) => {
                        let update = ControlRequestUpdate {
                            id: req_id,
                            phase: "verifying".to_string(),
                            triple: Some(triple.to_vec()),
                            remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
                            peer_short_id: None,
                        };
                        if let Ok(body) = encode_body(&update) {
                            let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
                        }
                    }
                    None => {
                        // Sender dropped (FnOnce consumed). Disable
                        // this arm so the loop polls the other futures.
                        triple_closed = true;
                    }
                }
            }
            result = &mut flow_fut => {
                break Some(result);
            }
            read_result = tokio::io::AsyncReadExt::read(reader, &mut eof_buf) => {
                match read_result {
                    Ok(0) | Err(_) => {
                        lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_LEFT_LINK);
                        break None;
                    }
                    Ok(_) => {
                        lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_DATA_IN_LINK);
                        break None;
                    }
                }
            }
        }
    };

    // Clean up the cancel registry entry regardless of outcome.
    if let Some(id) = outbound_request_id.lock().ok().and_then(|h| h.clone()) {
        daemon.outbound_cancel_registry().remove(&id);
    }

    let initiator_result = match initiator_result {
        Some(r) => r,
        None => {
            // Client disconnected. Cancel exactly the outbound slot
            // that this flow registered (if any). A flow that never
            // reached create_outbound has nothing to cancel and the
            // slot self-expires. Never use current_or_recent here: it
            // could hit an unrelated inbound pending request.
            let id = outbound_request_id.lock().ok().and_then(|h| h.clone());
            cancel_on_disconnect(&mgr, id.as_deref());
            return Ok(());
        }
    };

    // Send the final result.
    match initiator_result {
        Ok(result) => {
            send_control_request_final(writer, &result, target_id.short()).await?;
        }
        Err(e) => {
            let reply = ServerMsg::err(crate::trust_error_to_ipc(e));
            timed_write_msg(writer, &reply).await?;
        }
    }

    Ok(())
}

/// Build the error of a deny that names a link of the peer.
///
/// The claim comes from the peer, and this Point holds no marker of the
/// flow. The line names the peer and the repair, and the command exits
/// with the error code.
fn peer_link_exists_error(peer_short_id: &str) -> IpcError {
    let mut args = BTreeMap::new();
    args.insert("peer".to_string(), peer_short_id.to_string());
    IpcError::with_args(ERR_PEER_LINK_EXISTS, "error-peer-link-exists", args)
}

/// Send the final reply of an outbound link flow.
///
/// The reason of a deny is a claim of the peer. This Point cannot check
/// it. Its own record holds no marker of the flow, because the local
/// stop answers first. The reply therefore carries a code of its own,
/// the line names the peer, and the command reports a failure. The
/// repair runs at the peer.
async fn send_control_request_final(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    result: &lptr_trust::wire::InitiatorResult,
    peer_short_id: String,
) -> Result<(), CodecError> {
    if result.deny_reason.as_deref() == Some(lptr_trust::wire::DENY_REASON_LINK_EXISTS) {
        let reply = ServerMsg::err(peer_link_exists_error(&peer_short_id));
        return timed_write_msg(writer, &reply).await;
    }
    let pr = ControlRequestResult {
        id: result.request_id.clone(),
        peer_short_id,
        linked: result.linked,
        state: if result.linked {
            "linked".to_string()
        } else if result.end == lptr_trust::wire::FlowEnd::CancelledByRequester {
            "cancelled".to_string()
        } else {
            "failed".to_string()
        },
    };
    match encode_body(&pr) {
        Ok(body) => timed_write_msg(writer, &ServerMsg::ok_result(body)).await,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            timed_write_msg(
                writer,
                &ServerMsg::err(IpcError::with_args(
                    "internal_error",
                    "error-internal",
                    args,
                )),
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// The grant add flow
// ---------------------------------------------------------------------------

/// Handle the `grant_add` command.
///
/// The command gives a Point control of this Point. On first contact
/// this Point dials the peer with the link dial and sends `link_info`
/// of the grant kind. The person at the peer then reads the offer in
/// the request list. That person picks the card of the three symbols.
/// The ceremony is the only check against an impostor that advertises
/// the name of the peer.
///
/// The peer writes its control-link marker before it confirms, and this
/// Point writes the grant on the confirmation. A lost message therefore
/// leaves a record at the peer only, and never a grant without it.
///
/// The command carries no status and no cancel. The request ends at the
/// window expiry or on the answer of the peer.
async fn handle_grant_add_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let gp: GrantAddParams = match decode_body(params) {
        Ok(v) => v,
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // The overlay form of the command resolves a candidate of one
    // profile. The local form resolves a Point of the local network.
    let resolved = match gp.network.as_deref() {
        Some(name) => match refuse_tailcat_link(daemon, name) {
            Ok(()) => {
                resolve_grant_overlay_route(daemon, name, gp.peer.as_deref(), &gp.point).await
            }
            Err(error) => Err(error),
        },
        None => router::resolve_grant_target(daemon, &gp.point).map(GrantRoute::Local),
    };
    let route = match resolved {
        Ok(route) => route,
        Err(error) => {
            timed_write_msg(writer, &ServerMsg::err(error)).await?;
            return Ok(());
        }
    };

    // One flow per key. A second command for the same key waits for
    // the outcome of the first and reports the same answer. One record
    // therefore comes out of two commands. A candidate without a Device
    // ID keys its flow by the profile and the address. Two commands for
    // that candidate then run one ceremony.
    let owner = match daemon.grant_add_entry(route.flow_key()) {
        crate::GrantAddEntry::Owner(owner) => owner,
        crate::GrantAddEntry::Waiter(waiter) => {
            let outcome = crate::wait_for_grant_add(waiter)
                .await
                .unwrap_or_else(|| Err(IpcError::simple("internal_error", "error-internal")));
            return timed_write_msg(writer, &grant_add_reply(&outcome)).await;
        }
    };

    let outcome = run_grant_add(daemon, &route, reader, writer).await;
    match outcome {
        // The client vanished. The flow cancelled its own request.
        None => Ok(()),
        Some(outcome) => {
            owner.publish(outcome.clone());
            timed_write_msg(writer, &grant_add_reply(&outcome)).await
        }
    }
}

/// Resolve the overlay route of `grant add`.
///
/// The candidate resolution is the one of the link request. The Device
/// ID lookup then names the Point behind the address, when a hint or an
/// open Session binds one. Without that binding the candidate is a new
/// Point, and the ceremony authenticates it.
async fn resolve_grant_overlay_route(
    daemon: &Daemon,
    network: &str,
    peer: Option<&str>,
    point: &str,
) -> Result<GrantRoute, IpcError> {
    let candidate = resolve_overlay_candidate(daemon, network, peer, point).await?;
    let peer = resolve_overlay_device(daemon, &candidate.profile_id, &candidate.address);
    Ok(GrantRoute::Overlay(candidate, peer))
}

/// How `grant add` reaches the peer.
///
/// The local route holds the discovery entry of the Point. The overlay
/// route holds the candidate of one profile. It also holds the Device
/// ID behind that candidate, when a local source names one.
enum GrantRoute {
    /// A Point of the local network.
    Local(router::GrantTarget),
    /// A candidate of one overlay profile.
    Overlay(OverlayCandidate, Option<lptr_identity::DeviceId>),
}

impl GrantRoute {
    /// Return the Device ID of the peer, when this Point knows one.
    fn peer(&self) -> Option<&lptr_identity::DeviceId> {
        match self {
            GrantRoute::Local(target) => Some(&target.device_id),
            GrantRoute::Overlay(_, peer) => peer.as_ref(),
        }
    }

    /// Return the key of the flow of this route.
    ///
    /// A route with a Device ID names that Point. An overlay candidate
    /// without one names the profile and the address instead. Two
    /// commands for that candidate then share one flow.
    fn flow_key(&self) -> crate::GrantAddKey {
        match self.peer() {
            Some(peer) => crate::GrantAddKey::Point(peer.clone()),
            None => match self {
                GrantRoute::Overlay(candidate, _) => {
                    crate::GrantAddKey::candidate(&candidate.profile_id, &candidate.address)
                }
                GrantRoute::Local(target) => crate::GrantAddKey::Point(target.device_id.clone()),
            },
        }
    }
}

/// Build the final reply of `grant add` from the outcome of the flow.
fn grant_add_reply(outcome: &crate::GrantAddOutcome) -> ServerMsg {
    match outcome {
        Ok(result) => match encode_body(result) {
            Ok(body) => ServerMsg::ok_result(body),
            Err(e) => {
                let mut args = BTreeMap::new();
                args.insert("detail".to_string(), e.to_string());
                ServerMsg::err(IpcError::with_args(
                    "internal_error",
                    "error-internal",
                    args,
                ))
            }
        },
        Err(error) => ServerMsg::err(error.clone()),
    }
}

/// Select the path of `grant add` and run it.
///
/// A record with a grant stops the command without a connection. A
/// record that holds the control-link marker alone takes the reverse
/// path. The identity of that Point is pinned, so it needs no
/// ceremony. Every other state is first contact.
///
/// The three rules hold on the local network and over an overlay. A
/// candidate without a Device ID has no record, so it runs the
/// first-contact path with the ceremony.
///
/// The return value is `None` when the client vanished.
async fn run_grant_add(
    daemon: &Arc<Daemon>,
    route: &GrantRoute,
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Option<crate::GrantAddOutcome> {
    let markers = route.peer().and_then(|peer| {
        daemon.trust_store().lock().ok().and_then(|store| {
            store.get(peer).map(|record| {
                (
                    record.control_grant.is_some(),
                    record.control_link.is_some(),
                )
            })
        })
    });
    match (markers, route) {
        // The peer already controls this Point. The command reports the
        // grant and opens no connection.
        (Some((true, _)), _) => Some(Ok(GrantAddResult {
            peer_short_id: route.peer()?.short(),
            state: "exists".to_string(),
        })),
        (Some((false, true)), _) => Some(run_reverse_grant(daemon, route.peer()?).await),
        (_, GrantRoute::Local(target)) => {
            run_first_contact_grant(daemon, target, reader, writer).await
        }
        (_, GrantRoute::Overlay(candidate, _)) => {
            run_first_contact_grant_overlay(daemon, candidate, reader, writer).await
        }
    }
}

/// Run the reverse path of `grant add`.
///
/// The peer holds the grant of this Point, so the linked dial pins its
/// identity. The peer writes its control-link marker and answers, and
/// this Point writes the grant on that answer. No request appears at the
/// peer, and no person acts there.
async fn run_reverse_grant(
    daemon: &Arc<Daemon>,
    peer: &lptr_identity::DeviceId,
) -> crate::GrantAddOutcome {
    match crate::grant_add_over_session(daemon, peer).await {
        Ok(crate::GrantStreamAnswer::Written) => Ok(GrantAddResult {
            peer_short_id: peer.short(),
            state: "granted".to_string(),
        }),
        // The peer refused the stream. This Point wrote nothing, and it
        // keeps its own marker.
        Ok(crate::GrantStreamAnswer::Refused(code)) => Err(refusal_to_ipc_error(&code)),
        Ok(crate::GrantStreamAnswer::NoAnswer) => Err(crate::router::dial_error_to_ipc(
            crate::DialError::ConnectFailed(
                "the peer sent no answer on the grant stream".to_string(),
            ),
        )),
        // The Session of this Point ended under the command. The peer
        // read no request, so the line names the Session.
        Ok(crate::GrantStreamAnswer::SessionEnded) => Err(crate::router::dial_error_to_ipc(
            crate::DialError::ConnectFailed("the session to the peer ended".to_string()),
        )),
        Err(crate::ReverseGrantError::Dial(error)) => Err(crate::router::dial_error_to_ipc(error)),
        Err(crate::ReverseGrantError::NoRecord) => {
            Err(IpcError::simple(ERR_NO_LINK, "error-no-link"))
        }
        Err(crate::ReverseGrantError::Store(error)) => Err(crate::trust_error_to_ipc(error)),
    }
}

/// Map the refusal code of a gate to the error of the client.
///
/// The codes of the gate carry their own message. The drain refusal
/// reads as a lost Session. Any other value is a code that this build
/// does not know. Such a value reads as a
/// failure of the command.
fn refusal_to_ipc_error(code: &str) -> IpcError {
    match code {
        ERR_NO_GRANT => IpcError::simple(ERR_NO_GRANT, "error-no-grant"),
        // The retry met the drain again. The command reads a lost
        // Session, as a terminal open does.
        ERR_SESSION_DRAINING => IpcError::simple(ERR_SESSION_LOST, "error-session-lost"),
        ERR_NO_PROVIDER => {
            let mut args = BTreeMap::new();
            args.insert("capability".to_string(), "grant".to_string());
            IpcError::with_args(ERR_NO_PROVIDER, "error-no-provider", args)
        }
        other => {
            // The peer names this code. The detail therefore takes the
            // word of an honest peer, or one fixed text.
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), peer_code_detail(other));
            IpcError::with_args("internal_error", "error-internal", args)
        }
    }
}

/// Run the first-contact path of `grant add`.
///
/// The path needs an address, so only a Point that the local network
/// reports can take it. The dial pins the Device ID of that entry, and
/// the ceremony authenticates the key behind it.
///
/// The return value is `None` when the client vanished.
async fn run_first_contact_grant(
    daemon: &Daemon,
    target: &router::GrantTarget,
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Option<crate::GrantAddOutcome> {
    let peer_short_id = target.device_id.short();
    let address = target
        .discovered
        .as_ref()
        .and_then(|local| local.addrs.first().map(|addr| (*addr, local.port)));
    let Some((ip, port)) = address else {
        return Some(Err(IpcError::simple(
            ERR_TARGET_NOT_FOUND,
            "error-target-not-found",
        )));
    };

    let addr = std::net::SocketAddr::new(ip, port);
    let connect_timeout = tokio::time::Duration::from_secs(lptr_transport::CONNECT_TIMEOUT_SECS);
    let tcp_stream =
        match tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                return Some(Err(transport_ipc_error(&format!("connect to {addr}: {e}"))));
            }
            Err(_) => {
                return Some(Err(transport_ipc_error(&format!(
                    "connect to {addr}: timed out"
                ))));
            }
        };

    // The policy pins the key of the Point that the entry names. A
    // listener with another key ends the handshake before any
    // application byte.
    let config = match lptr_secure::client_config(
        daemon.identity().signer(),
        lptr_secure::ClientPolicy::Target(target.device_id.clone()),
    ) {
        Ok(config) => config,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            return Some(Err(IpcError::with_args(
                "handshake_error",
                "error-handshake",
                args,
            )));
        }
    };
    let (mut tcp_stream, outcome) =
        match lptr_secure::connect(tcp_stream, config, lptr_secure::DialKind::Link).await {
            Ok(streams) => streams,
            Err(e) => {
                return Some(Err(crate::router::dial_error_to_ipc(
                    crate::dial_secure_error(e),
                )));
            }
        };

    let local_name = daemon.identity().display_name().to_string();
    let mgr = Arc::clone(daemon.link_manager());
    let flow = stream_outbound_flow(
        &mut tcp_stream,
        outcome,
        &target.device_id,
        &local_name,
        lptr_trust::link::LinkKind::Grant,
        &mgr,
        reader,
        writer,
    )
    .await;

    match flow {
        // The client vanished. The flow cancelled its own request.
        None => None,
        Some(Ok(result)) => Some(grant_add_outcome(&result, peer_short_id)),
        Some(Err(e)) => Some(Err(crate::trust_error_to_ipc(e))),
    }
}

/// Run the first-contact path of `grant add` over an overlay.
///
/// The dial goes through the stack of the profile. The overlay carries
/// reachability alone, so the dialer learns the key of the listener at
/// the handshake. The ceremony then authenticates that key: an impostor
/// cannot show the symbols of this Point.
///
/// A completed offer records the address hint of the peer. The next
/// command for that Point reads the hint, so it resolves the Device ID
/// and takes the reverse path.
///
/// The return value is `None` when the client vanished.
async fn run_first_contact_grant_overlay(
    daemon: &Daemon,
    candidate: &OverlayCandidate,
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Option<crate::GrantAddOutcome> {
    let port = lptr_transport::DEFAULT_PORT;
    let address = candidate.address.as_str();
    // Bound the dial. The offer walks no candidate list, so this one
    // dial carries the whole wait of the client.
    let dial_deadline =
        tokio::time::Duration::from_secs(lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS);
    let dial = tokio::time::timeout(dial_deadline, candidate.stack.dial(address, port)).await;
    let overlay_stream = match dial {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Some(Err(transport_ipc_error(&format!(
                "dial {address}:{port}: {e}"
            ))));
        }
        Err(_) => {
            return Some(Err(transport_ipc_error(&format!(
                "dial {address}:{port}: timed out after {}s",
                lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS
            ))));
        }
    };

    // The learn policy takes the key of the listener. The card
    // comparison of the peer authenticates it.
    let config = match lptr_secure::client_config(
        daemon.identity().signer(),
        lptr_secure::ClientPolicy::Learn,
    ) {
        Ok(config) => config,
        Err(e) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            return Some(Err(IpcError::with_args(
                "handshake_error",
                "error-handshake",
                args,
            )));
        }
    };
    let (mut overlay_stream, outcome) =
        match lptr_secure::connect(overlay_stream, config, lptr_secure::DialKind::Link).await {
            Ok(streams) => streams,
            Err(e) => {
                return Some(Err(crate::router::dial_error_to_ipc(
                    crate::dial_secure_error(e),
                )));
            }
        };

    let peer = outcome.peer_device_id().clone();
    let local_name = daemon.identity().display_name().to_string();
    let mgr = Arc::clone(daemon.link_manager());
    let flow = stream_outbound_flow(
        &mut overlay_stream,
        outcome,
        &peer,
        &local_name,
        lptr_trust::link::LinkKind::Grant,
        &mgr,
        reader,
        writer,
    )
    .await;

    // The grant stands without the hint, so a failed record only costs
    // the next peer list.
    if let Some(Ok(ref result)) = flow
        && result.linked
        && let Err(error) = daemon
            .record_overlay_peer(&candidate.profile_id, &peer, address, port)
            .await
    {
        lptr_log::emit!(lptr_log::catalog::OVERLAY_HINT_SAVE_FAILED, error = error);
    }

    match flow {
        // The client vanished. The flow cancelled its own request.
        None => None,
        Some(Ok(result)) => Some(grant_add_outcome(&result, peer.short())),
        Some(Err(e)) => Some(Err(crate::trust_error_to_ipc(e))),
    }
}

/// Build the transport error of a failed connection.
fn transport_ipc_error(detail: &str) -> IpcError {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail.to_string());
    IpcError::with_args("transport_error", "error-transport", args)
}

/// How long a flow may take to end after its client vanished.
///
/// The flow counts one failure, sends one message, and ends. Both ends
/// of the flow must end within five seconds, and this bound stays
/// under that time. A flow that runs past it drops, and its request
/// ends with it.
const VANISHED_CLIENT_BOUND: tokio::time::Duration = tokio::time::Duration::from_secs(3);

/// The cards of a grant offer and the channel of the pick.
///
/// The dialer of a grant flow validates the pick. Its client shows
/// the cards and answers with the choice of the person.
struct PickPrompt {
    /// The request ID of the flow.
    id: String,
    /// The three cards in display order. No true-card marker is here.
    cards: Vec<Vec<u8>>,
    /// Seconds left in the verification window.
    remaining_secs: u64,
    /// The channel of the pick back to the link flow.
    pick_tx: tokio::sync::oneshot::Sender<usize>,
}

/// Drive an outbound link flow and stream its updates to the client.
///
/// The loop has four arms. One arm takes the symbols of a control
/// request. One arm takes the cards of a grant offer. One arm takes the
/// end of the flow. One arm takes the next message of the client.
///
/// A control request shows the symbols of this end, and the person at
/// the peer picks the card. A grant offer shows the three cards of this
/// end, because this end writes the grant and validates the pick. The
/// person reads the symbols from the screen of the peer and answers
/// with the number of the card.
///
/// A client that vanishes cancels the request of this flow, and no
/// other request.
///
/// A client that vanishes with an open pick gives the pick up. This end
/// validates the pick, so the flow counts one failure. It then sends
/// `link_cancel`, and the request ends at both ends. The loop drives
/// the flow to that end inside [`VANISHED_CLIENT_BOUND`].
///
/// The command has no cancel of the user. The cancel channel of the
/// flow therefore carries the signal of the vanished client alone. The
/// link request keeps its own loop, because it registers its cancel
/// channel.
///
/// The return value is `None` when the client vanished.
#[allow(clippy::too_many_arguments)]
async fn stream_outbound_flow<S>(
    stream: &mut S,
    outcome: lptr_secure::HandshakeOutcome,
    target: &lptr_identity::DeviceId,
    local_name: &str,
    kind: lptr_trust::link::LinkKind,
    mgr: &Arc<std::sync::Mutex<lptr_trust::link::LinkManager>>,
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Option<Result<lptr_trust::wire::InitiatorResult, lptr_trust::TrustError>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (triple_tx, mut triple_rx) = tokio::sync::mpsc::channel::<(String, [u8; 3])>(1);
    let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::channel::<PickPrompt>(1);

    // The request ID of this flow. The callback fires at the creation of
    // the request, so a client that vanishes cancels that slot alone.
    let request_id: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let id_holder = Arc::clone(&request_id);

    // The command has no cancel. The sender stays in this frame until
    // the client vanishes with an open pick. The receiver therefore
    // fires on that signal alone.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let mut vanish_signal = Some(cancel_tx);

    // The pick of the person at this end. The callback runs in a grant
    // flow alone. The true index never leaves the link flow.
    let decide = move |id: String, cards: [[u8; 3]; 3], _true_index: usize| async move {
        let (pick_tx, pick_rx) = tokio::sync::oneshot::channel::<usize>();
        let prompt = PickPrompt {
            id,
            cards: cards.iter().map(|card| card.to_vec()).collect(),
            remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
            pick_tx,
        };
        if prompt_tx.send(prompt).await.is_err() {
            return None;
        }
        pick_rx.await.ok()
    };

    let flow_fut = lptr_trust::wire::run_initiator_with_pick(
        stream,
        outcome,
        target,
        local_name,
        kind,
        mgr,
        cancel_rx,
        move |id: &str| {
            if let Ok(mut holder) = id_holder.lock() {
                *holder = Some(id.to_string());
            }
        },
        |id, triple| {
            let _ = triple_tx.try_send((id.to_string(), *triple));
        },
        decide,
    );
    tokio::pin!(flow_fut);

    let mut eof_buf = [0u8; 1];
    let mut triple_closed = false;
    let mut prompt_closed = false;
    // The channel of the pick of the person, while one is open.
    let mut pending_pick: Option<tokio::sync::oneshot::Sender<usize>> = None;

    let result = loop {
        tokio::select! {
            biased;
            msg = triple_rx.recv(), if !triple_closed => {
                match msg {
                    Some((id, triple)) => {
                        let update = ControlRequestUpdate {
                            id,
                            phase: "verifying".to_string(),
                            triple: Some(triple.to_vec()),
                            remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
                            peer_short_id: Some(target.short()),
                        };
                        if let Ok(body) = encode_body(&update) {
                            let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
                        }
                    }
                    None => triple_closed = true,
                }
            }
            prompt = prompt_rx.recv(), if pending_pick.is_none() && !prompt_closed => {
                let Some(prompt) = prompt else {
                    // The flow takes no further pick. A closed channel
                    // must not hold this arm ready.
                    prompt_closed = true;
                    continue;
                };
                {
                    // The peer of an overlay flow carries no name in
                    // the command, so the update names the Point first.
                    let peer = ControlRequestUpdate {
                        id: prompt.id.clone(),
                        phase: "verifying".to_string(),
                        triple: None,
                        remaining_secs: prompt.remaining_secs,
                        peer_short_id: Some(target.short()),
                    };
                    if let Ok(body) = encode_body(&peer) {
                        let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
                    }
                    let cards = GrantAllowResult {
                        id: prompt.id,
                        cards: prompt.cards,
                        remaining_secs: prompt.remaining_secs,
                    };
                    if let Ok(body) = encode_body(&cards) {
                        let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
                    }
                    pending_pick = Some(prompt.pick_tx);
                }
            }
            result = &mut flow_fut => break Some(result),
            // The arm reads one whole message while a pick is open. It
            // probes the end of the connection otherwise. Only the end
            // of the flow cancels the read, and the loop then stops.
            action = read_client_action(reader, &mut eof_buf, pending_pick.is_some()) => {
                match action {
                    ClientAction::Pick(pick) => {
                        if let Some(pick_tx) = pending_pick.take() {
                            let _ = pick_tx.send(pick);
                        }
                    }
                    ClientAction::Ended => {
                        // The pick stays open until the flow reads the
                        // signal. No empty pick can then end the flow
                        // as an expiry.
                        if pending_pick.is_some()
                            && let Some(signal) = vanish_signal.take()
                        {
                            lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_ENDED_LINK_AT_CARD);
                            let _ = signal.send(());
                            let _ = tokio::time::timeout(VANISHED_CLIENT_BOUND, &mut flow_fut).await;
                            break None;
                        }
                        lptr_log::emit!(lptr_log::catalog::IPC_CLIENT_ENDED_LINK);
                        break None;
                    }
                }
            }
        }
    };

    if result.is_none() {
        let id = request_id.lock().ok().and_then(|holder| holder.clone());
        cancel_on_disconnect(mgr, id.as_deref());
    }

    // The client of a grant flow reads the result of its pick before
    // the final answer.
    if let Some(Ok(flow)) = &result
        && let Some(correct) = flow.pick_correct
    {
        let pick_result = GrantPickResult {
            correct,
            id: target.short(),
            state: None,
        };
        if let Ok(body) = encode_body(&pick_result) {
            let _ = timed_write_msg(writer, &ServerMsg::Update { body }).await;
        }
    }
    result
}

/// What the client of an outbound flow did.
enum ClientAction {
    /// The person picked a card.
    Pick(usize),
    /// The client sent no answer that this flow takes.
    Ended,
}

/// Read the next action of the client of an outbound flow.
///
/// With `expect_pick` the call reads one whole IPC message and takes
/// the pick out of it. Without it the call probes for the end of the
/// connection: the client of this phase sends nothing.
async fn read_client_action(
    reader: &mut tokio::net::unix::OwnedReadHalf,
    eof_buf: &mut [u8; 1],
    expect_pick: bool,
) -> ClientAction {
    if !expect_pick {
        // The client of this phase sends nothing. A byte and the end of
        // the connection both end the flow.
        let _ = tokio::io::AsyncReadExt::read(reader, eof_buf).await;
        return ClientAction::Ended;
    }
    match read_msg(reader).await {
        Ok(ClientMsg::Input { body }) => match decode_body::<PickInput>(&body) {
            Ok(input) => ClientAction::Pick(input.pick),
            Err(_) => ClientAction::Ended,
        },
        _ => ClientAction::Ended,
    }
}

/// Build the outcome of a first-contact `grant add` flow.
///
/// A deny that names an existing link is a claim of the peer. This
/// Point cannot check it, and its own record holds no marker of the
/// flow: the local stop answers first. The reply therefore carries a
/// code of its own, the line names the peer, and the command reports a
/// failure. The repair runs at the peer.
///
/// The state of every other end comes from the end of the flow.
/// `granted` follows the confirmation. `cancelled` follows a cancel of
/// the user at this end, and the command has no such cancel. `denied`
/// names a deny before the verification. `failed` names every other
/// end: a failed verification, a closed stream, and a cancel message
/// of the peer. The protocol gives the peer no cancel at this point.
///
/// A window that runs out is no state of the result. The flow answers
/// with the verification-timeout error, and the caller maps it.
fn grant_add_outcome(
    result: &lptr_trust::wire::InitiatorResult,
    peer_short_id: String,
) -> crate::GrantAddOutcome {
    use lptr_trust::wire::FlowEnd;
    if result.deny_reason.as_deref() == Some(lptr_trust::wire::DENY_REASON_LINK_EXISTS) {
        return Err(peer_link_exists_error(&peer_short_id));
    }
    let state = match result.end {
        FlowEnd::Linked => "granted",
        FlowEnd::CancelledByRequester => "cancelled",
        FlowEnd::Denied => "denied",
        FlowEnd::ClosedByPeer | FlowEnd::Expired | FlowEnd::Failed => "failed",
    };
    Ok(GrantAddResult {
        peer_short_id,
        state: state.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each `final` of the Service names the build text of the Service.
    /// A `final` with a build keeps it, and an `update` stays as it is.
    ///
    /// Falsification: let `timed_write_msg` encode the message as it is.
    /// The `final` then names no build, and the first assertion goes RED.
    #[tokio::test]
    async fn each_final_names_the_build_of_the_service() {
        let decode = |bytes: &[u8]| -> ServerMsg {
            lptr_ipc::decode_frame::<ServerMsg>(bytes)
                .expect("the frame must decode")
                .0
        };
        let mut out = Vec::new();
        timed_write_msg(&mut out, &ServerMsg::ok_empty())
            .await
            .expect("the write must pass");
        let ServerMsg::Final { build, .. } = decode(&out) else {
            panic!("the message must be a final");
        };
        assert_eq!(build.as_deref(), Some(lptr_build::BUILD));

        let mut out = Vec::new();
        let named = ServerMsg::Final {
            ok: true,
            result: None,
            error: None,
            build: Some("0.1.0+aaaaaaaaa".into()),
        };
        timed_write_msg(&mut out, &named)
            .await
            .expect("the write must pass");
        let ServerMsg::Final { build, .. } = decode(&out) else {
            panic!("the message must be a final");
        };
        assert_eq!(build.as_deref(), Some("0.1.0+aaaaaaaaa"));

        let mut out = Vec::new();
        let update = ServerMsg::Update { body: vec![7] };
        timed_write_msg(&mut out, &update)
            .await
            .expect("the write must pass");
        assert!(matches!(decode(&out), ServerMsg::Update { body } if body == [7]));
    }

    /// A lost holder of an Agent session gets the line of an Agent
    /// session. A command and an attach both get it.
    ///
    /// The code crosses unchanged. A terminal command keeps the line of
    /// the terminal sessions. A holder that did not start keeps the one
    /// line of both kinds. A holder of another version gives an attach
    /// the line of the Agent sessions too. A holder that lost the session
    /// gives an attach the code and the line of an ended session. Another
    /// code of an attach of an Agent session keeps the terminal line.
    ///
    /// Falsification: let `agent_session_error` pass `holder_lost` to
    /// `terminal_error`. The key of the terminal sessions then comes
    /// back, and the test goes RED.
    #[test]
    fn a_lost_holder_of_an_agent_session_has_its_own_line() {
        use lptr_cap_terminal::session_msg::{
            ERR_HOLDER_LOST, ERR_HOLDER_UNAVAILABLE, ERR_HOLDER_VERSION, ERR_SESSION_NOT_FOUND,
            ERR_SIZE_TOO_LARGE,
        };
        let command = agent_session_error(ERR_HOLDER_LOST, None, None);
        assert_eq!(command.code, "holder_lost");
        assert_eq!(command.key, "error-agent-holder-lost");
        let attach = agent_attach_error(ERR_HOLDER_LOST);
        assert_eq!(attach.code, "holder_lost");
        assert_eq!(attach.key, "error-agent-holder-lost");
        assert_eq!(terminal_error(ERR_HOLDER_LOST).key, "error-holder-lost");
        let restarted = result_error(lptr_cap_terminal::session_msg::ERR_RESTART_RUNNING);
        assert_eq!(restarted.code, "restart_running");
        assert_eq!(restarted.key, "error-result-restarted");
        assert_eq!(result_error(ERR_HOLDER_LOST).key, "error-holder-lost");

        for error in [
            agent_session_error(ERR_HOLDER_UNAVAILABLE, None, None),
            agent_attach_error(ERR_HOLDER_UNAVAILABLE),
            terminal_error(ERR_HOLDER_UNAVAILABLE),
        ] {
            assert_eq!(error.code, "holder_unavailable");
            assert_eq!(error.key, "error-holder-unavailable");
        }
        let version = agent_attach_error(ERR_HOLDER_VERSION);
        assert_eq!(version.code, "holder_version");
        assert_eq!(version.key, "error-agent-holder-version");
        assert_eq!(
            version.key,
            agent_session_error(ERR_HOLDER_VERSION, None, None).key,
            "an attach and a command give one line"
        );
        assert_eq!(
            terminal_error(ERR_HOLDER_VERSION).key,
            "error-holder-version"
        );

        let ended = agent_attach_error(ERR_SESSION_NOT_FOUND);
        assert_eq!(ended.code, "session_ended");
        assert_eq!(ended.key, "error-agent-session-ended");
        assert_eq!(
            terminal_error(ERR_SESSION_NOT_FOUND).key,
            "error-session-not-found"
        );

        assert_eq!(
            agent_attach_error(ERR_SIZE_TOO_LARGE).key,
            "error-size-too-large"
        );
    }

    /// The key of the login requests of the wipe tests.
    const WIPE_KEY: &str = "odd-key-0123";

    /// The bytes of one framed login request with the key of the wipe
    /// tests, under protocol version `v`.
    fn login_frame(v: u32) -> Vec<u8> {
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: "ts".to_string(),
            auth_key: Some(WIPE_KEY.to_string()),
        })
        .expect("the params encode");
        lptr_ipc::encode_frame(&ClientMsg::Request {
            v,
            cmd: CMD_NETWORK_LOGIN.to_string(),
            params,
        })
        .expect("the request encodes")
    }

    /// Serve one request from `bytes` into the buffer `frame`.
    ///
    /// The client writes `bytes`, and it closes its write side when
    /// `close` is true. The answer is the result of the serve. A serve
    /// that waits longer than `bound` is dropped, and the answer is then
    /// `None`.
    async fn serve_into(
        frame: &mut Vec<u8>,
        bytes: &[u8],
        close: bool,
        bound: std::time::Duration,
    ) -> Option<Result<(), CodecError>> {
        use tokio::io::AsyncWriteExt;
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        // Two connected streams: a listener in the folder of the test,
        // and one connect to it.
        let listener =
            UnixListener::bind(tmp.path().join("serve.sock")).expect("the listener binds");
        let mut client = UnixStream::connect(tmp.path().join("serve.sock"))
            .await
            .expect("the client connects");
        let (server, _) = listener.accept().await.expect("the listener accepts");
        client.write_all(bytes).await.expect("the client writes");
        if close {
            client.shutdown().await.expect("the client closes its side");
        }
        let (reader, writer) = server.into_split();
        let served =
            tokio::time::timeout(bound, serve_request(&daemon, frame, reader, writer, 5)).await;
        drop(client);
        served.ok()
    }

    /// The frame without its last two bytes. The key ends the frame, so
    /// the part holds the first eight bytes of the key.
    fn part_with_the_key(bytes: &[u8]) -> &[u8] {
        let part = &bytes[..bytes.len() - 2];
        assert!(
            part.windows(8).any(|w| w == &WIPE_KEY.as_bytes()[..8]),
            "the part holds the key"
        );
        part
    }

    /// Whether `frame` holds `len` bytes and every byte is zero.
    fn wiped(frame: &[u8], len: usize) -> bool {
        frame.len() == len && frame.iter().all(|byte| *byte == 0)
    }

    /// A login request with a wrong protocol version leaves no key in
    /// its frame.
    ///
    /// The request decodes, so the frame is wiped and released right
    /// after the decode. The reply is the version error. The frame then
    /// holds no byte and no memory.
    ///
    /// Falsification: drop the release of the frame after the decode in
    /// `serve_request`. The frame then keeps its memory until the end,
    /// and the release assertion goes RED.
    #[tokio::test]
    async fn a_version_error_wipes_the_key_of_the_request() {
        let bytes = login_frame(PROTOCOL_VERSION + 1);
        assert!(
            bytes
                .windows(WIPE_KEY.len())
                .any(|w| w == WIPE_KEY.as_bytes()),
            "the frame holds the key"
        );
        let mut frame = Vec::new();
        let served = serve_into(
            &mut frame,
            &bytes,
            false,
            std::time::Duration::from_secs(10),
        )
        .await;
        assert!(
            matches!(served, Some(Ok(()))),
            "the version error is served: {served:?}"
        );
        assert!(
            frame.is_empty() && frame.capacity() == 0,
            "the frame is wiped and released: {} bytes, capacity {}",
            frame.len(),
            frame.capacity()
        );
    }

    /// A request that does not decode leaves no key in its frame.
    ///
    /// The payload holds the key after a byte that no CBOR value starts
    /// with. The decode fails, and the frame then holds zero bytes only.
    ///
    /// Falsification: forget the wipe guard of `serve_request` on a
    /// decode error. The key stays in the frame, and the wipe assertion
    /// goes RED.
    #[tokio::test]
    async fn a_decode_error_wipes_the_key_of_the_request() {
        let mut payload = vec![0xff];
        payload.extend_from_slice(WIPE_KEY.as_bytes());
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&payload);
        let mut frame = Vec::new();
        let served = serve_into(&mut frame, &bytes, true, std::time::Duration::from_secs(10)).await;
        assert!(
            matches!(served, Some(Err(CodecError::CborDecode { .. }))),
            "the decode fails: {served:?}"
        );
        assert!(
            wiped(&frame, payload.len()),
            "the frame is wiped: {frame:?}"
        );
    }

    /// A partial request leaves no key in its frame.
    ///
    /// The header names the whole frame, and the client closes before
    /// its last two bytes. The read fails, and the frame then holds zero bytes
    /// only.
    ///
    /// Falsification: drop the wipe guard of `serve_request`. The bytes
    /// that came stay in the frame, and the wipe assertion goes RED.
    #[tokio::test]
    async fn a_partial_request_wipes_its_bytes() {
        let bytes = login_frame(PROTOCOL_VERSION);
        let part = part_with_the_key(&bytes);
        let mut frame = Vec::new();
        let served = serve_into(&mut frame, part, true, std::time::Duration::from_secs(10)).await;
        assert!(
            matches!(served, Some(Err(CodecError::ConnectionClosed))),
            "the read fails: {served:?}"
        );
        assert!(
            wiped(&frame, bytes.len() - 4),
            "the frame is wiped: {frame:?}"
        );
    }

    /// A request whose serve is dropped leaves no key in its frame.
    ///
    /// The client sends the frame without its last two bytes and keeps
    /// the connection open. The test drops the serve while it reads. The frame then
    /// holds zero bytes only.
    ///
    /// Falsification: drop the wipe guard of `serve_request`. The bytes
    /// that came stay in the frame, and the wipe assertion goes RED.
    #[tokio::test]
    async fn a_dropped_serve_wipes_the_bytes_of_its_request() {
        let bytes = login_frame(PROTOCOL_VERSION);
        let part = part_with_the_key(&bytes);
        let mut frame = Vec::new();
        let served = serve_into(
            &mut frame,
            part,
            false,
            std::time::Duration::from_millis(200),
        )
        .await;
        assert!(served.is_none(), "the serve still reads: {served:?}");
        assert!(
            wiped(&frame, bytes.len() - 4),
            "the frame is wiped: {frame:?}"
        );
    }

    /// The offer handler answers the outcome of a flow that runs past
    /// the verification window.
    ///
    /// The clock of the test is paused, so the virtual seconds pass at
    /// once. The flow sends its outcome, `linked`, 31 s after the
    /// symbols, one second past the verification window. The handler
    /// writes the symbols update and then the final result. The final
    /// must read `linked`, not the failed state of a bound that ran out.
    ///
    /// Falsification: bound the result wait of
    /// `send_offer_symbols_and_result` by the verification window. The
    /// wait then ends at 30 s, the final reads `failed`, and the test
    /// goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_offer_result_outlives_the_verification_window() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts");
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let late = lptr_trust::link::VERIFICATION_WINDOW_SECS + 1;
        let flow = tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(late)).await;
            let _ = result_tx.send(crate::ResponderOutcome {
                linked: true,
                end: lptr_trust::wire::FlowEnd::Linked,
            });
        });
        let symbols = crate::SymbolsPayload {
            request_id: "0a1b2c3d".to_string(),
            triple: vec![1, 2, 3],
            remaining_secs: lptr_trust::link::VERIFICATION_WINDOW_SECS,
        };
        let started = tokio::time::Instant::now();
        send_offer_symbols_and_result(&daemon, &mut server, "0a1b2c3d", symbols, result_rx)
            .await
            .expect("the handler writes");
        assert!(
            started.elapsed() >= tokio::time::Duration::from_secs(late),
            "the handler waited for the flow"
        );
        flow.await.expect("the flow task ends");
        drop(server);
        let update: ServerMsg = read_msg(&mut client).await.expect("the update");
        assert!(
            matches!(update, ServerMsg::Update { .. }),
            "the symbols first: {update:?}"
        );
        let last: ServerMsg = read_msg(&mut client).await.expect("the final");
        let ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } = last
        else {
            panic!("an ok final: {last:?}");
        };
        let result: ControlRequestResult = decode_body(&body).expect("the result");
        assert!(result.linked, "the outcome of the flow: {result:?}");
        assert_eq!(result.state, "linked");
    }

    /// Send one request through the dispatch of the IPC server and read
    /// its final.
    async fn dispatch_one(daemon: &Arc<Daemon>, cmd: &str, params: Vec<u8>) -> ServerMsg {
        let folder = tempfile::TempDir::new().expect("a socket folder");
        let path = folder.path().join("ipc.sock");
        let listener = UnixListener::bind(&path).expect("the socket binds");
        let mut client = UnixStream::connect(&path)
            .await
            .expect("the client connects");
        let (server, _) = listener.accept().await.expect("the server accepts");
        let serving = {
            let daemon = Arc::clone(daemon);
            tokio::spawn(async move { handle_one_request(&daemon, server, 10).await })
        };
        let request = ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: cmd.to_string(),
            params,
        };
        write_msg(&mut client, &request)
            .await
            .expect("the request goes");
        let reply: ServerMsg = read_msg(&mut client).await.expect("the final");
        serving
            .await
            .expect("the server task ends")
            .expect("the exchange ends");
        reply
    }

    /// The seven Agent session commands reach the Agent session flow,
    /// not the unknown command.
    ///
    /// Each command names a Point that no record of this Service holds.
    /// Each answers the error of an unknown Point, the answer of
    /// `terminal_list` for the same Point.
    ///
    /// Falsification: drop `CMD_AGENT_SESSION_STOP` from the dispatch rows.
    /// The router then answers `unknown_command`, and the test goes RED.
    #[tokio::test]
    async fn the_agent_session_commands_dispatch() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let code = |reply: &ServerMsg| match reply {
            ServerMsg::Final {
                error: Some(error), ..
            } => Some(error.code.clone()),
            _ => None,
        };
        let unknown = "zzzzzzzzzzzz".to_string();
        let terminal = dispatch_one(
            &daemon,
            CMD_TERMINAL_LIST,
            encode_body(&PointParams {
                point: unknown.clone(),
                network: None,
            })
            .expect("encodes"),
        )
        .await;
        let expected = code(&terminal).expect("an unknown Point is an error");
        assert_ne!(expected, ERR_UNKNOWN_COMMAND);
        let point = Some(unknown);
        let one = || AgentSessionParams {
            point: point.clone(),
            session: "task-1".to_string(),
            network: None,
        };
        let commands = [
            (
                CMD_AGENT_SESSION_NEW,
                encode_body(&AgentSessionNewParams {
                    point: point.clone(),
                    agent: "codex-work".to_string(),
                    cwd: "/".to_string(),
                    branch: None,
                    name: None,
                    cols: 80,
                    rows: 24,
                    attach: false,
                    network: None,
                }),
            ),
            (
                CMD_AGENT_SESSION_ATTACH,
                encode_body(&AgentSessionAttachParams {
                    point: point.clone(),
                    session: "task-1".to_string(),
                    agent: None,
                    cols: None,
                    rows: None,
                    control: true,
                    network: None,
                }),
            ),
            (
                CMD_AGENT_SESSION_LIST,
                encode_body(&AgentSessionListParams {
                    point: point.clone(),
                    ..AgentSessionListParams::default()
                }),
            ),
            (CMD_AGENT_SESSION_SHOW, encode_body(&one())),
            (
                CMD_AGENT_SESSION_SEND,
                encode_body(&AgentSessionSendParams {
                    point: point.clone(),
                    session: "task-1".to_string(),
                    data: b"x".to_vec(),
                    paste: false,
                    network: None,
                }),
            ),
            (CMD_AGENT_SESSION_INTERRUPT, encode_body(&one())),
            (CMD_AGENT_SESSION_STOP, encode_body(&one())),
        ];
        for (cmd, params) in commands {
            let reply = dispatch_one(&daemon, cmd, params.expect("encodes")).await;
            assert_eq!(
                code(&reply).as_deref(),
                Some(expected.as_str()),
                "{cmd}: {reply:?}"
            );
        }
    }

    /// The five agent commands reach the agent flow, not the unknown
    /// command.
    ///
    /// The Service has an empty registry. `show`, `set`, and `remove` of
    /// an unknown ID answer `unknown_agent`. `add` with a bad ID answers
    /// `invalid_params`, and `list` answers an empty list.
    ///
    /// Falsification: drop `CMD_AGENT_SET` from the dispatch rows and
    /// from the router arms. The router then answers `unknown_command`,
    /// and the test goes RED.
    #[tokio::test]
    async fn the_five_agent_commands_dispatch() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        let code = |reply: &ServerMsg| match reply {
            ServerMsg::Final {
                error: Some(error), ..
            } => Some(error.code.clone()),
            _ => None,
        };
        let one = |agent: &str| AgentParams {
            point: None,
            network: None,
            agent: agent.to_string(),
        };
        let show = encode_body(&one("nothing")).expect("encodes");
        let remove = show.clone();
        let set = encode_body(&AgentSetParams {
            agent: "nothing".to_string(),
            name: Some("x".to_string()),
            ..AgentSetParams::default()
        })
        .expect("encodes");
        let add = encode_body(&AgentAddParams {
            point: None,
            network: None,
            id: "-bad".to_string(),
            agent_type: "codex".to_string(),
            name: "x".to_string(),
            exec: None,
            fields: BTreeMap::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
        })
        .expect("encodes");
        for (cmd, params, expected) in [
            (CMD_AGENT_SHOW, show, ERR_UNKNOWN_AGENT),
            (CMD_AGENT_SET, set, ERR_UNKNOWN_AGENT),
            (CMD_AGENT_REMOVE, remove, ERR_UNKNOWN_AGENT),
            (CMD_AGENT_ADD, add, ERR_INVALID_PARAMS),
        ] {
            let reply = dispatch_one(&daemon, cmd, params).await;
            assert_eq!(code(&reply).as_deref(), Some(expected), "{cmd}: {reply:?}");
        }
        let list = encode_body(&AgentListParams::default()).expect("encodes");
        let reply = dispatch_one(&daemon, CMD_AGENT_LIST, list).await;
        let ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } = reply
        else {
            panic!("an ok final: {reply:?}");
        };
        let result: AgentListResult = decode_body(&body).expect("the result");
        assert!(result.agents.is_empty());
        let network = encode_body(&AgentListParams {
            point: None,
            network: Some("local".to_string()),
        })
        .expect("encodes");
        let reply = dispatch_one(&daemon, CMD_AGENT_LIST, network).await;
        match reply {
            ServerMsg::Final {
                error: Some(error), ..
            } => {
                assert_eq!(error.code, ERR_INVALID_PARAMS);
                assert_eq!(error.args["detail"], "network");
            }
            other => panic!("the network refusal: {other:?}"),
        }
    }

    /// A legal large reply (300 KiB) passes end to end through
    /// `timed_write_msg`. The old cumulative BoundedWriter cap would
    /// have rejected this. Falsification: restore the cumulative 256 KiB
    /// cap -> this test fails.
    #[tokio::test]
    async fn large_legal_reply_passes() {
        let (mut client, mut server) = tokio::io::duplex(1_048_576);
        // Build a payload of 300 KiB.
        let payload = vec![0x42u8; 300 * 1024];
        let body = encode_body(&payload).unwrap();
        let msg = ServerMsg::ok_result(body);

        // Spawn a reader that drains the data.
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 1_048_576];
            let mut total = 0usize;
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut client, &mut buf)
                    .await
                    .unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        // Write the large message. This must succeed.
        let result = timed_write_msg(&mut server, &msg).await;
        drop(server); // close so the reader sees EOF
        assert!(result.is_ok(), "a 300 KiB reply must pass: {result:?}");

        let bytes_read = reader_task.await.unwrap();
        assert!(
            bytes_read > 300 * 1024,
            "reader must have received the data"
        );
    }

    /// A stalled reader causes the write to time out within
    /// `WRITE_STALL_TIMEOUT_SECS`. Falsification: remove the stall
    /// timeout in `timed_write_msg` -> the outer 15 s guard fires and
    /// the test fails with "stall timeout did not fire".
    #[tokio::test]
    async fn stalled_reader_times_out() {
        // Use a tiny buffer so the writer blocks quickly.
        let (_client, mut server) = tokio::io::duplex(64);
        // _client is alive (not dropped) but never reads, so the writer
        // will stall.
        let big = vec![0u8; 4096];
        let body = encode_body(&big).unwrap();
        let msg = ServerMsg::ok_result(body);

        // Outer guard: the stall timeout must fire well before 15 s.
        let outer = tokio::time::Duration::from_secs(15);
        let inner = tokio::time::timeout(outer, timed_write_msg(&mut server, &msg)).await;
        match inner {
            Ok(Err(_)) => { /* expected: the stall timeout fired */ }
            Ok(Ok(())) => panic!("the write must not succeed on a stalled reader"),
            Err(_) => panic!("stall timeout did not fire within 15 s"),
        }
    }

    /// The IPC server rejects connections from a foreign UID fast,
    /// not by the pre-request timeout.
    ///
    /// The server uses a long pre-request timeout (60 s) so the test
    /// can distinguish the UID guard from the idle timeout. The read
    /// must return EOF within 1 second. Falsification: deleting the
    /// UID comparison makes the connection hang for 60 s and the
    /// 1-second timeout fires -> RED.
    #[tokio::test]
    async fn foreign_uid_rejected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let daemon = Arc::new(daemon);

        // Use a UID that does not match the test process.
        let wrong_uid = 99999;
        let server = IpcServer::new(Arc::clone(&daemon), wrong_uid).with_pre_request_timeout(60);

        // Bind a socket for the test.
        let sock_path = tmp.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        // Connect as the test process (real UID).
        let client_stream = UnixStream::connect(&sock_path).await.expect("connect");
        let (accepted, _) = listener.accept().await.expect("accept");

        // The server rejects the connection (foreign UID).
        server.handle_connection(accepted).await;

        // The connection must close within 1 second (the UID guard is
        // immediate). A 1-second timeout distinguishes the guard from
        // the 60-second pre-request timeout.
        let mut client_stream = client_stream;
        let mut buf = [0u8; 1];
        let read_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(&mut client_stream, &mut buf),
        )
        .await;
        let n = match read_result {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => 0,
            Err(_) => {
                panic!("UID guard must close the connection within 1 s, not the idle timeout")
            }
        };
        assert_eq!(n, 0, "connection must be closed for foreign UID");
    }

    /// The connection cap is enforced: connections above the cap are closed.
    #[tokio::test]
    async fn connection_cap() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let daemon = Arc::new(daemon);

        let my_uid = unsafe { libc::getuid() };
        let server = IpcServer::new(Arc::clone(&daemon), my_uid);
        // Override the semaphore to a small cap for the test.
        let server = IpcServer {
            semaphore: Arc::new(Semaphore::new(2)),
            ..server
        };

        let sock_path = tmp.path().join("cap_test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        // Open 2 connections and hold them (they will idle).
        let mut held = Vec::new();
        for _ in 0..2 {
            let _client = UnixStream::connect(&sock_path).await.expect("connect");
            let (accepted, _) = listener.accept().await.expect("accept");
            // handle_connection spawns a task; the permit is held until
            // the task completes.
            server.handle_connection(accepted).await;
            held.push(_client);
        }

        // The third connection must be closed (cap reached).
        let _client3 = UnixStream::connect(&sock_path).await.expect("connect 3");
        let (accepted3, _) = listener.accept().await.expect("accept 3");
        server.handle_connection(accepted3).await;

        // Give the spawned tasks a moment to run.
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // The active count must not exceed the cap.
        let active = server.active_connections.load(Ordering::Relaxed);
        assert!(
            active <= 2,
            "active connections must not exceed cap, got {active}"
        );
    }

    /// An idle connection that sends no request is closed after the
    /// (shortened) pre-request timeout. A concurrent normal command
    /// completes while the idle connection is reclaimed.
    #[tokio::test]
    async fn idle_and_slow_reclaimed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let daemon = Arc::new(daemon);

        let my_uid = unsafe { libc::getuid() };
        // Set a 1-second pre-request timeout for the test.
        let server = IpcServer::new(Arc::clone(&daemon), my_uid).with_pre_request_timeout(1);
        let server = Arc::new(server);

        let sock_path = tmp.path().join("idle_test.sock");
        let listener = Arc::new(UnixListener::bind(&sock_path).expect("bind"));

        // Open an idle connection (sends no request).
        let _idle_client = UnixStream::connect(&sock_path).await.expect("connect idle");
        let (accepted_idle, _) = listener.accept().await.expect("accept idle");
        server.handle_connection(accepted_idle).await;

        // Wait for the timeout to fire (1 second + margin).
        tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;

        // The idle connection must have been closed (active count back to 0).
        let active = server.active_connections.load(Ordering::Relaxed);
        assert_eq!(
            active, 0,
            "idle connection must be reclaimed, active: {active}"
        );

        // A normal command must still complete after the idle one was
        // reclaimed.
        let mut normal_client = UnixStream::connect(&sock_path)
            .await
            .expect("connect normal");
        let (accepted_normal, _) = listener.accept().await.expect("accept normal");
        server.handle_connection(accepted_normal).await;

        // Send a valid request on the normal connection.
        let request = ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: CMD_SERVICE_INFO.to_string(),
            params: vec![],
        };
        write_msg(&mut normal_client, &request)
            .await
            .expect("send request");

        // Read the reply.
        let reply: ServerMsg = read_msg(&mut normal_client).await.expect("read reply");
        match reply {
            ServerMsg::Final { ok: true, .. } => {}
            other => panic!("expected ok final, got: {other:?}"),
        }
    }

    /// A client disconnect during the link-request flow must not
    /// cancel an unrelated inbound link request.
    ///
    /// Calls the production `cancel_on_disconnect` function with
    /// `id = None` (no outbound registered). The inbound must survive.
    ///
    /// Falsification: change the body of `cancel_on_disconnect` to
    /// use `current_or_recent()` -> the inbound request is cancelled
    /// and the assertion fails (RED).
    #[test]
    fn disconnect_cancel_does_not_kill_inbound() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        // Create a fake inbound pending request.
        let peer_pk = lptr_identity::SpkiDer::from(vec![99u8; 91]);
        let peer_id = lptr_identity::DeviceId::from_spki(peer_pk.as_bytes());
        let outcome = lptr_secure::HandshakeOutcome::from_parts(
            peer_pk,
            lptr_secure::SessionMode::LinkOnly,
            Some([0u8; 32]),
        );

        let inbound_id = {
            let mut mgr = daemon.link_manager().lock().expect("lock");
            mgr.create_inbound(
                &peer_id,
                outcome,
                "fake-peer",
                lptr_trust::link::LinkKind::Control,
            )
            .expect("create inbound")
        };

        // Verify the inbound exists.
        {
            let mgr = daemon.link_manager().lock().expect("lock");
            assert_eq!(mgr.inbound_requests().len(), 1);
        }

        // Call the production function with no outbound ID.
        cancel_on_disconnect(daemon.link_manager(), None);

        // The inbound must still be alive.
        {
            let mgr = daemon.link_manager().lock().expect("lock");
            let remaining = mgr.inbound_requests();
            assert_eq!(
                remaining.len(),
                1,
                "inbound request must survive when no outbound was registered"
            );
            assert_eq!(remaining[0].id_hex(), inbound_id);
        }

        // Negative case: cancelling the actual inbound ID removes it.
        {
            let mut mgr = daemon.link_manager().lock().expect("lock");
            let _ = mgr.cancel(&inbound_id);
        }
        {
            let mgr = daemon.link_manager().lock().expect("lock");
            assert_eq!(
                mgr.inbound_requests().len(),
                0,
                "direct cancel must remove the inbound request"
            );
        }
    }

    /// The biased select loop terminates after the FnOnce sender is
    /// consumed. The triple arm disables itself when the channel
    /// closes so the flow arm can resolve.
    ///
    /// Shape: an FnOnce-consumed sender, a flow future that stays
    /// pending for a few ms then resolves, the same biased order.
    /// Asserts: the loop terminates and delivers exactly one update.
    ///
    /// Falsification: remove the `if !triple_closed` guard -> the
    /// triple arm spins on `Ready(None)` and the 2 s outer timeout
    /// fires (RED).
    #[tokio::test]
    async fn select_loop_terminates_after_sender_consumed() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, [u8; 3])>(1);

        // Simulate the FnOnce callback: send once, then drop.
        tx.try_send(("abcd1234".to_string(), [1, 2, 3])).unwrap();
        drop(tx);

        // A flow future that stays pending for 50 ms, then resolves.
        let flow = async {
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            42u32
        };
        tokio::pin!(flow);

        let mut triple_closed = false;
        let mut updates = Vec::new();

        let result = tokio::time::timeout(tokio::time::Duration::from_secs(2), async {
            loop {
                tokio::select! {
                    biased;
                    msg = rx.recv(), if !triple_closed => {
                        match msg {
                            Some((id, triple)) => {
                                updates.push((id, triple));
                            }
                            None => {
                                triple_closed = true;
                            }
                        }
                    }
                    val = &mut flow => {
                        break val;
                    }
                }
            }
        })
        .await;

        match result {
            Ok(val) => assert_eq!(val, 42, "the flow must resolve"),
            Err(_) => panic!(
                "select loop did not terminate within 2 s; \
                 the triple_closed guard is missing"
            ),
        }
        assert_eq!(updates.len(), 1, "exactly one update must be delivered");
        assert_eq!(updates[0].0, "abcd1234");
        assert_eq!(updates[0].1, [1, 2, 3]);
    }

    /// The decision registry bridges the wire task and the IPC handler.
    /// This test registers an inbound decision, resolves it with Allow,
    /// verifies the cards reach the IPC side without the true index, and
    /// the pick reaches the flow.
    ///
    /// Falsification: include the true index in the CardsPayload
    /// struct -> the struct does not compile (the field does not exist).
    /// Alternatively, add a `true_index` field to GrantAllowResult
    /// and populate it -> the assertion on the serialized body finds
    /// the true index -> RED.
    #[tokio::test]
    async fn registry_rendezvous_cards_and_pick() {
        use crate::InboundDecisionRegistry;
        use lptr_trust::wire::ResponderDecision;

        let registry = InboundDecisionRegistry::new();

        // Create the channel ends. The decision receiver is unused because
        // resolve_allow consumes the sender internally.
        let (decision_tx, _decision_rx) = tokio::sync::oneshot::channel::<ResponderDecision>();
        let (cards_tx, cards_rx) = tokio::sync::mpsc::channel::<crate::AllowView>(1);
        let (pick_tx, pick_rx) = tokio::sync::oneshot::channel::<usize>();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel::<crate::ResponderOutcome>();

        // Register the entry.
        registry
            .register("aabb1122", decision_tx, cards_rx, pick_tx, result_rx)
            .expect("the entry must register");

        // Simulate the IPC handler: resolve Allow.
        let handles = registry
            .resolve_allow("aabb1122")
            .expect("resolve must succeed");

        // Simulate the wire task: send the cards (no true index).
        let true_index = 1usize;
        let payload = crate::CardsPayload {
            request_id: "aabb1122".to_string(),
            cards: vec![vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]],
            remaining_secs: 30,
        };
        cards_tx
            .send(crate::AllowView::Cards(payload))
            .await
            .expect("cards send must succeed");

        // The IPC handler receives cards.
        let mut view_rx = handles.view_rx;
        let received = match view_rx.recv().await.expect("cards recv must succeed") {
            crate::AllowView::Cards(payload) => payload,
            crate::AllowView::Symbols(_) => panic!("a control request must show the cards"),
        };

        // Verify the payload has NO true-index field. CardsPayload has
        // only request_id, cards, and remaining_secs. The CBOR body
        // sent to the CLI is GrantAllowResult which also has no
        // true_index.
        assert_eq!(received.cards.len(), 3, "three cards must arrive");
        assert_eq!(received.request_id, "aabb1122");

        // Encode the IPC reply and verify the true index does not appear
        // in the serialized body.
        let allow_result = GrantAllowResult {
            id: received.request_id.clone(),
            cards: received.cards.clone(),
            remaining_secs: received.remaining_secs,
        };
        let body = encode_body(&allow_result).expect("encode must succeed");
        let decoded: GrantAllowResult = decode_body(&body).expect("decode must succeed");
        // GrantAllowResult has no true_index field. Confirm the
        // struct round-trips with exactly the same cards.
        assert_eq!(decoded.cards, allow_result.cards);

        // Assert on the decoded CBOR map keys: exactly id, cards,
        // remaining_secs. A true_index field or any other extra field
        // breaks this assertion.
        let map: ciborium::Value =
            ciborium::de::from_reader(&body[..]).expect("CBOR decode as Value");
        if let ciborium::Value::Map(entries) = map {
            let mut keys: Vec<String> = entries
                .iter()
                .filter_map(|(k, _)| k.as_text().map(|s| s.to_string()))
                .collect();
            keys.sort();
            assert_eq!(
                keys,
                vec!["cards", "id", "remaining_secs"],
                "the serialized body must contain exactly id, cards, remaining_secs"
            );
        } else {
            panic!("CBOR body must be a map");
        }

        // Simulate the CLI: send the pick.
        handles
            .pick_tx
            .send(true_index)
            .expect("pick send must succeed");

        // The wire task receives the pick.
        let pick = pick_rx.await.expect("pick recv must succeed");
        assert_eq!(pick, true_index, "pick must match");

        // Send the result.
        let outcome = crate::ResponderOutcome {
            linked: true,
            end: lptr_trust::wire::FlowEnd::Linked,
        };
        result_tx.send(outcome).expect("result send must succeed");
        let result = handles.result_rx.await.expect("result recv must succeed");
        assert!(result.linked, "result must be linked");

        // Clean up.
        registry.remove("aabb1122");

        // A second resolve_allow for the same ID must fail. Keep all
        // receivers alive so the send inside resolve_allow succeeds.
        let (dtx2, _drx2) = tokio::sync::oneshot::channel();
        let (_ctx2, crx2) = tokio::sync::mpsc::channel::<crate::AllowView>(1);
        let (ptx2, _prx2) = tokio::sync::oneshot::channel::<usize>();
        let (_rtx2, rrx2) = tokio::sync::oneshot::channel::<crate::ResponderOutcome>();
        registry
            .register("ccdd3344", dtx2, crx2, ptx2, rrx2)
            .expect("the entry must register");
        let first = registry.resolve_allow("ccdd3344");
        assert!(first.is_ok(), "first resolve must succeed");
        let second = registry.resolve_allow("ccdd3344");
        assert!(
            second.is_err(),
            "second resolve must fail (already consumed)"
        );
    }

    /// resolve_deny sends Deny to the wire task and does not panic
    /// on a missing entry.
    #[tokio::test]
    async fn registry_resolve_deny() {
        use crate::InboundDecisionRegistry;
        use lptr_trust::wire::ResponderDecision;

        let registry = InboundDecisionRegistry::new();
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel::<ResponderDecision>();
        let (_cards_tx, cards_rx) = tokio::sync::mpsc::channel::<crate::AllowView>(1);
        let (pick_tx, _) = tokio::sync::oneshot::channel::<usize>();
        let (_, result_rx) = tokio::sync::oneshot::channel::<crate::ResponderOutcome>();

        registry
            .register("deny0001", decision_tx, cards_rx, pick_tx, result_rx)
            .expect("the entry must register");
        registry.resolve_deny("deny0001");

        let decision = tokio::time::timeout(tokio::time::Duration::from_secs(2), decision_rx)
            .await
            .expect("must not hang: the decision must arrive within 2 s")
            .expect("decision must arrive");
        assert_eq!(decision, ResponderDecision::Deny, "must be Deny");

        // Resolve deny on a missing entry must not panic.
        registry.resolve_deny("nonexistent");
    }

    /// `send_cancelled_final` writes an `ok_result` (ok=true) with an
    /// `GrantPickResult` body that carries state "cancelled". The
    /// test calls the function against a duplex stream and decodes the
    /// serialized message to verify the fields.
    ///
    /// Falsification: replace the `send_cancelled_final` call with
    /// `ServerMsg::err(IpcError::simple("internal_error",
    /// "error-wire-responder-exited"))`. The decoded Final has
    /// `ok: false`, not `ok: true`, and the assertion "the final must
    /// be ok=true (not an error)" goes RED.
    #[tokio::test]
    async fn send_cancelled_final_produces_ok_result_with_state() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        // The handler calls send_cancelled_final on the server side.
        let write_task =
            tokio::spawn(async move { send_cancelled_final(&mut server, "cancel01").await });

        // Read the raw frame on the client side. The frame is a
        // 4-byte big-endian length followed by the CBOR payload.
        use tokio::io::AsyncReadExt;
        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).await.unwrap();
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        let mut frame = vec![0u8; frame_len];
        client.read_exact(&mut frame).await.unwrap();

        write_task.await.unwrap().unwrap();

        // Decode the ServerMsg from the raw CBOR payload.
        let msg: ServerMsg = ciborium::de::from_reader(&frame[..]).unwrap();
        match msg {
            ServerMsg::Final {
                ok,
                result: Some(body),
                error,
                ..
            } => {
                assert!(ok, "the final must be ok=true (not an error)");
                assert!(error.is_none(), "the final must have no error field");
                let pick: GrantPickResult = decode_body(&body).expect("decode pick result");
                assert_eq!(
                    pick.state.as_deref(),
                    Some("cancelled"),
                    "the state must be cancelled"
                );
                assert!(!pick.correct, "correct must be false");
                assert_eq!(pick.id, "cancel01", "id must match");
            }
            other => panic!("expected Final with ok=true and a body, got: {other:?}"),
        }
    }

    /// The wire task drops `pick_rx` and sends the cancel of the
    /// requester on `result_tx`. The handler must then read
    /// `result_rx` after `pick_tx.send` fails, and find the cancel.
    /// This test verifies the channel state that triggers the
    /// handler's cancel path.
    ///
    /// Falsification: drop `result_tx` before sending the outcome
    /// (so `result_rx` returns Err). Then the handler falls through
    /// to the generic error path. The assertion "the outcome must
    /// report the cancel of the requester" goes RED.
    #[tokio::test]
    async fn wire_exit_before_pick_delivers_cancel() {
        use crate::InboundDecisionRegistry;
        use lptr_trust::wire::ResponderDecision;

        let registry = InboundDecisionRegistry::new();

        let (decision_tx, _decision_rx) = tokio::sync::oneshot::channel::<ResponderDecision>();
        let (cards_tx, cards_rx) = tokio::sync::mpsc::channel::<crate::AllowView>(1);
        let (pick_tx, pick_rx) = tokio::sync::oneshot::channel::<usize>();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel::<crate::ResponderOutcome>();

        registry
            .register("cancel01", decision_tx, cards_rx, pick_tx, result_rx)
            .expect("the entry must register");

        let handles = registry
            .resolve_allow("cancel01")
            .expect("resolve must succeed");

        // Simulate the wire task: send cards.
        let payload = crate::CardsPayload {
            request_id: "cancel01".to_string(),
            cards: vec![vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]],
            remaining_secs: 30,
        };
        cards_tx
            .send(crate::AllowView::Cards(payload))
            .await
            .expect("cards send must succeed");

        // Simulate the wire task exiting: drop pick_rx, send result.
        drop(pick_rx);
        let outcome = crate::ResponderOutcome {
            linked: false,
            end: lptr_trust::wire::FlowEnd::CancelledByRequester,
        };
        result_tx.send(outcome).expect("result send must succeed");

        // The IPC handler receives cards.
        let mut view_rx = handles.view_rx;
        let received = match view_rx.recv().await.expect("cards recv must succeed") {
            crate::AllowView::Cards(payload) => payload,
            crate::AllowView::Symbols(_) => panic!("a control request must show the cards"),
        };
        assert_eq!(received.cards.len(), 3);

        // The IPC handler tries to send the pick. The send fails
        // because pick_rx was dropped.
        let send_result = handles.pick_tx.send(0);
        assert!(
            send_result.is_err(),
            "pick send must fail (wire task exited)"
        );

        // The IPC handler reads the result. It must find the cancel.
        let wire_outcome = handles.result_rx.await.expect("result recv must succeed");
        assert!(
            wire_outcome.cancelled_by_requester(),
            "the outcome must report the cancel of the requester"
        );
    }

    /// The Session lookup of an overlay address stays inside one profile.
    ///
    /// Two profiles hold an open Session to the same address string.
    /// Each Session names a different Point. The lookup of a profile
    /// therefore answers the Point of that profile alone. The overlay
    /// list and the overlay link ceremony both read this answer.
    ///
    /// Falsification: drop the profile clause from the Session filter
    /// of `resolve_overlay_device` in
    /// `crates/lptr-daemon/src/ipc_server.rs`. One Session then
    /// answers both profiles. The run fails on "the lookup of the
    /// second profile answers its own Point", or on the first one.
    #[test]
    fn overlay_session_lookup_keeps_the_profile() {
        const ADDRESS: &str = "198.51.100.30";

        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

        let first = lptr_identity::DeviceId::from_spki(&[0x31; 32]);
        let second = lptr_identity::DeviceId::from_spki(&[0x32; 32]);
        {
            let mut table = daemon.sessions().lock().expect("the table must lock");
            for (peer, profile) in [(&first, "profile-a"), (&second, "profile-b")] {
                let mut session = lptr_secure::session::Session::new(
                    peer.clone(),
                    lptr_secure::SessionMode::Linked,
                    true,
                );
                session.set_connected_via(
                    profile.to_string(),
                    ADDRESS.to_string(),
                    lptr_transport::DEFAULT_PORT,
                );
                assert!(
                    table.insert(session).is_none(),
                    "each peer takes its own slot"
                );
            }
        }

        assert_eq!(
            resolve_overlay_device(&daemon, "profile-a", ADDRESS),
            Some(first),
            "the lookup of the first profile answers its own Point"
        );
        assert_eq!(
            resolve_overlay_device(&daemon, "profile-b", ADDRESS),
            Some(second),
            "the lookup of the second profile answers its own Point"
        );
    }

    /// A Session that carries a refusal keeps the line of that refusal.
    ///
    /// The task of a Session releases the streams of a command before
    /// it records the reason of its end. A command can lose its stream
    /// in that moment. It must still read the refusal of the peer, not
    /// the line of a lost connection.
    ///
    /// Falsification: read the Session once in `session_end_msg`
    /// (`crates/lptr-daemon/src/ipc_server.rs`), without the bound of
    /// the retry. The answer then carries the lost connection and the
    /// case goes RED.
    #[tokio::test]
    async fn a_late_refusal_of_the_session_keeps_its_line() {
        let tmp = tempfile::TempDir::new().expect("the directory must exist");
        let daemon = Daemon::start(tmp.path().to_path_buf()).expect("the daemon must start");
        let peer = lptr_identity::DeviceId::from_spki(&[0x44; 32]);
        // The table row and the channel stand for a Session that the
        // command opened its stream on.
        let (sender, _receiver) = tokio::sync::mpsc::channel::<SessionCmd>(4);
        {
            let mut table = daemon.sessions().lock().expect("the table must lock");
            table.insert(lptr_secure::session::Session::new(
                peer.clone(),
                lptr_secure::SessionMode::Linked,
                true,
            ));
        }
        daemon
            .session_channels()
            .lock()
            .expect("the channel table must lock")
            .insert(peer.clone(), sender);
        let session = daemon
            .session_request(&peer)
            .expect("the lookup must answer")
            .expect("the Session must stand");

        // The task of the Session records the refusal of the peer
        // after the command lost its stream.
        let late = session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;
            late.retire_for_test(Some(crate::ProbeFailure::PeerRejected));
        });

        let msg = tokio::time::timeout(
            tokio::time::Duration::from_secs(5),
            session_end_msg(&session),
        )
        .await
        .expect("the lookup must answer inside its bound");
        let key = match &msg {
            ServerMsg::Final {
                error: Some(error), ..
            } => error.key.clone(),
            other => panic!("the lookup must answer with an error: {other:?}"),
        };
        assert_ne!(
            key, "error-session-lost",
            "a refused Point must not read the lost connection"
        );
        assert_eq!(
            key, "error-peer-rejected",
            "the line is the handshake refusal of the ping command"
        );
    }

    /// An unsafe error code of a peer never reaches the reply.
    ///
    /// The code of this case holds the escape character of a terminal.
    /// It also holds a line break and an override of the writing
    /// direction. It is 300 characters long as well.
    ///
    /// Three paths take a code of a peer. They are the gate of an
    /// exec, the error of an exec, and the refusal of a reverse grant
    /// offer. Each one answers one fixed detail for such a code.
    ///
    /// The word of an honest peer stays. The protocol names such a
    /// word with lowercase letters, digits, and the underscore.
    ///
    /// Falsification: pass `other` to the detail in `stream_refusal`.
    /// The first assertion then goes RED.
    #[test]
    fn an_unsafe_peer_code_takes_one_fixed_detail() {
        let unsafe_code = format!("gate\u{1b}[31m\n\u{202e}{}", "a".repeat(300));
        for error in [
            stream_refusal(&unsafe_code, crate::Capability::Terminal),
            exec_error(&unsafe_code),
            refusal_to_ipc_error(&unsafe_code),
        ] {
            let detail = error
                .args
                .get("detail")
                .expect("the reply must name a detail");
            assert_eq!(
                detail, UNREADABLE_PEER_CODE,
                "the detail must hold one fixed text: {detail}"
            );
        }

        // A word of the protocol reaches the owner as it stands.
        for error in [
            stream_refusal("later_code", crate::Capability::Terminal),
            exec_error("later_code"),
            refusal_to_ipc_error("later_code"),
        ] {
            assert_eq!(
                error.args.get("detail").map(String::as_str),
                Some("later_code"),
                "a word of the protocol must stay"
            );
        }
    }

    /// The rule of a readable code of a peer.
    ///
    /// Falsification: answer the code itself in `peer_code_detail`.
    /// The assertion on the empty code then goes RED.
    #[test]
    fn a_readable_peer_code_holds_the_words_of_the_protocol() {
        assert_eq!(peer_code_detail("no_grant"), "no_grant");
        assert_eq!(peer_code_detail("a1_2"), "a1_2");
        assert_eq!(peer_code_detail(""), UNREADABLE_PEER_CODE);
        assert_eq!(peer_code_detail("No_Grant"), UNREADABLE_PEER_CODE);
        assert_eq!(peer_code_detail("no-grant"), UNREADABLE_PEER_CODE);
        assert_eq!(peer_code_detail("no grant"), UNREADABLE_PEER_CODE);
        assert_eq!(
            peer_code_detail(&"a".repeat(MAX_PEER_CODE_LEN)),
            "a".repeat(MAX_PEER_CODE_LEN)
        );
        assert_eq!(
            peer_code_detail(&"a".repeat(MAX_PEER_CODE_LEN + 1)),
            UNREADABLE_PEER_CODE
        );
    }

    /// The Target end of one terminal stream, driven by a test.
    struct TargetEnd {
        /// The events that the flow reads from the Target.
        events: tokio::sync::mpsc::Sender<StreamEvent>,
        /// The number of protocol violations that the flow reported.
        violations: Arc<AtomicUsize>,
    }

    /// Build one terminal stream: the handle of the flow and the Target end.
    fn target_stream() -> (StreamHandle, TargetEnd) {
        use crate::{StreamControl, StreamReceiver, StreamSender};
        let (data, _data_rx) = tokio::sync::mpsc::channel(crate::STREAM_OUTBOUND_DEPTH);
        let (control, mut control_rx) = tokio::sync::mpsc::channel(crate::STREAM_CONTROL_DEPTH);
        let (events, rx) = tokio::sync::mpsc::channel(crate::STREAM_INBOUND_DEPTH);
        let violations = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&violations);
        tokio::spawn(async move {
            while let Some(message) = control_rx.recv().await {
                if matches!(message, StreamControl::Violation) {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let handle = StreamHandle {
            id: 1,
            sender: StreamSender { data, control },
            receiver: StreamReceiver { rx },
        };
        (handle, TargetEnd { events, violations })
    }

    /// Send messages of the Target on a stream.
    async fn target_says(end: &TargetEnd, messages: &[lptr_cap_terminal::session_msg::SessionMsg]) {
        for message in messages {
            let body =
                lptr_cap_terminal::session_msg::encode(message).expect("the message must encode");
            end.events
                .send(StreamEvent::Data(body))
                .await
                .expect("the flow must take the message");
        }
    }

    /// The number of violations of a stream, after the count task caught up.
    ///
    /// The flow reports a violation on the control channel, and a task of
    /// the test counts it. The wait gives that task a bound to reach the
    /// expected count.
    async fn violations(end: &TargetEnd, expected: usize) -> usize {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while end.violations.load(Ordering::SeqCst) < expected
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        end.violations.load(Ordering::SeqCst)
    }

    /// The error code of a final, or nothing for a success.
    fn final_code(reply: &ServerMsg) -> Option<String> {
        match reply {
            ServerMsg::Final {
                error: Some(error), ..
            } => Some(error.code.clone()),
            _ => None,
        }
    }

    /// The show and the stop of a Controller take the answers of the
    /// Target in their order only.
    ///
    /// A hostile Target can send any message. A `session_info_more` as the
    /// first part breaks the order. A list part inside a show and a list
    /// answer to a stop break it too. For each, the flow reports a protocol
    /// violation, and the client gets the lost Session. A show in two parts
    /// gives one final with the clients of both parts. A stop answer of each
    /// form gives its form. An error first gives that error.
    ///
    /// Falsification: let `collect_show` take a `session_info_more` as
    /// the first part. The first violation assertion goes RED.
    #[tokio::test]
    async fn show_and_stop_answers_keep_their_order() {
        use lptr_cap_terminal::session_msg::{
            ClientInfo, ClientKind, ControllerInfo, HolderState, SessionMsg, SessionSummary,
            ShellEnd,
        };
        let who = ControllerInfo {
            id: "full".to_string(),
            short_id: "short".to_string(),
            name: "desk".to_string(),
        };
        let summary = SessionSummary {
            id: "0a1b2c3d".to_string(),
            name: "build".to_string(),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1,
            creator: who.clone(),
            shell_pid: 42,
            attached: 2,
            state: "running".to_string(),
            kind: "terminal".to_string(),
            agent: None,
            command: None,
        };
        let client = |client: u32, kind: ClientKind| ClientInfo {
            client,
            controller: who.clone(),
            attached: 2,
            kind,
        };
        let more_part = SessionMsg::SessionInfoMore {
            clients: vec![client(2, ClientKind::Control)],
            children: Vec::new(),
            more: false,
        };
        let first_part = SessionMsg::SessionInfo {
            session: summary.clone(),
            clients: vec![client(1, ClientKind::Interactive)],
            children: Vec::new(),
            more: true,
        };
        let list = SessionMsg::Sessions {
            holder: HolderState::Running,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        };

        let (mut handle, end) = target_stream();
        target_says(&end, std::slice::from_ref(&more_part)).await;
        let reply = collect_show(&mut handle).await;
        assert_eq!(final_code(&reply).as_deref(), Some(ERR_SESSION_LOST));
        assert_eq!(violations(&end, 1).await, 1, "a later part first");

        let (mut handle, end) = target_stream();
        target_says(&end, &[first_part.clone(), list.clone()]).await;
        let reply = collect_show(&mut handle).await;
        assert_eq!(final_code(&reply).as_deref(), Some(ERR_SESSION_LOST));
        assert_eq!(violations(&end, 1).await, 1, "a list part in a show");

        let (mut handle, end) = target_stream();
        target_says(&end, &[first_part, more_part]).await;
        let reply = collect_show(&mut handle).await;
        let ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } = reply
        else {
            panic!("a show in two parts must pass: {reply:?}");
        };
        let shown: TerminalShowResult = decode_body(&body).expect("the result must decode");
        assert_eq!(shown.session.name, "build");
        let kinds: Vec<&str> = shown
            .clients
            .iter()
            .map(|client| client.kind.as_str())
            .collect();
        assert_eq!(kinds, ["interactive", "control"]);
        assert_eq!(end.violations.load(Ordering::SeqCst), 0);

        let (mut handle, end) = target_stream();
        target_says(&end, &[list]).await;
        let reply = read_stop(&mut handle).await;
        assert_eq!(final_code(&reply).as_deref(), Some(ERR_SESSION_LOST));
        assert_eq!(violations(&end, 1).await, 1, "a list answer to a stop");

        for (shell_end, form) in [
            (ShellEnd::Signal(1), ProcessEnd::Signal { number: 1 }),
            (ShellEnd::Code(7), ProcessEnd::Exited { code: 7 }),
            (
                ShellEnd::RunningPid(42),
                ProcessEnd::StillRunning { pid: 42 },
            ),
        ] {
            let (mut handle, end) = target_stream();
            let stopped = SessionMsg::SessionStopped {
                session: "0a1b2c3d".to_string(),
                shell_end,
            };
            target_says(&end, &[stopped]).await;
            let reply = read_stop(&mut handle).await;
            let ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } = reply
            else {
                panic!("a stop answer must pass: {reply:?}");
            };
            let stopped: TerminalStopResult = decode_body(&body).expect("the result must decode");
            assert_eq!(stopped.end, form);
        }

        let (mut handle, end) = target_stream();
        let refused = SessionMsg::Error {
            code: lptr_cap_terminal::session_msg::ERR_SESSION_NOT_FOUND.to_string(),
            id: None,
        };
        target_says(&end, &[refused]).await;
        let reply = read_stop(&mut handle).await;
        assert_eq!(final_code(&reply).as_deref(), Some("session_not_found"));
        assert_eq!(end.violations.load(Ordering::SeqCst), 0);
    }

    /// One session of a split answer of a Target, with a long name.
    fn session_ref(index: usize) -> lptr_cap_terminal::session_msg::SessionRef {
        lptr_cap_terminal::session_msg::SessionRef {
            id: format!("{index:08x}"),
            name: format!("{index:0>64}"),
            kind: "terminal".to_string(),
        }
    }

    /// The three joins of a split answer end at the bound of one reply.
    ///
    /// A hostile Target sends a head and then `more` parts without end.
    /// Each part holds 100 sessions. Three joins read such a Target: the
    /// list, the holder stop, and the dry run. Each one gives the lost
    /// Session within the bound of the test. One IPC reply holds at most `MAX_MESSAGE_SIZE` bytes, so no
    /// honest answer is longer.
    ///
    /// Falsification: let `part_fits` always pass. The joins then read
    /// for ever, and the time assertion goes RED.
    #[tokio::test]
    async fn the_joins_end_at_the_bound_of_one_reply() {
        use lptr_cap_terminal::session_msg::{HolderState, SessionMsg, SessionSummary};
        let refs: Vec<_> = (0..100).map(session_ref).collect();
        let summaries: Vec<SessionSummary> = refs
            .iter()
            .map(|session| SessionSummary {
                id: session.id.clone(),
                name: session.name.clone(),
                shell: "/bin/sh".to_string(),
                start_dir: "/tmp".to_string(),
                created: 1,
                creator: lptr_cap_terminal::session_msg::ControllerInfo {
                    id: "full".to_string(),
                    short_id: "short".to_string(),
                    name: "desk".to_string(),
                },
                shell_pid: 42,
                attached: 0,
                state: "running".to_string(),
                kind: "terminal".to_string(),
                agent: None,
                command: None,
            })
            .collect();
        let flows = [
            (
                SessionMsg::Sessions {
                    holder: HolderState::Running,
                    list: summaries.clone(),
                    children: Vec::new(),
                    more: true,
                },
                SessionMsg::SessionsMore {
                    list: summaries,
                    children: Vec::new(),
                    more: true,
                },
            ),
            (
                SessionMsg::HolderStopped {
                    stopped: false,
                    running: Some(true),
                    sessions: refs.clone(),
                    more: true,
                },
                SessionMsg::HolderStoppedMore {
                    sessions: refs.clone(),
                    more: true,
                },
            ),
            (
                SessionMsg::HolderRestartChecked {
                    passed: false,
                    code: Some("state_version".to_string()),
                    running: Some(true),
                    before: None,
                    after: None,
                    sessions: refs.clone(),
                    more: true,
                },
                SessionMsg::HolderRestartCheckedMore {
                    sessions: refs,
                    more: true,
                },
            ),
        ];
        for (index, (head, part)) in flows.into_iter().enumerate() {
            let (mut handle, end) = target_stream();
            let feeder = tokio::spawn(async move {
                let head = lptr_cap_terminal::session_msg::encode(&head).expect("the head encodes");
                let part = lptr_cap_terminal::session_msg::encode(&part).expect("the part encodes");
                if end.events.send(StreamEvent::Data(head)).await.is_err() {
                    return;
                }
                while end
                    .events
                    .send(StreamEvent::Data(part.clone()))
                    .await
                    .is_ok()
                {}
            });
            let joined = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                match index {
                    0 => collect_list(&mut handle).await,
                    1 => collect_holder_stopped(&mut handle).await,
                    _ => collect_holder_restart_checked(&mut handle).await,
                }
            })
            .await;
            drop(handle);
            let reply = joined.unwrap_or_else(|_| panic!("join {index} must end"));
            assert_eq!(
                final_code(&reply).as_deref(),
                Some(ERR_SESSION_LOST),
                "join {index}"
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), feeder)
                .await
                .expect("the feeder must end with the stream")
                .expect("the feeder must not panic");
        }
    }

    /// A Target stream that sends `head` and then `part` without end.
    ///
    /// The feeder ends when the flow drops its handle.
    fn endless_parts(head: Vec<u8>, part: Vec<u8>) -> (StreamHandle, tokio::task::JoinHandle<()>) {
        let (handle, end) = target_stream();
        let feeder = tokio::spawn(async move {
            if end.events.send(StreamEvent::Data(head)).await.is_err() {
                return;
            }
            while end
                .events
                .send(StreamEvent::Data(part.clone()))
                .await
                .is_ok()
            {}
        });
        (handle, feeder)
    }

    /// Check that a join of endless parts gave the lost Session within the
    /// bound of the test. Then check that the feeder ended.
    async fn assert_lost_at_the_bound(
        joined: Result<ServerMsg, tokio::time::error::Elapsed>,
        handle: StreamHandle,
        feeder: tokio::task::JoinHandle<()>,
        join: &str,
    ) {
        drop(handle);
        let reply = joined.unwrap_or_else(|_| panic!("the {join} join must end"));
        assert_eq!(
            final_code(&reply).as_deref(),
            Some(ERR_SESSION_LOST),
            "the {join} join"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), feeder)
            .await
            .expect("the feeder must end with the stream")
            .expect("the feeder must not panic");
    }

    /// The bound of the test for one join of endless parts.
    const JOIN_BOUND: std::time::Duration = std::time::Duration::from_secs(20);

    /// The show join of a terminal session ends at the bound of one reply.
    ///
    /// A hostile Target sends a `session_info` head and then
    /// `session_info_more` parts without end. Each part holds 100 clients.
    /// The join gives the lost Session within the bound of the test.
    ///
    /// Falsification: let `collect_show` skip `part_fits`. The join then
    /// reads for ever, and the time assertion goes RED.
    #[tokio::test]
    async fn the_show_join_ends_at_the_bound_of_one_reply() {
        use lptr_cap_terminal::session_msg::{
            ClientInfo, ClientKind, ControllerInfo, SessionMsg, SessionSummary,
        };
        let who = ControllerInfo {
            id: "full".to_string(),
            short_id: "short".to_string(),
            name: "desk".to_string(),
        };
        let head = SessionMsg::SessionInfo {
            session: SessionSummary {
                id: "0a1b2c3d".to_string(),
                name: "build".to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/tmp".to_string(),
                created: 1,
                creator: who.clone(),
                shell_pid: 42,
                attached: 1,
                state: "running".to_string(),
                kind: "terminal".to_string(),
                agent: None,
                command: None,
            },
            clients: Vec::new(),
            children: Vec::new(),
            more: true,
        };
        let part = SessionMsg::SessionInfoMore {
            clients: (0..100)
                .map(|client| ClientInfo {
                    client,
                    controller: who.clone(),
                    attached: 1,
                    kind: ClientKind::Control,
                })
                .collect(),
            children: Vec::new(),
            more: true,
        };
        let encode = |message| lptr_cap_terminal::session_msg::encode(message).expect("encodes");
        let (mut handle, feeder) = endless_parts(encode(&head), encode(&part));
        let joined = tokio::time::timeout(JOIN_BOUND, collect_show(&mut handle)).await;
        assert_lost_at_the_bound(joined, handle, feeder, "show").await;
    }

    /// One saved session of an Agent list part.
    fn saved_row(index: usize) -> lptr_ipc::SavedSessionEntry {
        lptr_ipc::SavedSessionEntry {
            agent: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            native_id: format!("{index:0>36}"),
            directory: Some("/home/user/src".to_string()),
            created: Some(1),
        }
    }

    /// The Agent list join ends at the bound of one reply.
    ///
    /// A hostile Target sends an `agent_sessions` head and then
    /// `agent_sessions_more` parts without end. Each part holds 100 saved
    /// sessions. The join gives the lost Session within the bound of the
    /// test.
    ///
    /// Falsification: let `collect_agent_sessions` skip `part_fits`. The
    /// join then reads for ever, and the time assertion goes RED.
    #[tokio::test]
    async fn the_agent_list_join_ends_at_the_bound_of_one_reply() {
        use lptr_cap_agent::agent_msg::{AgentMsg, encode};
        let head = AgentMsg::AgentSessions {
            holder: "running".to_string(),
            list: Vec::new(),
            saved: Vec::new(),
            warnings: Vec::new(),
            more: true,
        };
        let part = AgentMsg::AgentSessionsMore {
            list: Vec::new(),
            saved: (0..100).map(saved_row).collect(),
            more: true,
        };
        let (mut handle, feeder) = endless_parts(
            encode(&head).expect("encodes"),
            encode(&part).expect("encodes"),
        );
        let joined = tokio::time::timeout(JOIN_BOUND, collect_agent_sessions(&mut handle)).await;
        assert_lost_at_the_bound(joined, handle, feeder, "Agent list").await;
    }

    /// The Agent show join ends at the bound of one reply.
    ///
    /// A hostile Target sends an `agent_session_info` head and then
    /// `agent_session_info_more` parts without end. Each part holds 100
    /// clients. The join gives the lost Session within the bound of the
    /// test.
    ///
    /// Falsification: let `collect_agent_session_info` skip `part_fits`.
    /// The join then reads for ever, and the time assertion goes RED.
    #[tokio::test]
    async fn the_agent_show_join_ends_at_the_bound_of_one_reply() {
        use lptr_cap_agent::agent_msg::{AgentMsg, encode};
        let head = AgentMsg::AgentSessionInfo {
            record: lptr_ipc::AgentSessionEntry {
                id: "0a1b2c3d".to_string(),
                name: "task-1".to_string(),
                agent: "codex-work".to_string(),
                agent_name: "Codex (work)".to_string(),
                agent_type: "codex".to_string(),
                directory: "/home/user/src".to_string(),
                branch: None,
                created: 1,
                creator_short_id: "cccccccc".to_string(),
                creator_name: "desk".to_string(),
                state: "running".to_string(),
                session: None,
                pid: None,
                started: None,
                attached: 1,
                native_id: None,
            },
            clients: Vec::new(),
            more: true,
        };
        let part = AgentMsg::AgentSessionInfoMore {
            clients: (0..100)
                .map(|client| lptr_ipc::TerminalClientEntry {
                    client,
                    short_id: "cccccccc".to_string(),
                    name: "desk".to_string(),
                    attached: 1,
                    kind: "control".to_string(),
                })
                .collect(),
            more: true,
        };
        let (mut handle, feeder) = endless_parts(
            encode(&head).expect("encodes"),
            encode(&part).expect("encodes"),
        );
        let joined =
            tokio::time::timeout(JOIN_BOUND, collect_agent_session_info(&mut handle)).await;
        assert_lost_at_the_bound(joined, handle, feeder, "Agent show").await;
    }

    /// Send the encoded Agent messages of a Target to a flow, and answer
    /// the sum of their body lengths.
    async fn agent_target_says(
        end: &TargetEnd,
        messages: &[lptr_cap_agent::agent_msg::AgentMsg],
    ) -> usize {
        let mut bytes = 0;
        for message in messages {
            let body = lptr_cap_agent::agent_msg::encode(message).expect("the message must encode");
            bytes += body.len();
            end.events
                .send(StreamEvent::Data(body))
                .await
                .expect("the flow must take the message");
        }
        bytes
    }

    /// Check that two parts of a join hold more than a small reply and
    /// fit in one IPC reply.
    fn assert_two_parts_under_the_bound(bytes: usize) {
        let bound = usize::try_from(lptr_ipc::MAX_MESSAGE_SIZE).expect("a length");
        assert!(
            bytes > 8192 && bytes < bound,
            "the parts hold {bytes} bytes, under the bound of {bound}"
        );
    }

    /// The final of an answer, decoded.
    fn final_result<T: serde::de::DeserializeOwned>(reply: ServerMsg) -> T {
        let ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } = reply
        else {
            panic!("the join must give its final: {reply:?}");
        };
        decode_body(&body).expect("the result must decode")
    }

    /// The Agent list join of two parts under the bound gives the whole
    /// list.
    ///
    /// The Target sends an `agent_sessions` head with 60 saved sessions,
    /// then one `agent_sessions_more` part with 60 more. The two bodies
    /// hold more than 8 KiB, under the bound of one reply. The final holds
    /// all 120 saved sessions in their order.
    ///
    /// Falsification: let `collect_agent_sessions` refuse a join past a
    /// small bound. The final is then the lost Session, and the result
    /// assertion goes RED.
    #[tokio::test]
    async fn the_agent_list_join_of_two_parts_under_the_bound_gives_the_whole_list() {
        use lptr_cap_agent::agent_msg::AgentMsg;
        let head = AgentMsg::AgentSessions {
            holder: "running".to_string(),
            list: Vec::new(),
            saved: (0..60).map(saved_row).collect(),
            warnings: Vec::new(),
            more: true,
        };
        let part = AgentMsg::AgentSessionsMore {
            list: Vec::new(),
            saved: (60..120).map(saved_row).collect(),
            more: false,
        };
        let (mut handle, end) = target_stream();
        assert_two_parts_under_the_bound(agent_target_says(&end, &[head, part]).await);
        let reply = tokio::time::timeout(JOIN_BOUND, collect_agent_sessions(&mut handle))
            .await
            .expect("the join must end");
        let listed: AgentSessionListResult = final_result(reply);
        let ids: Vec<String> = listed.saved.into_iter().map(|row| row.native_id).collect();
        let expected: Vec<String> = (0..120).map(|index| saved_row(index).native_id).collect();
        assert_eq!(ids, expected, "the final holds every saved session");
        assert_eq!(listed.holder, "running");
        assert_eq!(violations(&end, 0).await, 0, "no violation");
    }

    /// The Agent show join of two parts under the bound gives every
    /// client.
    ///
    /// The Target sends an `agent_session_info` head with 100 clients,
    /// then one `agent_session_info_more` part with 100 more. The two
    /// bodies hold more than 8 KiB, under the bound of one reply. The
    /// final holds the session and all 200 clients in their order.
    ///
    /// Falsification: let `collect_agent_session_info` refuse a join past
    /// a small bound. The final is then the lost Session, and the result
    /// assertion goes RED.
    #[tokio::test]
    async fn the_agent_show_join_of_two_parts_under_the_bound_gives_every_client() {
        use lptr_cap_agent::agent_msg::AgentMsg;
        let client = |client| lptr_ipc::TerminalClientEntry {
            client,
            short_id: "cccccccc".to_string(),
            name: "desk".to_string(),
            attached: 1,
            kind: "control".to_string(),
        };
        let head = AgentMsg::AgentSessionInfo {
            record: lptr_ipc::AgentSessionEntry {
                id: "0a1b2c3d".to_string(),
                name: "task-1".to_string(),
                agent: "codex-work".to_string(),
                agent_name: "Codex (work)".to_string(),
                agent_type: "codex".to_string(),
                directory: "/home/user/src".to_string(),
                branch: None,
                created: 1,
                creator_short_id: "cccccccc".to_string(),
                creator_name: "desk".to_string(),
                state: "running".to_string(),
                session: None,
                pid: None,
                started: None,
                attached: 200,
                native_id: None,
            },
            clients: (0..100).map(client).collect(),
            more: true,
        };
        let part = AgentMsg::AgentSessionInfoMore {
            clients: (100..200).map(client).collect(),
            more: false,
        };
        let (mut handle, end) = target_stream();
        assert_two_parts_under_the_bound(agent_target_says(&end, &[head, part]).await);
        let reply = tokio::time::timeout(JOIN_BOUND, collect_agent_session_info(&mut handle))
            .await
            .expect("the join must end");
        let shown: AgentSessionShowResult = final_result(reply);
        let clients: Vec<u32> = shown.clients.iter().map(|entry| entry.client).collect();
        assert_eq!(
            clients,
            (0..200).collect::<Vec<u32>>(),
            "the final holds every client"
        );
        assert_eq!(shown.session.name, "task-1");
        assert_eq!(violations(&end, 0).await, 0, "no violation");
    }

    /// A dry-run answer in two parts joins into one final.
    ///
    /// The head names one session, and one `more` part names the second.
    /// The final holds both sessions in their order and the count 2.
    ///
    /// Falsification: let the join stop after the first part. The final
    /// then holds one session, and the list assertion goes RED.
    #[tokio::test]
    async fn a_dry_run_answer_joins_every_part() {
        use lptr_cap_terminal::session_msg::SessionMsg;
        let (mut handle, end) = target_stream();
        target_says(
            &end,
            &[
                SessionMsg::HolderRestartChecked {
                    passed: false,
                    code: Some("state_version".to_string()),
                    running: Some(true),
                    before: Some("build-a".to_string()),
                    after: Some("build-b".to_string()),
                    sessions: vec![session_ref(1)],
                    more: true,
                },
                SessionMsg::HolderRestartCheckedMore {
                    sessions: vec![session_ref(2)],
                    more: false,
                },
            ],
        )
        .await;
        let reply = collect_holder_restart_checked(&mut handle).await;
        let ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } = reply
        else {
            panic!("a dry run in two parts must pass: {reply:?}");
        };
        let result: lptr_ipc::HolderRestartResult =
            decode_body(&body).expect("the result must decode");
        let check = result.check.expect("the check must come");
        let ids: Vec<String> = check
            .sessions
            .into_iter()
            .map(|session| session.id)
            .collect();
        assert_eq!(ids, [session_ref(1).id, session_ref(2).id]);
        assert_eq!(result.sessions, Some(2));
        assert_eq!(end.violations.load(Ordering::SeqCst), 0);
    }

    /// The messages of a Target for the exec tests.
    mod exec_answers {
        use lptr_cap_terminal::session_msg::{ERR_HOLDER_LOST, ERR_SESSION_NOT_FOUND, SessionMsg};

        /// A synchronous exec request.
        pub(super) fn sync_start() -> SessionMsg {
            SessionMsg::ExecStart {
                session: Some("s".to_string()),
                run_async: false,
                words: vec!["true".to_string()],
                cwd: None,
                controller: None,
            }
        }

        /// An asynchronous exec request.
        pub(super) fn async_start() -> SessionMsg {
            SessionMsg::ExecStart {
                session: Some("s".to_string()),
                run_async: true,
                words: vec!["true".to_string()],
                cwd: None,
                controller: None,
            }
        }

        /// A result read.
        pub(super) fn result_read() -> SessionMsg {
            SessionMsg::ExecResult {
                handle: "s:1".to_string(),
                controller: None,
            }
        }

        /// The start of a child.
        pub(super) fn started() -> SessionMsg {
            SessionMsg::ExecStarted {
                id: "0a1b2c3d".to_string(),
                handle: None,
            }
        }

        /// One block of output.
        pub(super) fn output() -> SessionMsg {
            SessionMsg::ExecOutput {
                fd: 1,
                data: b"x".to_vec(),
            }
        }

        /// The exit of a child with code 3.
        pub(super) fn exit() -> SessionMsg {
            SessionMsg::ExecExit {
                code: Some(3),
                signal: None,
            }
        }

        /// The answer of an asynchronous start.
        pub(super) fn queued() -> SessionMsg {
            SessionMsg::ExecQueued {
                id: "0a1b2c3d".to_string(),
                handle: "s:1".to_string(),
            }
        }

        /// A refusal of a request.
        pub(super) fn refused() -> SessionMsg {
            SessionMsg::Error {
                code: ERR_SESSION_NOT_FOUND.to_string(),
                id: None,
            }
        }

        /// The loss of the holder.
        pub(super) fn holder_lost() -> SessionMsg {
            SessionMsg::Error {
                code: ERR_HOLDER_LOST.to_string(),
                id: None,
            }
        }
    }

    /// Run one exec flow of the Controller against scripted answers of a
    /// Target. The stream closes after the last answer.
    ///
    /// The answer is the replies to the client and the number of protocol
    /// violations that the flow reported.
    async fn run_child_flow(
        request: &lptr_cap_terminal::session_msg::SessionMsg,
        answers: &[lptr_cap_terminal::session_msg::SessionMsg],
    ) -> (Vec<ServerMsg>, usize) {
        let (mut handle, end) = target_stream();
        target_says(&end, answers).await;
        end.events
            .send(StreamEvent::Closed)
            .await
            .expect("the flow must take the close");
        // The client stays connected for the whole flow.
        let (_client, mut actions) = tokio::sync::mpsc::channel::<ExecClient>(4);
        let peer = lptr_identity::DeviceId::from_spki(&[7u8; 91]);
        let mut out: Vec<u8> = Vec::new();
        relay_child(&mut handle, &mut actions, &mut out, &peer, request)
            .await
            .expect("the replies must go out");
        let mut replies = Vec::new();
        let mut reader = out.as_slice();
        while let Ok(reply) = read_msg::<ServerMsg>(&mut reader).await {
            replies.push(reply);
        }
        let reported = end.violations.load(Ordering::SeqCst);
        let expected = usize::from(
            replies
                .last()
                .and_then(final_code)
                .is_some_and(|code| code == ERR_SESSION_LOST),
        );
        (replies, violations(&end, expected.max(reported)).await)
    }

    /// The exit code of the last reply of a flow that passed.
    fn exit_code(replies: &[ServerMsg]) -> Option<i32> {
        match replies.last() {
            Some(ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            }) => decode_body::<TerminalExecResult>(body)
                .ok()
                .and_then(|result| result.code),
            _ => None,
        }
    }

    /// Check that a flow broke the order: one violation and the lost
    /// Session as the final.
    async fn assert_broken(
        request: &lptr_cap_terminal::session_msg::SessionMsg,
        answers: &[lptr_cap_terminal::session_msg::SessionMsg],
        rule: &str,
    ) {
        let (replies, reported) = run_child_flow(request, answers).await;
        assert_eq!(
            replies.last().and_then(final_code).as_deref(),
            Some(ERR_SESSION_LOST),
            "{rule}: the client gets the lost Session: {replies:?}"
        );
        assert_eq!(reported, 1, "{rule}: the flow reports one violation");
    }

    /// A Target that sends no first answer to an exec ends the command
    /// at the bound.
    ///
    /// The Target took the stream and sends nothing. A synchronous exec
    /// and an asynchronous exec wait `EXEC_ACK_BOUND` for the first
    /// answer. The client then gets `target_silent`, and the flow closes
    /// the stream. A result read waits past that bound. Its first answer
    /// comes with the end of the child, and the flow delivers it. The
    /// clock of the test is paused, so the test takes no real time.
    ///
    /// Falsification: in `relay_child`, wait with no bound for the first
    /// answer. The exec cases then never end, the outer bound of the
    /// case ends them, and the assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_silent_target_ends_an_exec_at_the_bound() {
        use exec_answers::*;
        let peer = lptr_identity::DeviceId::from_spki(&[7u8; 91]);
        for (request, rule) in [
            (sync_start(), "a synchronous exec"),
            (async_start(), "an asynchronous exec"),
        ] {
            let (mut handle, end) = target_stream();
            let (_client, mut actions) = tokio::sync::mpsc::channel::<ExecClient>(4);
            let mut out: Vec<u8> = Vec::new();
            let started = tokio::time::Instant::now();
            let ended = tokio::time::timeout(
                crate::EXEC_ACK_BOUND * 3,
                relay_child(&mut handle, &mut actions, &mut out, &peer, &request),
            )
            .await;
            assert!(ended.is_ok(), "{rule}: the flow ends at the bound");
            let waited = started.elapsed();
            assert!(
                waited >= crate::EXEC_ACK_BOUND && waited < crate::EXEC_ACK_BOUND * 2,
                "{rule}: the flow waits the bound alone: {waited:?}"
            );
            let mut reader = out.as_slice();
            let reply: ServerMsg = read_msg(&mut reader).await.expect("one final must go out");
            assert_eq!(
                final_code(&reply).as_deref(),
                Some(ERR_TARGET_SILENT),
                "{rule}: the client gets target_silent: {reply:?}"
            );
            assert_eq!(
                end.violations.load(Ordering::SeqCst),
                0,
                "{rule}: no violation"
            );
        }

        let (mut handle, end) = target_stream();
        let (_client, mut actions) = tokio::sync::mpsc::channel::<ExecClient>(4);
        let request = result_read();
        let flow = tokio::spawn(async move {
            let mut out: Vec<u8> = Vec::new();
            relay_child(&mut handle, &mut actions, &mut out, &peer, &request)
                .await
                .expect("the replies must go out");
            out
        });
        tokio::time::sleep(crate::EXEC_ACK_BOUND * 3).await;
        assert!(!flow.is_finished(), "a result read waits past the bound");
        target_says(&end, &[output(), exit()]).await;
        let out = flow.await.expect("the flow must end");
        let mut replies = Vec::new();
        let mut reader = out.as_slice();
        while let Ok(reply) = read_msg::<ServerMsg>(&mut reader).await {
            replies.push(reply);
        }
        assert_eq!(
            exit_code(&replies),
            Some(3),
            "the result read delivers the exit: {replies:?}"
        );
    }

    /// A synchronous exec takes the answers of the Target in their order
    /// only.
    ///
    /// A hostile Target can send any message. The order is `exec_started`,
    /// then `exec_output` messages, then `exec_exit`. An error comes only
    /// in place of `exec_started`, and `holder_lost` at any time. Output
    /// or an exit before the start reports a violation. So do a second
    /// start, a queued answer, and a refusal after the start. The client
    /// then gets the lost Session. The order passes with the exit
    /// code. An early error gives that error, and `holder_lost` after the
    /// start gives `holder_lost`.
    ///
    /// Falsification: let `ChildFlow::next` take every message in every
    /// state. The first violation assertion goes RED.
    #[tokio::test]
    async fn a_sync_exec_takes_the_target_answers_in_order() {
        use exec_answers::*;
        let request = sync_start();
        assert_broken(&request, &[output()], "output before the start").await;
        assert_broken(&request, &[exit()], "an exit before the start").await;
        assert_broken(&request, &[queued()], "a queued answer").await;
        assert_broken(
            &request,
            &[started(), queued()],
            "a queued answer after the start",
        )
        .await;
        assert_broken(&request, &[started(), started()], "a second start").await;
        assert_broken(
            &request,
            &[started(), output(), refused()],
            "a refusal after the start",
        )
        .await;

        let (replies, reported) =
            run_child_flow(&request, &[started(), output(), output(), exit()]).await;
        assert_eq!(exit_code(&replies), Some(3), "{replies:?}");
        assert_eq!(replies.len(), 4, "two updates of output after the start");
        assert_eq!(reported, 0);

        let (replies, reported) = run_child_flow(&request, &[refused()]).await;
        assert_eq!(
            replies.last().and_then(final_code).as_deref(),
            Some("session_not_found")
        );
        assert_eq!(reported, 0);

        let (replies, reported) =
            run_child_flow(&request, &[started(), output(), holder_lost()]).await;
        assert_eq!(
            replies.last().and_then(final_code).as_deref(),
            Some("holder_lost")
        );
        assert_eq!(reported, 0);
    }

    /// An asynchronous exec takes one answer of the Target: `exec_queued`
    /// or an error.
    ///
    /// A start, output, and an exit each report a violation, and the
    /// client gets the lost Session. `exec_queued` gives the queued
    /// update and an empty final. A refusal gives that error.
    ///
    /// Falsification: let `ChildFlow::of` give an asynchronous exec the
    /// flow of a synchronous one. The first violation assertion goes RED.
    #[tokio::test]
    async fn an_async_exec_takes_one_answer() {
        use exec_answers::*;
        let request = async_start();
        assert_broken(&request, &[started()], "a start").await;
        assert_broken(&request, &[output()], "output").await;
        assert_broken(&request, &[exit()], "an exit").await;

        let (replies, reported) = run_child_flow(&request, &[queued()]).await;
        assert!(
            matches!(
                replies.as_slice(),
                [ServerMsg::Update { .. }, ServerMsg::Final { ok: true, .. }]
            ),
            "the queued update and an empty final: {replies:?}"
        );
        assert_eq!(reported, 0);

        let (replies, reported) = run_child_flow(&request, &[refused()]).await;
        assert_eq!(
            replies.last().and_then(final_code).as_deref(),
            Some("session_not_found")
        );
        assert_eq!(reported, 0);
    }

    /// A result read takes the answers of the Target in their order only.
    ///
    /// The order is `exec_output` messages, then `exec_exit`, or one error
    /// in place of the first output. A queued answer, the empty success of
    /// a hostile Target, reports a violation. So do a start, and a refusal
    /// after output. The client then gets the lost Session. Output and an
    /// exit give the exit code, and an exit alone gives it too. An early
    /// error gives that error.
    ///
    /// Falsification: let `ChildFlow::next` take `exec_queued` in a result
    /// read. The first violation assertion goes RED.
    #[tokio::test]
    async fn a_result_read_takes_the_target_answers_in_order() {
        use exec_answers::*;
        let request = result_read();
        assert_broken(&request, &[queued()], "a queued answer").await;
        assert_broken(&request, &[started()], "a start").await;
        assert_broken(&request, &[output(), refused()], "a refusal after output").await;
        assert_broken(
            &request,
            &[output(), queued()],
            "a queued answer after output",
        )
        .await;

        let (replies, reported) = run_child_flow(&request, &[output(), output(), exit()]).await;
        assert_eq!(exit_code(&replies), Some(3), "{replies:?}");
        assert_eq!(reported, 0);

        let (replies, reported) = run_child_flow(&request, &[exit()]).await;
        assert_eq!(exit_code(&replies), Some(3), "{replies:?}");
        assert_eq!(reported, 0);

        let (replies, reported) = run_child_flow(&request, &[refused()]).await;
        assert_eq!(
            replies.last().and_then(final_code).as_deref(),
            Some("session_not_found")
        );
        assert_eq!(reported, 0);
    }

    /// Put one Session over Local in the table with a command channel.
    ///
    /// The receiver keeps the channel open.
    fn local_session(
        daemon: &Daemon,
        peer: &lptr_identity::DeviceId,
        streams: usize,
    ) -> tokio::sync::mpsc::Receiver<SessionCmd> {
        let mut session = lptr_secure::session::Session::new(
            peer.clone(),
            lptr_secure::SessionMode::Linked,
            true,
        );
        for _ in 0..streams {
            session
                .mux_mut()
                .open_stream("terminal")
                .expect("the stream must open");
        }
        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .insert(session);
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        daemon
            .session_channels()
            .lock()
            .expect("the channel lock must hold")
            .insert(peer.clone(), sender);
        receiver
    }

    /// The Session of a busy wait passes the check of the named network.
    ///
    /// Another command of the Point dialed, so the admission was busy.
    /// Its Session runs over Local. With no network the command takes
    /// it. With an overlay and an open stream the command stops, and the
    /// Session stays. With an overlay and no stream the Session closes,
    /// and the dial of the overlay finds no path.
    ///
    /// Falsification: run the check of the named network before the busy
    /// wait in `settle_session`. The wait then gives the Local Session
    /// with no check, and the second case goes RED.
    #[tokio::test]
    async fn busy_wait_meets_the_named_network() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon must start"));
        let key = lptr_identity::SpkiDer::from(vec![41u8; 91]);
        let peer = lptr_identity::DeviceId::from_spki(key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .insert(lptr_trust::store::PeerRecord {
                device_id: peer.clone(),
                public_key_spki: key.clone(),
                display_name: "target".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .expect("the record must go in");
        let overlay = crate::PathNetwork::Profile("et-x".to_string());
        // The busy answer comes from a dial under the gate, so the
        // command holds the gate.
        let busy = || async {
            let hold = router::take_dial_gate(&daemon, &peer, EXEC_DIAL_WAIT)
                .await
                .expect("the free gate must open");
            Some((Err(crate::DialError::AdmissionBusy), hold))
        };

        let _held = local_session(&daemon, &peer, 1);
        let taken = settle_session(&daemon, &peer, busy().await, None, &mut SettleStep::Gate).await;
        assert!(taken.is_ok(), "with no network the wait gives the Session");
        drop(taken);

        let refused = settle_session(
            &daemon,
            &peer,
            busy().await,
            Some(&overlay),
            &mut SettleStep::Gate,
        )
        .await;
        match refused {
            Err(crate::DialError::SessionOnOtherNetwork { network }) => {
                assert_eq!(network, "local", "the error must name the live network");
            }
            other => panic!("a Session with a stream must stop the command: {other:?}"),
        }
        assert!(
            daemon
                .sessions()
                .lock()
                .expect("the table lock must hold")
                .get(&peer)
                .is_some(),
            "the Session with a stream must stay"
        );

        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .remove(&peer);
        let _idle = local_session(&daemon, &peer, 0);
        let replaced = settle_session(
            &daemon,
            &peer,
            busy().await,
            Some(&overlay),
            &mut SettleStep::Gate,
        )
        .await;
        match replaced {
            Err(crate::DialError::NoPathOnNetwork { network, .. }) => {
                assert_eq!(network, "et-x", "the error must name the overlay");
            }
            other => panic!("the overlay has no path: {other:?}"),
        }
        assert!(
            daemon
                .sessions()
                .lock()
                .expect("the table lock must hold")
                .get(&peer)
                .is_none(),
            "the unused Local Session must close"
        );
    }

    /// Start a Controller Service that controls one recorded Point.
    ///
    /// The Point has no address. The answer is the Service, the Device
    /// ID of the Point, and the data directory.
    fn controller_with_point(
        seed: u8,
    ) -> (Arc<Daemon>, lptr_identity::DeviceId, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon must start"));
        let key = lptr_identity::SpkiDer::from(vec![seed; 91]);
        let peer = lptr_identity::DeviceId::from_spki(key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .insert(lptr_trust::store::PeerRecord {
                device_id: peer.clone(),
                public_key_spki: key,
                display_name: "target".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .expect("the record must go in");
        (daemon, peer, tmp)
    }

    /// Whether the table of the Service holds a Session of the peer.
    fn has_session(daemon: &Daemon, peer: &lptr_identity::DeviceId) -> bool {
        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .get(peer)
            .is_some()
    }

    /// A command with no hold redials only behind the dial gate.
    ///
    /// The first gate wait of the command ran out. An unused Local
    /// Session exists, and the command names an overlay. Another command
    /// holds the gate, so the command waits. The unused Session stays
    /// open meanwhile, because the holder of the gate can open a stream
    /// on it. After the gate opens the Session closes, and the redial
    /// finds no overlay path.
    ///
    /// Falsification: let `settle_session` redial with no gate. The
    /// redial then ends while the gate is held, and the test goes RED.
    #[tokio::test]
    async fn a_redial_waits_at_the_dial_gate() {
        let (daemon, peer, _tmp) = controller_with_point(43);
        let _idle = local_session(&daemon, &peer, 0);

        let gate = daemon.dial_gate(&peer);
        let hold = gate.lock().await;
        let settled = {
            let daemon = Arc::clone(&daemon);
            let peer = peer.clone();
            tokio::spawn(async move {
                let overlay = crate::PathNetwork::Profile("et-x".to_string());
                settle_session(&daemon, &peer, None, Some(&overlay), &mut SettleStep::Gate).await
            })
        };
        tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
        assert!(
            !settled.is_finished(),
            "the redial must wait while another command holds the gate"
        );
        assert!(
            has_session(&daemon, &peer),
            "the unused Local Session must stay while another command holds the gate"
        );
        drop(hold);

        let answer = tokio::time::timeout(tokio::time::Duration::from_secs(5), settled)
            .await
            .expect("the redial must end after the gate opens")
            .expect("the task must not fail");
        match answer {
            Err(crate::DialError::NoPathOnNetwork { network, .. }) => {
                assert_eq!(network, "et-x", "the error must name the overlay");
            }
            other => panic!("the overlay has no path: {other:?}"),
        }
        assert!(
            !has_session(&daemon, &peer),
            "the unused Local Session must close under the gate"
        );
    }

    /// A redial never runs after its second gate wait ran out.
    ///
    /// The first gate wait of the command ran out. An unused Local
    /// Session exists, and the command names an overlay. Another command
    /// holds the gate for longer than the second bound. The command then
    /// stops with the gate error. It closes nothing and dials nothing.
    ///
    /// Falsification: let `settle_session` dial when the gate wait runs
    /// out. The dial closes the Session and finds no overlay path, and
    /// the match goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_redial_never_dials_after_the_gate_wait_runs_out() {
        let (daemon, peer, _tmp) = controller_with_point(45);
        let _idle = local_session(&daemon, &peer, 0);
        let gate = daemon.dial_gate(&peer);
        let _held = gate.lock().await;

        let started = tokio::time::Instant::now();
        let overlay = crate::PathNetwork::Profile("et-x".to_string());
        let answer =
            settle_session(&daemon, &peer, None, Some(&overlay), &mut SettleStep::Gate).await;
        match answer {
            Err(crate::DialError::GateBusy) => {}
            other => panic!("the command must stop at the gate: {other:?}"),
        }
        assert!(
            started.elapsed() >= EXEC_DIAL_WAIT,
            "the command waits the whole bound"
        );
        assert!(
            has_session(&daemon, &peer),
            "the unused Local Session must stay"
        );
    }

    /// A redial under the hold of the caller does not wait for the gate.
    ///
    /// The caller holds the gate. The gate is not re-entrant, so the
    /// redial runs under that hold. It closes the unused Local Session
    /// and finds no overlay path at once. The failed command then
    /// releases the gate.
    ///
    /// Falsification: let `settle_session` take the gate again when the
    /// caller holds it. The redial then waits for its own hold, and the
    /// bound below goes RED.
    #[tokio::test]
    async fn a_redial_runs_under_the_hold_of_the_caller() {
        let (daemon, peer, _tmp) = controller_with_point(47);
        let _idle = local_session(&daemon, &peer, 0);
        let hold = router::take_dial_gate(&daemon, &peer, EXEC_DIAL_WAIT)
            .await
            .expect("the free gate must open");

        let overlay = crate::PathNetwork::Profile("et-x".to_string());
        let busy = Some((Err(crate::DialError::AdmissionBusy), hold));
        let answer = tokio::time::timeout(
            tokio::time::Duration::from_secs(5),
            settle_session(&daemon, &peer, busy, Some(&overlay), &mut SettleStep::Gate),
        )
        .await
        .expect("the redial must not wait for the gate of its caller");
        match answer {
            Err(crate::DialError::NoPathOnNetwork { network, .. }) => {
                assert_eq!(network, "et-x", "the error must name the overlay");
            }
            other => panic!("the overlay has no path: {other:?}"),
        }
        assert!(
            !has_session(&daemon, &peer),
            "the unused Local Session must close"
        );
        assert!(
            daemon.dial_gate(&peer).try_lock().is_ok(),
            "the failed command releases the gate"
        );
    }

    /// A command whose first gate wait ran out returns with a hold.
    ///
    /// An unused Local Session exists, and no other command holds the
    /// gate. The command waits at the gate again and takes the Session
    /// under the new hold. It keeps that hold for the open of its stream.
    ///
    /// Falsification: let `settle_session` drop the new hold after its
    /// dial. The code then does not compile, because the result carries
    /// the hold. A release and a new take of the gate compile. A command
    /// queued at the gate then runs in that gap. The case of the
    /// terminal command after a timeout then goes RED.
    #[tokio::test]
    async fn a_settled_session_comes_with_the_hold_of_the_gate() {
        let (daemon, peer, _tmp) = controller_with_point(49);
        let _idle = local_session(&daemon, &peer, 0);
        let live = daemon
            .session_request(&peer)
            .expect("the lookup must work")
            .expect("the idle Session must be in the table");

        let settled = settle_session(&daemon, &peer, None, None, &mut SettleStep::Gate).await;
        let (session, hold) = settled.expect("the idle Session serves the command");
        assert_eq!(
            session.id(),
            live.id(),
            "the command takes the idle Session"
        );
        assert!(
            daemon.dial_gate(&peer).try_lock().is_err(),
            "the gate stays held while the command has its Session"
        );
        drop(hold);
        assert!(
            daemon.dial_gate(&peer).try_lock().is_ok(),
            "the hold is the one hold of the gate"
        );
    }

    /// The settle bound of a terminal command ends its gate waits.
    ///
    /// Another command holds the gate past both waits of a terminal
    /// command. The settle bound is shorter than the two waits together.
    /// The command then fails at the settle bound with the gate error. It
    /// dials nothing and opens no stream.
    ///
    /// Falsification: remove the settle bound from
    /// `open_terminal_stream_after`. The command then waits for both
    /// gate waits, and the time check goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_settle_bound_ends_the_gate_waits_of_a_terminal_command() {
        let (daemon, peer, _tmp) = controller_with_point(51);
        let gate = daemon.dial_gate(&peer);
        let _held = gate.lock().await;

        let waits = TerminalWaits {
            first_gate: EXEC_DIAL_WAIT,
            settle: EXEC_DIAL_WAIT + EXEC_DIAL_WAIT / 2,
        };
        let started = tokio::time::Instant::now();
        let answer = open_terminal_stream_after(&daemon, &peer.full(), None, waits).await;
        let elapsed = started.elapsed();
        let Err(ServerMsg::Final {
            error: Some(error), ..
        }) = answer
        else {
            panic!("the command must fail at the settle bound: {answer:?}");
        };
        assert_eq!(error.code, ERR_DIAL_FAILED, "the code: {error:?}");
        assert_eq!(
            error.args.get("detail").map(String::as_str),
            Some(router::GATE_BUSY_DETAIL),
            "the detail names the gate"
        );
        assert_eq!(
            elapsed, waits.settle,
            "the command ends at the settle bound"
        );
        assert!(!has_session(&daemon, &peer), "the command dials nothing");
    }

    /// A settle bound that ends in a dial gives the error of that dial.
    ///
    /// The gate is free, so the command takes it and dials Local. The
    /// Target holds the dial in its handshake past the settle bound. The
    /// command then fails as a dial that ran past the bound. The detail
    /// does not name the gate. The gate is free after the command.
    ///
    /// Falsification: let a settle end in a dial give the gate error.
    /// The detail then names the gate, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_settle_bound_that_ends_in_a_dial_names_the_dial() {
        let mut ends = TerminalEnds::start_held();
        let waits = TerminalWaits {
            first_gate: EXEC_DIAL_WAIT,
            settle: tokio::time::Duration::from_secs(2),
        };
        let point = ends.target.full();
        let answer = open_terminal_stream_after(&ends.controller, &point, None, waits).await;
        assert!(
            ends.arrived.try_recv().is_ok(),
            "the command dials the Target"
        );
        let Err(ServerMsg::Final {
            error: Some(error), ..
        }) = answer
        else {
            panic!("the command must fail at the settle bound: {answer:?}");
        };
        assert_eq!(error.code, ERR_DIAL_FAILED, "the code: {error:?}");
        assert_eq!(
            error.args.get("detail").map(String::as_str),
            Some("the dial ran past 2 seconds"),
            "the detail names the dial and the bound"
        );
        assert!(
            ends.controller.dial_gate(&ends.target).try_lock().is_ok(),
            "the failed command releases the gate"
        );
    }

    /// The settle bound of a terminal command covers the second wait.
    ///
    /// A first wait that runs out, a second wait, and one dial under the
    /// new hold stay inside the bound. Only a longer chain ends at the
    /// bound.
    ///
    /// Falsification: set `TERMINAL_SETTLE_DEADLINE` to 100 seconds. The
    /// assertion then goes RED.
    #[test]
    fn the_settle_bound_covers_two_gate_waits_and_one_dial() {
        let requeue = EXEC_DIAL_WAIT + EXEC_DIAL_WAIT + crate::NAMED_DIAL_DEADLINE;
        assert!(
            crate::TERMINAL_SETTLE_DEADLINE >= requeue,
            "the settle bound ({:?}) must cover two gate waits and one dial ({requeue:?})",
            crate::TERMINAL_SETTLE_DEADLINE
        );
    }

    /// An overlay stack whose dial fails at once. It counts the dials.
    struct FailStack {
        dials: AtomicUsize,
    }

    impl lptr_transport::stack::NetworkStack for FailStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(lptr_transport::TransportError::Io {
                    context: "failed dial".into(),
                    source: std::io::Error::other("no route"),
                })
            })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async {
                Err(lptr_transport::TransportError::Io {
                    context: "failed stack".into(),
                    source: std::io::Error::other("no listen"),
                })
            })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A Controller Service and a Target Service on loopback.
    ///
    /// The Target holds a grant of the Controller. It accepts linked
    /// dials over Local and answers terminal streams. The Controller
    /// also knows the overlay `et-x`, whose dial fails at once.
    ///
    /// The accept loop of the Target reports each connection on
    /// `arrived`. It then takes one permit of `admits` before the
    /// handshake. A test with no permit holds each dial in its handshake.
    ///
    /// With `target_runtime`, the tasks of the Target run on a runtime
    /// of their own. A Target task that blocks a thread then stops no
    /// timer of the test.
    struct TerminalEnds {
        controller: Arc<Daemon>,
        target: lptr_identity::DeviceId,
        target_service: Arc<Daemon>,
        stack: Arc<FailStack>,
        arrived: tokio::sync::mpsc::UnboundedReceiver<()>,
        admits: Arc<Semaphore>,
        accept: tokio::task::JoinHandle<()>,
        target_runtime: Option<tokio::runtime::Runtime>,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    impl TerminalEnds {
        /// Start both Services. The Target admits every dial.
        fn start() -> Self {
            Self::start_with(Semaphore::MAX_PERMITS, None)
        }

        /// Start both Services. The Target holds every dial until the
        /// test adds a permit to `admits`.
        fn start_held() -> Self {
            Self::start_with(0, None)
        }

        /// Start both Services. The Target runs on a runtime of its own.
        fn start_on_own_runtime() -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("the runtime of the Target must build");
            Self::start_with(Semaphore::MAX_PERMITS, Some(runtime))
        }

        /// Start both Services and the accept loop of the Target.
        ///
        /// The accept loop runs on `target_runtime`, or on the runtime
        /// of the test.
        fn start_with(permits: usize, target_runtime: Option<tokio::runtime::Runtime>) -> Self {
            let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
            let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
            let controller = Arc::new(
                Daemon::start(controller_dir.path().to_path_buf()).expect("the daemon must start"),
            );
            let target = Arc::new(
                Daemon::start(target_dir.path().to_path_buf()).expect("the daemon must start"),
            );
            let controller_id = controller.identity().device_id().clone();
            let target_id = target.identity().device_id().clone();
            controller
                .trust_store()
                .lock()
                .expect("the store lock must hold")
                .insert(lptr_trust::store::PeerRecord {
                    device_id: target_id.clone(),
                    public_key_spki: target.identity().public_key().clone(),
                    display_name: "target".to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: None,
                    control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
                })
                .expect("the record must go in");
            target
                .trust_store()
                .lock()
                .expect("the store lock must hold")
                .insert(lptr_trust::store::PeerRecord {
                    device_id: controller_id.clone(),
                    public_key_spki: controller.identity().public_key().clone(),
                    display_name: "controller".to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: Some(lptr_trust::store::ControlGrant {
                        controller_id,
                        granted_at: 1000,
                        capabilities: Vec::new(),
                    }),
                    control_link: None,
                })
                .expect("the record must go in");

            // The Target admits each linked dial as the listener of
            // the Service does.
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("the listener must bind");
            listener
                .set_nonblocking(true)
                .expect("the listener must not block");
            let port = listener.local_addr().expect("the listener port").port();
            let configs = Arc::new(
                lptr_secure::ServerConfigs::new(
                    target.identity().signer(),
                    Arc::new(crate::TrustPeerLookup::new(Arc::clone(
                        target.trust_store(),
                    ))),
                    Arc::new(crate::TrustLinkGate::new(Arc::clone(target.link_manager()))),
                )
                .expect("the listener configurations must build"),
            );
            let (arrived_tx, arrived) = tokio::sync::mpsc::unbounded_channel();
            let admits = Arc::new(Semaphore::new(permits));
            let accept = {
                let target = Arc::clone(&target);
                let admits = Arc::clone(&admits);
                let accept_loop = async move {
                    let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                        return;
                    };
                    while let Ok((stream, _)) = listener.accept().await {
                        let _ = arrived_tx.send(());
                        let Ok(permit) = admits.acquire().await else {
                            return;
                        };
                        permit.forget();
                        let target = Arc::clone(&target);
                        let configs = Arc::clone(&configs);
                        tokio::spawn(async move {
                            let Ok((stream, outcome)) =
                                lptr_secure::accept(stream, configs.as_ref()).await
                            else {
                                return;
                            };
                            let session = lptr_secure::session::Session::new(
                                outcome.peer_device_id().clone(),
                                lptr_secure::SessionMode::Linked,
                                false,
                            );
                            let _ = target.admit_session(stream, outcome, session).await;
                        });
                    }
                };
                match &target_runtime {
                    Some(runtime) => runtime.spawn(accept_loop),
                    None => tokio::spawn(accept_loop),
                }
            };
            controller
                .discovery_cache()
                .lock()
                .expect("the cache lock must hold")
                .insert(lptr_transport::DiscoveredPoint {
                    device_id: target_id.clone(),
                    addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                    port,
                    target_capable: true,
                    seen_at: std::time::Instant::now(),
                });

            // The overlay `et-x` has a route hint of the Target. Its
            // dial fails, and the stack counts it.
            let stack = Arc::new(FailStack {
                dials: AtomicUsize::new(0),
            });
            assert!(controller.insert_test_stack("et-x".to_string(), Arc::clone(&stack) as _));
            {
                let mut reg = controller
                    .network_registry()
                    .lock()
                    .expect("the registry lock must hold");
                reg.add(
                    "et-x".to_string(),
                    crate::network::NetworkType::Easytier,
                    "et-x".to_string(),
                    None,
                )
                .expect("the profile must go in");
                let mut hints = crate::network::hints::HintStore::load(reg.data_dir());
                hints.put(&target_id.full(), "et-x", "100.64.0.9", 47_100, 2000, 500);
                hints.save().expect("the hints must save");
            }
            Self {
                controller,
                target: target_id,
                target_service: target,
                stack,
                arrived,
                admits,
                accept,
                target_runtime,
                _dirs: (controller_dir, target_dir),
            }
        }
    }

    impl Drop for TerminalEnds {
        fn drop(&mut self) {
            self.accept.abort();
            // A runtime that drops inside the test runtime would wait for
            // its tasks there. This form ends it without that wait.
            if let Some(runtime) = self.target_runtime.take() {
                runtime.shutdown_background();
            }
        }
    }

    /// Run one terminal command with a named ping queued at its gate.
    ///
    /// The terminal command takes the free gate and dials Local. The
    /// Target holds that dial in its handshake. A ping that names the
    /// overlay then waits at the gate, and only then the handshake
    /// goes on. The answer is the failed observation of the round, or
    /// nothing.
    async fn queued_ping_round() -> Option<String> {
        let mut ends = TerminalEnds::start_held();
        let point = ends.target.full();
        let terminal = {
            let daemon = Arc::clone(&ends.controller);
            let point = point.clone();
            tokio::spawn(async move { open_terminal_stream(&daemon, &point, None).await })
        };
        let bound = tokio::time::Duration::from_secs(20);
        let reached = tokio::time::timeout(bound, ends.arrived.recv()).await;
        if !matches!(reached, Ok(Some(()))) {
            return Some("the terminal command must dial the Target".to_string());
        }
        // The dial waits in its handshake now, so a terminal command
        // that took the gate still holds it.
        let gate = ends.controller.dial_gate(&ends.target);
        if gate.try_lock().is_ok() {
            return Some("the terminal command must dial behind the gate".to_string());
        }
        // The ping takes a reference to the gate. In the same step it
        // goes into the queue of the gate.
        let others = Arc::strong_count(&gate);
        let ping = {
            let daemon = Arc::clone(&ends.controller);
            let params = encode_body(&PointParams {
                point,
                network: Some("et-x".to_string()),
            })
            .expect("the params must encode");
            tokio::spawn(async move { router::route(&daemon, CMD_PING, &params).await })
        };
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(2);
        while Arc::strong_count(&gate) <= others {
            if tokio::time::Instant::now() >= deadline {
                return Some("the ping must wait at the gate".to_string());
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(1)).await;
        }
        drop(gate);
        ends.admits.add_permits(1);

        let opened = tokio::time::timeout(bound, terminal)
            .await
            .expect("the terminal command must end")
            .expect("the terminal task must not fail");
        let pinged = tokio::time::timeout(bound, ping)
            .await
            .expect("the ping must end")
            .expect("the ping task must not fail");
        let handle = match opened {
            Ok((handle, _)) => handle,
            Err(reply) => return Some(format!("the terminal stream failed: {reply:?}")),
        };
        let code = final_code(&pinged);
        if code.as_deref() != Some(ERR_SESSION_ON_OTHER_NETWORK) {
            return Some(format!("the ping must stop at the stream: {pinged:?}"));
        }
        let Ok(Some(session)) = ends.controller.session_request(&ends.target) else {
            return Some("the terminal Session must stay in the table".to_string());
        };
        let live = ends
            .controller
            .session_path(&session)
            .expect("the lookup must work");
        if live.map(|live| live.open_streams) != Some(1) || session.is_closed() {
            return Some("the terminal Session must stay open with its stream".to_string());
        }
        let dials = ends.stack.dials.load(Ordering::SeqCst);
        if dials != 0 {
            return Some(format!("the ping dialed the overlay {dials} times"));
        }
        drop(handle);
        None
    }

    /// A named ping that waits at the gate keeps the terminal stream.
    ///
    /// A terminal command dials Local behind the dial gate. A ping that
    /// names an overlay waits at the gate meanwhile. The terminal command
    /// opens the gate only when its Session holds its stream. The ping
    /// then reads that stream and fails with `session_on_other_network`.
    /// The Session stays open with its stream, and the overlay gets no
    /// dial. Both commands run through their production entries, on
    /// four worker threads, for 50 rounds. The Target holds the dial of
    /// the terminal command until the ping waits at the gate. Each round
    /// therefore meets the queued order.
    ///
    /// Falsification: let `open_terminal_stream` drop the hold before it
    /// sends the open of its stream. Most rounds then lose the stream,
    /// and the test goes RED. Let the terminal command or the ping skip
    /// the gate. Each round then fails its gate check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_queued_ping_keeps_the_stream_of_a_terminal_command() {
        let mut failures = Vec::new();
        for round in 0..50 {
            if let Some(failure) = queued_ping_round().await {
                failures.push(format!("round {round}: {failure}"));
            }
        }
        assert!(failures.is_empty(), "lost rounds: {failures:#?}");
    }

    /// The live Session of a peer and its open streams.
    fn live_streams(
        ends: &TerminalEnds,
    ) -> Option<(crate::session_lifecycle::SessionRequest, usize)> {
        let session = ends.controller.session_request(&ends.target).ok()??;
        let live = ends.controller.session_path(&session).ok()??;
        Some((session, live.open_streams))
    }

    /// Wait until the Session of the peer holds one open stream.
    async fn wait_for_one_stream(ends: &TerminalEnds) -> bool {
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(20);
        while tokio::time::Instant::now() < deadline {
            if live_streams(ends).map(|(_, streams)| streams) == Some(1) {
                return true;
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
        }
        false
    }

    /// A terminal command whose gate wait ran out opens its stream under
    /// the gate.
    ///
    /// An unused Local Session exists, and another command holds the
    /// gate past the first wait of a terminal command. The terminal
    /// command then waits at the gate again. It opens no stream while
    /// the gate is held. A third command, a ping that names the overlay,
    /// queues at the gate after it. When the gate opens, the terminal
    /// command opens its stream under its hold. The ping then reads that
    /// stream and fails with `session_on_other_network`. The Session
    /// stays open with the stream, and the overlay gets no dial.
    ///
    /// Falsification: let `settle_session` return the Session of the
    /// timed-out wait with no hold. The terminal command then opens its
    /// stream while the gate is held, and the first check goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_terminal_command_opens_its_stream_under_the_gate_after_a_timeout() {
        let ends = TerminalEnds::start();
        let point = ends.target.full();
        let idle = crate::dial_session_on(&ends.controller, &ends.target, None)
            .await
            .expect("the Local dial must work");
        let gate = ends.controller.dial_gate(&ends.target);
        let hold = Arc::clone(&gate).lock_owned().await;

        let first_wait = tokio::time::Duration::from_millis(300);
        let terminal = {
            let daemon = Arc::clone(&ends.controller);
            let point = point.clone();
            tokio::spawn(async move {
                let waits = TerminalWaits {
                    first_gate: first_wait,
                    settle: crate::TERMINAL_SETTLE_DEADLINE,
                };
                open_terminal_stream_after(&daemon, &point, None, waits).await
            })
        };
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        assert_eq!(
            live_streams(&ends).map(|(session, streams)| (session.id(), streams)),
            Some((idle.id(), 0)),
            "the terminal command must open no stream while another command holds the gate"
        );
        assert!(
            !terminal.is_finished(),
            "the terminal command waits at the gate again"
        );

        let ping = {
            let daemon = Arc::clone(&ends.controller);
            let params = encode_body(&PointParams {
                point,
                network: Some("et-x".to_string()),
            })
            .expect("the params must encode");
            tokio::spawn(async move { router::route(&daemon, CMD_PING, &params).await })
        };
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        drop(hold);

        let bound = tokio::time::Duration::from_secs(20);
        let opened = tokio::time::timeout(bound, terminal)
            .await
            .expect("the terminal command must end")
            .expect("the terminal task must not fail");
        let pinged = tokio::time::timeout(bound, ping)
            .await
            .expect("the ping must end")
            .expect("the ping task must not fail");
        let Ok((handle, _)) = opened else {
            panic!("the terminal stream must open: {opened:?}");
        };
        assert_eq!(
            final_code(&pinged).as_deref(),
            Some(ERR_SESSION_ON_OTHER_NETWORK),
            "the ping must stop at the stream of the terminal command: {pinged:?}"
        );
        assert_eq!(
            live_streams(&ends).map(|(session, streams)| (session.id(), streams)),
            Some((idle.id(), 1)),
            "the Session must stay open with the stream of the terminal command"
        );
        assert!(!idle.is_closed(), "the Session must stay open");
        assert_eq!(
            ends.stack.dials.load(Ordering::SeqCst),
            0,
            "the overlay gets no dial"
        );
        drop(handle);
    }

    /// The reverse grant dials behind the dial gate of the Point.
    ///
    /// Another command holds the gate. The reverse grant then makes no
    /// connection to the Target. After the gate opens, it dials, and the
    /// Target writes its marker. This Point then holds the grant.
    ///
    /// Falsification: let `grant_add_over_session` dial with no gate.
    /// The connection then reaches the Target while the gate is held,
    /// and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reverse_grant_dials_behind_the_dial_gate() {
        let mut ends = TerminalEnds::start();
        let gate = ends.controller.dial_gate(&ends.target);
        let hold = gate.lock().await;
        let grant = {
            let daemon = Arc::clone(&ends.controller);
            let peer = ends.target.clone();
            tokio::spawn(async move { crate::grant_add_over_session(&daemon, &peer).await })
        };
        tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
        assert!(
            ends.arrived.try_recv().is_err(),
            "the reverse grant must not dial while another command holds the gate"
        );
        assert!(!grant.is_finished(), "the reverse grant waits at the gate");
        drop(hold);

        let answer = tokio::time::timeout(tokio::time::Duration::from_secs(20), grant)
            .await
            .expect("the reverse grant must end")
            .expect("the grant task must not fail");
        assert!(
            matches!(answer, Ok(crate::GrantStreamAnswer::Written)),
            "the Target must write its marker: {answer:?}"
        );
        assert!(
            ends.arrived.try_recv().is_ok(),
            "the reverse grant dials after the gate opens"
        );
        let granted = ends
            .controller
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .grant_for(&ends.target)
            .is_some();
        assert!(granted, "this Point holds the grant of the Target");
    }

    /// Run one reverse grant with a named ping queued at its gate.
    ///
    /// The reverse grant takes the free gate and dials Local. The Target
    /// holds that dial in its handshake. A ping that names the overlay
    /// then waits at the gate, and only then the handshake goes on. The
    /// answer is the failed observation of the round, or nothing.
    async fn queued_ping_grant_round() -> Option<String> {
        let mut ends = TerminalEnds::start_held();
        let point = ends.target.full();
        let grant = {
            let daemon = Arc::clone(&ends.controller);
            let peer = ends.target.clone();
            tokio::spawn(async move { crate::grant_add_over_session(&daemon, &peer).await })
        };
        let bound = tokio::time::Duration::from_secs(20);
        let reached = tokio::time::timeout(bound, ends.arrived.recv()).await;
        if !matches!(reached, Ok(Some(()))) {
            return Some("the reverse grant must dial the Target".to_string());
        }
        let gate = ends.controller.dial_gate(&ends.target);
        if gate.try_lock().is_ok() {
            return Some("the reverse grant must dial behind the gate".to_string());
        }
        // The ping takes a reference to the gate. In the same step it
        // goes into the queue of the gate.
        let others = Arc::strong_count(&gate);
        let ping = {
            let daemon = Arc::clone(&ends.controller);
            let params = encode_body(&PointParams {
                point,
                network: Some("et-x".to_string()),
            })
            .expect("the params must encode");
            tokio::spawn(async move { router::route(&daemon, CMD_PING, &params).await })
        };
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(2);
        while Arc::strong_count(&gate) <= others {
            if tokio::time::Instant::now() >= deadline {
                return Some("the ping must wait at the gate".to_string());
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(1)).await;
        }
        drop(gate);
        ends.admits.add_permits(1);

        let granted = tokio::time::timeout(bound, grant)
            .await
            .expect("the reverse grant must end")
            .expect("the grant task must not fail");
        let _pinged = tokio::time::timeout(bound, ping)
            .await
            .expect("the ping must end")
            .expect("the ping task must not fail");
        if !matches!(granted, Ok(crate::GrantStreamAnswer::Written)) {
            return Some(format!("the reverse grant lost its stream: {granted:?}"));
        }
        None
    }

    /// A named ping that waits at the gate keeps the reverse grant stream.
    ///
    /// A reverse grant dials Local behind the dial gate. A ping that names
    /// an overlay waits at the gate meanwhile. The reverse grant opens the
    /// gate only after the answer of the Target. The Target therefore
    /// writes its marker on every round. Both commands run through their
    /// production entries, on four worker threads, for 20 rounds.
    ///
    /// Falsification: let `grant_add_over_session` drop its hold at once.
    /// The ping then closes the unused Local Session under the grant, and
    /// the rounds lose the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_queued_ping_keeps_the_stream_of_a_reverse_grant() {
        let mut failures = Vec::new();
        for round in 0..20 {
            if let Some(failure) = queued_ping_grant_round().await {
                failures.push(format!("round {round}: {failure}"));
            }
        }
        assert!(failures.is_empty(), "lost rounds: {failures:#?}");
    }

    /// A reverse grant whose gate wait ran out opens no stream.
    ///
    /// A live Session exists, and another command holds the gate past the
    /// wait of the reverse grant. The command then fails with the gate
    /// error. It sends nothing to the Session, so it opens no stream.
    ///
    /// Falsification: let `grant_add_over_session` take the live Session
    /// with no hold. The command then sends the open of the grant stream
    /// and waits for an answer. The first assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_reverse_grant_after_a_gate_timeout_opens_no_stream() {
        let (daemon, peer, _tmp) = controller_with_point(53);
        let mut commands = local_session(&daemon, &peer, 0);
        let gate = daemon.dial_gate(&peer);
        let _held = gate.lock().await;

        let started = tokio::time::Instant::now();
        let answer = crate::grant_add_over_session(&daemon, &peer).await;
        assert!(
            matches!(
                answer,
                Err(crate::ReverseGrantError::Dial(crate::DialError::GateBusy))
            ),
            "the library caller reads the gate state: {answer:?}"
        );
        assert_eq!(
            started.elapsed(),
            crate::DIAL_GATE_WAIT,
            "the command waits the bound of its gate wait"
        );
        assert!(
            commands.try_recv().is_err(),
            "the command must open no stream on the live Session"
        );

        let reply = run_reverse_grant(&daemon, &peer).await;
        let Err(error) = reply else {
            panic!("the command must fail at the gate: {reply:?}");
        };
        assert_eq!(error.code, ERR_DIAL_FAILED, "the code: {error:?}");
        assert_eq!(
            error.args.get("detail").map(String::as_str),
            Some(router::GATE_BUSY_DETAIL),
            "the detail names the gate"
        );
        assert!(
            commands.try_recv().is_err(),
            "the IPC command must open no stream either"
        );
        assert!(has_session(&daemon, &peer), "the live Session stays");
    }

    /// The reverse grant opens the gate before it writes the grant.
    ///
    /// A live Session serves the reverse grant. A plain thread holds the
    /// lock of the trust store. The Target then answers that it wrote its
    /// marker, and the write of the grant waits for the store. Another
    /// command of the Point takes the gate in that time. After the thread
    /// opens the store, the grant goes in.
    ///
    /// Falsification: keep the hold of `grant_add_over_session` to its
    /// end. The gate then stays held through the write, and the take of
    /// the gate goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reverse_grant_opens_the_gate_before_its_disk_write() {
        let (daemon, peer, _tmp) = controller_with_point(57);
        let mut commands = local_session(&daemon, &peer, 0);
        let grant = {
            let daemon = Arc::clone(&daemon);
            let peer = peer.clone();
            tokio::spawn(async move { crate::grant_add_over_session(&daemon, &peer).await })
        };
        let bound = tokio::time::Duration::from_secs(5);
        let reply = match tokio::time::timeout(bound, commands.recv()).await {
            Ok(Some(SessionCmd::OpenGrantStream { reply })) => reply,
            other => panic!("the reverse grant must open its stream: {other:?}"),
        };

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (open_tx, open_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let store = Arc::clone(daemon.trust_store());
            std::thread::spawn(move || {
                let _locked = store.lock().expect("the store lock must hold");
                let _ = locked_tx.send(());
                let _ = open_rx.recv_timeout(std::time::Duration::from_secs(30));
            })
        };
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the thread must hold the store");
        reply
            .send(crate::GrantStreamAnswer::Written)
            .expect("the reverse grant must wait for the answer");

        let gate = daemon.dial_gate(&peer);
        let taken = tokio::time::timeout(bound, gate.lock()).await.is_ok();
        let _ = open_tx.send(());
        holder.join().expect("the store thread must end");
        assert!(
            taken,
            "another command must take the gate while the grant waits for the store"
        );

        let answer = tokio::time::timeout(bound, grant)
            .await
            .expect("the reverse grant must end")
            .expect("the grant task must not fail");
        assert!(
            matches!(answer, Ok(crate::GrantStreamAnswer::Written)),
            "the reverse grant must succeed: {answer:?}"
        );
        let granted = daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .grant_for(&peer)
            .is_some();
        assert!(granted, "this Point holds the grant of the peer");
    }

    /// The terminal command opens the gate before the answer of the
    /// Target.
    ///
    /// The Target holds its gate answer: a plain thread holds the
    /// provider registry that the answer reads. The Target runs on a
    /// runtime of its own, because its task then blocks a thread. The
    /// terminal command
    /// then has its stream and waits for the answer. Another command
    /// takes the gate in that time. After the answer, the terminal
    /// command ends with its stream.
    ///
    /// Falsification: let `open_terminal_stream` keep the hold to its
    /// end. The gate then stays held until the answer, and the take of
    /// the gate goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_gate_opens_before_the_answer_of_the_target() {
        let ends = TerminalEnds::start_on_own_runtime();
        let providers = Arc::clone(ends.target_service.providers());
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let registry = providers.lock();
            let _ = locked_tx.send(());
            // The test sends the release, or it drops the sender.
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(30));
            drop(registry);
        });
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the thread must hold the registry");

        let terminal = {
            let daemon = Arc::clone(&ends.controller);
            let point = ends.target.full();
            tokio::spawn(async move { open_terminal_stream(&daemon, &point, None).await })
        };
        assert!(
            wait_for_one_stream(&ends).await,
            "the terminal command must open its stream: {:?} {}",
            live_streams(&ends).map(|(_, streams)| streams),
            terminal.is_finished()
        );
        let taken = router::take_dial_gate(
            &ends.controller,
            &ends.target,
            tokio::time::Duration::from_secs(3),
        )
        .await;
        assert!(
            taken.is_some(),
            "the gate must open before the answer of the Target"
        );
        assert!(
            !terminal.is_finished(),
            "the terminal command waits for the answer of the Target"
        );
        drop(taken);
        let _ = release_tx.send(());
        holder.join().expect("the holder thread must end");

        let opened = tokio::time::timeout(tokio::time::Duration::from_secs(20), terminal)
            .await
            .expect("the terminal command must end")
            .expect("the terminal task must not fail");
        assert!(
            opened.is_ok(),
            "the Target admits the stream after its answer: {opened:?}"
        );
    }

    /// A ping opens the gate before its probes.
    ///
    /// A ping dials the Target and probes it four times, one second
    /// apart. A path list starts when the Session exists. It waits at
    /// most for the dial of the ping, so it ends while the ping still
    /// probes.
    ///
    /// Falsification: let `handle_ping` keep the hold through its
    /// probes. The path list then waits for the end of the ping, and the
    /// test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_path_list_ends_during_the_probes_of_a_ping() {
        let ends = TerminalEnds::start();
        let params = encode_body(&PointParams {
            point: ends.target.full(),
            network: None,
        })
        .expect("the params must encode");
        let ping = {
            let daemon = Arc::clone(&ends.controller);
            let params = params.clone();
            tokio::spawn(async move { router::route(&daemon, CMD_PING, &params).await })
        };
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(20);
        while live_streams(&ends).is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the ping must open a Session"
            );
            tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
        }

        let listed = tokio::time::timeout(
            tokio::time::Duration::from_secs(20),
            router::route(&ends.controller, CMD_PATHS, &params),
        )
        .await
        .expect("the path list must end");
        assert!(
            !ping.is_finished(),
            "the path list must end while the ping probes"
        );
        assert_eq!(final_code(&listed), None, "the path list must succeed");
        let pinged = tokio::time::timeout(tokio::time::Duration::from_secs(30), ping)
            .await
            .expect("the ping must end")
            .expect("the ping task must not fail");
        assert_eq!(final_code(&pinged), None, "the ping must succeed");
    }
}
