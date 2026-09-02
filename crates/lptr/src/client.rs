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
/// bound, because it dials and then measures:
///
/// - the 45-second dial walk budget (`DIAL_WALK_DEADLINE` in
///   `lptr-daemon`),
/// - the 10-second handshake that follows the walk
///   (`HANDSHAKE_TIMEOUT_SECS` in `lptr-secure`),
/// - 4 probes (`PING_PROBE_COUNT`) with a 5-second reply timeout each
///   (`PING_PROBE_TIMEOUT_SECS` in `lptr-daemon`), which is 20 seconds,
/// - the 3 intervals between the 4 probes, 1000 ms each
///   (`PING_INTERVAL_MS`), which is 3 seconds.
///
/// That is 78 seconds. The other simple calls stay below it:
/// `point paths` dials, handshakes, and sends one latency probe, which
/// is 60 seconds; `network add` runs alone under the 25-second join
/// deadline (`NETWORK_JOIN_DEADLINE`). The remainder is the margin.
pub const CLIENT_REPLY_TIMEOUT_SECS: u64 = 90;

/// Read deadline for the first message of the pairing stream, in
/// seconds.
///
/// The first message arrives only after the service completes the whole
/// outbound pair flow. The pair request walks no candidate list, so the
/// dial walk budget does not apply. The flow bounds are the ones of the
/// pair handler:
///
/// - The overlay path: the 30-second overlay dial
///   (`TAILSCALE_DIAL_TIMEOUT_SECS`), the 10-second XX handshake, the
///   30-second read of the target `pair_info`, and the 120-second
///   pending window in which the human on the target runs
///   `lptr access allow`. That is 190 seconds.
/// - The local path: the 3-second browse window, the 3-second TCP
///   connect, and the same handshake, read, and pending window. That is
///   166 seconds.
///
/// The remainder is the margin.
pub const PAIR_STREAM_FIRST_READ_TIMEOUT_SECS: u64 = 240;

/// Read deadline for one later message of the pairing stream, in
/// seconds.
///
/// The value comes from the pending window (120 seconds) plus the
/// verification window (30 seconds) plus a margin. The service-side
/// windows stay the primary guards. This deadline only stops a client
/// that waits forever on a service that never answers.
pub const PAIR_STREAM_READ_TIMEOUT_SECS: u64 = 180;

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
/// Returns the connected stream. Returns [`ClientError::NoService`] when
/// the socket does not exist or the connection times out within 2 seconds.
async fn connect(data_dir: &Path) -> Result<UnixStream, ClientError> {
    let sock_path = data_dir.join("lptr.sock");
    if !sock_path.exists() {
        return Err(ClientError::NoService);
    }
    let timeout = Duration::from_secs(CLIENT_CONNECT_TIMEOUT_SECS);
    match tokio::time::timeout(timeout, UnixStream::connect(&sock_path)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(_)) => Err(ClientError::NoService),
        Err(_) => Err(ClientError::NoService),
    }
}

/// Send a command with no parameters and return the final result body.
///
/// Returns `Ok(None)` when the final has no result body (e.g. `point remove`).
pub async fn call_simple(data_dir: &Path, cmd: &str) -> Result<Option<Vec<u8>>, ClientError> {
    call_with_params(data_dir, cmd, &[]).await
}

/// Send a command with CBOR-encoded parameters and return the final result.
///
/// The wait for the reply is bounded by [`CLIENT_REPLY_TIMEOUT_SECS`].
/// A service that accepts the connection and never answers produces
/// [`ClientError::NoReply`].
pub async fn call_with_params(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
) -> Result<Option<Vec<u8>>, ClientError> {
    let stream = connect(data_dir).await?;
    let deadline = Duration::from_secs(CLIENT_REPLY_TIMEOUT_SECS);
    match tokio::time::timeout(deadline, exchange(stream, cmd, params)).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::NoReply(CLIENT_REPLY_TIMEOUT_SECS)),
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
        let msg: ServerMsg = read_msg(&mut reader).await.map_err(|e| match e {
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

/// Send a command and receive the update + final, with an input step.
///
/// This is used for `access allow`: the service sends an update with the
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
    // pairing stream deadline.
    let msg: ServerMsg = read_bounded(&mut reader, PAIR_STREAM_READ_TIMEOUT_SECS).await?;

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

    // Read the final. The wait carries the pairing stream deadline.
    let msg: ServerMsg = read_bounded(reader, PAIR_STREAM_READ_TIMEOUT_SECS).await?;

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
/// The wait is bounded by [`PAIR_STREAM_READ_TIMEOUT_SECS`]. A service
/// that holds the connection open and never answers produces
/// [`ClientError::NoReply`]. Use [`read_first_server_msg`] for the
/// first message of the pairing stream: that one waits for the whole
/// outbound flow and carries a longer deadline.
pub async fn read_server_msg(
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<ServerMsg, ClientError> {
    read_bounded(reader, PAIR_STREAM_READ_TIMEOUT_SECS).await
}

/// Read the first server message of the pairing stream.
///
/// The wait is bounded by [`PAIR_STREAM_FIRST_READ_TIMEOUT_SECS`].
pub async fn read_first_server_msg(
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<ServerMsg, ClientError> {
    read_bounded(reader, PAIR_STREAM_FIRST_READ_TIMEOUT_SECS).await
}

/// Read one server message with the given deadline in seconds.
async fn read_bounded(
    reader: &mut tokio::net::unix::OwnedReadHalf,
    deadline_secs: u64,
) -> Result<ServerMsg, ClientError> {
    let deadline = Duration::from_secs(deadline_secs);
    match tokio::time::timeout(deadline, read_msg(reader)).await {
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

    /// The pairing stream deadline must stay at or above the sum of the
    /// two service-side windows. A shorter deadline would cut a
    /// legitimate pairing flow before the service closes it.
    ///
    /// Falsification: set `PAIR_STREAM_READ_TIMEOUT_SECS` to 120 -> RED.
    #[test]
    fn pair_stream_deadline_covers_the_service_windows() {
        let windows = lptr_trust::pairing::PENDING_WINDOW_SECS
            + lptr_trust::pairing::VERIFICATION_WINDOW_SECS;
        assert!(
            PAIR_STREAM_READ_TIMEOUT_SECS >= windows,
            "the pairing stream deadline ({PAIR_STREAM_READ_TIMEOUT_SECS} s) must cover \
             the pending window plus the verification window ({windows} s)"
        );
    }

    /// The first read of the pairing stream waits for the whole
    /// outbound pair flow. The pair handler walks no candidate list, so
    /// the deadline follows the bounds of the pair paths, not the dial
    /// walk budget.
    ///
    /// The overlay path bounds are the overlay dial, the XX handshake,
    /// the read of the target `pair_info`, and the pending window. The
    /// local path replaces the overlay dial with the browse window plus
    /// the TCP connect timeout. The deadline must cover the longer of
    /// the two. A shorter deadline would blame the service while the
    /// human on the target still decides.
    ///
    /// Falsification: set `PAIR_STREAM_FIRST_READ_TIMEOUT_SECS` to the
    /// later-read value (180) -> RED. Raise
    /// `lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS` to 90 -> RED.
    #[test]
    fn pair_stream_first_read_deadline_covers_the_whole_flow() {
        // The part that both pair paths share: the handshake, the first
        // read of the target `pair_info`, and the pending window.
        let after_dial = lptr_secure::HANDSHAKE_TIMEOUT_SECS
            + lptr_trust::wire::READ_TIMEOUT_SECS
            + lptr_trust::pairing::PENDING_WINDOW_SECS;
        // The overlay path: one bounded dial through the stack.
        let overlay = lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS + after_dial;
        // The local path: one browse window, then one TCP connect.
        let local =
            lptr_transport::BROWSE_WINDOW_SECS + lptr_transport::CONNECT_TIMEOUT_SECS + after_dial;
        let flow = overlay.max(local);
        assert!(
            PAIR_STREAM_FIRST_READ_TIMEOUT_SECS >= flow,
            "the first-read deadline ({PAIR_STREAM_FIRST_READ_TIMEOUT_SECS} s) must cover \
             the longer pair path: the overlay path ({overlay} s) and the local path \
             ({local} s)"
        );
    }

    /// The simple call deadline must stay above the longest legitimate
    /// service-side wait of a simple command.
    ///
    /// `point ping` holds the longest path. It runs the dial walk, then
    /// the XX handshake on the connected stream, then the ping probes.
    /// Each probe carries its own reply timeout, and the handler waits
    /// one interval between two probes. All four bounds add up.
    /// `point paths` runs the same dial path with one probe, so the ping
    /// path covers it. A network join runs alone under its own deadline.
    ///
    /// Falsification: set `CLIENT_REPLY_TIMEOUT_SECS` to 20 -> RED.
    /// Raise `lptr_daemon::PING_PROBE_TIMEOUT_SECS` to 9, so the ping
    /// path sums to 94 -> RED.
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
        let ping = lptr_daemon::DIAL_WALK_DEADLINE.as_secs()
            + lptr_secure::HANDSHAKE_TIMEOUT_SECS
            + probes
            + intervals;
        assert!(
            CLIENT_REPLY_TIMEOUT_SECS > ping,
            "the reply deadline ({CLIENT_REPLY_TIMEOUT_SECS} s) must stay above \
             the complete ping path: the dial walk budget, the handshake, \
             the probe timeouts, and the probe intervals ({ping} s)"
        );
    }
}
