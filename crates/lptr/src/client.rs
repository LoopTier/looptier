//! IPC client connector.
//!
//! The client connects to the service over a Unix domain socket and
//! exchanges one command per connection.

use lptr_ipc::*;
use std::path::Path;
use tokio::net::UnixStream;
use tokio::time::Duration;

/// Errors from the IPC client.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No service is running. The error message names `lptr service run`.
    #[error("no service is running. Start one with: lptr service run")]
    NoService,

    /// The connection was lost while the client waited for a reply.
    #[error("lost connection to the service")]
    LostConnection,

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
pub async fn call_with_params(
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
) -> Result<Option<Vec<u8>>, ClientError> {
    let stream = connect(data_dir).await?;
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

    // Read messages until we get the first update (cards) or a final.
    let msg: ServerMsg = read_msg(&mut reader).await.map_err(|e| match e {
        CodecError::ConnectionClosed => ClientError::LostConnection,
        other => ClientError::Protocol(other.to_string()),
    })?;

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

    // Read the final.
    let msg: ServerMsg = read_msg(reader).await.map_err(|e| match e {
        CodecError::ConnectionClosed => ClientError::LostConnection,
        other => ClientError::Protocol(other.to_string()),
    })?;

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
pub async fn read_server_msg(
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<ServerMsg, ClientError> {
    read_msg(reader).await.map_err(|e| match e {
        CodecError::ConnectionClosed => ClientError::LostConnection,
        other => ClientError::Protocol(other.to_string()),
    })
}
