//! Unix domain socket IPC server.
//!
//! The server binds `<data-dir>/lptr.sock`, accepts one command per
//! connection, and routes to the handler. It enforces peer UID checks,
//! connection caps, pre-request timeouts, and bounded writes.

use crate::{Daemon, DaemonError, router};
use lptr_ipc::*;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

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
                tracing::warn!("IPC connection error: {e}");
            }
            active.fetch_sub(1, Ordering::Relaxed);
            drop(permit);
        });
    }
}

/// Timeout for a single reply write in seconds. A stalled reader that
/// cannot accept data within this window causes that connection to close.
/// Other connections are unaffected.
const WRITE_STALL_TIMEOUT_SECS: u64 = 10;

/// Write one length-prefixed message to a writer with a per-write stall
/// timeout. The size cap is enforced by [`encode_frame`] (which rejects
/// payloads above [`MAX_MESSAGE_SIZE`]).
///
/// Returns `CodecError` when the message exceeds the protocol cap or
/// when the write stalls beyond [`WRITE_STALL_TIMEOUT_SECS`].
async fn timed_write_msg<T: serde::Serialize>(
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    value: &T,
) -> Result<(), CodecError> {
    let frame = encode_frame(value)?;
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

/// Handle one request-reply exchange on an IPC connection.
async fn handle_one_request(
    daemon: &Daemon,
    stream: UnixStream,
    timeout_secs: u64,
) -> Result<(), CodecError> {
    let timeout = tokio::time::Duration::from_secs(timeout_secs);

    let (mut reader, mut writer) = stream.into_split();

    let request: ClientMsg = match tokio::time::timeout(timeout, read_msg(&mut reader)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(CodecError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pre-request timeout",
            )));
        }
    };

    match request {
        ClientMsg::Request { v, cmd, params } => {
            if let Some(err_msg) = router::check_version(v) {
                timed_write_msg(&mut writer, &err_msg).await?;
                return Ok(());
            }

            if cmd == CMD_ACCESS_ALLOW {
                handle_access_allow_flow(daemon, &params, &mut reader, &mut writer).await?;
            } else if cmd == CMD_PAIR_REQUEST {
                handle_pair_request_flow(daemon, &params, &mut reader, &mut writer).await?;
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

/// Handle the `access_allow` command with the card/pick exchange.
///
/// 1. Decode the params (request ID).
/// 2. Call the pairing manager to start verification and get the cards.
/// 3. Send an update with the cards.
/// 4. Read an input with the pick.
/// 5. Validate the pick and send the final.
async fn handle_access_allow_flow(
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

    // Start verification and get the cards. The lock guard must not
    // span an await point, so we compute the result synchronously and
    // drop the guard before any write.
    enum AllowOutcome {
        Ok(Vec<Vec<u8>>, u64),
        LockFailed,
        TrustErr(IpcError),
    }
    let outcome = {
        let lock = daemon.pairing_manager().lock();
        match lock {
            Err(_) => AllowOutcome::LockFailed,
            Ok(mut mgr) => match mgr.allow(&ip.id) {
                Ok((_triple, cards_arr, _true_index)) => {
                    let cards: Vec<Vec<u8>> = cards_arr.iter().map(|c| c.to_vec()).collect();
                    let remaining = lptr_trust::pairing::VERIFICATION_WINDOW_SECS;
                    AllowOutcome::Ok(cards, remaining)
                }
                Err(e) => AllowOutcome::TrustErr(crate::trust_error_to_ipc(e)),
            },
        }
    }; // guard dropped here
    let (cards, remaining_secs) = match outcome {
        AllowOutcome::Ok(cards, remaining) => (cards, remaining),
        AllowOutcome::LockFailed => {
            let reply = ServerMsg::err(IpcError::simple("internal_error", "error-internal"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
        AllowOutcome::TrustErr(err) => {
            timed_write_msg(writer, &ServerMsg::err(err)).await?;
            return Ok(());
        }
    };

    // Send the cards as an update.
    let card_result = AccessAllowResult {
        id: ip.id.clone(),
        cards,
        remaining_secs,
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

    // Read the pick input with a timeout (verification window).
    let pick_timeout =
        tokio::time::Duration::from_secs(lptr_trust::pairing::VERIFICATION_WINDOW_SECS);
    let input: ClientMsg = match tokio::time::timeout(pick_timeout, read_msg(reader)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(_)) | Err(_) => {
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
                let reply =
                    ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
                timed_write_msg(writer, &reply).await?;
                return Ok(());
            }
        },
        _ => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-expected-input"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Validate the pick. Drop the lock guard before any await.
    let pick_result = {
        match daemon.pairing_manager().lock() {
            Err(_) => Err(IpcError::simple("internal_error", "error-internal")),
            Ok(mut mgr) => match mgr.validate_pick(&ip.id, pick) {
                Ok(correct) => Ok(correct),
                Err(e) => Err(crate::trust_error_to_ipc(e)),
            },
        }
    };

    match pick_result {
        Ok(correct) => {
            let result = AccessPickResult { correct, id: ip.id };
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
        }
        Err(err) => {
            timed_write_msg(writer, &ServerMsg::err(err)).await?;
        }
    }

    Ok(())
}

/// Cancel exactly the outbound pairing slot identified by `id` on a
/// client disconnect. When `id` is `None` (no outbound was registered
/// yet), this function does nothing. It never uses `current_or_recent`
/// so it cannot hit an unrelated inbound request.
fn cancel_on_disconnect(
    mgr: &Arc<std::sync::Mutex<lptr_trust::pairing::PairingManager>>,
    id: Option<&str>,
) {
    if let Some(id) = id
        && let Ok(mut m) = mgr.lock()
    {
        let _ = m.cancel(id);
    }
}

/// Handle the `pair_request` command.
///
/// The service drives the full outbound pairing flow:
///
/// 1. Resolve the target from discovery (blocking browse on a thread).
/// 2. Connect to the target over TCP (with a timeout).
/// 3. Run the XX handshake with the service identity.
/// 4. Drive `run_initiator` in a `select!` loop, streaming the emoji
///    triple as an update the moment it arrives and detecting client
///    disconnect.
/// 5. Send the final result (paired, denied, failed, timed out).
async fn handle_pair_request_flow(
    daemon: &Daemon,
    params: &[u8],
    reader: &mut tokio::net::unix::OwnedReadHalf,
    writer: &mut (impl tokio::io::AsyncWriteExt + Unpin),
) -> Result<(), CodecError> {
    let pp: PairRequestParams = match decode_body(params) {
        Ok(v) => v,
        Err(_) => {
            let reply = ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Check if the target is already paired. Drop the guard before await.
    let already_paired = {
        daemon
            .trust_store()
            .lock()
            .ok()
            .map(|ts| {
                let known: Vec<lptr_identity::DeviceId> =
                    ts.peers().map(|p| p.device_id.clone()).collect();
                lptr_identity::DeviceId::resolve_prefix(&pp.point, &known).is_ok()
            })
            .unwrap_or(false)
    };
    if already_paired {
        let reply = ServerMsg::err(IpcError::simple(ERR_ALREADY_PAIRED, "error-already-paired"));
        timed_write_msg(writer, &reply).await?;
        return Ok(());
    }

    // Discover the target on a separate thread (browse_once creates its
    // own runtime).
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
    let mut tcp_stream =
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

    // Run the XX handshake with the service's identity.
    let local_secret: Zeroizing<[u8; 32]> = Zeroizing::new(*daemon.identity().secret_key_bytes());
    let xx = match lptr_secure::handshake::xx_initiate(&mut tcp_stream, &local_secret, &target_id)
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            let code = match e {
                lptr_secure::SecureError::PeerBindingMismatch => ERR_PEER_BINDING_MISMATCH,
                _ => "handshake_error",
            };
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            let reply = ServerMsg::err(IpcError::with_args(code, "error-handshake", args));
            timed_write_msg(writer, &reply).await?;
            return Ok(());
        }
    };

    // Run the initiator pairing flow. Use an mpsc channel so the triple
    // update can be delivered to the IPC client while the flow is still
    // running (the old oneshot + try_recv delivered it only after the
    // flow completed, defeating the live emoji comparison).
    let local_pub = *daemon.identity().public_key_bytes();
    let local_name = daemon.identity().display_name().to_string();
    let mgr = Arc::clone(daemon.pairing_manager());

    let (triple_tx, mut triple_rx) = tokio::sync::mpsc::channel::<(String, [u8; 3])>(1);

    let flow_fut = lptr_trust::wire::run_initiator(
        &mut tcp_stream,
        xx,
        &target_id,
        &local_name,
        &local_pub,
        &mgr,
        |request_id, triple| {
            let _ = triple_tx.try_send((request_id.to_string(), *triple));
        },
    );
    tokio::pin!(flow_fut);

    // A one-byte read buffer to detect client disconnect.
    let mut eof_buf = [0u8; 1];

    // The request ID received from the initiator flow. Set when the
    // triple arrives. Used to cancel exactly that outbound slot on
    // disconnect (never current_or_recent, which could hit an
    // unrelated inbound request).
    let mut outbound_request_id: Option<String> = None;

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
                        outbound_request_id = Some(req_id.clone());
                        let update = PairRequestUpdate {
                            id: req_id,
                            phase: "verifying".to_string(),
                            triple: Some(triple.to_vec()),
                            remaining_secs: lptr_trust::pairing::VERIFICATION_WINDOW_SECS,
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
                        tracing::warn!("IPC client disconnected during pair request");
                        break None;
                    }
                    Ok(_) => {
                        tracing::warn!("unexpected data from IPC client during pair request");
                        break None;
                    }
                }
            }
        }
    };

    let initiator_result = match initiator_result {
        Some(r) => r,
        None => {
            // Client disconnected. Cancel exactly the outbound slot
            // that this flow registered (if any). A flow that never
            // reached create_outbound has nothing to cancel and the
            // slot self-expires. Never use current_or_recent here: it
            // could hit an unrelated inbound pending request.
            cancel_on_disconnect(&mgr, outbound_request_id.as_deref());
            return Ok(());
        }
    };

    // Send the final result.
    match initiator_result {
        Ok(result) => {
            let pr = PairRequestResult {
                id: result.request_id.clone(),
                peer_short_id: target_id.short(),
                paired: result.paired,
                state: if result.paired {
                    "paired".to_string()
                } else {
                    "failed".to_string()
                },
            };
            match encode_body(&pr) {
                Ok(body) => timed_write_msg(writer, &ServerMsg::ok_result(body)).await?,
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
                    .await?;
                }
            }
        }
        Err(e) => {
            let reply = ServerMsg::err(crate::trust_error_to_ipc(e));
            timed_write_msg(writer, &reply).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// A client disconnect during the pair-request flow must not
    /// cancel an unrelated inbound pairing request.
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
        let peer_pk = [99u8; 32];
        let peer_id = lptr_identity::DeviceId::from_public_key(&peer_pk);
        let outcome = lptr_secure::HandshakeOutcome::from_parts([0u8; 32], peer_pk, [0u8; 32]);

        let inbound_id = {
            let mut mgr = daemon.pairing_manager().lock().expect("lock");
            mgr.create_inbound(&peer_id, outcome, "fake-peer")
                .expect("create inbound")
        };

        // Verify the inbound exists.
        {
            let mgr = daemon.pairing_manager().lock().expect("lock");
            assert_eq!(mgr.inbound_requests().len(), 1);
        }

        // Call the production function with no outbound ID.
        cancel_on_disconnect(daemon.pairing_manager(), None);

        // The inbound must still be alive.
        {
            let mgr = daemon.pairing_manager().lock().expect("lock");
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
            let mut mgr = daemon.pairing_manager().lock().expect("lock");
            let _ = mgr.cancel(&inbound_id);
        }
        {
            let mgr = daemon.pairing_manager().lock().expect("lock");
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
}
