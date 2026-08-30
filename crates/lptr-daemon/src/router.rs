//! Command router for IPC requests.
//!
//! The router matches the command name from the request envelope and
//! dispatches to the correct handler. Each handler decodes the typed
//! params, runs the logic, and returns a server message.

use crate::{Daemon, filter_paired, format_unix_time, transport_error_to_info, trust_error_to_ipc};
use lptr_identity::DeviceId;
use lptr_identity::device_id::MIN_PREFIX_LEN;
use lptr_ipc::*;
use lptr_trust::pairing::Direction;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::time::Duration;

/// Route one IPC request to the correct handler.
///
/// Returns the server message to send as the final reply. The discover
/// handler runs the blocking browse on a separate thread.
pub async fn route(daemon: &Daemon, cmd: &str, params: &[u8]) -> ServerMsg {
    match cmd {
        CMD_STATUS => handle_status(daemon),
        CMD_SERVICE_INFO => handle_service_info(daemon),
        CMD_SELF => handle_self(daemon),
        CMD_DISCOVER => handle_discover(daemon, params).await,
        CMD_PING => handle_ping(daemon, params),
        CMD_PATHS => handle_paths(daemon, params),
        // CMD_PAIR_REQUEST is handled inline in ipc_server (streaming flow).
        CMD_PAIR_STATUS => handle_pair_status(daemon, params),
        CMD_PAIR_CANCEL => handle_pair_cancel(daemon, params),
        CMD_ACCESS_REQUESTS => handle_access_requests(daemon),
        CMD_ACCESS_DENY => handle_access_deny(daemon, params),
        CMD_POINT_LIST => handle_point_list(daemon),
        CMD_POINT_REMOVE => handle_point_remove(daemon, params),
        _ => {
            let mut args = BTreeMap::new();
            args.insert("cmd".to_string(), cmd.to_string());
            ServerMsg::err(IpcError::with_args(
                ERR_UNKNOWN_COMMAND,
                "error-unknown-command",
                args,
            ))
        }
    }
}

/// Check the request version. Returns an error message when the version
/// does not match, or `None` when it matches.
pub fn check_version(v: u32) -> Option<ServerMsg> {
    if v != PROTOCOL_VERSION {
        let mut args = BTreeMap::new();
        args.insert("client_v".to_string(), v.to_string());
        args.insert("server_v".to_string(), PROTOCOL_VERSION.to_string());
        return Some(ServerMsg::err(IpcError::with_args(
            ERR_VERSION_MISMATCH,
            "error-version-mismatch",
            args,
        )));
    }
    None
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Handle the `status` command.
fn handle_status(daemon: &Daemon) -> ServerMsg {
    let result = daemon.status_result();
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `service_info` command.
fn handle_service_info(daemon: &Daemon) -> ServerMsg {
    let result = daemon.service_info_result();
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `self` command.
fn handle_self(daemon: &Daemon) -> ServerMsg {
    let info = daemon.self_info();
    match encode_result(&info) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `discover` command.
///
/// The blocking browse runs on a separate thread to avoid blocking the
/// async runtime.
async fn handle_discover(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let dp: DiscoverParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if dp.network != "local" {
        let mut args = BTreeMap::new();
        args.insert("detail".to_string(), dp.network);
        return ServerMsg::err(IpcError::with_args(
            "transport_error",
            "error-transport-unknown-network",
            args,
        ));
    }

    let device_id = daemon.identity().device_id().clone();
    let paired = daemon.paired_ids();

    // Run the blocking browse on a plain thread. The browse_once function
    // creates its own tokio runtime internally, so it must not run on a
    // tokio worker or spawn_blocking thread (which have a runtime handle).
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let browse_duration = Duration::from_secs(lptr_transport::BROWSE_WINDOW_SECS);
        let result = lptr_transport::dnssd::browse_once(&device_id, browse_duration);
        let _ = tx.send(result);
    });
    let browse_result = rx.await;

    match browse_result {
        Ok(Ok(points)) => {
            let infos: Vec<DiscoveredPointInfo> = points
                .into_iter()
                .filter(|p| p.target_capable)
                .filter(|p| filter_paired(&p.device_id, &paired))
                .map(|p| {
                    let ordered = lptr_transport::local::order_addresses(&p.addrs);
                    DiscoveredPointInfo {
                        device_id: p.device_id.full(),
                        short_id: p.device_id.short(),
                        addrs: ordered.iter().map(|a| a.to_string()).collect(),
                        port: p.port,
                        target_capable: p.target_capable,
                    }
                })
                .collect();
            let result = DiscoverResult { points: infos };
            match encode_result(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Ok(Err(e)) => {
            let info = transport_error_to_info(&e);
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), info.detail);
            args.insert("kind".to_string(), format!("{:?}", info.kind));
            if let Some(port) = info.port {
                args.insert("port".to_string(), port.to_string());
            }
            ServerMsg::err(IpcError::with_args(
                "transport_error",
                "error-transport",
                args,
            ))
        }
        Err(e) => internal_error(&format!("browse thread: {e}")),
    }
}

/// Handle the `ping` command.
fn handle_ping(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    // Check if the target is paired.
    if let Ok(ts) = daemon.trust_store().lock() {
        let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
        if DeviceId::resolve_prefix(&pp.point, &known).is_ok() {
            // The peer is paired but no live session exists yet.
            return ServerMsg::err(IpcError::simple("no_session", "error-no-session"));
        }
    }

    ServerMsg::err(IpcError::simple(ERR_NOT_PAIRED, "error-not-paired"))
}

/// Handle the `paths` command.
fn handle_paths(_daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    ServerMsg::err(IpcError::simple(ERR_NOT_PAIRED, "error-not-paired"))
}

/// Handle the `pair_status` command.
fn handle_pair_status(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ps: PairStatusParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    let mgr = match daemon.pairing_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    let req = match ps.id.as_deref() {
        Some(rid) => mgr.find(rid),
        None => mgr.current_or_recent(),
    };

    match req {
        Some(r) => {
            let info = PairStatusInfo {
                id: r.id_hex(),
                peer_short_id: r.peer.short(),
                peer_name: r.claimed_name.clone(),
                state: r.state.to_string(),
                remaining_secs: r.remaining().as_secs(),
                direction: match r.direction {
                    Direction::Outbound => "outbound".to_string(),
                    Direction::Inbound => "inbound".to_string(),
                },
            };
            match encode_result(&info) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        None => {
            let mut args = BTreeMap::new();
            args.insert("id".to_string(), ps.id.unwrap_or_default());
            ServerMsg::err(IpcError::with_args(
                ERR_REQUEST_NOT_FOUND,
                "error-request-not-found",
                args,
            ))
        }
    }
}

/// Handle the `pair_cancel` command.
fn handle_pair_cancel(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    let mut mgr = match daemon.pairing_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    match mgr.cancel(&ip.id) {
        Ok(_dir) => {
            let info = PairEndedInfo {
                id: ip.id,
                state: "cancelled".to_string(),
            };
            match encode_result(&info) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Err(e) => ServerMsg::err(trust_error_to_ipc(e)),
    }
}

/// Handle the `access_requests` command.
fn handle_access_requests(daemon: &Daemon) -> ServerMsg {
    let mgr = match daemon.pairing_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    let requests: Vec<AccessRequestInfo> = mgr
        .inbound_requests()
        .iter()
        .map(|r| AccessRequestInfo {
            id: r.id_hex(),
            peer_short_id: r.peer.short(),
            peer_name: r.claimed_name.clone(),
            remaining_secs: r.remaining().as_secs(),
        })
        .collect();

    let list = AccessRequestsList { requests };
    match encode_result(&list) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `access_deny` command.
fn handle_access_deny(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    let mut mgr = match daemon.pairing_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    match mgr.deny(&ip.id) {
        Ok(()) => {
            let info = PairEndedInfo {
                id: ip.id,
                state: "denied".to_string(),
            };
            match encode_result(&info) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Err(e) => ServerMsg::err(trust_error_to_ipc(e)),
    }
}

/// Handle the `point_list` command.
fn handle_point_list(daemon: &Daemon) -> ServerMsg {
    let ts = match daemon.trust_store().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    let sessions = daemon.sessions().lock().ok();

    let points: Vec<PairedPointInfo> = ts
        .peers()
        .map(|r| {
            let last_seen = format_unix_time(r.last_seen);
            let online = sessions
                .as_ref()
                .map(|st| st.get(&r.device_id).is_some())
                .unwrap_or(false);
            PairedPointInfo {
                short_id: r.device_id.short(),
                name: r.display_name.clone(),
                online,
                network: if online {
                    "local".to_string()
                } else {
                    String::new()
                },
                last_seen,
            }
        })
        .collect();

    let result = PointListResult { points };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `point_remove` command.
fn handle_point_remove(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    let mut ts = match daemon.trust_store().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
    match DeviceId::resolve_prefix(&pp.point, &known) {
        Ok(idx) => {
            let id = known[idx].clone();
            match ts.remove(&id) {
                Ok(Some(_)) => {
                    // Close any live session for the removed peer.
                    if let Ok(mut st) = daemon.sessions().lock() {
                        st.remove(&id);
                    }
                    ServerMsg::ok_empty()
                }
                Ok(None) => ServerMsg::err(IpcError::simple(ERR_NOT_PAIRED, "error-not-paired")),
                Err(e) => {
                    let mut args = BTreeMap::new();
                    args.insert("detail".to_string(), e.to_string());
                    ServerMsg::err(IpcError::with_args("io_error", "error-io", args))
                }
            }
        }
        Err(_) => ServerMsg::err(IpcError::simple(ERR_NOT_PAIRED, "error-not-paired")),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode typed params from embedded CBOR bytes.
fn decode_params<T: DeserializeOwned>(params: &[u8]) -> Result<T, ServerMsg> {
    if params.is_empty() {
        // Some commands have no params.  Try decoding an empty map.
        // If that fails, try unit.
        match decode_body::<T>(&[0xA0]) {
            Ok(v) => return Ok(v),
            Err(_) => {
                return Err(ServerMsg::err(IpcError::simple(
                    "invalid_params",
                    "error-invalid-params",
                )));
            }
        }
    }
    decode_body::<T>(params)
        .map_err(|_| ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params")))
}

/// Encode a result value as CBOR bytes.
fn encode_result<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    encode_body(value).map_err(|e| e.to_string())
}

/// Build an internal error final.
fn internal_error(detail: &str) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail.to_string());
    ServerMsg::err(IpcError::with_args(
        "internal_error",
        "error-internal",
        args,
    ))
}

/// Validate a point prefix argument and return an IPC error on failure.
fn validate_point_prefix(prefix: &str) -> Option<IpcError> {
    if prefix.is_empty() {
        return Some(IpcError::simple(ERR_PREFIX_EMPTY, "error-prefix-empty"));
    }
    let char_count = prefix.chars().count();
    if char_count > lptr_identity::device_id::FULL_LEN {
        let mut args = BTreeMap::new();
        args.insert("len".to_string(), char_count.to_string());
        args.insert(
            "max".to_string(),
            lptr_identity::device_id::FULL_LEN.to_string(),
        );
        return Some(IpcError::with_args(
            ERR_PREFIX_TOO_LONG,
            "error-prefix-too-long",
            args,
        ));
    }
    if char_count < MIN_PREFIX_LEN {
        let mut args = BTreeMap::new();
        args.insert("len".to_string(), char_count.to_string());
        args.insert("min".to_string(), MIN_PREFIX_LEN.to_string());
        return Some(IpcError::with_args(
            ERR_PREFIX_TOO_SHORT,
            "error-prefix-too-short",
            args,
        ));
    }
    let valid_base32 = prefix
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'2'..=b'7'));
    if !valid_base32 {
        return Some(IpcError::simple(
            ERR_PREFIX_NOT_BASE32,
            "error-prefix-not-base32",
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version mismatch returns an error naming both versions and the
    /// restart hint.
    #[test]
    fn version_mismatch_returns_error() {
        let result = check_version(999);
        assert!(result.is_some(), "version mismatch must return an error");
        let msg = result.unwrap();
        match msg {
            ServerMsg::Final {
                ok: false,
                error: Some(e),
                ..
            } => {
                assert_eq!(e.code, ERR_VERSION_MISMATCH);
                assert!(e.args.contains_key("client_v"));
                assert!(e.args.contains_key("server_v"));
            }
            _ => panic!("expected error final"),
        }
    }

    /// The correct version passes.
    #[test]
    fn version_match_passes() {
        let result = check_version(PROTOCOL_VERSION);
        assert!(result.is_none(), "correct version must pass");
    }

    /// An unknown command returns an error naming the command.
    #[tokio::test]
    async fn unknown_command_returns_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = crate::Daemon::start(tmp.path().to_path_buf()).expect("daemon start");
        let msg = route(&daemon, "nonexistent_cmd", &[]).await;
        match msg {
            ServerMsg::Final {
                ok: false,
                error: Some(e),
                ..
            } => {
                assert_eq!(e.code, ERR_UNKNOWN_COMMAND);
                assert_eq!(
                    e.args.get("cmd").map(|s| s.as_str()),
                    Some("nonexistent_cmd")
                );
            }
            _ => panic!("expected error final"),
        }
    }
}
