//! Command router for IPC requests.
//!
//! The router matches the command name from the request envelope and
//! dispatches to the correct handler. Each handler decodes the typed
//! params, runs the logic, and returns a server message.

use crate::{
    Daemon, DialError, LiveSessionChoice, PathNetwork, SessionCmd, SessionRequest, dial_session_on,
    transport_error_to_info, trust_error_to_ipc,
};
use lptr_identity::DeviceId;
use lptr_identity::device_id::MIN_PREFIX_LEN;
use lptr_ipc::*;
use lptr_trust::link::Direction;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Route one IPC request to the correct handler.
///
/// Returns the server message to send as the final reply. The discover
/// handler runs the blocking browse on a separate thread.
///
/// A command name outside [`REQUEST_KINDS`] gets the unknown-command
/// error before the match. That list is the IPC surface of the Service.
pub async fn route(daemon: &Arc<Daemon>, cmd: &str, params: &[u8]) -> ServerMsg {
    if !REQUEST_KINDS.contains(&cmd) {
        return unknown_command(cmd);
    }
    match cmd {
        CMD_STATUS => handle_status(daemon).await,
        CMD_SERVICE_INFO => handle_service_info(daemon).await,
        CMD_SELF => handle_self(daemon),
        CMD_DISCOVER => handle_discover(daemon, params).await,
        CMD_PING => handle_ping(daemon, params).await,
        CMD_PATHS => handle_paths(daemon, params).await,
        // CMD_CONTROL_REQUEST is handled inline in ipc_server (streaming flow).
        // CMD_TERMINAL_EXEC and CMD_TERMINAL_RESULT are handled inline in
        // ipc_server (streaming reply).
        // CMD_CLIPBOARD_GET, CMD_CLIPBOARD_SET, and CMD_CLIPBOARD_WATCH
        // are handled inline in ipc_server (one clipboard stream each).
        // CMD_TERMINAL_NEW, CMD_TERMINAL_ATTACH, CMD_TERMINAL_LIST,
        // CMD_TERMINAL_SHOW, and CMD_TERMINAL_STOP are handled inline in
        // ipc_server (one terminal stream each).
        // The seven CMD_AGENT_SESSION_* commands are handled inline in
        // ipc_server. Each takes one agent stream. This Point takes two
        // local stream ends.
        CMD_CONTROL_STATUS => handle_control_status(daemon, params),
        CMD_CONTROL_CANCEL => handle_control_cancel(daemon, params),
        CMD_CONTROL_LIST => handle_control_list(daemon),
        CMD_GRANT_REQUESTS => handle_grant_requests(daemon),
        CMD_GRANT_DENY => handle_grant_deny(daemon, params),
        CMD_GRANT_LIST => handle_grant_list(daemon),
        CMD_GRANT_SHOW => handle_grant_show(daemon, params).await,
        CMD_GRANT_REVOKE => handle_grant_revoke(daemon, params).await,
        CMD_POINT_REMOVE => handle_point_remove(daemon, params).await,
        CMD_NETWORK_ADD => handle_network_add(daemon, params).await,
        CMD_NETWORK_LIST => handle_network_list(daemon).await,
        CMD_NETWORK_LOCAL => handle_network_local(daemon).await,
        CMD_NETWORK_SHOW => handle_network_show(daemon, params).await,
        CMD_NETWORK_PEERS => handle_network_peers(daemon, params).await,
        CMD_NETWORK_UP => handle_network_up(daemon, params).await,
        CMD_NETWORK_DOWN => handle_network_down(daemon, params).await,
        CMD_NETWORK_RECONNECT => handle_network_reconnect(daemon, params).await,
        CMD_NETWORK_SET => handle_network_set(daemon, params).await,
        CMD_NETWORK_REMOVE => handle_network_remove(daemon, params).await,
        CMD_NETWORK_LOGOUT => handle_network_logout(daemon, params).await,
        // CMD_NETWORK_LOGIN is handled inline in ipc_server (streaming
        // reply).
        CMD_PROCESS_LIST => handle_process_list(daemon, params).await,
        CMD_PROCESS_SHOW => handle_process_show(daemon, params).await,
        CMD_PROCESS_STOP => handle_process_stop(daemon, params).await,
        // The IPC server serves the agent commands before the router. The
        // arms keep a direct call of the router on the same path.
        CMD_AGENT_LIST | CMD_AGENT_SHOW | CMD_AGENT_ADD | CMD_AGENT_SET | CMD_AGENT_REMOVE => {
            crate::agent::handle_command(daemon, cmd, params).await
        }
        _ => unknown_command(cmd),
    }
}

/// Build the reply for a command name that the router does not serve.
///
/// The reply names the command, so the user sees which name failed.
pub(crate) fn unknown_command(cmd: &str) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("cmd".to_string(), cmd.to_string());
    ServerMsg::err(IpcError::with_args(
        ERR_UNKNOWN_COMMAND,
        "error-unknown-command",
        args,
    ))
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
///
/// The process count equals the number of rows of `process list`. The
/// handler thus brings the mirror of the local holder up to date first, as
/// the list does. It never starts a holder.
async fn handle_status(daemon: &Daemon) -> ServerMsg {
    daemon.terminal().refresh_mirror().await;
    let result = daemon.status_result();
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The bound of the mirror refresh before a `service_info` answer.
///
/// The probe of `service status` waits 2 s for the answer. A holder that
/// does not answer in this bound thus leaves the answer in time.
pub const SERVICE_INFO_REFRESH_BOUND: Duration = Duration::from_millis(500);

/// Handle the `service_info` command.
///
/// The answer names the build of the running holder. After a restart of
/// the Service, no feed runs yet. The handler thus brings the mirror up
/// to date first, as `status` does. The refresh has the bound
/// [`SERVICE_INFO_REFRESH_BOUND`]. The answer then names the build that
/// the mirror holds. The refresh never starts a holder.
async fn handle_service_info(daemon: &Daemon) -> ServerMsg {
    let _ = tokio::time::timeout(
        SERVICE_INFO_REFRESH_BOUND,
        daemon.terminal().refresh_mirror(),
    )
    .await;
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
///
/// Every reported Point carries its link direction. A local advert
/// names the Device ID of the Point, so the record lookup runs on that
/// value. An overlay peer names an address alone.
/// [`crate::ipc_server::resolve_overlay_device`] then reads the Device
/// ID of that address. It reads an open Session or a route hint. The
/// command opens no connection.
///
/// The list holds every Point that the browse reports. A Point that
/// only controls sends the target mark 0. The list holds that Point
/// too. The target mark stops a control request, and it stops no
/// list.
async fn handle_discover(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let dp: DiscoverParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    // Overlay discover: list the stack's peers as candidates.
    if dp.network != "local" {
        let profile = {
            let reg = match daemon.network_registry().lock() {
                Ok(g) => g,
                Err(_) => return internal_error("lock poisoned"),
            };
            reg.find_by_name(&dp.network)
        };
        let profile = match profile {
            Some(p) => p,
            None => {
                let mut args = BTreeMap::new();
                args.insert("detail".to_string(), dp.network);
                return ServerMsg::err(IpcError::with_args(
                    ERR_UNKNOWN_NETWORK,
                    "error-unknown-network-name",
                    args,
                ));
            }
        };
        if profile.network_type == crate::network::NetworkType::Tailcat {
            return tailcat_discover(daemon, &profile.id).await;
        }
        // Get the peers from the stack. The _sync call blocks, so run
        // it on a blocking thread.
        let stack_clone = daemon
            .overlay_state()
            .lock()
            .ok()
            .and_then(|os| os.stacks.get(&profile.id).cloned());
        let peers = match stack_clone {
            Some(stack) => tokio::task::spawn_blocking(move || stack.peers_sync())
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let directions = daemon.link_directions();
        let points: Vec<DiscoveredPointInfo> = peers
            .into_iter()
            // A peer without an overlay address is no dial candidate.
            .filter(|p| !p.address.is_empty())
            .map(|p| {
                let link =
                    crate::ipc_server::resolve_overlay_device(daemon, &profile.id, &p.address)
                        .and_then(|device| directions.get(&device.full()).copied())
                        .unwrap_or_default();
                DiscoveredPointInfo {
                    device_id: String::new(), // No Device ID for overlay peers.
                    short_id: String::new(),
                    addrs: vec![p.address.clone()],
                    port: lptr_transport::DEFAULT_PORT,
                    target_capable: true,
                    link,
                }
            })
            .collect();
        let result = DiscoverResult { points };
        return match encode_result(&result) {
            Ok(body) => ServerMsg::ok_result(body),
            Err(e) => internal_error(&e),
        };
    }

    let device_id = daemon.identity().device_id().clone();
    let directions = daemon.link_directions();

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
                .map(|p| {
                    let ordered = lptr_transport::local::order_addresses(&p.addrs);
                    let full = p.device_id.full();
                    let link = directions.get(&full).copied().unwrap_or_default();
                    DiscoveredPointInfo {
                        device_id: full,
                        short_id: p.device_id.short(),
                        addrs: ordered.iter().map(|a| a.to_string()).collect(),
                        port: p.port,
                        target_capable: p.target_capable,
                        link,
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
///
/// Resolves the target, dials if no live session exists, then sends 4
/// PING probes 1 second apart on the control stream and measures the
/// round-trip time for each.
async fn handle_ping(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    // Resolve the prefix to a linked peer.
    let peer_id = {
        let ts = match daemon.trust_store().lock() {
            Ok(g) => g,
            Err(_) => return internal_error("lock poisoned"),
        };
        let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
        match DeviceId::resolve_prefix(&pp.point, &known) {
            Ok(idx) => known[idx].clone(),
            Err(_) => return ServerMsg::err(IpcError::simple(ERR_NO_LINK, "error-no-link")),
        }
    };

    let network = match resolve_network(daemon, pp.network.as_deref()) {
        Ok(network) => network,
        Err(error) => return ServerMsg::err(error),
    };

    // Get or create a session command channel behind the dial gate.
    // The probes open no stream, so the gate opens before them.
    let (opened, hold) =
        gated_session(daemon, &peer_id, network.as_ref(), crate::DIAL_GATE_WAIT).await;
    drop(hold);
    let cmd_tx = match opened {
        Ok(streams) => streams,
        Err(e) => return dial_error_to_msg(e),
    };

    // Send 4 PING probes, 1 second apart. The sequence number is the
    // number that the user reads. The session task gives each probe its
    // own wire token.
    let probe_count = lptr_secure::PING_PROBE_COUNT;
    let interval = Duration::from_millis(lptr_secure::PING_INTERVAL_MS);
    let mut probes = Vec::with_capacity(probe_count as usize);
    let mut rtts: Vec<u64> = Vec::new();

    for seq in 1..=probe_count {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        daemon.note_probe();
        let send_result = cmd_tx.try_send(SessionCmd::PingProbe { reply: reply_tx });

        if send_result.is_err() {
            // The session task exited or the channel is full.
            probes.push(PingProbeResult {
                seq,
                rtt_us: None,
                error: Some(PingProbeError::ConnectionFailed),
            });
            continue;
        }

        let probe_timeout = Duration::from_secs(crate::PING_PROBE_TIMEOUT_SECS);
        match tokio::time::timeout(probe_timeout, reply_rx).await {
            Ok(Ok(Ok(rtt))) => {
                let us = rtt.as_micros() as u64;
                rtts.push(us);
                probes.push(PingProbeResult {
                    seq,
                    rtt_us: Some(us),
                    error: None,
                });
            }
            Ok(Ok(Err(failure))) => {
                // The dial ended before the first frame of the peer: the
                // listener refused this device, or the connection closed.
                // No session ever carried a frame, so the ping reports
                // that failure and not a probe result.
                return probe_failure_to_msg(failure);
            }
            Ok(Err(_)) => {
                // The session task dropped the reply channel.
                probes.push(PingProbeResult {
                    seq,
                    rtt_us: None,
                    error: Some(PingProbeError::ConnectionFailed),
                });
            }
            Err(_) => {
                // Timeout waiting for PONG.
                probes.push(PingProbeResult {
                    seq,
                    rtt_us: None,
                    error: Some(PingProbeError::Timeout),
                });
            }
        }

        // Wait the interval before the next probe (except after the last).
        if seq < probe_count {
            tokio::time::sleep(interval).await;
        }
    }

    // The failed operation owns only its captured session, never a later replacement.
    if rtts.is_empty()
        && !probes.is_empty()
        && let Err(error) = daemon.invalidate_session(&cmd_tx)
    {
        tracing::debug!(%error, "session invalidation failed");
    }

    // Build the summary.
    let sent = probes.len() as u32;
    let received = rtts.len() as u32;
    let min_us = rtts.iter().copied().min();
    let max_us = rtts.iter().copied().max();
    let avg_us = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<u64>() / rtts.len() as u64)
    };

    let result = PingResultReply {
        probes,
        summary: PingSummary {
            sent,
            received,
            min_us,
            avg_us,
            max_us,
        },
    };

    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The discover list of a Tailcat profile.
///
/// The list holds each linked Point with a saved token in the folder of
/// the profile, with its LINK column. The address is the tunnel address
/// in the token. A Point with no link stays out, also with a saved
/// token. A Tailcat network gives no first contact.
async fn tailcat_discover(daemon: &Daemon, profile_id: &str) -> ServerMsg {
    let dir = match daemon.network_registry().lock() {
        Ok(registry) => registry.data_dir().join("net").join(profile_id),
        Err(_) => return internal_error("lock poisoned"),
    };
    let directions = daemon.link_directions();
    let saved = tokio::task::spawn_blocking(move || crate::network::tailcat::saved_peers(&dir))
        .await
        .unwrap_or_default();
    let points: Vec<DiscoveredPointInfo> = saved
        .into_iter()
        .filter_map(|(id, file)| {
            let full = id.full();
            let link = directions.get(&full).copied()?;
            let address = file.tunnel_address()?;
            Some(DiscoveredPointInfo {
                device_id: full,
                short_id: id.short(),
                addrs: vec![address],
                port: lptr_transport::DEFAULT_PORT,
                target_capable: true,
                link,
            })
        })
        .collect();
    match encode_result(&DiscoverResult { points }) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `paths` command.
///
/// Resolves the target, dials if no live session exists, then returns
/// one Local path row with the peer's address, port, the last measured
/// latency, and the current-path marker. A draining Session of the peer
/// adds its row (see [`mark_draining`]).
async fn handle_paths(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    // Resolve the prefix to a linked peer.
    let peer_id = {
        let ts = match daemon.trust_store().lock() {
            Ok(g) => g,
            Err(_) => return internal_error("lock poisoned"),
        };
        let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
        match DeviceId::resolve_prefix(&pp.point, &known) {
            Ok(idx) => known[idx].clone(),
            Err(_) => return ServerMsg::err(IpcError::simple(ERR_NO_LINK, "error-no-link")),
        }
    };

    let latency = match measure_path(daemon, &peer_id).await {
        Ok(latency) => latency,
        Err(msg) => return msg,
    };
    let model = PathsModel::read(daemon, &peer_id, &mut crate::watch::SnapshotMarks::new(0)).await;
    let result = PathsResult {
        paths: model.rows(latency),
    };

    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Dial one peer behind its gate and read the latency of its Session.
///
/// The path list takes no network: it shows the paths of every
/// network. The probe opens no stream, so the gate opens before it. The
/// call measures one probe when the mux has no recent measurement. The
/// answer is the latency of the Session that the dial found, while that
/// Session is still the active one. A failed dial gives its error final.
pub(crate) async fn measure_path(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
) -> Result<Option<u64>, ServerMsg> {
    let (opened, hold) = gated_session(daemon, peer_id, None, crate::DIAL_GATE_WAIT).await;
    drop(hold);
    let cmd_tx = opened.map_err(dial_error_to_msg)?;

    // Measure one latency probe when the mux has no recent measurement.
    let last_latency_us = {
        let st = daemon.sessions().lock().ok();
        st.as_ref()
            .and_then(|s| s.get(peer_id))
            .filter(|session| session.id() == cmd_tx.id())
            .and_then(|s| s.mux().last_latency())
            .map(|d| d.as_micros() as u64)
    };

    let latency = if let Some(us) = last_latency_us {
        Some(us)
    } else {
        // Send one probe to measure the latency. The session task gives
        // the probe its own wire token.
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let probe_timeout = Duration::from_secs(crate::PING_PROBE_TIMEOUT_SECS);
        daemon.note_probe();
        if cmd_tx
            .try_send(SessionCmd::PingProbe { reply: reply_tx })
            .is_ok()
        {
            match tokio::time::timeout(probe_timeout, reply_rx).await {
                Ok(Ok(Ok(rtt))) => Some(rtt.as_micros() as u64),
                Ok(Ok(Err(failure))) => {
                    // The dial ended before the first frame of the peer.
                    // No path answers, so the reply names the refusal or
                    // the failed dial. A path list would hide it.
                    return Err(probe_failure_to_msg(failure));
                }
                // The task dropped the channel, or the probe timed out.
                Ok(Err(_)) | Err(_) => None,
            }
        } else {
            None
        }
    };

    Ok(latency.filter(|_| {
        daemon.sessions().lock().ok().is_some_and(|table| {
            table
                .get(peer_id)
                .is_some_and(|session| session.id() == cmd_tx.id())
        })
    }))
}

/// The state behind the paths of one peer.
///
/// The one-final `point paths` and its watch build the rows from this
/// state. Each source of the state is one field, so a change event of a
/// source replaces one field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PathsModel {
    /// The first address of the discovery entry, in the dial order, and
    /// its port. `None` when the discovery cache holds no entry.
    pub(crate) local: Option<(String, u16)>,
    /// The path of the active Session of the peer.
    pub(crate) active: Option<crate::watch::SessionPath>,
    /// The path of the draining Session of the peer.
    pub(crate) draining: Option<crate::watch::SessionPath>,
    /// The route hints of the peer, in the order of the hint store.
    pub(crate) hints: Vec<crate::watch::HintRow>,
    /// One row for each Tailcat network that holds a saved token of the
    /// peer. The address is the tunnel address of the peer in the token.
    pub(crate) tailcat: Vec<crate::watch::HintRow>,
}

impl PathsModel {
    /// Read the state of one peer and record the mark of each source.
    ///
    /// Each mark comes under the lock of its source, right after the
    /// state read of that source. The hint read holds the lock of the
    /// route records, so no record writes the file during the read.
    pub(crate) async fn read(
        daemon: &Daemon,
        peer: &DeviceId,
        marks: &mut crate::watch::SnapshotMarks,
    ) -> Self {
        use crate::watch::{SessionPath, Source};
        let hub = daemon.changes();
        let mut model = Self::default();
        if let Ok(table) = daemon.sessions().lock() {
            model.active = table.get(peer).map(SessionPath::of);
            model.draining = table.draining(peer).map(SessionPath::of);
            marks.record(hub, Source::Sessions);
        }
        if let Ok(cache) = daemon.discovery_cache().lock() {
            model.local = cache.get(peer).map(Self::local_of);
            marks.record(hub, Source::Discovery);
        }
        let registry = daemon.network_registry().lock().ok().map(|registry| {
            let tailcat: Vec<String> = registry
                .profiles()
                .iter()
                .filter(|profile| profile.network_type == crate::network::NetworkType::Tailcat)
                .map(|profile| profile.id.clone())
                .collect();
            (registry.data_dir().to_path_buf(), tailcat)
        });
        if let Some((dir, tailcat)) = registry {
            let guard = daemon.route_write().lock().await;
            let device = peer.full();
            let tailcat_dir = dir.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                let hints = crate::network::hints::HintStore::load(&dir);
                crate::watch::hint_rows(&hints, &device)
            })
            .await;
            if let Ok(hints) = loaded {
                model.hints = hints;
                marks.record(hub, Source::Hints);
            }
            drop(guard);
            let peer = peer.clone();
            let rows =
                tokio::task::spawn_blocking(move || tailcat_rows(&tailcat_dir, &tailcat, &peer))
                    .await;
            model.tailcat = rows.unwrap_or_default();
        }
        model
    }

    /// The local candidate of one discovery entry: its first address in
    /// the dial order, and its port.
    pub(crate) fn local_of(point: &lptr_transport::DiscoveredPoint) -> (String, u16) {
        let ordered = lptr_transport::local::order_addresses(&point.addrs);
        let address = ordered.first().map(|a| a.to_string()).unwrap_or_default();
        (address, point.port)
    }

    /// The rows of `point paths`.
    ///
    /// `latency` is the last measured latency of the active Session. The
    /// local row carries it. The local row is active when the active
    /// Session took the local path. A hint row is active when the active
    /// Session took its profile. An active Session of a profile with no
    /// hint gets its own row. A draining Session marks its row.
    pub(crate) fn rows(&self, latency: Option<u64>) -> Vec<PathInfo> {
        // Outer Option: whether a Session exists. Inner Option: the
        // profile ID (None means the Session took the local path).
        let session_profile: Option<Option<&str>> =
            self.active.as_ref().map(|path| path.profile.as_deref());
        let mut paths: Vec<PathInfo> = Vec::new();

        // Local row: include only when a Local candidate exists.
        if let Some((address, port)) = &self.local {
            paths.push(PathInfo {
                network: LOCAL_NETWORK.to_string(),
                address: address.clone(),
                port: *port,
                latency_us: latency,
                active: matches!(session_profile, Some(None)),
                draining: false,
            });
        }

        // Overlay rows from the hint store, using profile IDs.
        for hint in &self.hints {
            paths.push(PathInfo {
                network: hint.profile.clone(),
                address: hint.address.clone(),
                port: hint.port,
                latency_us: None,
                active: session_profile.flatten() == Some(hint.profile.as_str()),
                draining: false,
            });
        }

        // One row for each Tailcat network with a saved token of the peer.
        for row in &self.tailcat {
            paths.push(PathInfo {
                network: row.profile.clone(),
                address: row.address.clone(),
                port: row.port,
                latency_us: None,
                active: session_profile.flatten() == Some(row.profile.as_str()),
                draining: false,
            });
        }

        // A Session can take an overlay profile with no hint, for
        // example an inbound Session. The Session metadata then gives
        // the row, so the path is visible.
        if let Some(Some(active_pid)) = session_profile {
            let already_listed = self
                .hints
                .iter()
                .chain(&self.tailcat)
                .any(|hint| hint.profile == active_pid);
            if !already_listed {
                let (address, port) = self
                    .active
                    .as_ref()
                    .and_then(|path| path.addr.clone())
                    .unwrap_or_default();
                paths.push(PathInfo {
                    network: active_pid.to_string(),
                    address,
                    port,
                    latency_us: None,
                    active: true,
                    draining: false,
                });
            }
        }

        // A draining Session of the peer shows in its own row.
        if let Some(draining) = &self.draining {
            mark_draining(
                &mut paths,
                draining.profile.as_deref(),
                draining.addr.clone(),
            );
        }
        paths
    }
}

/// The Tailcat rows of one peer.
///
/// `profiles` holds the IDs of the Tailcat profiles. A profile gives one
/// row when its folder holds a saved token of the peer. The address of
/// the row is the tunnel address in that token. A profile with no token
/// of the peer gives no row.
fn tailcat_rows(
    data_dir: &std::path::Path,
    profiles: &[String],
    peer: &DeviceId,
) -> Vec<crate::watch::HintRow> {
    profiles
        .iter()
        .filter_map(|profile| {
            let dir = data_dir.join("net").join(profile);
            crate::network::tailcat::peer_address(&dir, peer).map(|address| crate::watch::HintRow {
                profile: profile.clone(),
                address,
                port: lptr_transport::DEFAULT_PORT,
            })
        })
        .collect()
}

/// Mark the row of a draining Session in the paths of a peer.
///
/// `profile` names the network of the Session: nothing for Local.
/// A row of that network that no Session uses reads draining. With no
/// such row, a new row of that network reads draining. Its address comes
/// from a row of the same network, else from the Session. A draining
/// Session takes no new stream, so its row shows no latency.
fn mark_draining(paths: &mut Vec<PathInfo>, profile: Option<&str>, addr: Option<(String, u16)>) {
    let network = profile.unwrap_or("local");
    if let Some(row) = paths
        .iter_mut()
        .find(|row| row.network == network && !row.active && !row.draining)
    {
        row.draining = true;
        row.latency_us = None;
        return;
    }
    let (address, port) = match (paths.iter().find(|row| row.network == network), addr) {
        (Some(row), _) => (row.address.clone(), row.port),
        (None, Some(addr)) => addr,
        (None, None) => (String::new(), 0),
    };
    paths.push(PathInfo {
        network: network.to_string(),
        address,
        port,
        latency_us: None,
        active: false,
        draining: true,
    });
}

/// Handle the `control_status` command.
fn handle_control_status(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ps: ControlStatusParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    let mgr = match daemon.link_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    let req = match ps.id.as_deref() {
        Some(rid) => mgr.find(rid),
        None => mgr.current_or_recent(),
    };

    match req {
        Some(r) => {
            let info = ControlStatusInfo {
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

/// Handle the `control_cancel` command.
///
/// For outbound requests: signals the running `handle_control_request_flow`
/// to send `LinkCancel` on the link stream and abort the flow. The
/// flow task handles the wire message; this handler only transitions the
/// link manager state.
///
/// For inbound requests: transitions the state to Cancelled. The wire
/// responder detects the state change or the decision-channel close.
fn handle_control_cancel(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    // Signal the outbound flow to send LinkCancel on the wire.
    daemon.outbound_cancel_registry().cancel(&ip.id);

    let mut mgr = match daemon.link_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    match mgr.cancel(&ip.id) {
        Ok(_dir) => {
            let info = ControlEndedInfo {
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

/// Handle the `control_list` command.
///
/// The list holds every record with the control-link marker. The rows
/// come in the order of the link time, then of the Device ID. The
/// handler reads local state only and opens no connection.
fn handle_control_list(daemon: &Daemon) -> ServerMsg {
    let controlled = match controlled_points(daemon) {
        Ok(controlled) => controlled,
        Err(msg) => return msg,
    };
    let points = control_rows(controlled, |id| daemon.is_peer_online(id));
    match encode_result(&ControlListResult { points }) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The rows of `control list`, in the order of the link time.
///
/// `online` names the Points with an active Session or a discovery
/// entry. The one-final handler and the watch build the rows here.
pub(crate) fn control_rows(
    mut points: Vec<MarkedPoint>,
    online: impl Fn(&DeviceId) -> bool,
) -> Vec<ControlledPointInfo> {
    sort_marked_points(&mut points);
    points
        .into_iter()
        .map(|point| ControlledPointInfo {
            id: point.id.full(),
            short_id: point.id.short(),
            online: online(&point.id),
            name: point.name,
            since: point.at,
        })
        .collect()
}

/// The rows of `grant list`, in the order of the grant time.
///
/// `online` names the Points with an active Session or a discovery
/// entry. The one-final handler and the watch build the rows here.
pub(crate) fn grant_rows(
    mut points: Vec<MarkedPoint>,
    online: impl Fn(&DeviceId) -> bool,
) -> Vec<GrantedPointInfo> {
    sort_marked_points(&mut points);
    points
        .into_iter()
        .map(|point| GrantedPointInfo {
            short_id: point.id.short(),
            online: online(&point.id),
            name: point.name,
            granted: point.at,
        })
        .collect()
}

/// The rows of `grant requests`: the inbound requests that wait for an
/// answer.
///
/// A request leaves the list at its answer, its expiry, or its cancel.
/// The one-final handler and the watch build the rows here.
pub(crate) fn grant_request_rows<'a>(
    requests: impl IntoIterator<Item = &'a lptr_trust::link::RequestFacts>,
) -> Vec<GrantRequestInfo> {
    requests
        .into_iter()
        .filter(|facts| {
            facts.direction == Direction::Inbound
                && facts.state == lptr_trust::link::RequestState::Pending
        })
        .map(|facts| GrantRequestInfo {
            id: facts.id.clone(),
            peer_short_id: facts.peer_short_id.clone(),
            peer_name: facts.peer_name.clone(),
            kind: facts.kind.to_string(),
            remaining_secs: facts.remaining_secs,
        })
        .collect()
}

/// Handle the `grant_requests` command.
fn handle_grant_requests(daemon: &Daemon) -> ServerMsg {
    let open = match daemon.link_manager().lock() {
        Ok(manager) => manager.open_request_facts(),
        Err(_) => return internal_error("lock poisoned"),
    };
    let list = GrantRequestsList {
        requests: grant_request_rows(&open),
    };
    match encode_result(&list) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `grant_deny` command.
///
/// Sends `Deny` to the wire responder via the decision registry, then
/// transitions the link manager state to Denied. The registry
/// notify is best-effort: the wire responder will deny on the decision
/// channel or on the pending-window timeout.
fn handle_grant_deny(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    // Notify the wire responder (best-effort).
    daemon.decision_registry().resolve_deny(&ip.id);

    // Transition the link manager state immediately so that
    // `control status` shows the updated state right away.
    let mut mgr = match daemon.link_manager().lock() {
        Ok(g) => g,
        Err(_) => return internal_error("lock poisoned"),
    };

    match mgr.deny(&ip.id) {
        Ok(()) => {
            let info = ControlEndedInfo {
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

/// The network name of the local path.
const LOCAL_NETWORK: &str = "local";

/// Handle the `grant_list` command.
///
/// The list holds every record with a grant. The rows come in the order
/// of the grant time, then of the Device ID. The handler reads local
/// state only and opens no connection.
fn handle_grant_list(daemon: &Daemon) -> ServerMsg {
    let granted = match granted_points(daemon) {
        Ok(granted) => granted,
        Err(msg) => return msg,
    };
    let points = grant_rows(granted, |id| daemon.is_peer_online(id));
    match encode_result(&GrantListResult { points }) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `grant_show` command.
///
/// The argument resolves against the records with a grant. A Point
/// without a grant gets the `no_grant` error. The handler opens no
/// connection to the Point. The process count reads the mirror of the
/// local holder. The handler thus brings the mirror up to date first, as
/// `process list` does. It never starts a holder.
async fn handle_grant_show(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }
    let granted = match granted_points(daemon) {
        Ok(granted) => granted,
        Err(msg) => return msg,
    };
    let ids: Vec<DeviceId> = granted.iter().map(|point| point.id.clone()).collect();
    let Ok(index) = DeviceId::resolve_prefix(&pp.point, &ids) else {
        return no_grant();
    };
    let Some(point) = granted.into_iter().nth(index) else {
        return no_grant();
    };

    let (address, network) = last_known_address(daemon, &point.id).await;
    daemon.terminal().refresh_mirror().await;
    let result = GrantShowResult {
        id: point.id.full(),
        short_id: point.id.short(),
        online: daemon.is_peer_online(&point.id),
        processes: count_value(daemon.process_count(&point.id)),
        name: point.name,
        granted: point.at,
        address,
        network,
    };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `grant_revoke` command.
///
/// The command removes the grant and ends the streamed exec children of
/// the Point. Each Session with the Point closes the streams that the
/// Point opened. A Session with no stream of this end ends. A Session
/// with a stream of this end stays for that stream. The record stays
/// when this Point also controls the Point. A Point without a grant gets
/// the `no_grant` error, and nothing changes.
async fn handle_grant_revoke(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    match daemon.revoke_grant_by_prefix(&pp.point).await {
        Ok(Some(revoked)) => {
            let result = GrantRevokeResult {
                short_id: revoked.peer.short(),
                name: revoked.name,
                sessions_closed: count_value(revoked.sessions_closed),
                processes_ended: count_value(revoked.processes_ended),
            };
            match encode_result(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Ok(None) => no_grant(),
        Err(crate::session_lifecycle::PeerRemovalError::Trust(error)) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), error.to_string());
            ServerMsg::err(IpcError::with_args("io_error", "error-io", args))
        }
        Err(crate::session_lifecycle::PeerRemovalError::LockPoisoned) => {
            internal_error("lock poisoned")
        }
    }
}

/// One record that holds a direction marker, with the time of that
/// marker.
pub(crate) struct MarkedPoint {
    /// The Device ID of the record.
    id: DeviceId,
    /// The display name of the record.
    name: String,
    /// The time of the marker (Unix timestamp in seconds).
    at: u64,
}

impl MarkedPoint {
    /// The control row of one record, when the record holds the
    /// control-link marker.
    pub(crate) fn control_of(facts: &lptr_trust::store::RecordFacts) -> Option<Self> {
        facts.control_since.map(|at| Self {
            id: facts.device_id.clone(),
            name: facts.display_name.clone(),
            at,
        })
    }

    /// The grant row of one record, when the record holds a grant.
    pub(crate) fn grant_of(facts: &lptr_trust::store::RecordFacts) -> Option<Self> {
        facts.granted_at.map(|at| Self {
            id: facts.device_id.clone(),
            name: facts.display_name.clone(),
            at,
        })
    }
}

/// Put the rows of a list in order.
///
/// The rows come in the order of the marker time, then of the Device
/// ID.
fn sort_marked_points(points: &mut [MarkedPoint]) {
    points.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.full().cmp(&b.id.full())));
}

/// Read every record that holds a grant on this Point.
///
/// The time of each row is the grant time. The trust lock stands for
/// the read alone. A poisoned lock gives the internal error.
fn granted_points(daemon: &Daemon) -> Result<Vec<MarkedPoint>, ServerMsg> {
    let store = daemon
        .trust_store()
        .lock()
        .map_err(|_| internal_error("lock poisoned"))?;
    Ok(store
        .grants()
        .filter_map(|record| {
            record.control_grant.as_ref().map(|grant| MarkedPoint {
                id: record.device_id.clone(),
                name: record.display_name.clone(),
                at: grant.granted_at,
            })
        })
        .collect())
}

/// Read every record that this Point controls.
///
/// The time of each row is the link time of the control-link marker.
/// The trust lock stands for the read alone. A poisoned lock gives the
/// internal error.
fn controlled_points(daemon: &Daemon) -> Result<Vec<MarkedPoint>, ServerMsg> {
    let store = daemon
        .trust_store()
        .lock()
        .map_err(|_| internal_error("lock poisoned"))?;
    Ok(store
        .control_links()
        .filter_map(|record| {
            record.control_link.as_ref().map(|link| MarkedPoint {
                id: record.device_id.clone(),
                name: record.display_name.clone(),
                at: link.since,
            })
        })
        .collect())
}

/// Find the last known address and network of one Point.
///
/// The sources come in a fixed order:
///
/// 1. An open Session names the path that carries it now. A Session of
///    the local network records no address, so the discovery entry
///    gives that address.
/// 2. A discovery entry names an address of the local network.
/// 3. A route hint names an address of an overlay profile.
///
/// Without a source both values are [`ADDRESS_UNKNOWN`]. The call opens
/// no connection.
async fn last_known_address(daemon: &Daemon, peer: &DeviceId) -> (String, String) {
    let unknown = || ADDRESS_UNKNOWN.to_string();
    let discovered = || {
        daemon.discovery_cache().lock().ok().and_then(|cache| {
            cache.get(peer).and_then(|point| {
                lptr_transport::local::order_addresses(&point.addrs)
                    .first()
                    .map(|address| address.to_string())
            })
        })
    };

    let session = daemon.sessions().lock().ok().and_then(|table| {
        table.get(peer).map(|session| {
            (
                session.connected_profile().map(str::to_string),
                session
                    .connected_addr()
                    .map(|(address, _)| address.to_string())
                    .filter(|address| !address.is_empty()),
            )
        })
    });
    match session {
        Some((Some(profile), address)) => return (address.unwrap_or_else(unknown), profile),
        Some((None, address)) => {
            let address = address.or_else(discovered).unwrap_or_else(unknown);
            return (address, LOCAL_NETWORK.to_string());
        }
        None => {}
    }

    if let Some(address) = discovered() {
        return (address, LOCAL_NETWORK.to_string());
    }

    // The hint store is a file, so the read runs on a blocking thread.
    let data_dir = daemon
        .network_registry()
        .lock()
        .ok()
        .map(|reg| reg.data_dir().to_path_buf());
    let device = peer.full();
    let hint = match data_dir {
        Some(dir) => tokio::task::spawn_blocking(move || {
            crate::network::hints::HintStore::load(&dir)
                .hints_for_device(&device)
                .first()
                .map(|(profile, hint)| (hint.address.clone(), profile.to_string()))
        })
        .await
        .ok()
        .flatten(),
        None => None,
    };
    hint.unwrap_or_else(|| (unknown(), unknown()))
}

/// Build the reply for a Point that holds no grant on this Point.
fn no_grant() -> ServerMsg {
    ServerMsg::err(IpcError::simple(ERR_NO_GRANT, "error-no-grant"))
}

/// Build the reply for a process ID that no entry holds.
fn process_not_found() -> ServerMsg {
    ServerMsg::err(IpcError::simple(
        ERR_PROCESS_NOT_FOUND,
        "error-process-not-found",
    ))
}

/// Handle the `process_list` command.
///
/// The list holds the entries of the registry in start order. They are the
/// processes of the Service and the terminal sessions of the holder. A kind
/// word keeps the entries of that kind alone. A word that no entry carries
/// gives the empty list. The reserved agent word is such a word in this
/// release.
///
/// The handler reads the local registry of this Service. It brings the
/// mirror of the local holder up to date first, and it never starts a
/// holder. No message of the wire reaches it.
async fn handle_process_list(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let lp: ProcessListParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    daemon.terminal().refresh_mirror().await;
    let result = process_list_marked(
        daemon,
        lp.kind.as_deref(),
        &mut crate::watch::SnapshotMarks::new(0),
    );
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `process_show` command.
///
/// The argument is the full process ID. An ID that no entry holds
/// gives the not-found error, and an entry that already left gives the
/// same error.
async fn handle_process_show(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    daemon.terminal().refresh_mirror().await;
    let Some(row) = daemon.processes().row(&ip.id) else {
        return process_not_found();
    };
    match encode_result(&daemon.row_info(&row)) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `process_stop` command.
///
/// The argument is the full process ID. The holder closes the pty of a
/// terminal session, and it ends the process group of an exec child. The
/// reply names one of three ends. It is the signal, the own exit code, or the
/// process ID of a shell that still runs.
///
/// An ID that no entry holds gives the not-found error, and an entry
/// that already left gives the same error. The Service then signals
/// nothing. A fault of the holder gives its error code.
async fn handle_process_stop(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let ip: IdParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    daemon.terminal().refresh_mirror().await;
    let end = match daemon.stop_process(&ip.id).await {
        Ok(end) => end,
        Err(crate::ProcessStopError::NotFound(_)) => return process_not_found(),
        Err(crate::ProcessStopError::Holder { code }) => {
            return ServerMsg::err(crate::ipc_server::terminal_error(&code));
        }
    };
    match encode_result(&ProcessStopResult { id: ip.id, end }) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The result of `process list` for one kind word.
///
/// The `process list` handler and its watch share this read. The rows
/// come under the lock of the mirror. Under that lock the call records
/// the mark of the mirror in `marks`. A word that no kind carries
/// gives no row.
pub(crate) fn process_list_marked(
    daemon: &Daemon,
    word: Option<&str>,
    marks: &mut crate::watch::SnapshotMarks,
) -> ProcessListResult {
    let kind = match word.map(crate::ProcessKind::from_word) {
        None => None,
        Some(Some(kind)) => Some(kind),
        Some(None) => {
            return ProcessListResult {
                processes: Vec::new(),
                holder_state: Some(holder_state_word(daemon)),
            };
        }
    };
    let hub = daemon.changes();
    let processes = daemon
        .processes()
        .rows_then(kind, || marks.record(hub, crate::watch::Source::Mirror))
        .iter()
        .map(|row| daemon.row_info(row))
        .collect();
    ProcessListResult {
        processes,
        holder_state: Some(holder_state_word(daemon)),
    }
}

/// The word of the holder state that the mirror of the Service holds.
///
/// A holder whose `hello` failed on the protocol range reads as
/// `needs_restart`. The install then knows that the empty list is no
/// count of zero sessions.
fn holder_state_word(daemon: &Daemon) -> String {
    crate::ipc_server::holder_word(daemon.processes().holder_state()).to_string()
}

/// Convert a count of the Service to the width of the IPC body.
fn count_value(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Handle the `point_remove` command.
///
/// The reply names the full Device ID of the removed record. The client
/// compares that ID with its default Point.
async fn handle_point_remove(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: PointParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    if let Some(err) = validate_point_prefix(&pp.point) {
        return ServerMsg::err(err);
    }

    match daemon.remove_peer_by_prefix(&pp.point).await {
        Ok(Some(removed)) => match encode_result(&PointRemoveResult { id: removed.full() }) {
            Ok(body) => ServerMsg::ok_result(body),
            Err(e) => internal_error(&e),
        },
        Ok(None) => ServerMsg::err(IpcError::simple(ERR_NO_LINK, "error-no-link")),
        Err(crate::session_lifecycle::PeerRemovalError::Trust(error)) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), error.to_string());
            ServerMsg::err(IpcError::with_args("io_error", "error-io", args))
        }
        Err(crate::session_lifecycle::PeerRemovalError::LockPoisoned) => {
            internal_error("lock poisoned")
        }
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

/// Decode the params of a request that hold a key or a secret.
///
/// Params with an indefinite-length string are refused before the
/// decode ([`lptr_ipc::refuse_indefinite_strings`]). The decoder would
/// join the chunks of that string in a plain buffer. The reply is the
/// reply of malformed params.
fn decode_keyed_params<T: DeserializeOwned>(params: &[u8]) -> Result<T, ServerMsg> {
    if lptr_ipc::refuse_indefinite_strings(params).is_err() {
        return Err(ServerMsg::err(IpcError::simple(
            "invalid_params",
            "error-invalid-params",
        )));
    }
    decode_params(params)
}

/// Encode a result value as CBOR bytes.
fn encode_result<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    encode_body(value).map_err(|e| e.to_string())
}

/// Build an internal error final.
fn internal_error(detail: &str) -> ServerMsg {
    ServerMsg::err(internal_ipc_error(detail))
}

/// Build the internal-error reply as an IPC error.
pub(crate) fn internal_ipc_error(detail: &str) -> IpcError {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail.to_string());
    IpcError::with_args("internal_error", "error-internal", args)
}

/// Get the command channel for an existing session, or dial the peer.
///
/// With no network, a live Session serves the command, and with no live
/// Session the walk dials every network. A named network gives four
/// transitions:
///
/// 1. No live Session: the walk dials the named network only.
/// 2. A live Session on the named network: the command uses it.
/// 3. A live Session elsewhere with no open stream: the Service closes
///    it, then dials as in step 1.
/// 4. A live Session elsewhere with an open stream: the command fails
///    with [`DialError::SessionOnOtherNetwork`].
///
/// The Session of a dial passes the same check (see [`dial_named`]).
/// The close of step 3 comes before the dial, because admission admits
/// one Session per peer. A dial that fails then leaves no Session. The
/// caller holds the dial gate of the Point (see [`dial_under_gate`]).
/// No other command thus has a stream open in flight on the Session
/// that closes.
pub(crate) async fn get_or_dial(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
) -> Result<SessionRequest, DialError> {
    daemon.note_dial();
    if let Some(request) = daemon
        .session_request(peer_id)
        .map_err(crate::admission_error_to_dial)?
    {
        let Some(wanted) = network else {
            return Ok(request);
        };
        if let Some(request) = keep_or_close(daemon, request, wanted)? {
            return Ok(request);
        }
    }
    let Some(wanted) = network else {
        return dial_session_on(daemon, peer_id, None).await;
    };
    dial_named(daemon, wanted, || {
        dial_session_on(daemon, peer_id, Some(wanted))
    })
    .await
}

/// The detail of the gate error for the user.
///
/// [`DialError::GateBusy`] reaches the client as `dial_failed` with this
/// detail.
pub(crate) const GATE_BUSY_DETAIL: &str = "another command of this Point dials the peer";

/// A hold of the dial gate of one Point.
///
/// The gate is a tokio mutex. It is not re-entrant, so a holder never
/// takes it a second time.
pub(crate) type GateHold = tokio::sync::OwnedMutexGuard<()>;

/// Take the dial gate of a Point within a bound.
///
/// The answer is the hold, or nothing when the bound ran out. A wait
/// that runs out leaves the queue of the gate.
pub(crate) async fn take_dial_gate(
    daemon: &Daemon,
    peer_id: &DeviceId,
    wait: Duration,
) -> Option<GateHold> {
    let gate = daemon.dial_gate(peer_id);
    tokio::time::timeout(wait, gate.lock_owned()).await.ok()
}

/// Take or dial the Session of a peer, behind the dial gate of the Point.
///
/// Every outbound Session dial of a command of this Point goes through
/// this call. A second command therefore finds the Session of the first
/// before it dials. The named network then applies before any
/// connection. Two connections of one Point would meet in admission.
/// The later one then retires the earlier Session at both ends, with
/// its open streams.
///
/// The second value is the hold of the gate. The caller keeps it until
/// the Session holds the stream of the command. Another command then
/// reads that stream before it closes an unused Session.
///
/// A gate wait past the bound gives the answer of
/// [`session_without_gate`] and no hold. The call never dials beside
/// the gate.
pub(crate) async fn gated_session(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
    wait: Duration,
) -> (Result<SessionRequest, DialError>, Option<GateHold>) {
    match dial_under_gate(daemon, peer_id, network, wait).await {
        Some((opened, hold)) => (opened, Some(hold)),
        None => (session_without_gate(daemon, peer_id, network), None),
    }
}

/// Take the dial gate of a Point, then take or dial its Session.
///
/// The answer of [`get_or_dial`] comes only with the hold of the gate.
/// A gate wait past the bound gives nothing, and the call dials nothing.
/// A command that opens a stream uses this call: it never takes a
/// Session without a hold.
pub(crate) async fn dial_under_gate(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
    wait: Duration,
) -> Option<(Result<SessionRequest, DialError>, GateHold)> {
    dial_under_gate_with(daemon, peer_id, network, wait, || {}).await
}

/// [`dial_under_gate`] with a call at the take of the hold.
///
/// `held` runs once, after the gate opened for this command and before
/// the take or the dial of the Session. A caller marks its step with
/// it. A wait that runs out never runs it.
pub(crate) async fn dial_under_gate_with(
    daemon: &Arc<Daemon>,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
    wait: Duration,
    held: impl FnOnce(),
) -> Option<(Result<SessionRequest, DialError>, GateHold)> {
    let hold = take_dial_gate(daemon, peer_id, wait).await?;
    held();
    Some((get_or_dial(daemon, peer_id, network).await, hold))
}

/// Take the live Session of a peer without the dial gate.
///
/// Another command holds the gate. A live Session on the named network
/// serves this command, and so does any live Session with no network.
/// A live Session on another network with an open stream gives
/// [`DialError::SessionOnOtherNetwork`].
///
/// The call never closes a Session and never dials. The holder of the
/// gate can open a stream on an unused Session at any time. Such a
/// Session, and no Session, give [`DialError::GateBusy`].
pub(crate) fn session_without_gate(
    daemon: &Daemon,
    peer_id: &DeviceId,
    network: Option<&PathNetwork>,
) -> Result<SessionRequest, DialError> {
    let request = daemon
        .session_request(peer_id)
        .map_err(crate::admission_error_to_dial)?
        .ok_or(DialError::GateBusy)?;
    let Some(wanted) = network else {
        return Ok(request);
    };
    keep_without_close(daemon, request, wanted)?.ok_or(DialError::GateBusy)
}

/// The number of dials of one call of [`dial_named`].
const NAMED_DIAL_ATTEMPTS: usize = 2;

/// Dial for a named network, and apply that network to the result.
///
/// A dial that overlaps another dial of the peer can end on the Session
/// of the other dial. That Session can run over another network. The
/// named network therefore applies to each Session that a dial gives,
/// through [`keep_or_close`]. A Session that closed gives one more dial.
/// When each dial ends on a closed Session, the answer is
/// [`DialError::AdmissionBusy`]: another dial of the peer holds it.
///
/// All dials of one call share [`crate::NAMED_DIAL_DEADLINE`]. At the
/// end of that bound the answer is [`DialError::AdmissionBusy`] after a
/// closed Session. With no closed Session it is a failed connection.
async fn dial_named<F, Fut>(
    daemon: &Daemon,
    wanted: &PathNetwork,
    mut dial: F,
) -> Result<SessionRequest, DialError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<SessionRequest, DialError>>,
{
    let mut closed = false;
    let dials = async {
        for _ in 0..NAMED_DIAL_ATTEMPTS {
            let request = dial().await?;
            if let Some(request) = keep_or_close(daemon, request, wanted)? {
                return Ok(request);
            }
            closed = true;
        }
        Err(DialError::AdmissionBusy)
    };
    let answer = tokio::time::timeout(crate::NAMED_DIAL_DEADLINE, dials).await;
    match answer {
        Ok(answer) => answer,
        Err(_) if closed => Err(DialError::AdmissionBusy),
        Err(_) => Err(dial_ran_past(crate::NAMED_DIAL_DEADLINE)),
    }
}

/// The error of a dial that a time bound ended.
///
/// The dial had no answer of its own at the end of `bound`. The error
/// names the bound in seconds.
pub(crate) fn dial_ran_past(bound: Duration) -> DialError {
    DialError::ConnectFailed(format!("the dial ran past {} seconds", bound.as_secs()))
}

/// Apply a named network to a live Session.
///
/// The answer is the Session when it runs over the named network. It is
/// nothing when the Session closed, so the caller dials. A Session with
/// an open stream on another network gives an error and stays. The
/// caller holds the dial gate of the Point.
pub(crate) fn keep_or_close(
    daemon: &Daemon,
    request: SessionRequest,
    wanted: &PathNetwork,
) -> Result<Option<SessionRequest>, DialError> {
    apply_network(daemon, request, wanted, true)
}

/// Apply a named network to a live Session, with no close.
///
/// The answers are those of [`keep_or_close`]. An unused Session on
/// another network stays open, and the answer is nothing. The caller
/// then takes the dial gate before it closes that Session.
pub(crate) fn keep_without_close(
    daemon: &Daemon,
    request: SessionRequest,
    wanted: &PathNetwork,
) -> Result<Option<SessionRequest>, DialError> {
    apply_network(daemon, request, wanted, false)
}

/// Apply a named network to a live Session.
///
/// `close` allows the close of an unused Session on another network.
fn apply_network(
    daemon: &Daemon,
    request: SessionRequest,
    wanted: &PathNetwork,
    close: bool,
) -> Result<Option<SessionRequest>, DialError> {
    let Some(live) = daemon
        .session_path(&request)
        .map_err(crate::admission_error_to_dial)?
    else {
        // The table holds no Session of this request any more.
        return Ok(None);
    };
    match LiveSessionChoice::decide(&live, wanted) {
        LiveSessionChoice::Use => Ok(Some(request)),
        LiveSessionChoice::Refuse => Err(DialError::SessionOnOtherNetwork {
            network: daemon.network_name(&live.network),
        }),
        LiveSessionChoice::Replace if !close => Ok(None),
        LiveSessionChoice::Replace => {
            daemon
                .invalidate_session(&request)
                .map_err(crate::admission_error_to_dial)?;
            lptr_log::emit!(
                lptr_log::catalog::SESSION_CLOSED_FOR_OTHER_NETWORK,
                network = live.network.log_name(),
                wanted = wanted.log_name()
            );
            Ok(None)
        }
    }
}

/// Resolve the `network` param of a connect command.
///
/// `local` names the Local network. Every other value names a network
/// profile. An unknown name gives `unknown_network` with the known names.
pub(crate) fn resolve_network(
    daemon: &Daemon,
    name: Option<&str>,
) -> Result<Option<PathNetwork>, IpcError> {
    let Some(name) = name else {
        return Ok(None);
    };
    let reg = daemon
        .network_registry()
        .lock()
        .map_err(|_| internal_ipc_error("lock poisoned"))?;
    match reg.find_by_name(name) {
        Some(profile) if profile.network_type == crate::network::NetworkType::Local => {
            Ok(Some(PathNetwork::Local))
        }
        Some(profile) => Ok(Some(PathNetwork::Profile(profile.id))),
        None => {
            let mut args = BTreeMap::new();
            args.insert("name".to_string(), name.to_string());
            // The flag names the Local network `local`, so the list does too.
            let known: Vec<String> = reg
                .profiles()
                .into_iter()
                .map(|profile| match profile.network_type {
                    crate::network::NetworkType::Local => "local".to_string(),
                    _ => profile.display_name,
                })
                .collect();
            args.insert("known".to_string(), known.join(", "));
            Err(IpcError::with_args(
                ERR_UNKNOWN_NETWORK,
                "error-unknown-network-name",
                args,
            ))
        }
    }
}

/// Convert a failed handshake of a dial to an IPC server message.
///
/// Every dial path uses this function. The paths are the linked dial,
/// the link dial on the local network, and the link dial over an
/// overlay. One failure therefore reaches the user with one error code
/// and one message key.
pub fn dial_secure_error_to_msg(error: lptr_secure::SecureError) -> ServerMsg {
    dial_error_to_msg(crate::dial_secure_error(error))
}

/// Convert a [`DialError`] to an IPC server message.
pub fn dial_error_to_msg(err: DialError) -> ServerMsg {
    ServerMsg::err(dial_error_to_ipc(err))
}

/// Convert a [`DialError`] to an IPC error.
///
/// The link flow reports its failures as an [`IpcError`], and the two
/// probe commands report theirs as a server message. Both forms come from
/// this one mapping, so one failure keeps one error code.
pub fn dial_error_to_ipc(err: DialError) -> IpcError {
    match err {
        DialError::NoLink => IpcError::simple(ERR_NO_LINK, "error-no-link"),
        DialError::AdmissionBusy => {
            let mut args = BTreeMap::new();
            args.insert(
                "detail".to_string(),
                crate::session_lifecycle::AdmissionError::NoAdmissionPlace.to_string(),
            );
            IpcError::with_args(ERR_DIAL_FAILED, "error-dial-failed", args)
        }
        DialError::PeerRejected => IpcError::simple(ERR_PEER_REJECTED, "error-peer-rejected"),
        DialError::PeerBindingMismatch => {
            IpcError::simple(ERR_PEER_BINDING_MISMATCH, "error-peer-binding-mismatch")
        }
        DialError::NoAddress => {
            let mut args = BTreeMap::new();
            args.insert(
                "detail".to_string(),
                "no address available for the peer".to_string(),
            );
            IpcError::with_args(ERR_DIAL_FAILED, "error-dial-failed", args)
        }
        DialError::ConnectFailed(detail) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), detail);
            IpcError::with_args(ERR_DIAL_FAILED, "error-dial-failed", args)
        }
        DialError::WalkTimeout(secs) => {
            let mut args = BTreeMap::new();
            args.insert("secs".to_string(), secs.to_string());
            IpcError::with_args(ERR_DIAL_WALK_TIMEOUT, "error-dial-walk-timeout", args)
        }
        DialError::HandshakeFailed(detail) => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), detail);
            IpcError::with_args("handshake_error", "error-handshake", args)
        }
        DialError::PeerVersion { ours, theirs } => {
            // The Point with the lower wire version upgrades. A peer of
            // the same version sends no answer.
            let upgrade = if ours < theirs {
                UPGRADE_SELF
            } else {
                UPGRADE_PEER
            };
            let mut args = BTreeMap::new();
            args.insert(PEER_VERSION_OURS.to_string(), ours.to_string());
            args.insert(PEER_VERSION_THEIRS.to_string(), theirs.to_string());
            args.insert(PEER_VERSION_UPGRADE.to_string(), upgrade.to_string());
            IpcError::with_args(ERR_PEER_VERSION, KEY_PEER_VERSION, args)
        }
        DialError::LockPoisoned => internal_ipc_error("lock poisoned"),
        DialError::NoPathOnNetwork { network, available } => {
            let mut args = BTreeMap::new();
            args.insert("network".to_string(), network);
            let available = if available.is_empty() {
                "-".to_string()
            } else {
                available.join(", ")
            };
            args.insert("available".to_string(), available);
            IpcError::with_args(ERR_NO_PATH_ON_NETWORK, KEY_NO_PATH_ON_NETWORK, args)
        }
        DialError::SessionOnOtherNetwork { network } => {
            let mut args = BTreeMap::new();
            args.insert("network".to_string(), network);
            IpcError::with_args(
                ERR_SESSION_ON_OTHER_NETWORK,
                KEY_SESSION_ON_OTHER_NETWORK,
                args,
            )
        }
        // The gate state crosses IPC as a failed dial. It needs no code
        // of its own.
        DialError::GateBusy => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), GATE_BUSY_DETAIL.to_string());
            IpcError::with_args(ERR_DIAL_FAILED, "error-dial-failed", args)
        }
    }
}

/// Convert a failure of a probe before the first frame to a server message.
///
/// The refusal names the peer. A close and a reset name a failed dial.
/// Both answers come from the shared dial mapping, so the probe commands
/// report them the way the dial does.
pub(crate) fn probe_failure_to_msg(failure: crate::ProbeFailure) -> ServerMsg {
    match failure {
        crate::ProbeFailure::PeerRejected => dial_error_to_msg(DialError::PeerRejected),
        crate::ProbeFailure::DialFailed { detail } => {
            dial_error_to_msg(DialError::ConnectFailed(detail))
        }
    }
}

// ---------------------------------------------------------------------------
// Network handlers
// ---------------------------------------------------------------------------

/// Handle the `network_add` command.
///
/// Creates a registry entry, then starts the embedded stack. On join
/// failure the profile is removed (no half-written profile). The call
/// holds the lifecycle lock of the new profile to the end
/// ([`add_profile_locked`]).
///
/// A refused or failed add leaves no profile of the new ID. The call
/// reads that fact under the guard, and it drops the lifecycle lock of
/// that ID after the guard. The lock map thus keeps no entry of it. A
/// command that waits for that lock reads the profile again and finds
/// nothing. A second add of the same ID that waits for the lock keeps
/// the entry ([`Daemon::drop_idle_profile_lock`]).
///
/// The registry reads of the add recover a poisoned registry lock.
async fn handle_network_add(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let mut ap: lptr_ipc::NetworkAddParams = match decode_keyed_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    // The decoded secret moves into one owner that wipes it at its drop,
    // on every path. The join thread shares that owner; no copy exists.
    let secret = ap
        .secret
        .take()
        .map(|s| Arc::new(zeroize::Zeroizing::new(s)));

    let profile_type = match ap.network_type.as_str() {
        "tailscale" => crate::network::NetworkType::Tailscale,
        "easytier" => crate::network::NetworkType::Easytier,
        "tailcat" => crate::network::NetworkType::Tailcat,
        _ => {
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), ap.network_type);
            return ServerMsg::err(IpcError::with_args(
                "invalid_params",
                "error-invalid-params",
                args,
            ));
        }
    };

    // A Tailscale profile always stores its control server and its
    // hostname. The Service fills the defaults of the values that the
    // client left out.
    if profile_type == crate::network::NetworkType::Tailscale {
        ap.params = Some(tailscale_add_params(ap.params.take()));
    }
    // A Tailcat profile stores its relay source alone. The check of the
    // value runs before any write.
    if profile_type == crate::network::NetworkType::Tailcat {
        if !cfg!(feature = "net-tailcat") {
            return join_failed(
                lptr_transport::TransportError::UnknownNetwork {
                    name: crate::network::NetworkType::Tailcat.to_string(),
                }
                .to_string(),
            );
        }
        match tailcat_add_params(ap.params.take()) {
            Ok(params) => ap.params = Some(params),
            Err(msg) => return msg,
        }
    }
    let started = tokio::time::Instant::now();

    // Generate a collision-free profile ID from the type prefix and
    // a random suffix using the OS random source.
    let mut rand_bytes = [0u8; 8];
    if let Err(e) = getrandom::fill(&mut rand_bytes) {
        return internal_error(&format!("random: {e}"));
    }
    let profile_id = format!(
        "{}-{}",
        ap.network_type,
        rand_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // The peer list of an EasyTier profile. A client of this version
    // sends `peers`; an older client sends one `peer`. The file holds
    // the list form. A URL that appears twice is a parameter error.
    let peers: Vec<String> = ap
        .params
        .as_ref()
        .and_then(|p| {
            p.peers
                .clone()
                .or_else(|| p.peer.clone().map(|url| vec![url]))
        })
        .unwrap_or_default();
    if let Some(url) = duplicate_peer(&peers) {
        let mut args = BTreeMap::new();
        args.insert("detail".to_string(), format!("duplicate peer {url}"));
        return ServerMsg::err(IpcError::with_args(
            "invalid_params",
            "error-invalid-params",
            args,
        ));
    }
    // The secret and the address of an EasyTier profile pass the check
    // of `network set` before any write.
    if profile_type == crate::network::NetworkType::Easytier
        && let Err((field, detail)) = crate::check_stack_values(
            secret.as_deref().map(|s| s.as_str()),
            ap.params.as_ref().and_then(|p| p.address.as_deref()),
        )
    {
        return invalid_params(format!("{field}: {detail}"));
    }

    // A unit test can give two adds one profile ID.
    #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
    let profile_id = daemon.take_add_id(&ap.name).unwrap_or(profile_id);

    // The lifecycle lock of the new profile stands from the registry
    // add to the stack insert or the rollback. A command on the name
    // waits for it, so a stop or a removal never crosses the join.
    let lock = daemon.profile_lock(&profile_id);
    let guard = lock.lock().await;
    let reply = add_profile_locked(
        daemon,
        ap,
        secret,
        profile_type,
        profile_id.clone(),
        peers,
        started,
    )
    .await;
    // The read runs under the lock, so a second add of the same ID
    // cannot change the answer. A poisoned registry is recovered.
    let exists = daemon.registry_guard().file_profile(&profile_id).is_some();
    drop(guard);
    if !exists {
        daemon.drop_idle_profile_lock(&profile_id, &lock);
    }
    reply
}

/// Add one checked profile under its lifecycle lock, and join it.
///
/// The caller holds the lock of `profile_id`. Every failure after the
/// registry add rolls the profile back. The `secret` is the one wiped
/// owner of the join secret; `ap` no longer holds it.
async fn add_profile_locked(
    daemon: &Arc<Daemon>,
    ap: lptr_ipc::NetworkAddParams,
    secret: Option<Arc<zeroize::Zeroizing<String>>>,
    profile_type: crate::network::NetworkType,
    profile_id: String,
    peers: Vec<String>,
    started: tokio::time::Instant,
) -> ServerMsg {
    #[cfg(feature = "net-tailcat")]
    let tailcat = profile_type == crate::network::NetworkType::Tailcat;
    // A Tailscale add without a key starts the node for a login through
    // the browser.
    let keyless = profile_type == crate::network::NetworkType::Tailscale
        && secret.as_ref().is_none_or(|s| s.is_empty());
    let stored_params = ap.params.clone().map(|mut p| {
        if ap.network_type == "easytier" {
            p.peer = None;
            p.peers = Some(peers.clone());
        }
        p
    });

    // Add to the registry.
    let extra_params = stored_params
        .as_ref()
        .and_then(|p| serde_json::to_value(p).ok());
    {
        let mut reg = match daemon.network_registry().lock() {
            Ok(g) => g,
            Err(_) => return internal_error("lock poisoned"),
        };
        // A Point holds one Tailcat profile. The check runs under the
        // lock of the registry, so two adds cannot both pass it.
        if profile_type == crate::network::NetworkType::Tailcat && reg.has_type(&profile_type) {
            let mut args = BTreeMap::new();
            args.insert("type".to_string(), profile_type.to_string());
            return ServerMsg::err(IpcError::with_args(
                lptr_ipc::ERR_NETWORK_TYPE_EXISTS,
                "error-network-type-exists",
                args,
            ));
        }
        if let Err(_e) = reg.add(
            profile_id.clone(),
            profile_type,
            ap.name.clone(),
            extra_params,
        ) {
            let mut args = BTreeMap::new();
            args.insert("name".to_string(), ap.name);
            return ServerMsg::err(IpcError::with_args(
                ERR_DUPLICATE_NAME,
                "error-duplicate-name",
                args,
            ));
        }
    }

    // Create the profile state directory.
    let data_dir = daemon
        .network_registry()
        .lock()
        .ok()
        .map(|r| r.data_dir().to_path_buf());
    if let Some(ref dd) = data_dir {
        let net_dir = dd.join("net").join(&profile_id);
        if let Err(e) = std::fs::create_dir_all(&net_dir) {
            rollback_profile(daemon, &profile_id, Some(&net_dir));
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), e.to_string());
            return ServerMsg::err(IpcError::with_args(
                ERR_JOIN_FAILED,
                "error-join-failed",
                args,
            ));
        }

        // Store the secret in the profile directory (EasyTier). The
        // Tailscale auth key stays in memory only.
        if ap.network_type == "easytier"
            && let Some(secret) = secret.as_deref()
        {
            let secret_path = net_dir.join("secret");
            // Create the file with mode 0600 from the start.
            #[cfg(unix)]
            {
                use std::fs::OpenOptions;
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&secret_path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        rollback_profile(daemon, &profile_id, Some(&net_dir));
                        let mut args = BTreeMap::new();
                        args.insert("detail".to_string(), e.to_string());
                        return ServerMsg::err(IpcError::with_args(
                            ERR_JOIN_FAILED,
                            "error-join-failed",
                            args,
                        ));
                    }
                };
                if let Err(e) = f.write_all(secret.as_bytes()) {
                    rollback_profile(daemon, &profile_id, Some(&net_dir));
                    let mut args = BTreeMap::new();
                    args.insert("detail".to_string(), e.to_string());
                    return ServerMsg::err(IpcError::with_args(
                        ERR_JOIN_FAILED,
                        "error-join-failed",
                        args,
                    ));
                }
            }
            #[cfg(not(unix))]
            {
                if let Err(e) = std::fs::write(&secret_path, secret.as_bytes()) {
                    rollback_profile(daemon, &profile_id, Some(&net_dir));
                    let mut args = BTreeMap::new();
                    args.insert("detail".to_string(), e.to_string());
                    return ServerMsg::err(IpcError::with_args(
                        ERR_JOIN_FAILED,
                        "error-join-failed",
                        args,
                    ));
                }
            }
        }
    }

    // Mark the profile as joining.
    if let Ok(mut reg) = daemon.network_registry().lock() {
        reg.set_state(&profile_id, crate::network::NetworkState::Joining, None);
    }

    #[cfg(feature = "net-tailcat")]
    if tailcat {
        let Some(net_dir) = data_dir.as_ref().map(|d| d.join("net").join(&profile_id)) else {
            rollback_profile(daemon, &profile_id, None);
            return internal_error("lock poisoned");
        };
        let relay = ap
            .params
            .as_ref()
            .and_then(|p| p.relay.clone())
            .unwrap_or_else(|| lptr_ipc::RELAY_PUBLIC.to_string());
        return add_tailcat_locked(daemon, ap.name, profile_id, net_dir, relay, started).await;
    }

    // Start the embedded stack.
    let state_dir = data_dir
        .as_ref()
        .map(|d| d.join("net").join(&profile_id))
        .unwrap_or_default();

    // A unit test hands the add the result of a join, by the display
    // name: the profile ID is random. It can also park the join at a
    // hold.
    #[cfg(all(test, any(feature = "net-tailscale", feature = "net-easytier")))]
    let join_result = match daemon.take_rejoin_result(&ap.name) {
        Some(result) => {
            daemon.wait_at_join_hold(&ap.name).await;
            result.map_err(|e| lptr_transport::TransportError::Io {
                context: "join".into(),
                source: std::io::Error::other(e),
            })
        }
        None => join_added_profile(&ap, secret.as_ref(), &profile_id, peers, state_dir).await,
    };
    #[cfg(not(all(test, any(feature = "net-tailscale", feature = "net-easytier"))))]
    let join_result = join_added_profile(&ap, secret.as_ref(), &profile_id, peers, state_dir).await;

    match join_result {
        Ok(stack) => {
            // A node without a key must give its login URL inside the
            // join deadline. A node that gives none goes, and so does
            // the profile.
            let auth_url = if keyless {
                match wait_for_login_url(&stack, started + crate::NETWORK_JOIN_DEADLINE, None).await
                {
                    Ok(url) => url,
                    Err(detail) => {
                        close_stack(daemon, &stack, &profile_id).await;
                        let nd = data_dir.as_ref().map(|d| d.join("net").join(&profile_id));
                        rollback_profile(daemon, &profile_id, nd.as_deref());
                        return join_failed(detail);
                    }
                }
            } else {
                None
            };
            if !daemon.install_stack(&profile_id, &stack) {
                let nd = data_dir.as_ref().map(|d| d.join("net").join(&profile_id));
                rollback_profile(daemon, &profile_id, nd.as_deref());
                return ServerMsg::err(IpcError::simple("shutdown_in_progress", "error-internal"));
            }
            // A join with an auth key ended: the node drops the key, as
            // after a login with a key. The new control client logs in
            // again with the node key, so the reply waits for the join.
            if ap.network_type == "tailscale" && secret.is_some() {
                // A failed end closed the node. The add then fails, as
                // any add after a failed join does.
                if let Err(closed) = end_key_login(daemon, &stack, &profile_id, None).await {
                    let nd = data_dir.as_ref().map(|d| d.join("net").join(&profile_id));
                    rollback_profile(daemon, &profile_id, nd.as_deref());
                    return join_failed(closed);
                }
                wait_until_joined(&stack, started + crate::NETWORK_JOIN_DEADLINE).await;
            }
            let state = if auth_url.is_some() {
                crate::network::NetworkState::NeedsAuth
            } else {
                crate::network::NetworkState::Joining
            };
            if let Ok(mut reg) = daemon.network_registry().lock() {
                reg.set_state(&profile_id, state.clone(), None);
            }

            let result = lptr_ipc::NetworkAddResult {
                id: profile_id,
                name: ap.name,
                state: state.to_string(),
                auth_url,
            };
            match encode_result(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Err(e) => {
            // Rollback the registry entry and remove the profile
            // directory (including the secret file).
            let net_dir = data_dir.as_ref().map(|d| d.join("net").join(&profile_id));
            rollback_profile(daemon, &profile_id, net_dir.as_deref());

            // Propagate the real error message with secret hygiene.
            // The scrub removes the join secret value, so an error that
            // echoes the config cannot leak it.
            let detail = join_failure_detail(e.to_string(), secret.as_deref().map(|s| s.as_str()));
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), detail);
            ServerMsg::err(IpcError::with_args(
                ERR_JOIN_FAILED,
                "error-join-failed",
                args,
            ))
        }
    }
}

/// Run the blocking join of a new profile under the join deadline.
///
/// The answer is the stack of the joined node, or the cause of the
/// failure. A join past the deadline closes the node of an abandoned
/// Tailscale join. The join thread takes a share of the wiped owner of
/// `secret`, not a copy of the text.
async fn join_added_profile(
    ap: &lptr_ipc::NetworkAddParams,
    secret: Option<&Arc<zeroize::Zeroizing<String>>>,
    profile_id: &str,
    peers: Vec<String>,
    state_dir: std::path::PathBuf,
) -> Result<Arc<dyn lptr_transport::stack::NetworkStack>, lptr_transport::TransportError> {
    // Give the Tailscale join its own node log record. The blocking
    // join thread stays alive after the deadline, so this handle, not
    // the thread result, carries the cause of a failed join. The
    // record also holds the join secret, so no log line can carry it.
    #[cfg(feature = "net-tailscale")]
    let node_log = (ap.network_type == "tailscale").then(|| {
        let control_url = ap
            .params
            .as_ref()
            .and_then(|p| p.control_server.as_deref())
            .unwrap_or("");
        Arc::new(lptr_transport::tailscale::NodeLog::with_secret(
            control_url,
            secret.map_or("", |s| s.as_str()),
        ))
    });

    // Both join calls block the calling thread. Run them on a blocking
    // thread and bound the wait. A join that never returns must not
    // stop the IPC accept loop.
    let join_type = ap.network_type.clone();
    let join_params = ap.params.clone();
    let join_secret = secret.cloned();
    let join_id = profile_id.to_string();
    #[cfg(feature = "net-tailscale")]
    let join_log = node_log.clone();
    let join_task = tokio::task::spawn_blocking(
        move || -> Result<
            Arc<dyn lptr_transport::stack::NetworkStack>,
            lptr_transport::TransportError,
        > {
            match join_type.as_str() {
                #[cfg(feature = "net-tailscale")]
                "tailscale" => {
                    let control_url = join_params
                        .as_ref()
                        .and_then(|p| p.control_server.as_deref())
                        .unwrap_or(crate::DEFAULT_CONTROL_URL);
                    let default_hostname = crate::default_tailscale_hostname();
                    let hostname = join_params
                        .as_ref()
                        .and_then(|p| p.hostname.as_deref())
                        .unwrap_or(&default_hostname);
                    let auth_key = join_secret.as_ref().map_or("", |s| s.as_str());
                    let log = join_log.unwrap_or_else(|| {
                        Arc::new(lptr_transport::tailscale::NodeLog::with_secret(
                            control_url,
                            auth_key,
                        ))
                    });
                    // A node without a key starts for a login through the
                    // browser. It does not wait for the tailnet.
                    if auth_key.is_empty() {
                        lptr_transport::tailscale::TailscaleNode::start_with_log(
                            state_dir,
                            control_url,
                            hostname,
                            log,
                        )
                    } else {
                        lptr_transport::tailscale::TailscaleNode::join_with_log(
                            state_dir,
                            control_url,
                            auth_key,
                            hostname,
                            log,
                        )
                    }
                    .map(|node| Arc::new(node) as Arc<dyn lptr_transport::stack::NetworkStack>)
                }
                #[cfg(feature = "net-easytier")]
                "easytier" => {
                    let network_id = join_params
                        .as_ref()
                        .and_then(|p| p.network_id.as_deref())
                        .unwrap_or("");
                    let secret = join_secret.as_ref().map_or("", |s| s.as_str());
                    let address = join_params.as_ref().and_then(|p| p.address.as_deref());
                    lptr_transport::easytier::EasytierNode::join(
                        &join_id, network_id, secret, &peers, address,
                    )
                    .map(|node| Arc::new(node) as Arc<dyn lptr_transport::stack::NetworkStack>)
                }
                _ => {
                    // The type was validated earlier; this arm handles
                    // the case when the feature is compiled out. The
                    // discard keeps the captures live in that build.
                    let _ = (&join_params, &join_secret, &join_id, &state_dir, &peers);
                    Err(lptr_transport::TransportError::UnknownNetwork {
                        name: join_type.clone(),
                    })
                }
            }
        },
    );

    // The vendored Tailscale up call retries the control server and
    // offers no cancel point of its own, so the deadline arm closes the
    // node of the abandoned join. The task result of an EasyTier join
    // drops when the call returns, and the stack Drop impl closes that
    // node.
    match tokio::time::timeout(crate::NETWORK_JOIN_DEADLINE, join_task).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => {
            // The blocking task stopped, so nothing owns the node of
            // the join. Close it through the record.
            #[cfg(feature = "net-tailscale")]
            if let Some(log) = node_log.clone() {
                crate::abandon_tailscale_join(log, profile_id).await;
            }
            Err(lptr_transport::TransportError::Io {
                context: "join task".into(),
                source: std::io::Error::other(format!("the join task stopped: {e}")),
            })
        }
        Err(_) => {
            let detail = format!(
                "the network did not answer within {} seconds",
                crate::NETWORK_JOIN_DEADLINE.as_secs()
            );
            // The join thread still runs: the vendored up call offers
            // no cancel point of its own. Read the shared node log
            // record for the cause instead of waiting for the thread.
            #[cfg(feature = "net-tailscale")]
            let detail = match node_log.as_deref() {
                Some(log) => lptr_transport::tailscale::with_cause(&detail, log),
                None => detail,
            };
            // Close the node of the abandoned join. The overlay
            // cancels the join call, so the blocking thread and its
            // log reader end.
            #[cfg(feature = "net-tailscale")]
            if let Some(log) = node_log.clone() {
                crate::abandon_tailscale_join(log, profile_id).await;
            }
            Err(lptr_transport::TransportError::Io {
                context: "join".into(),
                source: std::io::Error::other(detail),
            })
        }
    }
}

/// The params of a Tailcat add: the relay source alone.
///
/// An absent relay value reads as `public`. A value that is not `public`
/// and not a DNS name gets the invalid-params error. The other fields of
/// the client stay out of the profile.
fn tailcat_add_params(
    params: Option<lptr_ipc::NetworkAddExtraParams>,
) -> Result<lptr_ipc::NetworkAddExtraParams, ServerMsg> {
    let relay = params
        .and_then(|p| p.relay)
        .unwrap_or_else(|| lptr_ipc::RELAY_PUBLIC.to_string());
    if !lptr_ipc::is_relay_value(&relay) {
        return Err(invalid_params(
            "relay: the value is not public and not a DNS name".to_string(),
        ));
    }
    Ok(lptr_ipc::NetworkAddExtraParams {
        control_server: None,
        hostname: None,
        network_id: None,
        peer: None,
        peers: None,
        address: None,
        relay: Some(relay),
    })
}

/// Start the node of a new Tailcat profile and wait for `joined`.
///
/// The caller holds the lifecycle lock of the profile, and the registry
/// holds its entry. The call reads or makes the keys, then starts the
/// tunnel server on a blocking thread. It waits for the first relay
/// check until the join deadline. A failure closes the node and rolls
/// the entry and the state folder back, with the key file.
#[cfg(feature = "net-tailcat")]
async fn add_tailcat_locked(
    daemon: &Arc<Daemon>,
    name: String,
    profile_id: String,
    net_dir: std::path::PathBuf,
    relay: String,
    started: tokio::time::Instant,
) -> ServerMsg {
    let fail = |detail: String| {
        rollback_profile(daemon, &profile_id, Some(&net_dir));
        join_failed(detail)
    };
    let mut keys = match crate::network::tailcat::load_or_create(&net_dir) {
        Ok(keys) => keys,
        Err(e) => return fail(format!("the key file: {e}")),
    };
    let config = crate::network::tailcat::node_config(&keys, &relay);
    let deadline = started + crate::NETWORK_JOIN_DEADLINE;
    // The start blocks. A start past the deadline ends on its thread,
    // and the drop of its result closes the node.
    let start =
        tokio::task::spawn_blocking(move || lptr_transport::tailcat::TailcatNode::start(&config));
    let node = match tokio::time::timeout_at(deadline, start).await {
        Ok(Ok(Ok(node))) => Arc::new(node),
        Ok(Ok(Err(e))) => return fail(e.to_string()),
        Ok(Err(e)) => return fail(format!("the join task stopped: {e}")),
        Err(_) => return fail(join_deadline_detail()),
    };
    let address = node.address().to_string();
    let region = node.region_id();
    let stack: Arc<dyn lptr_transport::stack::NetworkStack> = node;
    let saved = match wait_for_relay_check(&stack, deadline).await {
        Ok(()) => crate::network::tailcat::save_region(&net_dir, &mut keys, region)
            .map_err(|e| format!("the key file: {e}")),
        Err(cause) => Err(cause),
    };
    drop(keys);
    if let Err(detail) = saved {
        close_stack(daemon, &stack, &profile_id).await;
        return fail(detail);
    }
    if !daemon.install_stack(&profile_id, &stack) {
        close_stack(daemon, &stack, &profile_id).await;
        rollback_profile(daemon, &profile_id, Some(&net_dir));
        return ServerMsg::err(IpcError::simple("shutdown_in_progress", "error-internal"));
    }
    let state = crate::network::NetworkState::Joined;
    if let Ok(mut reg) = daemon.network_registry().lock() {
        reg.set_state(&profile_id, state.clone(), Some(address));
    }
    let result = lptr_ipc::NetworkAddResult {
        id: profile_id,
        name,
        state: state.to_string(),
        auth_url: None,
    };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The detail of a join that passed the join deadline.
#[cfg(feature = "net-tailcat")]
fn join_deadline_detail() -> String {
    format!(
        "the network did not answer within {} seconds",
        crate::NETWORK_JOIN_DEADLINE.as_secs()
    )
}

/// Wait until the first relay check of a Tailcat node passed.
///
/// The node reads `joined` after a passed check. It reads `error` with
/// its cause after two failed checks. The answer is that cause, or the
/// detail of the deadline when no state came in time.
#[cfg(feature = "net-tailcat")]
async fn wait_for_relay_check(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    use lptr_transport::stack::StackState;
    loop {
        let reader = Arc::clone(stack);
        let state = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || reader.state_sync()),
        )
        .await
        .map_err(|_| join_deadline_detail())?
        .map_err(|e| format!("the state read stopped: {e}"))?;
        match state {
            StackState::Joined => return Ok(()),
            StackState::Error(cause) => return Err(cause),
            _ => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(join_deadline_detail());
        }
        tokio::time::sleep(LOGIN_POLL_STEP).await;
    }
}

/// The Tailscale params of an add with the defaults of the Service.
///
/// A missing or empty control server takes the upstream control plane.
/// A missing or empty hostname takes `<computer-name>-looptier`. The
/// EasyTier fields stay as the client sent them.
pub(crate) fn tailscale_add_params(
    params: Option<lptr_ipc::NetworkAddExtraParams>,
) -> lptr_ipc::NetworkAddExtraParams {
    let mut params = params.unwrap_or(lptr_ipc::NetworkAddExtraParams {
        control_server: None,
        hostname: None,
        network_id: None,
        peer: None,
        peers: None,
        address: None,
        relay: None,
    });
    if params.control_server.as_deref().is_none_or(str::is_empty) {
        params.control_server = Some(crate::DEFAULT_CONTROL_URL.to_string());
    }
    if params.hostname.as_deref().is_none_or(str::is_empty) {
        params.hostname = Some(crate::default_tailscale_hostname());
    }
    params
}

/// The login position of one Tailscale node, from its status.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LoginProgress {
    /// The node holds a login URL.
    Url(String),
    /// The node joined the tailnet.
    Joined,
    /// The node failed. The text names the cause.
    Failed(String),
    /// The node waits for its control server.
    Waiting,
}

/// The step of the polls of the login URL.
const LOGIN_POLL_STEP: Duration = Duration::from_millis(200);

/// Read the login position of one node on a blocking thread.
async fn login_progress(stack: &Arc<dyn lptr_transport::stack::NetworkStack>) -> LoginProgress {
    let stack = Arc::clone(stack);
    tokio::task::spawn_blocking(move || {
        let state = stack.state_sync();
        let url = stack
            .status_detail()
            .and_then(|status| {
                status
                    .get("AuthURL")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .filter(|url| !url.is_empty());
        // A URL wins over an error. A node can hold the error of an
        // earlier login next to the URL of the new one.
        match (state, url) {
            (_, Some(url)) => LoginProgress::Url(url),
            (lptr_transport::stack::StackState::Error(cause), None) => LoginProgress::Failed(cause),
            (lptr_transport::stack::StackState::Joined, None) => LoginProgress::Joined,
            _ => LoginProgress::Waiting,
        }
    })
    .await
    .unwrap_or_else(|e| LoginProgress::Failed(format!("the status read stopped: {e}")))
}

/// Wait for the login URL of a node until `deadline`.
///
/// The answer is the URL, or `None` when the node joined without one.
/// A node that fails, or that gives no URL before the deadline, gives
/// the cause.
///
/// `stale` is the error text that the node held before the login call.
/// That text is the verdict of an earlier login, not of this one. It
/// ends the wait only at the deadline, as a part of the cause.
async fn wait_for_login_url(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
    stale: Option<&str>,
) -> Result<Option<String>, String> {
    let mut held = None;
    loop {
        match login_progress(stack).await {
            LoginProgress::Url(url) => return Ok(Some(url)),
            LoginProgress::Joined => return Ok(None),
            LoginProgress::Failed(cause) if stale == Some(cause.as_str()) => held = Some(cause),
            LoginProgress::Failed(cause) => return Err(cause),
            LoginProgress::Waiting => {}
        }
        if tokio::time::Instant::now() >= deadline {
            let bound = format!(
                "the control server gave no login URL within {} seconds",
                crate::NETWORK_JOIN_DEADLINE.as_secs()
            );
            return Err(match held {
                Some(cause) => format!("{bound}: {cause}"),
                None => bound,
            });
        }
        tokio::time::sleep(LOGIN_POLL_STEP).await;
    }
}

/// Close one stack that never entered the overlay state.
///
/// The close runs under the close deadline. A close past the bound gets
/// the warning of the shutdown, and it runs on by itself. The next node
/// start of the profile waits for it ([`Daemon::close_stack_bounded`]).
pub(crate) async fn close_stack(
    daemon: &Daemon,
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    profile_id: &str,
) {
    daemon
        .close_stack_bounded(profile_id, Arc::clone(stack))
        .await;
}

/// The first peer URL that appears twice in a list, if any.
pub(crate) fn duplicate_peer(peers: &[String]) -> Option<&str> {
    peers
        .iter()
        .enumerate()
        .find(|(index, url)| peers[..*index].contains(url))
        .map(|(_, url)| url.as_str())
}

/// Build the detail text of a failed network join.
///
/// The text comes from the stack, and a stack can echo the content of
/// its own configuration. This is the last scrub before the text
/// leaves the service: it removes the exact join secret of the
/// request. The node log record of the Tailscale stack holds the first
/// scrub, which also covers the escaped forms and the key shapes.
///
/// An empty message gives the general text of a failed start.
fn join_failure_detail(raw: String, secret: Option<&str>) -> String {
    if raw.is_empty() {
        return "the stack failed to start".to_string();
    }
    match secret {
        Some(secret) if !secret.is_empty() => raw.replace(secret, "***"),
        _ => raw,
    }
}

/// Remove a profile from the registry and delete its state directory.
///
/// A poisoned registry lock is recovered, so the removal still runs. A
/// failed registry write keeps the profile in the registry. The state
/// directory then stays too, so the profile keeps its key file.
fn rollback_profile(daemon: &Daemon, profile_id: &str, net_dir: Option<&std::path::Path>) {
    if let Err(e) = daemon.registry_guard().remove_by_id(profile_id) {
        lptr_log::emit!(
            lptr_log::catalog::ROLLBACK_REGISTRY_REMOVE_FAILED,
            error = e
        );
        return;
    }
    if let Some(dir) = net_dir
        && let Err(e) = std::fs::remove_dir_all(dir)
    {
        lptr_log::emit!(
            lptr_log::catalog::ROLLBACK_DIRECTORY_REMOVE_FAILED,
            error = e
        );
    }
}

/// Read the host network state on a blocking thread.
///
/// `probe_local` reads the system network tables, and on macOS it
/// starts the `route` and `ifconfig` commands. The async worker must
/// not block, so the probe runs through `spawn_blocking`. The caller
/// probes once, outside the registry lock, and feeds the one reading
/// to every consumer.
/// The probe is the reader of the host interfaces that the Service
/// holds: a test can replace it.
pub(crate) async fn probe_local_network(
    daemon: &Daemon,
) -> Result<crate::network::local_status::LocalProbe, ServerMsg> {
    let probe = daemon.local_probe();
    tokio::task::spawn_blocking(move || probe())
        .await
        .map_err(|e| internal_error(&format!("local network probe: {e}")))
}

/// Read the host interfaces for one command and give the reading to the
/// registry.
///
/// The call holds the source gate from the read through the publish.
/// The registry therefore publishes the readings in the order of the
/// reads. The call reads the host fresh, also while a follower of the
/// interface events runs. A kernel notice can wait behind the gate, so
/// the last reading of the follower can be old. The follower then keeps
/// the fresh reading and publishes it when it changed.
pub(crate) async fn read_local_network(
    daemon: &Daemon,
) -> Result<crate::network::local_status::LocalProbe, ServerMsg> {
    let _gate = daemon.local_gate().lock().await;
    let probe = probe_local_network(daemon).await?;
    if daemon.give_local_reading(&probe) {
        return Ok(probe);
    }
    daemon
        .network_registry()
        .lock()
        .map_err(|_| internal_error("lock poisoned"))?
        .refresh_local(&probe);
    Ok(probe)
}

/// Handle the `network_list` command.
async fn handle_network_list(daemon: &Daemon) -> ServerMsg {
    // The reading updates the Local profile state in the registry.
    if let Err(msg) = read_local_network(daemon).await {
        return msg;
    }
    // Collect all data under the lock, then drop the guard before await.
    let (profiles, causes, stack_map) = {
        let reg = match daemon.network_registry().lock() {
            Ok(g) => g,
            Err(_) => return internal_error("lock poisoned"),
        };
        let profiles = reg.profiles();
        // A profile whose stack did not start keeps the cause of its
        // error in the registry.
        let causes: Vec<Option<String>> = profiles
            .iter()
            .map(|p| reg.cause(&p.id).map(str::to_string))
            .collect();
        let overlay = daemon.overlay_state().lock().ok();
        let smap: Vec<(usize, Arc<dyn lptr_transport::stack::NetworkStack>, bool)> = profiles
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                let enabled = reg.file_profile(&p.id).is_none_or(|fp| fp.enabled);
                overlay
                    .as_ref()
                    .and_then(|os| os.stacks.get(&p.id).cloned())
                    .map(|s| (i, s, enabled))
            })
            .collect();
        (profiles, causes, smap)
    };
    // The _sync calls block, so run them on blocking threads.
    let mut live: std::collections::HashMap<usize, (String, String)> =
        std::collections::HashMap::new();
    for (i, stack, enabled) in stack_map {
        let state_and_addr = tokio::task::spawn_blocking(move || {
            let st = crate::stack_state_word(&stack.state_sync(), enabled);
            // A stopped node keeps its address, but it carries no
            // traffic, so the list shows none.
            let a = if st == "stopped" {
                String::new()
            } else {
                let addrs = stack.self_addrs_sync();
                addrs.first().map(|ip| ip.to_string()).unwrap_or_default()
            };
            (st, a)
        })
        .await
        .unwrap_or_default();
        live.insert(i, state_and_addr);
    }
    let rows: Vec<lptr_ipc::NetworkListRow> = profiles
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (state, addr) = live.remove(&i).unwrap_or_else(|| {
                // The form of the word is that of a stack in the error
                // state: `error: <cause>`.
                let state = match &causes[i] {
                    Some(cause) => format!("{}: {cause}", p.state),
                    None => p.state.to_string(),
                };
                (state, p.self_addr.clone().unwrap_or_default())
            });
            lptr_ipc::NetworkListRow {
                id: p.id.clone(),
                network_type: p.network_type.to_string(),
                state,
                address: addr,
            }
        })
        .collect();
    let result = lptr_ipc::NetworkListResult { networks: rows };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `network_local` command.
async fn handle_network_local(daemon: &Daemon) -> ServerMsg {
    // One reading updates the registry state and builds the rendered
    // view.
    let probe = match read_local_network(daemon).await {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    let discovered = daemon
        .discovery_cache()
        .lock()
        .ok()
        .map(|c| c.len())
        .unwrap_or(0);
    let result = local_result(&probe, discovered);
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The result of `network local` from one reading of the host
/// interfaces and the number of discovered Points.
///
/// The one-final handler and the watch build the result here.
pub(crate) fn local_result(
    probe: &crate::network::local_status::LocalProbe,
    discovered: usize,
) -> lptr_ipc::NetworkLocalResult {
    let view = crate::network::local_status::view_from_probe(probe, discovered);
    lptr_ipc::NetworkLocalResult {
        state: view.state.to_string(),
        interface_type: view.interface_type,
        interface_name: view.interface_name,
        local_ip: view.local_ip,
        discovered_count: view.discovered_count,
        permission_name: view.permission_name,
        settings_path: view.settings_path,
    }
}

/// Handle the `network_show` command.
async fn handle_network_show(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let sp: lptr_ipc::NetworkShowParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };

    let probe = match read_local_network(daemon).await {
        Ok(p) => p,
        Err(msg) => return msg,
    };
    // Clone the profile data under the lock, then drop the guard
    // before any .await point.
    let (profile, file_profile_params, enabled) = {
        let reg = match daemon.network_registry().lock() {
            Ok(g) => g,
            Err(_) => return internal_error("lock poisoned"),
        };
        match reg.find_by_name(&sp.network) {
            Some(p) => {
                let entry = reg.file_profile(&p.id);
                let fp_params = entry.and_then(|fp| fp.params.clone());
                let enabled = entry.is_none_or(|fp| fp.enabled);
                (p, fp_params, enabled)
            }
            None => {
                let known = reg.known_names().join(", ");
                let mut args = BTreeMap::new();
                args.insert("name".to_string(), sp.network);
                args.insert("known".to_string(), known);
                return ServerMsg::err(IpcError::with_args(
                    ERR_UNKNOWN_NETWORK,
                    "error-unknown-network-name",
                    args,
                ));
            }
        }
    };

    let result = match profile.network_type {
        crate::network::NetworkType::Local => {
            let discovered = daemon
                .discovery_cache()
                .lock()
                .ok()
                .map(|c| c.len())
                .unwrap_or(0);
            let view = crate::network::local_status::view_from_probe(&probe, discovered);
            lptr_ipc::NetworkShowResult::Local(lptr_ipc::NetworkLocalResult {
                state: view.state.to_string(),
                interface_type: view.interface_type,
                interface_name: view.interface_name,
                local_ip: view.local_ip,
                discovered_count: view.discovered_count,
                permission_name: view.permission_name,
                settings_path: view.settings_path,
            })
        }
        crate::network::NetworkType::Tailscale => {
            // Query the live stack for the IPs, the state, and the
            // status. The _sync calls block, so run them on a blocking
            // thread.
            let ts_stack = stack_of(daemon, &profile.id);
            let fallback_state = profile.state.to_string();
            let (control_server, stored_hostname) =
                crate::tailscale_target(&file_profile_params.unwrap_or_default());
            let live = match ts_stack {
                Some(stack) => tokio::task::spawn_blocking(move || {
                    let state = crate::stack_state_word(&stack.state_sync(), enabled);
                    // A stopped node keeps its address, but it carries
                    // no traffic, so show prints none.
                    let ips: Vec<String> = if state == "stopped" {
                        Vec::new()
                    } else {
                        stack
                            .self_addrs_sync()
                            .iter()
                            .map(|a| a.to_string())
                            .collect()
                    };
                    (state, ips, stack.status_detail())
                })
                .await
                .ok(),
                None => None,
            };
            let (state_word, ips, status) = live.unwrap_or((fallback_state, Vec::new(), None));
            lptr_ipc::NetworkShowResult::Tailscale(tailscale_show(
                state_word,
                ips,
                status.as_ref(),
                TailscaleProfileFacts {
                    enabled,
                    hostname: stored_hostname,
                    control_server,
                },
            ))
        }
        crate::network::NetworkType::Easytier => {
            // The _sync calls block, so run them on a blocking thread.
            let et_stack = daemon
                .overlay_state()
                .lock()
                .ok()
                .and_then(|os| os.stacks.get(&profile.id).cloned());
            let fallback_ip = profile.self_addr.clone().unwrap_or_default();
            let fallback_st = profile.state.to_string();
            let fb_ip = fallback_ip.clone();
            let (virtual_ipv4, state_word, hostname, node_version, dials) = match et_stack {
                Some(stack) => tokio::task::spawn_blocking(move || {
                    let addrs = stack.self_addrs_sync();
                    let ip = addrs.first().map(|a| a.to_string()).unwrap_or(fb_ip);
                    let dials = stack.peer_dials_sync();
                    let st = stack.state_sync().to_string();
                    let (h, v) = stack
                        .status_detail()
                        .map(|json| {
                            let node = json.get("my_node_info");
                            let hn = node
                                .and_then(|n| n.get("hostname"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let ver = node
                                .and_then(|n| n.get("version"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            (hn, ver)
                        })
                        .unwrap_or_default();
                    (ip, st, h, v, dials)
                })
                .await
                .unwrap_or_else(|_| {
                    (
                        fallback_ip,
                        fallback_st,
                        String::new(),
                        String::new(),
                        Vec::new(),
                    )
                }),
                None => (
                    fallback_ip,
                    fallback_st,
                    String::new(),
                    String::new(),
                    Vec::new(),
                ),
            };
            // Read the network name, the address setting, and the
            // peer list from the stored config params.
            let params = file_profile_params.unwrap_or_default();
            let network_name = params
                .get("network_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let address = params
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("auto")
                .to_string();
            let peers = peer_dial_rows(crate::network::registry::peer_urls(&params), &dials);
            lptr_ipc::NetworkShowResult::Easytier(lptr_ipc::NetworkShowEasytier {
                network_type: "easytier".to_string(),
                state: state_word,
                virtual_ipv4,
                hostname,
                network_name,
                node_version,
                enabled,
                address,
                peers,
            })
        }
        crate::network::NetworkType::Tailcat => {
            let relay = crate::network::tailcat::relay_of(file_profile_params.as_ref());
            lptr_ipc::NetworkShowResult::Tailcat(
                tailcat_show(daemon, &profile, enabled, relay).await,
            )
        }
        crate::network::NetworkType::Unknown(_) => {
            lptr_ipc::NetworkShowResult::Local(lptr_ipc::NetworkLocalResult {
                state: "unsupported".to_string(),
                interface_type: None,
                interface_name: None,
                local_ip: None,
                discovered_count: None,
                permission_name: None,
                settings_path: None,
            })
        }
    };

    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Build the `network show` result of a Tailcat profile.
///
/// The state and the tunnel address come from the live node. A node in
/// the `error` state gives its cause apart from the state word. A
/// profile without a node gives the state of the registry and no
/// address. It also gives the cause of its last failed start. The region comes from the key
/// file. No field holds a key or a token.
async fn tailcat_show(
    daemon: &Daemon,
    profile: &crate::network::NetworkProfile,
    enabled: bool,
    relay: String,
) -> lptr_ipc::NetworkShowTailcat {
    let live = match stack_of(daemon, &profile.id) {
        Some(stack) => tokio::task::spawn_blocking(move || {
            let state = stack.state_sync();
            let address = stack.self_addrs_sync().first().map(|ip| ip.to_string());
            (state, address)
        })
        .await
        .ok(),
        None => None,
    };
    let (state, cause, address) = match live {
        Some((lptr_transport::stack::StackState::Error(cause), address)) => {
            ("error".to_string(), Some(cause), address)
        }
        Some((state, address)) => {
            let word = crate::stack_state_word(&state, enabled);
            // A stopped node carries no traffic, so show prints no
            // address.
            let address = address.filter(|_| word != "stopped");
            (word, None, address)
        }
        None => {
            let cause = daemon
                .registry_guard()
                .cause(&profile.id)
                .map(str::to_string);
            (profile.state.to_string(), cause, None)
        }
    };
    let dir = daemon
        .network_registry()
        .lock()
        .ok()
        .map(|reg| reg.data_dir().join("net").join(&profile.id));
    let region = dir
        .as_deref()
        .and_then(crate::network::tailcat::read_region);
    // A step of the path exchange can hold the life of the node. The
    // read of the causes then waits for that step. So it runs off the
    // async workers.
    let paths = Arc::clone(daemon.tailcat_paths());
    let store = Arc::clone(daemon.trust_store());
    let profile_id = profile.id.clone();
    let refused = tokio::task::spawn_blocking(move || refused_points(&paths, &store, &profile_id))
        .await
        .unwrap_or_default();
    lptr_ipc::NetworkShowTailcat {
        id: profile.id.clone(),
        name: profile.display_name.clone(),
        network_type: crate::network::NetworkType::Tailcat.to_string(),
        state,
        cause,
        enabled,
        address,
        relay,
        region,
        refused,
    }
}

/// The Points with a recorded cause of the profile `profile_id`, in the
/// order of the names.
///
/// A Point holds one Tailcat profile at a time. The causes come from
/// the life of the node of `profile_id` only. So a profile that took
/// the slot later adds no cause. The list reads the record of the exchange
/// and the names of the trust store. A Point outside the trust store has
/// no name, so it gives no entry. The removal of a Point clears its
/// cause. Two equal names keep the order of the Point IDs.
fn refused_points(
    paths: &crate::network::tailcat::TailcatPaths,
    store: &std::sync::Mutex<lptr_trust::store::TrustStore>,
    profile_id: &str,
) -> Vec<lptr_ipc::NetworkRefusedPoint> {
    let causes = paths.causes_of_profile(profile_id);
    if causes.is_empty() {
        return Vec::new();
    }
    let Ok(store) = store.lock() else {
        return Vec::new();
    };
    let mut named: Vec<(String, String, &str)> = causes
        .iter()
        .filter_map(|(peer, cause)| {
            store
                .get(peer)
                .map(|record| (record.display_name.clone(), peer.full(), *cause))
        })
        .collect();
    named.sort();
    named
        .into_iter()
        .map(|(point, _, cause)| lptr_ipc::NetworkRefusedPoint {
            point,
            cause: cause.to_string(),
        })
        .collect()
}

/// The facts of a Tailscale profile from its file entry.
struct TailscaleProfileFacts {
    /// The enabled flag.
    enabled: bool,
    /// The stored hostname.
    hostname: String,
    /// The stored control server.
    control_server: String,
}

/// Build the `network show` result of a Tailscale profile.
///
/// The state word and the addresses come from the live stack. The
/// status of the node gives the tailnet name and the map poll of the
/// control server. It also gives the health texts and the login URL. The hostname
/// comes from the file entry: before its first map the node reports
/// the host name of the system. A profile without a node gives the
/// stored facts alone. The login URL stands only while the node needs
/// a login.
fn tailscale_show(
    state: String,
    ips: Vec<String>,
    status: Option<&serde_json::Value>,
    facts: TailscaleProfileFacts,
) -> lptr_ipc::NetworkShowTailscale {
    let text = |value: Option<&serde_json::Value>| {
        value
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let tailnet_name = status
        .and_then(|json| {
            let tailnet = json.get("CurrentTailnet");
            text(tailnet.and_then(|t| t.get("Name")))
                .or_else(|| text(tailnet.and_then(|t| t.get("MagicDNSSuffix"))))
        })
        .unwrap_or_default();
    let own = status.and_then(|json| json.get("Self"));
    let control_connected = own
        .and_then(|s| s.get("Online"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let health = status
        .and_then(|json| json.get("Health"))
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let auth_url = (state == "needs-auth")
        .then(|| text(status.and_then(|json| json.get("AuthURL"))))
        .flatten();
    lptr_ipc::NetworkShowTailscale {
        network_type: "tailscale".to_string(),
        auth_state: state.clone(),
        state,
        ips,
        tailnet_name,
        endpoint_variant: "embedded".to_string(),
        enabled: facts.enabled,
        hostname: facts.hostname,
        control_server: facts.control_server,
        control_connected,
        health,
        auth_url,
    }
}

/// The profile of one lifecycle command.
///
/// An unknown name gives the unknown-network error with the known
/// names. The Local profile has no instance, so it gives the
/// invalid-params error. The daemon reads the enabled flag under the
/// lifecycle lock of the profile.
fn lifecycle_profile(
    daemon: &Daemon,
    name: &str,
) -> Result<crate::network::NetworkProfile, ServerMsg> {
    let reg = daemon
        .network_registry()
        .lock()
        .map_err(|_| internal_error("lock poisoned"))?;
    let Some(profile) = reg.find_by_name(name) else {
        let known = reg.known_names().join(", ");
        let mut args = BTreeMap::new();
        args.insert("name".to_string(), name.to_string());
        args.insert("known".to_string(), known);
        return Err(ServerMsg::err(IpcError::with_args(
            ERR_UNKNOWN_NETWORK,
            "error-unknown-network-name",
            args,
        )));
    };
    if profile.network_type == crate::network::NetworkType::Local {
        let mut args = BTreeMap::new();
        args.insert("detail".to_string(), LOCAL_NETWORK.to_string());
        return Err(ServerMsg::err(IpcError::with_args(
            "invalid_params",
            "error-invalid-params",
            args,
        )));
    }
    Ok(profile)
}

/// The profile of one lifecycle command, read again under its lock.
///
/// The command resolved the profile before it took the lifecycle lock.
/// A `remove` can run between the two steps. A profile without its file
/// entry then gives the unknown-network error, so the command starts no
/// node. A Service that shuts down refuses the command too.
fn locked_profile(
    daemon: &Daemon,
    profile: &crate::network::NetworkProfile,
) -> Result<crate::network::NetworkProfile, ServerMsg> {
    if daemon.is_shutting_down() {
        return Err(ServerMsg::err(IpcError::simple(
            "shutdown_in_progress",
            "error-internal",
        )));
    }
    match daemon.configured_profile(&profile.id) {
        Ok(Some(profile)) => Ok(profile),
        Ok(None) => {
            let known = daemon
                .network_registry()
                .lock()
                .map(|reg| reg.known_names().join(", "))
                .unwrap_or_default();
            let mut args = BTreeMap::new();
            args.insert("name".to_string(), profile.display_name.clone());
            args.insert("known".to_string(), known);
            Err(ServerMsg::err(IpcError::with_args(
                ERR_UNKNOWN_NETWORK,
                "error-unknown-network-name",
                args,
            )))
        }
        Err(e) => Err(internal_error(&e)),
    }
}

/// The live state word of one profile: the word of its stack, else the
/// word of the registry.
async fn live_state_word(daemon: &Daemon, profile: &crate::network::NetworkProfile) -> String {
    let stack = daemon
        .overlay_state()
        .lock()
        .ok()
        .and_then(|os| os.stacks.get(&profile.id).cloned());
    let fallback = profile.state.to_string();
    let enabled = daemon.profile_enabled(&profile.id).unwrap_or(true);
    match stack {
        // The _sync call blocks, so it runs on a blocking thread.
        Some(stack) => tokio::task::spawn_blocking(move || {
            crate::stack_state_word(&stack.state_sync(), enabled)
        })
        .await
        .unwrap_or(fallback),
        None => fallback,
    }
}

/// The reply of one lifecycle command.
fn lifecycle_reply(
    profile: &crate::network::NetworkProfile,
    state: &str,
    sessions_closed: u32,
    restarted: bool,
) -> ServerMsg {
    let result = lptr_ipc::NetworkLifecycleResult {
        id: profile.id.clone(),
        name: profile.display_name.clone(),
        state: state.to_string(),
        sessions_closed,
        restarted,
        changed: Vec::new(),
        token_changed: false,
        logout_failed: false,
        hostname: None,
    };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// The network-stopped reply of a command on a stopped profile.
fn network_stopped(name: &str) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("name".to_string(), name.to_string());
    ServerMsg::err(IpcError::with_args(
        lptr_ipc::ERR_NETWORK_STOPPED,
        "error-network-stopped",
        args,
    ))
}

/// The needs-auth reply of a node that needs a login.
///
/// The line names the state word and `network login`.
fn needs_auth(name: &str, state: &str) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("name".to_string(), name.to_string());
    args.insert("state".to_string(), state.to_string());
    ServerMsg::err(IpcError::with_args(
        ERR_NEEDS_AUTH,
        "error-needs-auth",
        args,
    ))
}

/// The join-failed reply with the cause of a failed start.
fn join_failed(detail: String) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail);
    ServerMsg::err(IpcError::with_args(
        ERR_JOIN_FAILED,
        "error-join-failed",
        args,
    ))
}

/// Handle the `network_down` command.
///
/// The stop closes the Sessions of the profile and its stack, clears
/// the enabled flag, and records the stopped state. A stopped profile
/// without a stack changes nothing and answers the stopped state.
async fn handle_network_down(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let lp: lptr_ipc::NetworkLifecycleParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    match daemon.stop_profile(&profile.id).await {
        Ok(closed) => lifecycle_reply(&profile, "stopped", closed, false),
        Err(e) => internal_error(&e),
    }
}

/// Handle the `network_up` command.
///
/// The start sets the enabled flag and starts the stack from the
/// profile and its stored secret. A profile with the flag changes
/// nothing and answers its live state. A failed start answers the
/// join-failed error with the cause; the flag stays set.
async fn handle_network_up(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let lp: lptr_ipc::NetworkLifecycleParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    match daemon.start_profile(&profile.id).await {
        Ok(crate::StartOutcome::Started) => lifecycle_reply(&profile, "joining", 0, false),
        Ok(crate::StartOutcome::Joined) => lifecycle_reply(&profile, "joined", 0, false),
        Ok(crate::StartOutcome::Running) => {
            let state = live_state_word(daemon, &profile).await;
            lifecycle_reply(&profile, &state, 0, false)
        }
        Ok(crate::StartOutcome::NeedsAuth { state }) => needs_auth(&profile.display_name, &state),
        Err(e) => join_failed(e),
    }
}

/// Handle the `network_reconnect` command.
///
/// The restart closes the Sessions of the profile and its stack, and
/// it starts a new stack. A stopped profile is refused with the
/// network-stopped error. A failed start answers the join-failed error.
async fn handle_network_reconnect(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let lp: lptr_ipc::NetworkLifecycleParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    match daemon.restart_profile(&profile.id).await {
        Ok(Some(restarted)) => match restarted.outcome {
            crate::StartOutcome::NeedsAuth { state } => needs_auth(&profile.display_name, &state),
            crate::StartOutcome::Joined => {
                lifecycle_reply(&profile, "joined", restarted.sessions_closed, true)
            }
            crate::StartOutcome::Started | crate::StartOutcome::Running => {
                lifecycle_reply(&profile, "joining", restarted.sessions_closed, true)
            }
        },
        Ok(None) => network_stopped(&profile.display_name),
        Err(e) => join_failed(e),
    }
}

/// The error of a login command on a profile of another type.
fn login_needs_tailscale(profile: &crate::network::NetworkProfile) -> ServerMsg {
    invalid_params(format!(
        "{} has no login; login and logout serve a tailscale network",
        profile.network_type
    ))
}

/// The error of a login command in a build without the Tailscale stack.
///
/// The detail names the absent type, as the start of such a profile
/// does.
fn tailscale_not_compiled() -> ServerMsg {
    join_failed(
        lptr_transport::TransportError::UnknownNetwork {
            name: crate::network::NetworkType::Tailscale.to_string(),
        }
        .to_string(),
    )
}

/// One error reply with one `detail` argument.
fn error_with_detail(code: &str, key: &str, detail: String) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail);
    ServerMsg::err(IpcError::with_args(code, key, args))
}

/// The login-failed reply with its cause.
fn login_failed(detail: String) -> ServerMsg {
    error_with_detail(ERR_LOGIN_FAILED, "error-login-failed", detail)
}

/// The cause of a failed node in a state word.
///
/// A state word of a failed node reads `error: <cause>`.
fn cause_of_state(state: &str) -> String {
    state.strip_prefix("error: ").unwrap_or(state).to_string()
}

/// The control server and the hostname of one profile, from its file
/// entry.
fn login_target_of(daemon: &Daemon, profile_id: &str) -> (String, String) {
    let params = daemon
        .network_registry()
        .lock()
        .ok()
        .and_then(|reg| {
            reg.file_profile(profile_id)
                .and_then(|fp| fp.params.clone())
        })
        .unwrap_or_default();
    crate::tailscale_target(&params)
}

/// The stack of one profile in the overlay state, if any.
fn stack_of(
    daemon: &Daemon,
    profile_id: &str,
) -> Option<Arc<dyn lptr_transport::stack::NetworkStack>> {
    daemon
        .overlay_state()
        .lock()
        .ok()
        .and_then(|os| os.stacks.get(profile_id).cloned())
}

/// Start the node of a Tailscale profile without the tailnet wait.
///
/// The node starts from the state folder of the profile. It takes the
/// control server and the hostname of the file entry. The wait for the
/// start on its blocking thread ends at `deadline`. The blocking task
/// checks `deadline` when it enters, and a late task starts no node. A start past the
/// deadline gives the node up through its log record. The node then
/// closes when the start returns: the start has no bound of its own. A
/// start that never returns keeps its thread and its node until the
/// process exits. An old node of the profile that still closes delays
/// the start ([`Daemon::wait_for_pending_closes`]). The answer is the
/// stack, or the cause of the failure. The caller installs the stack.
#[cfg(feature = "net-tailscale")]
pub(crate) async fn start_tailscale_node(
    daemon: &Daemon,
    profile_id: &str,
    target: &(String, String),
    deadline: tokio::time::Instant,
) -> Result<Arc<dyn lptr_transport::stack::NetworkStack>, String> {
    // An old node of the profile that still closes keeps the state
    // folder. The new node waits for the end of that close.
    daemon.wait_for_pending_closes(profile_id, deadline).await?;
    // A unit test hands the start the result of a join. No test node
    // then reaches a control server.
    #[cfg(test)]
    if let Some(result) = daemon.take_rejoin_result(profile_id) {
        return result;
    }
    let state_dir = daemon
        .network_registry()
        .lock()
        .map_err(|_| "lock poisoned".to_string())?
        .data_dir()
        .join("net")
        .join(profile_id);
    let log = Arc::new(lptr_transport::tailscale::NodeLog::new(&target.0));
    let (url, host) = target.clone();
    let start_log = Arc::clone(&log);
    // The task checks the deadline when it enters, before the start. A
    // task that enters late, for example behind a full blocking pool,
    // thus starts no node.
    let task = tokio::task::spawn_blocking(move || {
        if tokio::time::Instant::now() >= deadline {
            return Err(late_start());
        }
        lptr_transport::tailscale::TailscaleNode::start_with_log(state_dir, &url, &host, start_log)
            .map(|node| Arc::new(node) as Arc<dyn lptr_transport::stack::NetworkStack>)
            .map_err(|e| e.to_string())
    });
    match tokio::time::timeout_at(deadline, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => {
            crate::abandon_tailscale_join(log, profile_id).await;
            Err(format!("the start task stopped: {e}"))
        }
        Err(_) => {
            let detail = lptr_transport::tailscale::with_cause(&late_start(), &log);
            crate::abandon_tailscale_join(log, profile_id).await;
            Err(detail)
        }
    }
}

/// The cause of a node start that did not end before the deadline.
#[cfg(feature = "net-tailscale")]
fn late_start() -> String {
    format!(
        "the node did not start within {} seconds",
        crate::NETWORK_JOIN_DEADLINE.as_secs()
    )
}

/// The start of a Tailscale node in a build without the stack.
#[cfg(not(feature = "net-tailscale"))]
pub(crate) async fn start_tailscale_node(
    _daemon: &Daemon,
    _profile_id: &str,
    _target: &(String, String),
    _deadline: tokio::time::Instant,
) -> Result<Arc<dyn lptr_transport::stack::NetworkStack>, String> {
    Err(lptr_transport::TransportError::UnknownNetwork {
        name: crate::network::NetworkType::Tailscale.to_string(),
    }
    .to_string())
}

/// Wait until a node that just started leaves the empty backend state.
///
/// A new node reports "NoState" until it read its stored state. Its
/// state word says nothing before that point. The wait ends at
/// `deadline`: each status read runs under it, and no read starts past
/// it. A read that stalls thus holds the wait until the deadline at
/// most. A read that stopped ends the wait, and the caller goes on as
/// after the deadline.
pub(crate) async fn settle_new_node(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) {
    let _ = settle_or_stopped(stack, deadline).await;
}

/// The settle wait of [`settle_new_node`], with the cause of a read
/// that stopped as its error.
async fn settle_or_stopped(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    while tokio::time::Instant::now() < deadline {
        let reader = Arc::clone(stack);
        let read = read_before(deadline, move || {
            reader.status_detail().is_none_or(|status| {
                status.get("BackendState").and_then(|v| v.as_str()) == Some("NoState")
            })
        });
        match read.await {
            Ok(Some(true)) => {}
            Ok(_) => return Ok(()),
            Err(stopped) => return Err(stopped_read(&stopped)),
        }
        tokio::time::sleep(LOGIN_POLL_STEP).await;
    }
    Ok(())
}

/// The cause of a status read whose task stopped.
fn stopped_read(stopped: &tokio::task::JoinError) -> String {
    format!("the status read stopped: {stopped}")
}

/// Run one blocking read of a node, only when the read enters before
/// `deadline`.
///
/// The read runs on a blocking thread. That thread compares the clock
/// with `deadline` before it calls `read`. A task that enters late, for
/// example behind a full blocking pool, thus makes no call of the node.
/// The wait for the task ends at `deadline` too. The answer is `None`
/// when the task entered late or when the wait passed the deadline. A
/// task that stopped, for example by a panic of the read, gives its
/// error.
async fn read_before<T: Send + 'static>(
    deadline: tokio::time::Instant,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<Option<T>, tokio::task::JoinError> {
    let task =
        tokio::task::spawn_blocking(move || (tokio::time::Instant::now() < deadline).then(read));
    match tokio::time::timeout_at(deadline, task).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(stopped)) => Err(stopped),
        Err(_) => Ok(None),
    }
}

/// The live state word and the addresses of one stack, read before
/// `deadline` ([`read_before`]).
///
/// A read that stopped gives the error state `error: the status read
/// stopped: ...`. The key wait then fails at once with that cause.
async fn state_and_ips_before(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Option<(String, Vec<String>)> {
    match state_and_ips_or_stopped(stack, deadline).await {
        Ok(read) => read,
        Err(cause) => Some((format!("error: {cause}"), Vec::new())),
    }
}

/// The read of [`state_and_ips_before`], with the cause of a read that
/// stopped as its error.
async fn state_and_ips_or_stopped(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Result<Option<(String, Vec<String>)>, String> {
    let stack = Arc::clone(stack);
    read_before(deadline, move || state_and_ips_of(stack.as_ref()))
        .await
        .map_err(|stopped| stopped_read(&stopped))
}

/// Read the state word and the addresses of one stack on this thread.
fn state_and_ips_of(stack: &dyn lptr_transport::stack::NetworkStack) -> (String, Vec<String>) {
    let state = stack.state_sync().to_string();
    let ips = stack
        .self_addrs_sync()
        .iter()
        .map(|ip| ip.to_string())
        .collect();
    (state, ips)
}

/// The live state word and the addresses of one stack.
async fn live_state_and_ips(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
) -> (String, Vec<String>) {
    let stack = Arc::clone(stack);
    tokio::task::spawn_blocking(move || state_and_ips_of(stack.as_ref()))
        .await
        .unwrap_or_else(|e| (format!("error: the status read stopped: {e}"), Vec::new()))
}

/// Whether the node of a stack holds a node key, read before
/// `deadline` ([`read_before`]).
///
/// A read that stopped gives its cause as the error.
async fn has_node_key_before(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Result<Option<bool>, String> {
    let reader = Arc::clone(stack);
    read_before(deadline, move || {
        reader.status_detail().is_some_and(|status| {
            status
                .get("HaveNodeKey")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
    })
    .await
    .map_err(|stopped| stopped_read(&stopped))
}

/// One update message of the login stream.
fn login_update(update: &NetworkLoginUpdate) -> Result<ServerMsg, CodecError> {
    Ok(ServerMsg::Update {
        body: encode_body(update)?,
    })
}

/// The final of a login with its result.
fn login_final(
    profile: &crate::network::NetworkProfile,
    state: String,
    ips: Vec<String>,
    already_joined: bool,
) -> ServerMsg {
    let result = NetworkLoginResult {
        id: profile.id.clone(),
        name: profile.display_name.clone(),
        state,
        ips,
        identity_changed: false,
        already_joined,
    };
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// How the first part of a login ended.
enum LoginStart {
    /// The command ends with this reply.
    Reply(ServerMsg),
    /// The client went before the part ended. The command writes
    /// nothing more.
    Gone,
    /// The node runs its login. The wait for the joined state follows.
    Wait {
        /// The stack of the node.
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
        /// The login URL, on the browser form.
        url: Option<String>,
    },
    /// The node runs its login with an auth key. The wait follows under
    /// the lifecycle lock, until the join deadline.
    KeyWait {
        /// The stack of the node.
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
        /// The lifecycle lock of the profile.
        held: tokio::sync::OwnedMutexGuard<()>,
        /// The join deadline of the login.
        deadline: tokio::time::Instant,
    },
}

/// Run the first part of one login under the lifecycle lock.
///
/// The part resolves the profile and finds or starts its node. A node
/// in the joined or the joining state ends the command with no change.
/// Every other node gets the login call. The browser form then waits
/// for the login URL under the join deadline. The key form hands the
/// lock to its wait.
///
/// The join deadline D counts from the lock. The call reads the clock
/// for D once, and no later step of the login makes it again. Every
/// status read before the login call runs under D, and no read enters
/// the node past it ([`read_before`]). No login call starts past D
/// either: the blocking task of the call checks D when it enters. A
/// read past D fails the command with the last state word that a read
/// gave in time. A node start past D gives the node up within
/// [`crate::NETWORK_ABANDON_DEADLINE`] more.
///
/// A client that goes ends the part at once in each wait that leaves no
/// work behind. Five waits are of that kind: the lock, the settle wait,
/// the two reads before the call, and the URL. The lock then goes
/// with the part. The node start and the login call run to their end.
/// A cancel of either can leave work on the node.
async fn start_login<G>(
    daemon: &Arc<Daemon>,
    profile: &crate::network::NetworkProfile,
    auth_key: Option<zeroize::Zeroizing<String>>,
    mut gone: std::pin::Pin<&mut G>,
) -> LoginStart
where
    G: std::future::Future<Output = ()>,
{
    let held = tokio::select! {
        biased;
        held = daemon.profile_lock(&profile.id).lock_owned() => held,
        () = gone.as_mut() => return LoginStart::Gone,
    };
    let deadline = tokio::time::Instant::now() + crate::NETWORK_JOIN_DEADLINE;
    let profile = &match locked_profile(daemon, profile) {
        Ok(profile) => profile,
        Err(msg) => return LoginStart::Reply(msg),
    };
    match daemon.profile_enabled(&profile.id) {
        Ok(true) => {}
        Ok(false) => return LoginStart::Reply(network_stopped(&profile.display_name)),
        Err(e) => return LoginStart::Reply(internal_error(&e)),
    }
    let target = login_target_of(daemon, &profile.id);
    let stack = match stack_of(daemon, &profile.id) {
        Some(stack) => stack,
        None => {
            let stack = match start_tailscale_node(daemon, &profile.id, &target, deadline).await {
                Ok(stack) => stack,
                Err(cause) => return LoginStart::Reply(login_failed(cause)),
            };
            if !daemon.install_stack(&profile.id, &stack) {
                close_stack(daemon, &stack, &profile.id).await;
                return LoginStart::Reply(ServerMsg::err(IpcError::simple(
                    "shutdown_in_progress",
                    "error-internal",
                )));
            }
            let settled = tokio::select! {
                biased;
                settled = settle_or_stopped(&stack, deadline) => settled,
                () = gone.as_mut() => return LoginStart::Gone,
            };
            // A stopped read fails the login before the login call.
            if let Err(cause) = settled {
                return LoginStart::Reply(login_failed(cause));
            }
            stack
        }
    };
    // A node in the joined state, or on its way there with a node key,
    // needs no login. A node without a node key cannot join by itself,
    // whatever its state word says. Both reads run under the deadline,
    // and neither starts past it.
    if tokio::time::Instant::now() >= deadline {
        return LoginStart::Reply(login_failed(late_login(None)));
    }
    let read = tokio::select! {
        biased;
        read = state_and_ips_or_stopped(&stack, deadline) => read,
        () = gone.as_mut() => return LoginStart::Gone,
    };
    // A stopped read fails the login before the login call.
    let Some((state, ips)) = (match read {
        Ok(read) => read,
        Err(cause) => return LoginStart::Reply(login_failed(cause)),
    }) else {
        return LoginStart::Reply(login_failed(late_login(None)));
    };
    if state == "joined" {
        return LoginStart::Reply(login_final(profile, state, ips, true));
    }
    if state == "joining" {
        if tokio::time::Instant::now() >= deadline {
            return LoginStart::Reply(login_failed(late_login(Some(&state))));
        }
        let read = tokio::select! {
            biased;
            read = has_node_key_before(&stack, deadline) => read,
            () = gone.as_mut() => return LoginStart::Gone,
        };
        match read {
            Ok(Some(true)) => return LoginStart::Reply(login_final(profile, state, ips, true)),
            Ok(Some(false)) => {}
            Ok(None) => return LoginStart::Reply(login_failed(late_login(Some(&state)))),
            // A stopped read fails the login before the login call.
            Err(cause) => return LoginStart::Reply(login_failed(cause)),
        }
    }
    // No login call starts past the deadline. The blocking task checks
    // the same deadline when it enters, and it takes its bound from that
    // moment. A task that enters late thus makes no call.
    if tokio::time::Instant::now() >= deadline {
        return LoginStart::Reply(login_failed(late_login(Some(&state))));
    }
    let keyed = auth_key.is_some();
    let caller = Arc::clone(&stack);
    let call = tokio::task::spawn_blocking(move || {
        let bound = deadline.saturating_duration_since(tokio::time::Instant::now());
        if bound.is_zero() {
            return None;
        }
        let target = lptr_transport::stack::LoginTarget {
            control_url: &target.0,
            hostname: &target.1,
        };
        Some(match auth_key {
            Some(key) => caller.login_with_key(&key, target, bound),
            None => caller.login_interactive(target, bound),
        })
    });
    let failure = match tokio::time::timeout_at(deadline + LOGIN_CALL_MARGIN, call).await {
        // The task started past the deadline, so the node got no key.
        Ok(Ok(None)) => return LoginStart::Reply(login_failed(late_login(Some(&state)))),
        Ok(Ok(Some(Ok(())))) => None,
        Ok(Ok(Some(Err(e)))) => Some(e.to_string()),
        Ok(Err(e)) => Some(format!("the login task stopped: {e}")),
        Err(_) => Some(late_login(None)),
    };
    if let Some(cause) = failure {
        // The node can hold a control client with the key already.
        if keyed && let Err(closed) = end_key_login(daemon, &stack, &profile.id, None).await {
            return LoginStart::Reply(login_failed(format!("{cause}; {closed}")));
        }
        return LoginStart::Reply(login_failed(cause));
    }
    if keyed {
        return LoginStart::KeyWait {
            stack,
            held,
            deadline,
        };
    }
    drop(held);
    let stale = state.strip_prefix("error: ");
    let waited = tokio::select! {
        biased;
        waited = wait_for_login_url(&stack, deadline, stale) => waited,
        () = gone.as_mut() => return LoginStart::Gone,
    };
    match waited {
        Ok(Some(url)) => LoginStart::Wait {
            stack,
            url: Some(url),
        },
        Ok(None) => {
            let (state, ips) = live_state_and_ips(&stack).await;
            LoginStart::Reply(login_final(profile, state, ips, false))
        }
        Err(cause) => LoginStart::Reply(login_failed(cause)),
    }
}

/// The time that a login call may take past the join deadline.
///
/// The call carries the deadline itself. The margin lets the node
/// answer with its own error first.
const LOGIN_CALL_MARGIN: Duration = Duration::from_secs(2);

/// The cause of a login that did not reach or end its login call in
/// time.
///
/// `state` is the last state word that a read gave in time, if any.
fn late_login(state: Option<&str>) -> String {
    let text = format!(
        "the node did not take the login within {} seconds",
        crate::NETWORK_JOIN_DEADLINE.as_secs()
    );
    match state {
        Some(state) => format!("{text}: {state}"),
        None => text,
    }
}

/// Handle the `network_login` command with its streaming reply.
///
/// The client sends nothing during the login. Any message, and the end
/// of the connection, end the wait of the Service. The node keeps the
/// login. The params can hold the auth key. Their owner wipes them
/// (`ipc_server::serve_request`).
pub(crate) async fn handle_network_login_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: tokio::net::unix::OwnedReadHalf,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
) -> Result<(), CodecError> {
    serve_network_login(daemon, params, writer, crate::watch::client_gone(reader)).await
}

/// Serve one login on `writer` until the node joins, fails, or the
/// client goes.
///
/// The browser form sends the login URL first. The key form sends the
/// state word first. One state update follows per change of the state
/// word of the node. A peer report of the node wakes the wait, and a
/// live read of the node gives the state word. A report can carry the
/// health text of an earlier login, so its own state word is no
/// verdict. The final carries the joined state and the addresses. A key
/// that the control server refuses ends the login with the cause. The
/// browser form waits on: the person can still open the URL.
///
/// A login with an auth key runs in [`serve_key_login`], under the
/// lifecycle lock of the profile.
///
/// The lifecycle lock of the profile stands until the login call
/// returned and the URL came. The wait for the person holds no lock.
/// The wait ends with the login-failed reply when the node of the
/// profile closes, for example after a `remove`.
pub(crate) async fn serve_network_login<W>(
    daemon: &Arc<Daemon>,
    params: &[u8],
    writer: &mut W,
    gone: impl std::future::Future<Output = ()>,
) -> Result<(), CodecError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let lp: NetworkLoginParams = match decode_keyed_params(params) {
        Ok(v) => v,
        Err(msg) => return crate::ipc_server::timed_write_msg(writer, &msg).await,
    };
    // The decoded key wipes itself at its drop, on every path.
    let auth_key = lp.auth_key.map(zeroize::Zeroizing::new);
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return crate::ipc_server::timed_write_msg(writer, &msg).await,
    };
    if profile.network_type != crate::network::NetworkType::Tailscale {
        return crate::ipc_server::timed_write_msg(writer, &login_needs_tailscale(&profile)).await;
    }
    if !cfg!(feature = "net-tailscale") {
        return crate::ipc_server::timed_write_msg(writer, &tailscale_not_compiled()).await;
    }
    // The subscription stands before the login call. No report of the
    // node after the call can therefore go past the wait.
    let hub = Arc::clone(daemon.changes());
    let mut subscription = hub.subscribe(&[crate::watch::Source::Peers]);
    tokio::pin!(gone);
    let (stack, url) = match start_login(daemon, &profile, auth_key, gone.as_mut()).await {
        LoginStart::Reply(reply) => {
            return crate::ipc_server::timed_write_msg(writer, &reply).await;
        }
        LoginStart::Gone => return Ok(()),
        LoginStart::Wait { stack, url } => (stack, url),
        LoginStart::KeyWait {
            stack,
            held,
            deadline,
        } => {
            let reply =
                serve_key_login(daemon, &profile, &stack, held, deadline, writer, gone).await;
            return match reply {
                Some(reply) => crate::ipc_server::timed_write_msg(writer, &reply).await,
                None => Ok(()),
            };
        }
    };
    let (mut last, _) = live_state_and_ips(&stack).await;
    match url {
        Some(url) => {
            let update = login_update(&NetworkLoginUpdate::AuthUrl { url })?;
            crate::ipc_server::timed_write_msg(writer, &update).await?;
        }
        None => {
            let update = login_update(&NetworkLoginUpdate::State {
                state: last.clone(),
            })?;
            crate::ipc_server::timed_write_msg(writer, &update).await?;
        }
    }
    let mut check = tokio::time::interval(LOGIN_STACK_CHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if last == "joined" {
            let (state, ips) = live_state_and_ips(&stack).await;
            return crate::ipc_server::timed_write_msg(
                writer,
                &login_final(&profile, state, ips, false),
            )
            .await;
        }
        let next = tokio::select! {
            _ = &mut gone => return Ok(()),
            _ = check.tick() => {
                if login_stack_is_gone(daemon, &profile.id, &stack) {
                    let reply = login_failed(LOGIN_STACK_GONE.to_string());
                    return crate::ipc_server::timed_write_msg(writer, &reply).await;
                }
                continue;
            }
            next = subscription.next() => next,
        };
        match next {
            Ok(event) => match event.change {
                crate::watch::Change::OverlayPeers {
                    profile: changed, ..
                } if changed == profile.id => {}
                _ => continue,
            },
            // A full queue lost reports. A new subscription takes their
            // place, and the live read below covers the gap.
            Err(crate::watch::SubscriptionEnd::Lagged) => {
                subscription = hub.subscribe(&[crate::watch::Source::Peers]);
            }
            Err(crate::watch::SubscriptionEnd::Closed) => return Ok(()),
        }
        let state = live_state_and_ips(&stack).await.0;
        if state != last {
            let update = login_update(&NetworkLoginUpdate::State {
                state: state.clone(),
            })?;
            crate::ipc_server::timed_write_msg(writer, &update).await?;
            last = state;
        }
    }
}

/// Serve the wait of a login with an auth key, under the lifecycle lock.
///
/// The key form sends the state word first, and one update per change
/// of the state word. The wait reads the node at each poll step until
/// the node joins, fails, or the join deadline passes. A client that
/// goes ends the writes alone: the wait and its end still run under the
/// lock. A second command on the profile therefore waits for the end of
/// this login.
///
/// The end of the login drops the key on the node ([`end_key_login`]).
/// A login counts as joined only when the node reads `joined` again
/// after that end. That read comes within the join deadline of the start. The answer is
/// the final reply, or `None` when the client went.
///
/// Every status read runs under the join deadline, and no read starts
/// past it. A read past the deadline thus gives the last known state.
/// The lock bound counts from the lock of [`start_login`], with the
/// join deadline at 25 s:
///
/// - The reads of [`start_login`] before the login call end at the
///   deadline, and no login call starts past it. A node start that
///   passes the deadline fails the command 10 s later at most
///   ([`crate::NETWORK_ABANDON_DEADLINE`]).
/// - The login call ends 2 s past the deadline at most
///   ([`LOGIN_CALL_MARGIN`]).
/// - The wait then ends one poll step (200 ms) past the deadline, or
///   at a later call end. No read and no update write starts past the
///   deadline. A client that stops reading thus stalls one write of
///   10 s at most ([`crate::ipc_server::WRITE_STALL_TIMEOUT_SECS`]).
///   That write starts before the deadline. The wait then ends 10 s
///   past the deadline at most.
/// - The end of the login takes 12 s at most ([`LOGIN_END_BOUND`] and
///   the call margin). The wait for the new join ends one poll step
///   past the deadline at most.
/// - A failed end closes the node under the 8 s close deadline
///   ([`crate::NETWORK_CLOSE_DEADLINE`]).
///
/// With a reading client the lock thus stands 39 s at most, and 47 s
/// after a failed end. A client that stops reading makes these 47 s and
/// 55 s. A command that ends before the login call holds the lock 35 s
/// at most.
async fn serve_key_login<W>(
    daemon: &Arc<Daemon>,
    profile: &crate::network::NetworkProfile,
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    held: tokio::sync::OwnedMutexGuard<()>,
    deadline: tokio::time::Instant,
    writer: &mut W,
    gone: impl std::future::Future<Output = ()>,
) -> Option<ServerMsg>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    tokio::pin!(gone);
    let mut client = true;
    let mut last = String::new();
    let refused = loop {
        // No read starts past the deadline. A read that stalls holds
        // the wait until the deadline at most.
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        let state = match state_and_ips_before(stack, deadline).await {
            Some((state, _)) => state,
            None => last.clone(),
        };
        if state != last {
            // No update write starts past the deadline, so a client
            // that stops reading stalls the lock only before it.
            if client && tokio::time::Instant::now() < deadline {
                let update = login_update(&NetworkLoginUpdate::State {
                    state: state.clone(),
                });
                client = match update {
                    Ok(update) => crate::ipc_server::timed_write_msg(writer, &update)
                        .await
                        .is_ok(),
                    Err(_) => false,
                };
            }
            last = state;
        }
        if last == "joined" {
            break None;
        }
        if last.starts_with("error") {
            break Some(cause_of_state(&last));
        }
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        tokio::select! {
            _ = &mut gone, if client => client = false,
            _ = tokio::time::sleep(LOGIN_POLL_STEP) => {}
        }
    };
    let reply = match end_key_login(daemon, stack, &profile.id, refused.clone()).await {
        Err(closed) => match refused {
            Some(cause) => login_failed(format!("{cause}; {closed}")),
            None => login_failed(closed),
        },
        Ok(()) => match refused {
            Some(cause) => login_failed(cause),
            None => {
                // The new control client logs in again with the node
                // key. Only a node that reads `joined` again counts.
                // The wait takes what is left of the join deadline.
                let seen = if last == "joined" {
                    wait_until_joined(stack, deadline).await
                } else {
                    Some((last.clone(), Vec::new()))
                };
                let secs = crate::NETWORK_JOIN_DEADLINE.as_secs();
                match seen {
                    Some((state, ips)) if state == "joined" => {
                        login_final(profile, state, ips, false)
                    }
                    Some((state, _)) if !state.is_empty() => login_failed(format!(
                        "the node did not join within {secs} seconds: {state}"
                    )),
                    _ => login_failed(format!("the node did not join within {secs} seconds")),
                }
            }
        },
    };
    drop(held);
    client.then_some(reply)
}

/// The bound of the end of a login with an auth key.
const LOGIN_END_BOUND: Duration = Duration::from_secs(10);

/// End the login with an auth key on one node.
///
/// The node builds its control client again, without the key, so no
/// later request carries the key. `refused` is the cause of a refused
/// key: the node keeps it as its login error. The call runs on a
/// blocking thread under [`LOGIN_END_BOUND`] and the call margin.
///
/// A failed end fails closed. The old control client can still hold
/// the key, so the node closes, and the key goes with it. The node log
/// keeps the exact scrub of the key until that close. Only a good end
/// within the bound wipes the scrub. An end that returns after the
/// bound runs on its thread past the close, so it wipes nothing. The
/// caller holds the lifecycle lock of the profile. The answer of a
/// failure is the text for the reply.
async fn end_key_login(
    daemon: &Arc<Daemon>,
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    profile_id: &str,
    refused: Option<String>,
) -> Result<(), String> {
    let caller = Arc::clone(stack);
    let call = tokio::task::spawn_blocking(move || {
        caller.end_login_with_key(refused.as_deref(), LOGIN_END_BOUND)
    });
    let failure = match tokio::time::timeout(LOGIN_END_BOUND + crate::CALL_MARGIN, call).await {
        Ok(Ok(Ok(()))) => {
            stack.clear_login_secret();
            return Ok(());
        }
        Ok(Ok(Err(e))) => e.to_string(),
        Ok(Err(e)) => format!("the login end stopped: {e}"),
        Err(_) => format!(
            "the node did not end the login within {} seconds",
            LOGIN_END_BOUND.as_secs()
        ),
    };
    lptr_log::emit!(
        lptr_log::catalog::PROFILE_LOGIN_KEY_RESET_FAILED,
        profile = profile_id,
        error = failure
    );
    if !daemon.close_profile_stack(profile_id, "error").await {
        close_stack(daemon, stack, profile_id).await;
    }
    if let Ok(mut reg) = daemon.network_registry().lock() {
        reg.set_state(profile_id, crate::network::NetworkState::Error, None);
    }
    Err(format!(
        "the node did not drop the auth key, so it closed: {failure}"
    ))
}

/// Wait until a node reads `joined`, or until `deadline`.
///
/// Each status read runs under the deadline, and no read starts past
/// it. A read that stalls thus holds the wait until the deadline at
/// most. The answer is the state word and the addresses of the last
/// read in time. It is `None` when no read ended in time.
async fn wait_until_joined(
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    deadline: tokio::time::Instant,
) -> Option<(String, Vec<String>)> {
    let mut seen = None;
    while tokio::time::Instant::now() < deadline {
        let Some(read) = state_and_ips_before(stack, deadline).await else {
            break;
        };
        let joined = read.0 == "joined";
        seen = Some(read);
        if joined {
            break;
        }
        tokio::time::sleep(LOGIN_POLL_STEP).await;
    }
    seen
}

/// The step of the check that the node of a login wait still runs.
///
/// A `remove` or a Service stop closes the node of a profile. A node
/// that closed sends no more reports, so the wait reads the overlay
/// state at this step.
const LOGIN_STACK_CHECK: Duration = Duration::from_secs(1);

/// The cause of a login wait whose node closed.
const LOGIN_STACK_GONE: &str = "the node left the Service";

/// Whether the overlay state no longer holds the node of a login wait.
///
/// A profile with another node counts as gone too: the wait reads the
/// node that it started on.
fn login_stack_is_gone(
    daemon: &Daemon,
    profile_id: &str,
    stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
) -> bool {
    stack_of(daemon, profile_id).is_none_or(|current| !Arc::ptr_eq(&current, stack))
}

/// Handle the `network_logout` command.
///
/// The logout closes the Sessions of the profile and logs the node out
/// under the join deadline. The control server then expires the node
/// key, and the node reads `needs-auth`. A profile without a node gets
/// one for the logout. On a failure the node gets its prefs back, and
/// the reply names the cause. A node that refuses its prefs restarts
/// from its stored state, and the reply names that failure too. The
/// enabled flag never changes.
async fn handle_network_logout(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let lp: lptr_ipc::NetworkLifecycleParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    if profile.network_type != crate::network::NetworkType::Tailscale {
        return login_needs_tailscale(&profile);
    }
    if !cfg!(feature = "net-tailscale") {
        return tailscale_not_compiled();
    }
    let lock = daemon.profile_lock(&profile.id);
    let _guard = lock.lock().await;
    let deadline = tokio::time::Instant::now() + crate::NETWORK_JOIN_DEADLINE;
    let profile = match locked_profile(daemon, &profile) {
        Ok(profile) => profile,
        Err(msg) => return msg,
    };
    let enabled = match daemon.profile_enabled(&profile.id) {
        Ok(enabled) => enabled,
        Err(e) => return internal_error(&e),
    };
    // A profile without a node gets one for the logout. A stopped
    // profile keeps no node after it.
    let (stack, installed) = match stack_of(daemon, &profile.id) {
        Some(stack) => (stack, true),
        None => {
            let target = login_target_of(daemon, &profile.id);
            match start_tailscale_node(daemon, &profile.id, &target, deadline).await {
                Ok(stack) => {
                    settle_new_node(&stack, deadline).await;
                    (stack, false)
                }
                Err(cause) => {
                    return error_with_detail(ERR_LOGOUT_FAILED, "error-logout-failed", cause);
                }
            }
        }
    };
    let closed = match daemon
        .close_sessions_of_profile(&profile.id, crate::SESSION_STOP_WAIT)
        .await
    {
        Ok(closed) => closed,
        Err(e) => return internal_error(&e.to_string()),
    };
    let (before, _) = live_state_and_ips(&stack).await;
    let bound = deadline.saturating_duration_since(tokio::time::Instant::now());
    let caller = Arc::clone(&stack);
    let call = tokio::task::spawn_blocking(move || caller.logout(bound));
    let outcome = match tokio::time::timeout_at(deadline + LOGIN_CALL_MARGIN, call).await {
        Ok(Ok(result)) => result.map_err(|e| e.to_string()),
        Ok(Err(e)) => Err(format!("the logout task stopped: {e}")),
        Err(_) => Err(format!(
            "the control server did not answer within {} seconds",
            crate::NETWORK_JOIN_DEADLINE.as_secs()
        )),
    };
    if let Err(cause) = outcome {
        // The node turned itself off for the logout. It gets its prefs
        // back, so it returns to the state that it reported. The edit
        // also builds a new control client, which takes the stored node
        // key again.
        let restore = lptr_transport::stack::NodePrefs {
            want_running: Some(before != "stopped"),
            logged_out: Some(false),
            hostname: None,
        };
        let caller = Arc::clone(&stack);
        let edit =
            tokio::task::spawn_blocking(move || caller.edit_prefs(&restore, LOGOUT_RESTORE_BOUND));
        // The node ends the edit at its bound. The wait runs past it by
        // the margin, so the edit never stays alive after the wait.
        let restored = tokio::time::timeout(LOGOUT_RESTORE_BOUND + crate::CALL_MARGIN, edit).await;
        let mut detail = cause.clone();
        if let Some(e) = restore_failure(restored) {
            lptr_log::emit!(
                lptr_log::catalog::PROFILE_LOGOUT_RESTORE_FAILED,
                profile = profile.id,
                error = e
            );
            let recovery = if installed {
                recover_after_logout(daemon, &profile.id, enabled).await
            } else {
                // The node of the logout was temporary. It closes below,
                // and the next start of the profile reads its stored
                // state.
                RECOVERY_NO_NODE.to_string()
            };
            detail = format!("{cause}; the prefs restore failed: {e}; {recovery}");
        }
        if !installed {
            close_stack(daemon, &stack, &profile.id).await;
        }
        lptr_log::emit!(
            lptr_log::catalog::PROFILE_LOGOUT_FAILED,
            profile = profile.id,
            error = cause
        );
        return error_with_detail(ERR_LOGOUT_FAILED, "error-logout-failed", detail);
    }
    let (state, _) = live_state_and_ips(&stack).await;
    if !installed {
        if enabled && daemon.install_stack(&profile.id, &stack) {
            // The node stays for the next login.
        } else {
            close_stack(daemon, &stack, &profile.id).await;
        }
    }
    if let Ok(mut reg) = daemon.network_registry().lock() {
        reg.set_state(&profile.id, crate::network::NetworkState::NeedsAuth, None);
    }
    lptr_log::emit!(
        lptr_log::catalog::PROFILE_LOGGED_OUT,
        profile = profile.id,
        sessions = closed
    );
    lifecycle_reply(&profile, &state, closed, false)
}

/// The recovery text of a failed restore on a temporary node.
const RECOVERY_NO_NODE: &str = "the next start of the profile reads its stored state";

/// The recovery text of a failed restore on a node that restarted.
const RECOVERY_RESTARTED: &str = "the node restarted from its stored state";

/// The recovery text of a failed restore on a stopped profile.
const RECOVERY_CLOSED: &str = "the node closed, and the next start reads its stored state";

/// Restart the node of a profile after a failed logout and a failed
/// restore.
///
/// The logout turned the node off, and the restore did not turn it on
/// again. The node can therefore stay off or logged out. The old node
/// closes, and a new node starts from the state folder. A new node
/// takes its prefs at its start and keeps its node key, so it runs
/// again. A stopped profile keeps no node: its next start reads the
/// state folder. The answer is the recovery text for the reply.
async fn recover_after_logout(daemon: &Arc<Daemon>, profile_id: &str, enabled: bool) -> String {
    let state = if enabled { "joining" } else { "stopped" };
    daemon.close_profile_stack(profile_id, state).await;
    if !enabled {
        return RECOVERY_CLOSED.to_string();
    }
    let deadline = tokio::time::Instant::now() + crate::NETWORK_JOIN_DEADLINE;
    let target = login_target_of(daemon, profile_id);
    let stack = match start_tailscale_node(daemon, profile_id, &target, deadline).await {
        Ok(stack) => stack,
        Err(e) => return format!("the restart failed: {e}"),
    };
    if !daemon.install_stack(profile_id, &stack) {
        close_stack(daemon, &stack, profile_id).await;
        return "the restart failed: the service is shutting down".to_string();
    }
    settle_new_node(&stack, deadline).await;
    RECOVERY_RESTARTED.to_string()
}

/// The bound of the prefs restore of a failed logout.
const LOGOUT_RESTORE_BOUND: Duration = Duration::from_secs(5);

/// The cause of a failed prefs restore, or `None` after a good one.
///
/// The edit can fail, its task can stop, or the bound can pass. Each of
/// the three gives a cause.
fn restore_failure(
    restored: Result<
        Result<Result<(), lptr_transport::TransportError>, tokio::task::JoinError>,
        tokio::time::error::Elapsed,
    >,
) -> Option<String> {
    match restored {
        Ok(Ok(Ok(()))) => None,
        Ok(Ok(Err(e))) => Some(e.to_string()),
        Ok(Err(e)) => Some(format!("the prefs edit stopped: {e}")),
        Err(_) => Some(format!(
            "the node did not take the prefs within {} seconds",
            LOGOUT_RESTORE_BOUND.as_secs()
        )),
    }
}

/// The peer rows of `network show`, one per stored URL. A row carries
/// the dial state of the node when it reports one for that URL.
///
/// A URL of the node matches a stored URL without its trailing slash.
fn peer_dial_rows(
    urls: Vec<String>,
    dials: &[lptr_transport::stack::PeerDial],
) -> Vec<lptr_ipc::NetworkPeerDial> {
    urls.into_iter()
        .map(|url| {
            let dial = dials
                .iter()
                .find(|dial| dial.url.trim_end_matches('/') == url.trim_end_matches('/'));
            lptr_ipc::NetworkPeerDial {
                url,
                status: dial.map(|dial| dial.status.clone()),
                cause: dial.and_then(|dial| dial.cause.clone()),
            }
        })
        .collect()
}

/// Handle the `network_set` command.
///
/// The change goes to the file and the secret. A profile with a
/// running instance restarts. No field, a duplicate peer URL, and a
/// stack field of a profile that is not EasyTier are parameter errors.
/// A name in use is the duplicate-name error. A failed restart is the
/// join-failed error; the file keeps the change.
///
/// A Tailscale profile takes the name and the hostname. The hostname
/// reaches its node live, and no restart runs. An EasyTier profile
/// takes no hostname.
async fn handle_network_set(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let mut sp: lptr_ipc::NetworkSetParams = match decode_keyed_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    // The secret moves into its wiped owner at once. `sp` then holds no
    // secret, so no early return below drops a plain copy.
    let secret = sp.secret.take().map(zeroize::Zeroizing::new);
    let profile = match lifecycle_profile(daemon, &sp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    let stack_field = secret.is_some() || sp.peers.is_some() || sp.address.is_some();
    if stack_field && profile.network_type != crate::network::NetworkType::Easytier {
        return invalid_params(format!(
            "{} takes the name and the hostname fields only",
            profile.network_type
        ));
    }
    if sp.hostname.is_some() && profile.network_type != crate::network::NetworkType::Tailscale {
        return invalid_params(format!("{} takes no hostname field", profile.network_type));
    }
    if sp.relay.is_some() && profile.network_type != crate::network::NetworkType::Tailcat {
        return invalid_params(format!("{} takes no relay field", profile.network_type));
    }
    let changes = crate::ProfileChanges {
        name: sp.name.clone(),
        secret,
        peers: sp.peers,
        address: sp.address,
        hostname: sp.hostname,
        relay: sp.relay,
    };
    match daemon.set_profile(&profile.id, changes).await {
        Ok(outcome) => {
            let state = match outcome.restarted {
                Some(_) => "joining".to_string(),
                None => live_state_word(daemon, &profile).await,
            };
            let result = lptr_ipc::NetworkLifecycleResult {
                id: profile.id,
                name: sp.name.unwrap_or(profile.display_name),
                state,
                sessions_closed: outcome.restarted.unwrap_or(0),
                restarted: outcome.restarted.is_some(),
                changed: outcome.changed,
                token_changed: outcome.token_changed,
                logout_failed: false,
                hostname: None,
            };
            match encode_result(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Err(crate::SetError::NoField) => invalid_params("no field to change".to_string()),
        Err(crate::SetError::DuplicatePeer(url)) => invalid_params(format!("duplicate peer {url}")),
        Err(e @ crate::SetError::InvalidValue { .. }) => invalid_params(e.to_string()),
        Err(crate::SetError::DuplicateName(name)) => {
            let mut args = BTreeMap::new();
            args.insert("name".to_string(), name);
            ServerMsg::err(IpcError::with_args(
                ERR_DUPLICATE_NAME,
                "error-duplicate-name",
                args,
            ))
        }
        Err(crate::SetError::Failed(detail)) => internal_error(&detail),
        Err(crate::SetError::JoinFailed {
            detail,
            relay_saved: true,
        }) => {
            // The same error code, with the line that names the saved
            // relay source and the warning about the token.
            let mut args = BTreeMap::new();
            args.insert("detail".to_string(), detail);
            ServerMsg::err(IpcError::with_args(
                ERR_JOIN_FAILED,
                "error-join-failed-relay-saved",
                args,
            ))
        }
        Err(crate::SetError::JoinFailed { detail, .. }) => join_failed(detail),
    }
}

/// Handle the `network_remove` command.
///
/// The removal closes the Sessions and the stack of the profile. It
/// drops its entry and its folder, and it deletes its hints. A
/// Tailscale node logs out first, as far as it can. The reply carries
/// the Session count. It names a machine that stays on the control
/// server. The state word of the reply is `removed`.
async fn handle_network_remove(daemon: &Arc<Daemon>, params: &[u8]) -> ServerMsg {
    let lp: lptr_ipc::NetworkLifecycleParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match lifecycle_profile(daemon, &lp.network) {
        Ok(found) => found,
        Err(msg) => return msg,
    };
    match daemon.remove_profile(&profile.id).await {
        Ok(removed) => {
            let result = lptr_ipc::NetworkLifecycleResult {
                id: profile.id.clone(),
                name: profile.display_name.clone(),
                state: "removed".to_string(),
                sessions_closed: removed.sessions_closed,
                restarted: false,
                changed: Vec::new(),
                token_changed: false,
                logout_failed: removed.machine_kept.is_some(),
                hostname: removed.machine_kept,
            };
            match encode_result(&result) {
                Ok(body) => ServerMsg::ok_result(body),
                Err(e) => internal_error(&e),
            }
        }
        Err(e) => internal_error(&e),
    }
}

/// The invalid-params reply with a detail.
fn invalid_params(detail: String) -> ServerMsg {
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), detail);
    ServerMsg::err(IpcError::with_args(
        "invalid_params",
        "error-invalid-params",
        args,
    ))
}

/// Handle the `network_peers` command.
async fn handle_network_peers(daemon: &Daemon, params: &[u8]) -> ServerMsg {
    let pp: lptr_ipc::NetworkPeersParams = match decode_params(params) {
        Ok(v) => v,
        Err(msg) => return msg,
    };
    let profile = match peers_profile(
        daemon,
        &pp.network,
        &mut crate::watch::SnapshotMarks::new(0),
    ) {
        Ok(profile) => profile,
        Err(msg) => return msg,
    };
    let result = peers_of_profile(daemon, &profile).await;
    match encode_result(&result) {
        Ok(body) => ServerMsg::ok_result(body),
        Err(e) => internal_error(&e),
    }
}

/// Resolve the overlay profile of `network peers` by its name.
///
/// The read records the mark of the registry under its lock. An unknown
/// name gives the unknown-network error with the known names. The Local
/// profile gives the error of a network without peers.
pub(crate) fn peers_profile(
    daemon: &Daemon,
    name: &str,
    marks: &mut crate::watch::SnapshotMarks,
) -> Result<crate::network::NetworkProfile, ServerMsg> {
    // Clone the profile under the lock, then drop the guard before await.
    let profile = {
        let reg = daemon
            .network_registry()
            .lock()
            .map_err(|_| internal_error("lock poisoned"))?;
        marks.record(daemon.changes(), crate::watch::Source::Network);
        match reg.find_by_name(name) {
            Some(p) => p,
            None => {
                let known = reg.known_names().join(", ");
                let mut args = BTreeMap::new();
                args.insert("name".to_string(), name.to_string());
                args.insert("known".to_string(), known);
                return Err(ServerMsg::err(IpcError::with_args(
                    ERR_UNKNOWN_NETWORK,
                    "error-unknown-network-name",
                    args,
                )));
            }
        }
    };

    // Reject `local`.
    if matches!(profile.network_type, crate::network::NetworkType::Local) {
        return Err(ServerMsg::err(IpcError::simple(
            ERR_PEERS_LOCAL,
            "error-peers-local",
        )));
    }
    Ok(profile)
}

/// Ask the node of one overlay profile for its peers and its state.
///
/// The `_sync` calls of the stack block, so they run on a blocking
/// thread. A profile that did not join yet reports an empty list, and
/// the state of the registry gives the reason.
pub(crate) async fn peers_of_profile(
    daemon: &Daemon,
    profile: &crate::network::NetworkProfile,
) -> lptr_ipc::NetworkPeersResult {
    let peer_stack = daemon
        .overlay_state()
        .lock()
        .ok()
        .and_then(|os| os.stacks.get(&profile.id).cloned());
    let fallback_state = profile.state.to_string();
    let enabled = daemon.profile_enabled(&profile.id).unwrap_or(true);
    let (peers, state): (Vec<lptr_ipc::NetworkPeerRow>, String) = match peer_stack {
        Some(stack) => tokio::task::spawn_blocking(move || {
            let rows = peer_rows(stack.peers_sync());
            (rows, crate::stack_state_word(&stack.state_sync(), enabled))
        })
        .await
        .unwrap_or_else(|_| (Vec::new(), fallback_state)),
        None => (Vec::new(), fallback_state),
    };
    lptr_ipc::NetworkPeersResult { peers, state }
}

/// The rows of `network peers` from the peers of one node.
///
/// The path kind goes out as its English word. A node that gives no
/// path gives `None` in the path and the relay fields.
pub(crate) fn peer_rows(
    peers: Vec<lptr_transport::stack::OverlayPeer>,
) -> Vec<lptr_ipc::NetworkPeerRow> {
    peers
        .into_iter()
        .map(|p| lptr_ipc::NetworkPeerRow {
            name: p.name,
            address: p.address,
            presence: p.presence,
            path: p.path.map(|kind| kind.word().to_string()),
            relay: p.relay,
            latency_ms: p.latency_ms,
        })
        .collect()
}

/// Where the local network reports one Point.
pub struct LocalAddress {
    /// The addresses of the entry, in the dial order.
    pub addrs: Vec<std::net::IpAddr>,
    /// The service port of the entry.
    pub port: u16,
}

/// One target of `grant add` on the local network.
///
/// The Device ID comes from the local state of this Point. The address
/// comes from the discovery entry, and it is absent when only a trust
/// record knows the Point.
pub struct GrantTarget {
    /// The Device ID of the Point that gains control.
    pub device_id: DeviceId,
    /// The address of the discovery entry, when the network reports one.
    pub discovered: Option<LocalAddress>,
}

/// Resolve the point argument of `grant add` on the local network.
///
/// The candidate set is the discovery cache and the trust records
/// together. A Point that this Service already knows therefore needs no
/// advertisement, and a new Point needs no record. The prefix rules and
/// the errors are those of the other point commands. The argument
/// checks run first. One match of the prefix then gives the target.
///
/// An argument that matches no candidate, or more than one, gives the
/// target-not-found error. That is the answer of the link request for
/// the same argument.
pub fn resolve_grant_target(daemon: &Daemon, point: &str) -> Result<GrantTarget, IpcError> {
    if let Some(error) = validate_point_prefix(point) {
        return Err(error);
    }

    // The discovery entries come first, so the address of a visible
    // Point reaches the dial.
    let mut candidates: Vec<GrantTarget> = Vec::new();
    if let Ok(cache) = daemon.discovery_cache().lock() {
        for entry in cache.all() {
            if !entry.target_capable {
                continue;
            }
            candidates.push(GrantTarget {
                device_id: entry.device_id.clone(),
                discovered: Some(LocalAddress {
                    addrs: lptr_transport::local::order_addresses(&entry.addrs),
                    port: entry.port,
                }),
            });
        }
    }
    if let Ok(store) = daemon.trust_store().lock() {
        for record in store.peers() {
            if candidates
                .iter()
                .any(|target| target.device_id == record.device_id)
            {
                continue;
            }
            candidates.push(GrantTarget {
                device_id: record.device_id.clone(),
                discovered: None,
            });
        }
    }

    let ids: Vec<DeviceId> = candidates
        .iter()
        .map(|target| target.device_id.clone())
        .collect();
    let index = match DeviceId::resolve_prefix(point, &ids) {
        Ok(index) => index,
        Err(_) => {
            let mut args = BTreeMap::new();
            args.insert("prefix".to_string(), point.to_string());
            return Err(IpcError::with_args(
                ERR_TARGET_NOT_FOUND,
                "error-target-not-found",
                args,
            ));
        }
    };
    Ok(candidates.swap_remove(index))
}

/// Resolve the Point of a capability command.
///
/// The sources are the records that this Point controls and the entries
/// of the local discovery. A prefix that names one Point of that set
/// resolves. Every other prefix answers with the missing link.
///
/// A Point of the discovery alone carries no record here. The dial then
/// fails at the handshake, and the caller reports that failure.
pub(crate) fn resolve_controlled_point(daemon: &Daemon, point: &str) -> Result<DeviceId, IpcError> {
    if let Some(error) = validate_point_prefix(point) {
        return Err(error);
    }
    let mut candidates: Vec<DeviceId> = Vec::new();
    if let Ok(store) = daemon.trust_store().lock() {
        for record in store.control_links() {
            candidates.push(record.device_id.clone());
        }
    }
    if let Ok(cache) = daemon.discovery_cache().lock() {
        for entry in cache.all() {
            if entry.target_capable && !candidates.contains(&entry.device_id) {
                candidates.push(entry.device_id.clone());
            }
        }
    }
    match DeviceId::resolve_prefix(point, &candidates) {
        Ok(index) => Ok(candidates.swap_remove(index)),
        Err(_) => Err(IpcError::simple(ERR_NO_LINK, "error-no-link")),
    }
}

/// Validate a point prefix argument and return an IPC error on failure.
pub(crate) fn validate_point_prefix(prefix: &str) -> Option<IpcError> {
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

    /// The add params of one Tailcat profile with a relay value.
    #[cfg(feature = "net-tailcat")]
    fn tailcat_add_request(name: &str, relay: &str) -> Vec<u8> {
        lptr_ipc::encode_body(&lptr_ipc::NetworkAddParams {
            network_type: "tailcat".to_string(),
            name: name.to_string(),
            secret: None,
            params: Some(lptr_ipc::NetworkAddExtraParams {
                control_server: None,
                hostname: None,
                network_id: None,
                peer: None,
                peers: None,
                address: None,
                relay: Some(relay.to_string()),
            }),
        })
        .expect("the params encode")
    }

    /// A relay value that is not `public` and not a DNS name over IPC is
    /// a parameter error. No profile enters the registry, and no file
    /// comes.
    ///
    /// Falsification: drop the value check of `tailcat_add_params`. The
    /// add then runs, and the code goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_bad_relay_value_is_invalid_params() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        for bad in ["not a host", "", "a..b", "tcp://relay.example.org"] {
            let reply = route(&daemon, CMD_NETWORK_ADD, &tailcat_add_request("cat", bad)).await;
            assert_eq!(reply_detail(reply).0, "invalid_params", "{bad:?}");
        }
        let profiles = daemon.network_registry().lock().unwrap().profiles();
        assert_eq!(profiles.len(), 1, "the Local profile alone: {profiles:?}");
        assert!(
            !tmp.path().join("networks.json").exists(),
            "no registry file"
        );
        assert!(!tmp.path().join("net").exists(), "no state folder");
    }

    /// The discover list of a Tailcat network holds only the linked
    /// Points with a saved token.
    ///
    /// Two Points are linked. The Tailcat profile holds the token of the
    /// first one only. The list holds the first Point with the tunnel
    /// address of its token, and not the second Point.
    ///
    /// Falsification: let `tailcat_discover` list each linked Point. The
    /// second Point then shows with no address, and the list goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn the_tailcat_discover_list_holds_only_points_with_a_token() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let cat = "tailcat-0011223344556677";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                cat.to_string(),
                crate::network::NetworkType::Tailcat,
                "cat".to_string(),
                Some(serde_json::json!({ "relay": "public" })),
            )
            .unwrap();
        let with_token = lptr_identity::SpkiDer::from(vec![31u8; 91]);
        let without_token = lptr_identity::SpkiDer::from(vec![32u8; 91]);
        record_point(&daemon, &with_token);
        record_point(&daemon, &without_token);
        let listed = DeviceId::from_spki(with_token.as_bytes());
        let address = crate::tests::save_tailcat_peer(tmp.path(), cat, &listed);

        let params = encode_body(&lptr_ipc::DiscoverParams {
            network: "cat".to_string(),
        })
        .expect("the params encode");
        let result: lptr_ipc::DiscoverResult =
            reply_body(route(&daemon, CMD_DISCOVER, &params).await);
        let rows: Vec<(String, Vec<String>)> = result
            .points
            .into_iter()
            .map(|point| (point.device_id, point.addrs))
            .collect();
        assert_eq!(
            rows,
            vec![(listed.full(), vec![address])],
            "only the Point with a saved token"
        );
    }

    /// A second Tailcat profile is refused with `network_type_exists`,
    /// before any write. The registry file keeps its bytes.
    ///
    /// Falsification: drop the type check of `add_profile_locked`. The
    /// add then writes its entry, and the code goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_second_tailcat_profile_is_network_type_exists() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                "tailcat-0011223344556677".to_string(),
                crate::network::NetworkType::Tailcat,
                "cat".to_string(),
                Some(serde_json::json!({ "relay": "public" })),
            )
            .unwrap();
        let before = std::fs::read(tmp.path().join("networks.json")).unwrap();
        let request = tailcat_add_request("second", "relay.example.org");
        let reply = route(&daemon, CMD_NETWORK_ADD, &request).await;
        assert_eq!(reply_detail(reply).0, lptr_ipc::ERR_NETWORK_TYPE_EXISTS);
        let after = std::fs::read(tmp.path().join("networks.json")).unwrap();
        assert_eq!(after, before, "the registry file keeps its bytes");
        assert!(!tmp.path().join("net").exists(), "no state folder");
    }

    /// A holder that never sends its `hello` holds the `service_info`
    /// answer for 500 ms of paused time, and no longer.
    ///
    /// The holder socket of the data directory takes the connect of the
    /// mirror. No task accepts it, so no `hello` comes, and the connect
    /// waits for its own bound of 5 s. The answer is not done 1 ms before
    /// the bound. It comes at the bound exactly, with the build of the
    /// Service.
    ///
    /// Wrong product: a bound of 1 500 ms. The answer then comes 1 500 ms
    /// after the start, and the time assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn service_info_waits_500_ms_for_a_silent_holder() {
        use lptr_cap_terminal::holder::socket;
        let (daemon, tmp) = test_daemon();
        socket::ensure_data_dir(tmp.path()).expect("the data directory must exist");
        let _listener = std::os::unix::net::UnixListener::bind(socket::socket_path(tmp.path()))
            .expect("the socket must bind");
        let _lock = socket::take_lock(tmp.path())
            .expect("the lock must open")
            .expect("no other holder runs");
        let daemon = Arc::new(daemon);
        let start = tokio::time::Instant::now();
        let answer = tokio::spawn(async move { handle_service_info(&daemon).await });

        tokio::time::sleep(Duration::from_millis(499)).await;
        assert!(!answer.is_finished(), "the answer waits before the bound");
        let answer = answer.await.expect("the handler must not panic");
        assert_eq!(start.elapsed(), Duration::from_millis(500));
        let result = match answer {
            ServerMsg::Final {
                ok: true,
                result: Some(result),
                ..
            } => result,
            other => panic!("the answer must pass: {other:?}"),
        };
        let info: lptr_ipc::ServiceInfoResult =
            lptr_ipc::decode_body(&result).expect("the result must decode");
        assert_eq!(info.build.as_deref(), Some(lptr_build::BUILD));
    }

    /// A duplicate peer URL over IPC is a parameter error.
    ///
    /// The request carries one URL twice under `peers`. The reply is
    /// `invalid_params`, and no profile enters the registry.
    ///
    /// Falsification: drop the `duplicate_peer` check of
    /// `handle_network_add`. The add then runs, and the code goes RED.
    #[tokio::test]
    async fn a_duplicate_peer_over_ipc_is_invalid_params() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkAddParams {
            network_type: "easytier".to_string(),
            name: "n".to_string(),
            secret: Some("s".to_string()),
            params: Some(lptr_ipc::NetworkAddExtraParams {
                control_server: None,
                hostname: None,
                network_id: Some("x".to_string()),
                peer: None,
                peers: Some(vec!["tcp://a:1".to_string(), "tcp://a:1".to_string()]),
                address: Some("auto".to_string()),
                relay: None,
            }),
        })
        .expect("the params encode");
        let reply = route(&daemon, CMD_NETWORK_ADD, &params).await;
        assert_eq!(reply_code(reply), "invalid_params");
        let profiles = daemon.network_registry().lock().unwrap().profiles();
        assert_eq!(profiles.len(), 1, "the Local profile alone: {profiles:?}");
    }

    /// The add params of one EasyTier profile with one peer URL.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn easytier_add_params(name: &str) -> Vec<u8> {
        lptr_ipc::encode_body(&lptr_ipc::NetworkAddParams {
            network_type: "easytier".to_string(),
            name: name.to_string(),
            secret: Some("s".to_string()),
            params: Some(lptr_ipc::NetworkAddExtraParams {
                control_server: None,
                hostname: None,
                network_id: Some("x".to_string()),
                peer: None,
                peers: Some(vec!["tcp://a:1".to_string()]),
                address: Some("auto".to_string()),
                relay: None,
            }),
        })
        .expect("the params encode")
    }

    /// Race one lifecycle command against the join of an add.
    ///
    /// The add parks at the join hold. The command starts when the
    /// registry holds the new name. The answer is the profile ID, the
    /// add reply, and the command reply. The command must still wait
    /// 200 ms after its start.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn race_against_the_add(
        daemon: &Arc<crate::Daemon>,
        name: &str,
        cmd: &'static str,
    ) -> (String, ServerMsg, ServerMsg) {
        daemon.set_rejoin_result(name, Ok(Arc::new(crate::tests::IdleStack)));
        let release = daemon.hold_join(name);
        let add = {
            let daemon = Arc::clone(daemon);
            let params = easytier_add_params(name);
            tokio::spawn(async move { route(&daemon, CMD_NETWORK_ADD, &params).await })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let id = loop {
            let found = daemon
                .network_registry()
                .lock()
                .unwrap()
                .find_by_name(name)
                .map(|p| p.id.clone());
            if let Some(id) = found {
                break id;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the add enters the registry within 5 s"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let command = {
            let daemon = Arc::clone(daemon);
            let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
                network: name.to_string(),
            })
            .expect("the params encode");
            tokio::spawn(async move { route(&daemon, cmd, &params).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !command.is_finished(),
            "{cmd} waits for the lock while the join of the add runs"
        );
        drop(release);
        let added = add.await.expect("the add task ends");
        let commanded = command.await.expect("the command task ends");
        (id, added, commanded)
    }

    /// A removal during the join of an add waits for the join, and it
    /// then closes the new stack.
    ///
    /// The end state is the one that the removal asked for: no stack
    /// and no profile. No instance stays behind a removed name.
    ///
    /// Falsification: drop the lock guard of `handle_network_add`. The
    /// removal then runs during the join and ends at once. The wait
    /// assertion goes RED. Past it, the add inserts the stack after
    /// the removal, and the stack assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_remove_during_the_join_of_an_add_closes_the_new_stack() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let (id, added, removed) =
            race_against_the_add(&daemon, "race-rm", CMD_NETWORK_REMOVE).await;
        assert!(
            matches!(added, ServerMsg::Final { ok: true, .. }),
            "the add succeeds: {added:?}"
        );
        assert!(
            matches!(removed, ServerMsg::Final { ok: true, .. }),
            "the removal succeeds: {removed:?}"
        );
        assert!(!daemon.has_stack(&id), "no stack runs after the removal");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(
            registry.find_by_name("race-rm").is_none(),
            "the profile is gone"
        );
    }

    /// A stop during the join of an add waits for the join, and it then
    /// closes the new stack.
    ///
    /// The end state is the one that the stop asked for: no stack, the
    /// flag off, the state stopped.
    ///
    /// Falsification: drop the lock guard of `handle_network_add`. The
    /// stop then runs during the join and ends at once. The wait
    /// assertion goes RED. Past it, the add inserts the stack after
    /// the stop, and the stack assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_join_of_an_add_ends_in_the_stopped_state() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let (id, added, stopped) = race_against_the_add(&daemon, "race-dn", CMD_NETWORK_DOWN).await;
        assert!(
            matches!(added, ServerMsg::Final { ok: true, .. }),
            "the add succeeds: {added:?}"
        );
        assert!(
            matches!(stopped, ServerMsg::Final { ok: true, .. }),
            "the stop succeeds: {stopped:?}"
        );
        assert!(!daemon.has_stack(&id), "no stack runs after the stop");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(
            !registry.file_profile(&id).unwrap().enabled,
            "the flag is off"
        );
        assert_eq!(
            registry.find_by_name("race-dn").unwrap().state,
            crate::network::NetworkState::Stopped
        );
    }

    /// The profile IDs of the lifecycle lock map, in order.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn lock_entries(daemon: &crate::Daemon) -> Vec<String> {
        let mut ids: Vec<String> = daemon
            .profile_locks
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Wait until the registry holds a profile of `name`.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    async fn wait_for_name(daemon: &crate::Daemon, name: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while daemon
            .network_registry()
            .lock()
            .unwrap()
            .find_by_name(name)
            .is_none()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the add enters the registry within 5 s"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A joined add keeps its lock entry. An add refused on its name
    /// leaves no entry of its own ID.
    ///
    /// Falsification: drop the `drop_profile_lock` call of
    /// `handle_network_add`. The refused add then leaves its entry, and
    /// the second map assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn a_duplicate_name_leaves_no_lock_entry() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let before = lock_entries(&daemon);
        daemon.set_rejoin_result("dup", Ok(Arc::new(crate::tests::IdleStack)));
        let first = route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("dup")).await;
        assert!(
            matches!(first, ServerMsg::Final { ok: true, .. }),
            "the first add joins: {first:?}"
        );
        let id = daemon
            .network_registry()
            .lock()
            .unwrap()
            .find_by_name("dup")
            .map(|p| p.id.clone())
            .expect("the first add is in the registry");
        let mut joined = before.clone();
        joined.push(id);
        joined.sort();
        assert_eq!(
            lock_entries(&daemon),
            joined,
            "the joined add keeps its entry"
        );
        let second = route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("dup")).await;
        assert_eq!(reply_code(second), ERR_DUPLICATE_NAME);
        assert_eq!(
            lock_entries(&daemon),
            joined,
            "the refused add leaves no entry"
        );
    }

    /// An add whose profile folder cannot be made leaves no lock entry.
    ///
    /// A file stands at the place of the `net` folder, so the folder
    /// create fails.
    ///
    /// Falsification: drop the `drop_profile_lock` call of
    /// `handle_network_add`. The entry then stays, and the map assertion
    /// goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn a_failed_folder_create_leaves_no_lock_entry() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let net = tmp.path().join("net");
        if net.is_dir() {
            std::fs::remove_dir_all(&net).unwrap();
        }
        std::fs::write(&net, b"not a folder").unwrap();
        let before = lock_entries(&daemon);
        let reply = route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("nofolder")).await;
        assert_eq!(reply_code(reply), ERR_JOIN_FAILED);
        assert!(
            daemon
                .network_registry()
                .lock()
                .unwrap()
                .find_by_name("nofolder")
                .is_none(),
            "the profile is rolled back"
        );
        assert_eq!(lock_entries(&daemon), before, "no entry of the failed add");
    }

    /// An add whose join fails leaves no lock entry.
    ///
    /// Falsification: drop the `drop_profile_lock` call of
    /// `handle_network_add`. The entry then stays, and the map assertion
    /// goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn a_failed_join_leaves_no_lock_entry() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let before = lock_entries(&daemon);
        daemon.set_rejoin_result("nojoin", Err("the join fails in this test".to_string()));
        let reply = route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("nojoin")).await;
        assert_eq!(reply_code(reply), ERR_JOIN_FAILED);
        assert_eq!(lock_entries(&daemon), before, "no entry of the failed add");
    }

    /// An add that meets a Service stop during its join leaves no lock
    /// entry.
    ///
    /// The add parks at the join hold. The stop flag goes up, and the
    /// hold then goes. The stack insert refuses, and the add rolls back.
    ///
    /// Falsification: drop the `drop_profile_lock` call of
    /// `handle_network_add`. The entry then stays, and the map assertion
    /// goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_join_of_an_add_leaves_no_lock_entry() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let before = lock_entries(&daemon);
        daemon.set_rejoin_result("stopped", Ok(Arc::new(crate::tests::IdleStack)));
        let release = daemon.hold_join("stopped");
        let add = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("stopped")).await
            })
        };
        wait_for_name(&daemon, "stopped").await;
        daemon.signal_shutdown();
        drop(release);
        let reply = tokio::time::timeout(Duration::from_secs(10), add)
            .await
            .expect("the add ends")
            .expect("the add task");
        assert_eq!(reply_code(reply), "shutdown_in_progress");
        assert_eq!(lock_entries(&daemon), before, "no entry of the failed add");
    }

    /// The holders of the lock of `id` in the lock map, if the map has
    /// an entry.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    fn lock_holders(daemon: &crate::Daemon, id: &str) -> Option<usize> {
        daemon
            .profile_locks
            .lock()
            .unwrap()
            .get(id)
            .map(Arc::strong_count)
    }

    /// An add whose registry lock a panic poisons during the join keeps
    /// its lock entry. The add recovers the registry lock.
    ///
    /// The add parks at the join hold. A thread then panics while it
    /// holds the registry lock. After the release the add ends: its
    /// profile stays, and so does its lock entry. The registry lock is
    /// no longer poisoned.
    ///
    /// Falsification: read the existence at the end of the add with a
    /// plain lock. Take a poisoned lock as "no profile". The lock entry
    /// then goes, and the map assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_poisoned_registry_keeps_the_add_lock() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        daemon.set_rejoin_result("poisoned", Ok(Arc::new(crate::tests::IdleStack)));
        let release = daemon.hold_join("poisoned");
        let add = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                route(&daemon, CMD_NETWORK_ADD, &easytier_add_params("poisoned")).await
            })
        };
        wait_for_name(&daemon, "poisoned").await;
        let registry = Arc::clone(daemon.network_registry());
        let panicked = std::thread::spawn(move || {
            let _held = registry.lock().unwrap();
            panic!("this test poisons the registry lock");
        })
        .join();
        assert!(panicked.is_err(), "the thread panicked");
        assert!(
            daemon.network_registry().is_poisoned(),
            "the lock is poisoned"
        );
        drop(release);
        let reply = tokio::time::timeout(Duration::from_secs(10), add)
            .await
            .expect("the add ends")
            .expect("the add task");
        assert!(
            matches!(reply, ServerMsg::Final { ok: true, .. }),
            "the add joins: {reply:?}"
        );
        assert!(
            !daemon.network_registry().is_poisoned(),
            "the add recovers the registry lock"
        );
        let id = daemon
            .network_registry()
            .lock()
            .unwrap()
            .find_by_name("poisoned")
            .map(|p| p.id.clone())
            .expect("the profile stays");
        assert!(
            lock_entries(&daemon).contains(&id),
            "the add keeps its lock entry: {:?}",
            lock_entries(&daemon)
        );
    }

    /// Two adds with one profile ID keep one lock. The first add fails
    /// while the second waits for the lock, and the entry stays.
    ///
    /// A test hook gives both adds the same ID. The first add parks at
    /// its join hold with the lock. The second add then waits for that
    /// lock. The first join fails, so its profile goes. At the end of
    /// the first add, the map still holds the lock of the second. The
    /// second add then joins with that lock.
    ///
    /// Falsification: drop the holder check of
    /// `Daemon::drop_idle_profile_lock`. The first add then removes the
    /// entry, and the map assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn two_adds_with_one_id_keep_the_lock_of_each_other() {
        const ID: &str = "easytier-00000000000000aa";
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        daemon.set_add_id("one", ID);
        daemon.set_add_id("two", ID);
        daemon.set_rejoin_result("one", Err("the first join fails in this test".to_string()));
        daemon.set_rejoin_result("two", Ok(Arc::new(crate::tests::IdleStack)));
        let release = daemon.hold_join("one");
        let spawn_add = |name: &'static str| {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                route(&daemon, CMD_NETWORK_ADD, &easytier_add_params(name)).await
            })
        };
        let first = spawn_add("one");
        wait_for_name(&daemon, "one").await;
        let second = spawn_add("two");
        // The map, the first add, and the second add hold the lock.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while lock_holders(&daemon, ID) != Some(3) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the second add waits for the lock: {:?} holders",
                lock_holders(&daemon, ID)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(release);
        let reply = tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .expect("the first add ends")
            .expect("the first add task");
        assert_eq!(reply_code(reply), ERR_JOIN_FAILED);
        assert!(
            lock_holders(&daemon, ID).is_some(),
            "the first add keeps the lock of the second: {:?}",
            lock_entries(&daemon)
        );
        let reply = tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .expect("the second add ends")
            .expect("the second add task");
        assert!(
            matches!(reply, ServerMsg::Final { ok: true, .. }),
            "the second add joins: {reply:?}"
        );
        assert_eq!(
            daemon
                .network_registry()
                .lock()
                .unwrap()
                .find_by_name("two")
                .map(|p| p.id.clone())
                .as_deref(),
            Some(ID)
        );
        assert_eq!(
            lock_holders(&daemon, ID),
            Some(1),
            "the map keeps the one lock of the profile"
        );
    }

    /// The set params of one network with no field.
    fn set_params(network: &str) -> lptr_ipc::NetworkSetParams {
        lptr_ipc::NetworkSetParams {
            network: network.to_string(),
            name: None,
            secret: None,
            peers: None,
            address: None,
            hostname: None,
            relay: None,
        }
    }

    /// A relay change of a Tailcat profile reaches the file and drops
    /// the saved region. A bad value is `invalid_params` and changes
    /// nothing. A profile of another type takes no relay field.
    ///
    /// The profile is stopped, so the change starts no node.
    ///
    /// Falsification: drop the write of the relay in `set_profile`. The
    /// file then keeps `public`, and the params assertion goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test]
    async fn a_relay_change_reaches_the_file_and_a_bad_value_changes_nothing() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let (cat, et) = ("tailcat-00112233445566a1", "easytier-00112233445566a2");
        {
            let mut registry = daemon.network_registry().lock().unwrap();
            registry
                .add(
                    cat.to_string(),
                    crate::network::NetworkType::Tailcat,
                    "cat".to_string(),
                    Some(serde_json::json!({ "relay": "public" })),
                )
                .unwrap();
            registry.set_enabled(cat, false).unwrap();
            registry
                .add(
                    et.to_string(),
                    crate::network::NetworkType::Easytier,
                    "et".to_string(),
                    None,
                )
                .unwrap();
        }
        let dir = tmp.path().join("net").join(cat);
        std::fs::create_dir_all(&dir).unwrap();
        let mut keys = crate::network::tailcat::load_or_create(&dir).unwrap();
        crate::network::tailcat::save_region(&dir, &mut keys, 902).unwrap();
        let key_text = |dir: &std::path::Path| -> serde_json::Value {
            let file = std::fs::read_to_string(dir.join("keys.json")).unwrap();
            serde_json::from_str(&file).unwrap()
        };
        let before = key_text(&dir);
        let set = |network: &str, relay: &str| {
            let params = lptr_ipc::NetworkSetParams {
                relay: Some(relay.to_string()),
                ..set_params(network)
            };
            lptr_ipc::encode_body(&params).expect("the params encode")
        };
        let relay_of = |daemon: &crate::Daemon| {
            let registry = daemon.network_registry().lock().unwrap();
            crate::network::tailcat::relay_of(registry.file_profile(cat).unwrap().params.as_ref())
        };

        let (code, detail) =
            reply_detail(route(&daemon, CMD_NETWORK_SET, &set("cat", "not a host")).await);
        assert_eq!(code, "invalid_params");
        assert_eq!(detail, "relay: the value is not public and not a DNS name");
        assert_eq!(relay_of(&daemon), "public", "a bad value changes nothing");
        assert_eq!(key_text(&dir), before, "a bad value keeps the region");
        let (code, detail) =
            reply_detail(route(&daemon, CMD_NETWORK_SET, &set("cat", "Public")).await);
        assert_eq!(code, "invalid_params", "another case of public");
        assert_eq!(detail, "relay: the value is not public and not a DNS name");
        assert_eq!(
            relay_of(&daemon),
            "public",
            "the case variant changes nothing"
        );

        let (code, detail) =
            reply_detail(route(&daemon, CMD_NETWORK_SET, &set("et", "relay.example.org")).await);
        assert_eq!(code, "invalid_params");
        assert_eq!(detail, "easytier takes no relay field");

        let reply = route(&daemon, CMD_NETWORK_SET, &set("cat", "relay.example.org")).await;
        let result: lptr_ipc::NetworkLifecycleResult = reply_body(reply);
        assert_eq!(result.changed, vec!["relay"]);
        assert!(!result.restarted, "a stopped profile starts no node");
        assert!(result.token_changed, "a new relay source changes the token");
        assert_eq!(relay_of(&daemon), "relay.example.org");
        let reply = route(&daemon, CMD_NETWORK_SET, &set("cat", "relay.example.org")).await;
        let same: lptr_ipc::NetworkLifecycleResult = reply_body(reply);
        assert!(!same.token_changed, "the same relay source keeps the token");
        let after = key_text(&dir);
        assert!(after["region"].is_null(), "the saved region goes: {after}");
        for key in ["node_key", "psk", "check_key"] {
            assert_eq!(after[key], before[key], "the {key} stays");
        }
    }

    /// The detail of a failed reply.
    fn reply_detail(msg: ServerMsg) -> (String, String) {
        match msg {
            ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            } => (
                error.code,
                error.args.get("detail").cloned().unwrap_or_default(),
            ),
            other => panic!("the command must fail: {other:?}"),
        }
    }

    /// A stack field on a profile of another type is a parameter error.
    ///
    /// A Tailscale profile takes the name field only. Each of the
    /// secret, the peer list, and the address answers `invalid_params`
    /// with the type in the detail. The file keeps the entry as it was,
    /// and no secret file appears.
    ///
    /// Falsification: disable the type check of `handle_network_set`.
    /// The change then reaches the file, and the code assertion goes
    /// RED.
    #[tokio::test]
    async fn the_stack_fields_of_a_tailscale_profile_are_refused() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566f1";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                None,
            )
            .unwrap();
        let fields = [
            lptr_ipc::NetworkSetParams {
                secret: Some("s".to_string()),
                ..set_params("ts")
            },
            lptr_ipc::NetworkSetParams {
                peers: Some(vec!["tcp://a:1".to_string()]),
                ..set_params("ts")
            },
            lptr_ipc::NetworkSetParams {
                address: Some("10.0.0.1/24".to_string()),
                ..set_params("ts")
            },
        ];
        for params in fields {
            let body = lptr_ipc::encode_body(&params).expect("the params encode");
            let (code, detail) = reply_detail(route(&daemon, CMD_NETWORK_SET, &body).await);
            assert_eq!(code, "invalid_params", "{params:?}");
            assert!(detail.contains("tailscale"), "{detail}");
        }
        let registry = daemon.network_registry().lock().unwrap();
        assert!(registry.file_profile(id).unwrap().params.is_none());
        assert!(!tmp.path().join("net").join(id).join("secret").exists());
    }

    /// A hostname on an EasyTier profile is a parameter error.
    ///
    /// The reply is `invalid_params`, and the detail names the type and
    /// the hostname field. The file keeps the entry as it was.
    ///
    /// Falsification: drop the hostname check of `handle_network_set`.
    /// The hostname then reaches the file, and the code assertion goes
    /// RED.
    #[tokio::test]
    async fn a_hostname_of_an_easytier_profile_is_refused() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "easytier-00112233445566f3";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Easytier,
                "et".to_string(),
                None,
            )
            .unwrap();
        let params = lptr_ipc::NetworkSetParams {
            hostname: Some("node-a".to_string()),
            ..set_params("et")
        };
        let body = lptr_ipc::encode_body(&params).expect("the params encode");
        let (code, detail) = reply_detail(route(&daemon, CMD_NETWORK_SET, &body).await);
        assert_eq!(code, "invalid_params");
        assert_eq!(detail, "easytier takes no hostname field");
        let registry = daemon.network_registry().lock().unwrap();
        assert!(registry.file_profile(id).unwrap().params.is_none());
    }

    /// A NUL byte in the secret and an unparsable address are refused
    /// over IPC, and the detail names the field.
    ///
    /// The secret file keeps its old content. The detail of the secret
    /// does not hold the secret.
    ///
    /// Falsification: drop the `check_values` call of `set_profile`.
    /// The secret then reaches the file, and the code assertion goes
    /// RED.
    #[tokio::test]
    async fn a_nul_secret_and_a_bad_address_name_the_field() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "easytier-00112233445566f2";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Easytier,
                "n".to_string(),
                None,
            )
            .unwrap();
        let folder = tmp.path().join("net").join(id);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("secret"), "old").unwrap();
        let secret = lptr_ipc::NetworkSetParams {
            secret: Some("bad\0secret".to_string()),
            ..set_params("n")
        };
        let body = lptr_ipc::encode_body(&secret).expect("the params encode");
        let (code, detail) = reply_detail(route(&daemon, CMD_NETWORK_SET, &body).await);
        assert_eq!(code, "invalid_params");
        assert!(detail.starts_with("secret: "), "{detail}");
        assert!(!detail.contains("bad"), "no secret: {detail}");
        let address = lptr_ipc::NetworkSetParams {
            address: Some("not-an-address".to_string()),
            ..set_params("n")
        };
        let body = lptr_ipc::encode_body(&address).expect("the params encode");
        let (code, detail) = reply_detail(route(&daemon, CMD_NETWORK_SET, &body).await);
        assert_eq!(code, "invalid_params");
        assert!(detail.starts_with("address: "), "{detail}");
        assert_eq!(
            std::fs::read_to_string(folder.join("secret")).unwrap(),
            "old"
        );
    }

    /// An add with a NUL byte in the secret or an unparsable address is
    /// refused before any write. The detail names the field.
    ///
    /// Each refused add leaves the Local profile alone in the registry
    /// and no profile folder. The detail of the secret does not hold
    /// the secret. A seam answers a join that the check fails to stop,
    /// so no real node starts.
    ///
    /// Falsification: drop the value check of `handle_network_add`. The
    /// add then reaches the join and answers `join_failed`, and the
    /// code assertion goes RED.
    #[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
    #[tokio::test]
    async fn an_add_with_a_nul_secret_or_a_bad_address_names_the_field() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let add = |name: &str, secret: &str, address: &str| {
            lptr_ipc::encode_body(&lptr_ipc::NetworkAddParams {
                network_type: "easytier".to_string(),
                name: name.to_string(),
                secret: Some(secret.to_string()),
                params: Some(lptr_ipc::NetworkAddExtraParams {
                    control_server: None,
                    hostname: None,
                    network_id: Some("x".to_string()),
                    peer: None,
                    peers: Some(vec!["tcp://a:1".to_string()]),
                    address: Some(address.to_string()),
                    relay: None,
                }),
            })
            .expect("the params encode")
        };
        for (name, secret, address, field) in [
            ("nul", "bad\0secret", "auto", "secret: "),
            ("addr", "s", "not-an-address", "address: "),
        ] {
            daemon.set_rejoin_result(name, Err("no join in this test".to_string()));
            let (code, detail) =
                reply_detail(route(&daemon, CMD_NETWORK_ADD, &add(name, secret, address)).await);
            assert_eq!(code, "invalid_params", "{name}: {detail}");
            assert!(detail.starts_with(field), "{name}: {detail}");
            assert!(!detail.contains("bad"), "no secret: {detail}");
        }
        let profiles = daemon.network_registry().lock().unwrap().profiles();
        assert_eq!(profiles.len(), 1, "the Local profile alone: {profiles:?}");
        assert!(
            !tmp.path().join("net").exists()
                || std::fs::read_dir(tmp.path().join("net"))
                    .map(|mut entries| entries.next().is_none())
                    .unwrap_or(true),
            "no profile folder"
        );
    }

    /// The five network management commands dispatch to their handlers.
    ///
    /// Each command with an unknown network name answers
    /// `unknown_network`, not `unknown_command`. A sixth name answers
    /// `unknown_command`. The Local profile answers `invalid_params`.
    /// The params of `set` carry the network name under the same key,
    /// so one body serves every command.
    #[tokio::test]
    async fn the_five_network_commands_dispatch() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let unknown = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "nothing".to_string(),
        })
        .expect("the params encode");
        for cmd in [
            CMD_NETWORK_UP,
            CMD_NETWORK_DOWN,
            CMD_NETWORK_RECONNECT,
            CMD_NETWORK_SET,
            CMD_NETWORK_REMOVE,
        ] {
            let reply = route(&daemon, cmd, &unknown).await;
            assert_eq!(reply_code(reply), ERR_UNKNOWN_NETWORK, "{cmd}");
        }
        let reply = route(&daemon, "network_sixth", &unknown).await;
        assert_eq!(reply_code(reply), ERR_UNKNOWN_COMMAND);
        let local = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "local".to_string(),
        })
        .expect("the params encode");
        let reply = route(&daemon, CMD_NETWORK_DOWN, &local).await;
        assert_eq!(reply_code(reply), "invalid_params");
    }

    /// Serve one login on a byte buffer and return the messages.
    async fn login_messages(daemon: &Arc<crate::Daemon>, network: &str) -> Vec<ServerMsg> {
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: network.to_string(),
            auth_key: None,
        })
        .expect("the params encode");
        let mut out: Vec<u8> = Vec::new();
        serve_network_login(daemon, &params, &mut out, std::future::pending())
            .await
            .expect("the login serves");
        let mut reader: &[u8] = &out;
        let mut messages = Vec::new();
        while !reader.is_empty() {
            messages.push(
                lptr_ipc::read_msg::<ServerMsg>(&mut reader)
                    .await
                    .expect("one message"),
            );
        }
        messages
    }

    /// The two login commands dispatch. An unknown name answers
    /// `unknown_network` on both. The Local profile answers
    /// `invalid_params` on both: it has no login.
    ///
    /// Falsification: drop the `CMD_NETWORK_LOGOUT` arm of `route`.
    /// The logout answers `unknown_command` and goes RED.
    #[tokio::test]
    async fn the_login_commands_dispatch() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let unknown = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "nothing".to_string(),
        })
        .expect("the params encode");
        let reply = route(&daemon, CMD_NETWORK_LOGOUT, &unknown).await;
        assert_eq!(reply_code(reply), ERR_UNKNOWN_NETWORK, "the logout");
        let messages = login_messages(&daemon, "nothing").await;
        assert_eq!(messages.len(), 1, "one final: {messages:?}");
        let reply = messages.into_iter().next().expect("the final");
        assert_eq!(reply_code(reply), ERR_UNKNOWN_NETWORK, "the login");

        let local = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "local".to_string(),
        })
        .expect("the params encode");
        let reply = route(&daemon, CMD_NETWORK_LOGOUT, &local).await;
        assert_eq!(reply_code(reply), "invalid_params");
        let reply = login_messages(&daemon, "local").await.remove(0);
        assert_eq!(reply_code(reply), "invalid_params");
    }

    /// A stack double of a node that waits for its browser login.
    ///
    /// The node holds a login URL of a closed loopback port and no node
    /// key. The login call takes the request at once.
    #[cfg(feature = "net-tailscale")]
    struct LoginWaitStack;

    #[cfg(feature = "net-tailscale")]
    impl lptr_transport::stack::NetworkStack for LoginWaitStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::NeedsAuth
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({
                "BackendState": "NeedsLogin",
                "AuthURL": "http://127.0.0.1:9/register/wait",
                "HaveNodeKey": false,
            }))
        }
        fn login_interactive(
            &self,
            _target: lptr_transport::stack::LoginTarget<'_>,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            Ok(())
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A stack double of a node that holds the error of an earlier
    /// login. Its login URL shows from the fourth status read on.
    struct StaleErrorStack {
        error: &'static str,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl lptr_transport::stack::NetworkStack for StaleErrorStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Error(self.error.to_string())
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            let read = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(if read >= 3 {
                serde_json::json!({ "AuthURL": "http://127.0.0.1:9/register/new" })
            } else {
                serde_json::json!({})
            })
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The URL wait of a login reads an old error as no verdict.
    ///
    /// The node holds the error text from before the login call. The
    /// wait goes on, and the URL that comes later wins over that error.
    /// An error with another text ends the wait at once.
    ///
    /// Falsification: let an error win over a URL in `login_progress`,
    /// or drop the stale arm of `wait_for_login_url`. The old error
    /// ends the first wait, and the URL assertion goes RED.
    #[tokio::test]
    async fn an_old_login_error_is_no_verdict_of_the_url_wait() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let stale: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(StaleErrorStack {
            error: "the last login error was: refused",
            reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let waited =
            wait_for_login_url(&stale, deadline, Some("the last login error was: refused")).await;
        assert_eq!(
            waited,
            Ok(Some("http://127.0.0.1:9/register/new".to_string()))
        );

        let fresh: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(StaleErrorStack {
            error: "connection refused",
            reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let since = tokio::time::Instant::now();
        let waited =
            wait_for_login_url(&fresh, deadline, Some("the last login error was: refused")).await;
        assert_eq!(waited, Err("connection refused".to_string()));
        assert!(
            since.elapsed() < Duration::from_secs(2),
            "a new error ends the wait at once"
        );
    }

    /// A client close ends the wait of a login on the Service side.
    ///
    /// The node waits for its browser login and never joins. The client
    /// goes half a second after the start, after the login URL. The
    /// Service sends the login URL, and the login serve then ends with
    /// no final. A close before the URL ends the start part
    /// ([`start_login`]), so the client goes after it here.
    ///
    /// Falsification: drop the client-close branch of the wait in
    /// `serve_network_login`. The serve waits for a report that never
    /// comes, and the bound assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test]
    async fn a_client_close_ends_the_login_wait() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566f9";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                None,
            )
            .unwrap();
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(LoginWaitStack);
        assert!(daemon.install_stack(id, &stack), "the stack installs");
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: "ts".to_string(),
            auth_key: None,
        })
        .expect("the params encode");
        let mut out: Vec<u8> = Vec::new();
        let served = tokio::time::timeout(
            Duration::from_secs(10),
            serve_network_login(
                &daemon,
                &params,
                &mut out,
                tokio::time::sleep(Duration::from_millis(500)),
            ),
        )
        .await;
        assert!(served.is_ok(), "the client close ends the wait");
        served.unwrap().expect("the login serves");
        let mut reader: &[u8] = &out;
        let first = lptr_ipc::read_msg::<ServerMsg>(&mut reader)
            .await
            .expect("one message");
        let ServerMsg::Update { body } = first else {
            panic!("the first message is an update: {first:?}");
        };
        let update: NetworkLoginUpdate = lptr_ipc::decode_body(&body).expect("the update decodes");
        assert_eq!(
            update,
            NetworkLoginUpdate::AuthUrl {
                url: "http://127.0.0.1:9/register/wait".to_string()
            }
        );
        assert!(reader.is_empty(), "no final after the client close");
    }

    /// A login wait ends when the node of its profile closes.
    ///
    /// A browser login waits for the person. A `remove` of the profile
    /// then closes the node. The serve ends within the check step and
    /// the close, and its final is the login-failed reply. The reply
    /// says that the node left the Service.
    ///
    /// Falsification: drop the stack check of the wait in
    /// `serve_network_login`. The serve waits for a report that never
    /// comes, and the bound assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test]
    async fn a_removed_profile_ends_the_login_wait() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566fa";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                None,
            )
            .unwrap();
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(LoginWaitStack);
        assert!(daemon.install_stack(id, &stack), "the stack installs");
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: "ts".to_string(),
            auth_key: None,
        })
        .expect("the params encode");
        let remover = Arc::clone(&daemon);
        let removal = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            remover.remove_profile(id).await
        });
        let mut out: Vec<u8> = Vec::new();
        let served = tokio::time::timeout(
            Duration::from_secs(5),
            serve_network_login(&daemon, &params, &mut out, std::future::pending()),
        )
        .await;
        assert!(served.is_ok(), "the removal ends the wait");
        served.unwrap().expect("the login serves");
        removal
            .await
            .expect("the removal task")
            .expect("the removal");
        let mut reader: &[u8] = &out;
        let first = lptr_ipc::read_msg::<ServerMsg>(&mut reader)
            .await
            .expect("the URL update");
        assert!(
            matches!(first, ServerMsg::Update { .. }),
            "the first message is an update: {first:?}"
        );
        let last = loop {
            let msg = lptr_ipc::read_msg::<ServerMsg>(&mut reader)
                .await
                .expect("a final after the updates");
            if !matches!(msg, ServerMsg::Update { .. }) {
                break msg;
            }
        };
        let (code, detail) = reply_detail(last);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, LOGIN_STACK_GONE);
        assert!(reader.is_empty(), "nothing after the final");
    }

    /// A stack double of a Tailscale node for the lifecycle tests.
    ///
    /// The double records each call by name. Its logout can wait for a
    /// release, and its logout and its prefs edit can fail.
    #[cfg(feature = "net-tailscale")]
    struct LifecycleStack {
        /// The state of the node.
        state: std::sync::Mutex<lptr_transport::stack::StackState>,
        /// The logout waits for `release`.
        hold_logout: bool,
        /// The logout call started.
        logout_reached: std::sync::atomic::AtomicBool,
        /// The held logout may return.
        release: std::sync::atomic::AtomicBool,
        /// The logout fails.
        fail_logout: bool,
        /// The prefs edit fails.
        fail_edit: bool,
        /// The names of the calls, in order.
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[cfg(feature = "net-tailscale")]
    impl LifecycleStack {
        /// A joined node whose calls all succeed at once.
        fn joined() -> Self {
            Self {
                state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joined),
                hold_logout: false,
                logout_reached: std::sync::atomic::AtomicBool::new(false),
                release: std::sync::atomic::AtomicBool::new(false),
                fail_logout: false,
                fail_edit: false,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        /// Record one call.
        fn note(&self, call: &str) {
            self.calls.lock().unwrap().push(call.to_string());
        }

        /// The names of the calls so far.
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        /// Wait until a held logout started, for five seconds at most.
        async fn wait_for_logout(&self) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !self
                .logout_reached
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the logout must start"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[cfg(feature = "net-tailscale")]
    impl lptr_transport::stack::NetworkStack for LifecycleStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            self.state.lock().unwrap().clone()
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({ "BackendState": "Running", "HaveNodeKey": true }))
        }
        fn logout(
            &self,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            self.note("logout");
            self.logout_reached
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while self.hold_logout
                && !self.release.load(std::sync::atomic::Ordering::SeqCst)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.fail_logout {
                return Err(lptr_transport::TransportError::Io {
                    context: "logout".into(),
                    source: std::io::Error::other("the control server refused the logout"),
                });
            }
            Ok(())
        }
        fn edit_prefs(
            &self,
            _prefs: &lptr_transport::stack::NodePrefs,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            self.note("edit");
            if self.fail_edit {
                return Err(lptr_transport::TransportError::Io {
                    context: "prefs edit".into(),
                    source: std::io::Error::other("the node refused the prefs"),
                });
            }
            Ok(())
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            self.note("close");
            Box::pin(async {})
        }
    }

    /// Add the Tailscale profile `ts` with `id` and install `stack`.
    #[cfg(feature = "net-tailscale")]
    fn tailscale_profile_with(daemon: &Arc<crate::Daemon>, id: &str, stack: &Arc<LifecycleStack>) {
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                Some(serde_json::json!({ "control_server": "http://127.0.0.1:9" })),
            )
            .unwrap();
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(stack) as _;
        assert!(daemon.install_stack(id, &stack), "the stack installs");
    }

    /// Run `command` behind a removal of the profile `id`.
    ///
    /// The removal holds the lifecycle lock in the logout of the node.
    /// The command resolves the profile and queues behind the lock. The
    /// logout then returns, and the removal ends. The answer is the
    /// reply of the command.
    #[cfg(feature = "net-tailscale")]
    async fn behind_a_removal<F>(
        daemon: &Arc<crate::Daemon>,
        id: &'static str,
        node: &Arc<LifecycleStack>,
        command: F,
    ) -> ServerMsg
    where
        F: std::future::Future<Output = ServerMsg> + Send + 'static,
    {
        let remover = Arc::clone(daemon);
        let removal = tokio::spawn(async move { remover.remove_profile(id).await });
        node.wait_for_logout().await;
        let queued = tokio::spawn(command);
        // The map, the removal, and the command each hold the lock.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let holders = daemon
                .profile_locks
                .lock()
                .unwrap()
                .get(id)
                .map(Arc::strong_count);
            if holders == Some(3) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the command must queue behind the lock: {holders:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        removal
            .await
            .expect("the removal task")
            .expect("the removal");
        tokio::time::timeout(Duration::from_secs(10), queued)
            .await
            .expect("the command ends")
            .expect("the command task")
    }

    /// A login or a logout that queued behind a removal starts no node.
    ///
    /// Each command resolves the profile before the removal ends. It
    /// then takes the lock after the removal. The profile is gone, so
    /// the command answers `unknown_network`. No node goes into the
    /// overlay state, and the injected node start stays unused.
    ///
    /// Falsification: drop the `locked_profile` read of
    /// `start_login`. The login then reads the absent entry as
    /// enabled, starts the injected node, and installs it. The stack
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_command_behind_a_removal_starts_no_node() {
        for command in ["login", "logout"] {
            let (daemon, _tmp) = test_daemon();
            let daemon = Arc::new(daemon);
            let id = "tailscale-00112233445566e1";
            let node = Arc::new(LifecycleStack {
                hold_logout: true,
                ..LifecycleStack::joined()
            });
            tailscale_profile_with(&daemon, id, &node);
            let fresh: Arc<dyn lptr_transport::stack::NetworkStack> =
                Arc::new(LifecycleStack::joined());
            daemon.set_rejoin_result(id, Ok(fresh));
            let runner = Arc::clone(&daemon);
            let reply = if command == "login" {
                behind_a_removal(&daemon, id, &node, async move {
                    login_messages(&runner, "ts").await.remove(0)
                })
                .await
            } else {
                let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
                    network: "ts".to_string(),
                })
                .expect("the params encode");
                behind_a_removal(&daemon, id, &node, async move {
                    route(&runner, CMD_NETWORK_LOGOUT, &params).await
                })
                .await
            };
            assert_eq!(reply_code(reply), ERR_UNKNOWN_NETWORK, "the {command}");
            assert!(
                stack_of(&daemon, id).is_none(),
                "the {command} installs no node"
            );
            assert!(
                daemon.take_rejoin_result(id).is_some(),
                "the {command} starts no node"
            );
            assert_eq!(
                node.calls(),
                ["logout", "close"],
                "the removal logged the old node out and closed it"
            );
        }
    }

    /// A stack double of a node without a node key for a login with a
    /// key. Each login call moves the node to the next state of
    /// `afters`. The end of the login moves it to `after_end`, or it
    /// fails. The double records each call.
    #[cfg(feature = "net-tailscale")]
    struct KeyStack {
        /// The state of the node.
        state: std::sync::Mutex<lptr_transport::stack::StackState>,
        /// The states after the login calls, in order.
        afters: std::sync::Mutex<std::collections::VecDeque<lptr_transport::stack::StackState>>,
        /// The state after a good end, if it changes.
        after_end: Option<lptr_transport::stack::StackState>,
        /// The end of the login fails.
        fail_end: bool,
        /// The time that the end of the login takes.
        end_takes: Duration,
        /// The end of the login waits for `release`.
        hold_end: bool,
        /// Every status read after the end waits for `release`.
        stall_after_end: bool,
        /// The status reads wait for `release` from now on.
        stalling: std::sync::atomic::AtomicBool,
        /// Every read of the status detail waits for `release`.
        stall_detail: bool,
        /// A read entered its wait for `release`.
        stalled: std::sync::atomic::AtomicBool,
        /// A wait for `release` returned.
        returned: std::sync::atomic::AtomicBool,
        /// The status reads stall from the login call on.
        stall_after_login: bool,
        /// The status detail reads `NoState`.
        no_state: bool,
        /// The first state read holds the blocking pool this long.
        block_pool_for: Option<Duration>,
        /// The login call holds the blocking pool this long after it.
        block_pool_after_login: Option<Duration>,
        /// The end of the login holds the blocking pool this long after it.
        block_pool_after_end: Option<Duration>,
        /// The state reads panic from the login call on.
        panic_after_login: bool,
        /// The state reads panic from now on.
        panicking: std::sync::atomic::AtomicBool,
        /// Every read of the status detail panics.
        panic_detail: bool,
        /// The count of state reads.
        state_reads: std::sync::atomic::AtomicUsize,
        /// The clock time of each state read.
        read_times: std::sync::Mutex<Vec<tokio::time::Instant>>,
        /// The count of status detail reads.
        detail_reads: std::sync::atomic::AtomicUsize,
        /// The end of the login returned.
        ended: std::sync::atomic::AtomicBool,
        /// A held end or a stalled read may return.
        release: std::sync::atomic::AtomicBool,
        /// The calls, in order.
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[cfg(feature = "net-tailscale")]
    impl KeyStack {
        /// A node that needs a login and moves to `after`.
        fn moving_to(after: lptr_transport::stack::StackState) -> Self {
            Self {
                state: std::sync::Mutex::new(lptr_transport::stack::StackState::NeedsAuth),
                afters: std::sync::Mutex::new([after].into()),
                after_end: None,
                fail_end: false,
                end_takes: Duration::ZERO,
                hold_end: false,
                stall_after_end: false,
                stalling: std::sync::atomic::AtomicBool::new(false),
                stall_detail: false,
                stalled: std::sync::atomic::AtomicBool::new(false),
                returned: std::sync::atomic::AtomicBool::new(false),
                stall_after_login: false,
                no_state: false,
                block_pool_for: None,
                block_pool_after_login: None,
                block_pool_after_end: None,
                panic_after_login: false,
                panicking: std::sync::atomic::AtomicBool::new(false),
                panic_detail: false,
                state_reads: std::sync::atomic::AtomicUsize::new(0),
                read_times: std::sync::Mutex::new(Vec::new()),
                detail_reads: std::sync::atomic::AtomicUsize::new(0),
                ended: std::sync::atomic::AtomicBool::new(false),
                release: std::sync::atomic::AtomicBool::new(false),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        /// The calls so far.
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        /// Block the thread until `release`, for 45 seconds at most.
        ///
        /// The cap stands past every bound of a key login, so a missing
        /// bound shows as a late end.
        fn wait_for_release(&self) {
            self.stalled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let cap = std::time::Instant::now() + Duration::from_secs(45);
            while !self.release.load(std::sync::atomic::Ordering::SeqCst)
                && std::time::Instant::now() < cap
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.returned
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// Wait until a stalled read returned, for five seconds at most.
        ///
        /// The read then hands its answer to the runtime. A short wait
        /// covers that step.
        fn wait_until_returned(&self) {
            let cap = std::time::Instant::now() + Duration::from_secs(5);
            while !self.returned.load(std::sync::atomic::Ordering::SeqCst) {
                assert!(std::time::Instant::now() < cap, "the read must return");
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        /// Wait until the double recorded `count` calls, for five
        /// seconds at most.
        async fn wait_for_calls(&self, count: usize) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while self.calls().len() < count {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{count} calls must come: {:?}",
                    self.calls()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[cfg(feature = "net-tailscale")]
    impl lptr_transport::stack::NetworkStack for KeyStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            let first = self
                .state_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 0;
            self.read_times
                .lock()
                .unwrap()
                .push(tokio::time::Instant::now());
            if let (true, Some(hold)) = (first, self.block_pool_for) {
                // The task waits behind this read in the blocking pool.
                tokio::runtime::Handle::current().spawn_blocking(move || std::thread::sleep(hold));
            }
            if self.stalling.load(std::sync::atomic::Ordering::SeqCst) {
                self.wait_for_release();
            }
            assert!(
                !self.panicking.load(std::sync::atomic::Ordering::SeqCst),
                "the state read panics in this test"
            );
            self.state.lock().unwrap().clone()
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            self.detail_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.stall_detail {
                self.wait_for_release();
            }
            assert!(!self.panic_detail, "the detail read panics in this test");
            let backend = if self.no_state {
                "NoState"
            } else {
                "NeedsLogin"
            };
            Some(serde_json::json!({ "BackendState": backend, "HaveNodeKey": false }))
        }
        fn login_with_key(
            &self,
            _key: &str,
            _target: lptr_transport::stack::LoginTarget<'_>,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            self.calls.lock().unwrap().push("login".to_string());
            if let Some(after) = self.afters.lock().unwrap().pop_front() {
                *self.state.lock().unwrap() = after;
            }
            if self.stall_after_login {
                self.stalling
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if self.panic_after_login {
                self.panicking
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if let Some(hold) = self.block_pool_after_login {
                // The next task waits behind this one in the blocking pool.
                tokio::runtime::Handle::current().spawn_blocking(move || std::thread::sleep(hold));
            }
            Ok(())
        }
        fn end_login_with_key(
            &self,
            refused: Option<&str>,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("end {}", refused.unwrap_or("-")));
            std::thread::sleep(self.end_takes);
            if self.hold_end {
                self.wait_for_release();
            }
            if self.stall_after_end {
                self.stalling
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if self.fail_end {
                return Err(lptr_transport::TransportError::Io {
                    context: "login end".into(),
                    source: std::io::Error::other("context deadline exceeded"),
                });
            }
            if let Some(state) = &self.after_end {
                *self.state.lock().unwrap() = state.clone();
            }
            if let Some(hold) = self.block_pool_after_end {
                // The next task waits behind this one in the blocking pool.
                tokio::runtime::Handle::current().spawn_blocking(move || std::thread::sleep(hold));
            }
            self.ended.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn clear_login_secret(&self) {
            self.calls.lock().unwrap().push("clear".to_string());
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            self.calls.lock().unwrap().push("close".to_string());
            Box::pin(async {})
        }
    }

    /// A Service with the Tailscale profile `ts` and no node.
    #[cfg(feature = "net-tailscale")]
    fn key_profile(id: &str) -> (Arc<crate::Daemon>, tempfile::TempDir) {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                Some(serde_json::json!({ "control_server": "http://127.0.0.1:9" })),
            )
            .unwrap();
        (daemon, tmp)
    }

    /// A Service with the Tailscale profile `ts` on `node`.
    #[cfg(feature = "net-tailscale")]
    fn key_daemon(node: &Arc<KeyStack>, id: &str) -> (Arc<crate::Daemon>, tempfile::TempDir) {
        let (daemon, tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(node) as _;
        assert!(daemon.install_stack(id, &stack), "the stack installs");
        (daemon, tmp)
    }

    /// Serve one login with a key on the profile `ts`, and return the
    /// messages.
    #[cfg(feature = "net-tailscale")]
    async fn serve_key(
        daemon: &Arc<crate::Daemon>,
        gone: impl std::future::Future<Output = ()>,
    ) -> Vec<ServerMsg> {
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: "ts".to_string(),
            auth_key: Some("odd-key-0123".to_string()),
        })
        .expect("the params encode");
        let mut out: Vec<u8> = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(60),
            serve_network_login(daemon, &params, &mut out, gone),
        )
        .await
        .expect("the login ends")
        .expect("the login serves");
        let mut reader: &[u8] = &out;
        let mut messages = Vec::new();
        while !reader.is_empty() {
            messages.push(
                lptr_ipc::read_msg::<ServerMsg>(&mut reader)
                    .await
                    .expect("one message"),
            );
        }
        messages
    }

    /// A refused key and a join both end the login with the key.
    ///
    /// A refused key ends it with the cause, before the reply. A join
    /// ends it before the final. The node then drops the key, so no
    /// later request of the node carries it.
    ///
    /// Falsification: drop the `end_key_login` call of
    /// `serve_key_login`. The login then ends with no end call, and the
    /// call assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_end_of_a_key_login_drops_the_key() {
        use lptr_transport::stack::StackState;
        let refusal = "You are logged out. The last login error was: invalid key";
        let refused = Arc::new(KeyStack::moving_to(StackState::Error(refusal.to_string())));
        let (daemon, _tmp) = key_daemon(&refused, "tailscale-00112233445566e6");
        let messages = serve_key(&daemon, std::future::pending()).await;
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, refusal, "the reply names the refusal");
        assert_eq!(
            refused.calls(),
            [
                "login".to_string(),
                format!("end {refusal}"),
                "clear".to_string()
            ]
        );

        let joined = Arc::new(KeyStack::moving_to(StackState::Joined));
        let (daemon, _tmp) = key_daemon(&joined, "tailscale-00112233445566e7");
        let messages = serve_key(&daemon, std::future::pending()).await;
        assert!(
            matches!(messages.last(), Some(ServerMsg::Final { ok: true, .. })),
            "the login joins: {messages:?}"
        );
        assert_eq!(joined.calls(), ["login", "end -", "clear"]);
    }

    /// A failed end of a key login closes the node and fails the login.
    ///
    /// The old control client can still hold the key. The node closes,
    /// so the key goes with it, and the reply names the cause.
    ///
    /// Falsification: let `end_key_login` answer `Ok` after a failed
    /// end. The node stays, and the login joins. The code assertion
    /// goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_key_end_closes_the_node() {
        let node = Arc::new(KeyStack {
            fail_end: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566e9";
        let (daemon, _tmp) = key_daemon(&node, id);
        let messages = serve_key(&daemon, std::future::pending()).await;
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.contains("did not drop the auth key, so it closed")
                && detail.contains("context deadline exceeded"),
            "the reply names the failed end: {detail}"
        );
        assert!(stack_of(&daemon, id).is_none(), "the node left the Service");
        assert_eq!(node.calls(), ["login", "end -", "close"]);
    }

    /// A key login fails when the node does not join again after the
    /// end of the login.
    ///
    /// The node joins with the key. The new control client then leaves
    /// it in `needs-auth`. The login fails at the join deadline, and the
    /// reply names the state.
    ///
    /// Falsification: let `serve_key_login` send the final whatever
    /// `wait_until_joined` answers. The code assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_key_login_that_does_not_join_again_fails() {
        let node = Arc::new(KeyStack {
            after_end: Some(lptr_transport::stack::StackState::NeedsAuth),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566ea");
        let messages = serve_key(&daemon, std::future::pending()).await;
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.ends_with(": needs-auth"),
            "the reply names the state: {detail}"
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// The text of a key login that read no `joined` in time.
    #[cfg(feature = "net-tailscale")]
    const NOT_JOINED: &str = "the node did not join within 25 seconds";

    /// A key login that joins late gets no second join deadline.
    ///
    /// The node joins 20 seconds into the login. The end of the login
    /// then takes its full bound, and the new control client leaves the
    /// node in `joining`. The wait for the new join takes only what is
    /// left of the first deadline, so it reads nothing. The command and
    /// the lock therefore end within the join deadline and the end bound.
    ///
    /// Falsification: let `serve_key_login` start a fresh join deadline
    /// after the end. The command then ends near 55 seconds, and the
    /// time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_key_join_gets_no_second_join_deadline() {
        let node = Arc::new(KeyStack {
            after_end: Some(lptr_transport::stack::StackState::Joining),
            end_takes: LOGIN_END_BOUND,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joining)
        });
        let id = "tailscale-00112233445566ec";
        let (daemon, _tmp) = key_daemon(&node, id);
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        node.wait_for_calls(1).await;
        let lock = daemon.profile_lock(id);
        let waiter = tokio::spawn(async move {
            let _guard = lock.lock_owned().await;
            tokio::time::Instant::now()
        });
        tokio::time::sleep_until(started + Duration::from_secs(20)).await;
        *node.state.lock().unwrap() = lptr_transport::stack::StackState::Joined;

        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let ended = started.elapsed();
        let bound = crate::NETWORK_JOIN_DEADLINE + LOGIN_END_BOUND + crate::CALL_MARGIN;
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED, "no read past the deadline");
        assert!(
            ended <= bound,
            "the command ends within {bound:?}, not after a second deadline: {ended:?}"
        );
        let freed = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("the lock comes free")
            .expect("the lock task");
        assert!(
            freed - started <= bound,
            "the lock comes free within {bound:?}: {:?}",
            freed - started
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A stalled status read after the end of a key login keeps the
    /// bound of the login.
    ///
    /// The node joins at once, and the end of the login returns. Every
    /// status read after the end then blocks. The wait for the new join
    /// gives up at the first deadline, and the lock comes free.
    ///
    /// Falsification: drop the deadline bound of the reads in
    /// `wait_until_joined`. The stalled read then holds the login for 45
    /// seconds, and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_status_read_after_the_key_end_keeps_the_bound() {
        let node = Arc::new(KeyStack {
            stall_after_end: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566ef";
        let (daemon, _tmp) = key_daemon(&node, id);
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let ended = started.elapsed();
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let bound = crate::NETWORK_JOIN_DEADLINE
            + LOGIN_END_BOUND
            + crate::CALL_MARGIN
            + Duration::from_secs(1);
        assert!(
            ended <= bound,
            "the stalled read holds the login within {bound:?}: {ended:?}"
        );
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED, "the stalled read gives no state");
        assert!(
            daemon.profile_lock(id).try_lock().is_ok(),
            "the lock is free"
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// The bound of a key login that ends before its login call.
    ///
    /// The reads before the call end at the join deadline. The bound
    /// adds the margin of the login call.
    #[cfg(feature = "net-tailscale")]
    fn pre_call_bound() -> Duration {
        crate::NETWORK_JOIN_DEADLINE + LOGIN_CALL_MARGIN
    }

    /// Run a key login on `node` whose status reads stall.
    ///
    /// With `installed` the node runs for the profile. Without it the
    /// login starts the node. The answer is the final reply, the time
    /// of the command, and the time at which the lock came free. The
    /// stalled reads return after the command.
    #[cfg(feature = "net-tailscale")]
    async fn stalled_key_login(
        node: &Arc<KeyStack>,
        installed: bool,
    ) -> (ServerMsg, Duration, Duration) {
        let id = "tailscale-00112233445566f0";
        let (daemon, _tmp) = if installed {
            key_daemon(node, id)
        } else {
            let (daemon, tmp) = key_profile(id);
            let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(node) as _;
            daemon.set_rejoin_result(id, Ok(stack));
            (daemon, tmp)
        };
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        let cap = tokio::time::Instant::now() + Duration::from_secs(10);
        while !node.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < cap, "a read must stall");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let lock = daemon.profile_lock(id);
        let waiter = tokio::spawn(async move {
            let _guard = lock.lock_owned().await;
            tokio::time::Instant::now()
        });
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let ended = started.elapsed();
        let freed = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("the lock comes free")
            .expect("the lock task");
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let last = messages.last().cloned().expect("a final");
        (last, ended, freed - started)
    }

    /// Check one key login that a stalled read ended before its call.
    ///
    /// The reply names the late login with `detail`. The command and
    /// the lock end within the join deadline and the call margin.
    #[cfg(feature = "net-tailscale")]
    fn assert_late_before_the_call(
        (reply, ended, freed): (ServerMsg, Duration, Duration),
        detail: &str,
    ) {
        let bound = pre_call_bound();
        assert!(
            ended <= bound,
            "the stalled read holds the login within {bound:?}: {ended:?}"
        );
        assert!(
            freed <= bound,
            "the lock comes free within {bound:?}: {freed:?}"
        );
        let (code, text) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            text.starts_with(detail),
            "the reply names the late login: {text}"
        );
    }

    /// A stalled settle read of a new node ends the login at the
    /// deadline.
    ///
    /// The login starts the node of the profile. Every read of the
    /// status detail of the node then blocks. The settle wait gives up
    /// at the join deadline. The login fails with no login call, and
    /// the lock comes free.
    ///
    /// Falsification: drop the deadline bound of the read in
    /// `settle_new_node`. The stalled read then holds the login for 45
    /// seconds, and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_settle_read_ends_the_login_at_the_deadline() {
        let node = Arc::new(KeyStack {
            stall_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let outcome = stalled_key_login(&node, false).await;
        assert_late_before_the_call(outcome, &late_login(None));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A stalled state read ends the login at the deadline.
    ///
    /// The node of the profile runs, and its state read blocks. The
    /// read gives up at the join deadline. The login fails with no
    /// state word and no login call, and the lock comes free.
    ///
    /// Falsification: drop the deadline bound of the state read in
    /// `start_login`. The stalled read then holds the login for 45
    /// seconds, and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_state_read_ends_the_login_at_the_deadline() {
        let node = Arc::new(KeyStack {
            stalling: std::sync::atomic::AtomicBool::new(true),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let outcome = stalled_key_login(&node, true).await;
        assert_late_before_the_call(outcome, &late_login(None));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A stalled node-key read ends the login at the deadline.
    ///
    /// The node of the profile reads `joining`, and the read of its
    /// node key blocks. The read gives up at the join deadline. The
    /// login fails with the state word and no login call, and the lock
    /// comes free.
    ///
    /// Falsification: drop the deadline bound of the node-key read in
    /// `start_login`. The stalled read then holds the login for 45
    /// seconds, and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_node_key_read_ends_the_login_at_the_deadline() {
        let node = Arc::new(KeyStack {
            state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joining),
            stall_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let outcome = stalled_key_login(&node, true).await;
        assert_late_before_the_call(outcome, &late_login(Some("joining")));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A state read that ends past the deadline starts no login call.
    ///
    /// The state read of the login stalls on its thread, and the clock
    /// stands still. The test lets the read end. It then moves the
    /// clock past the join deadline before the login sees the answer.
    /// The read thus ends in time for its own bound, but the deadline
    /// has passed. The login fails with the state word and makes no
    /// login call.
    ///
    /// Falsification: drop the deadline check before the login call in
    /// `start_login`. The login then calls the node and waits for its
    /// join, and the detail assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_read_that_ends_past_the_deadline_starts_no_login_call() {
        let node = Arc::new(KeyStack {
            stalling: std::sync::atomic::AtomicBool::new(true),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566f1");
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        let cap = std::time::Instant::now() + Duration::from_secs(10);
        while !node.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < cap, "the read must stall");
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(5));
        }
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // The read returns on its thread. This task holds the only
        // worker, so the login sees the answer only after the advance.
        node.wait_until_returned();
        tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(Some("needs-auth")));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// Wait in paused time until a read of `node` stalls.
    ///
    /// The read stalls on a blocking thread, so the clock stands still.
    /// The wait yields to the login task and sleeps in real time.
    #[cfg(feature = "net-tailscale")]
    async fn until_stalled(node: &KeyStack) {
        let cap = std::time::Instant::now() + Duration::from_secs(10);
        while !node.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < cap, "a read must stall");
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Run a key login on `node` whose first state read ends past the
    /// deadline, in paused time.
    ///
    /// The state read stalls. The test lets it end and then moves the
    /// clock past the join deadline before the login sees the answer.
    /// The answer is the final reply.
    #[cfg(feature = "net-tailscale")]
    async fn login_past_the_deadline(node: &Arc<KeyStack>, id: &str) -> ServerMsg {
        let (daemon, _tmp) = key_daemon(node, id);
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        until_stalled(node).await;
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        node.wait_until_returned();
        tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        // A read that starts in the background runs in this time.
        std::thread::sleep(Duration::from_millis(200));
        messages.last().cloned().expect("a final")
    }

    /// A joining state read that ends past the deadline starts no
    /// node-key read.
    ///
    /// The node reads `joining`, but the answer comes past the join
    /// deadline. The login fails with the state word. It reads no node
    /// key and makes no login call.
    ///
    /// Falsification: drop the deadline check before the node-key read
    /// in `start_login`. The read then starts past the deadline, and the
    /// read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_joining_read_past_the_deadline_reads_no_node_key() {
        let node = Arc::new(KeyStack {
            state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joining),
            stalling: std::sync::atomic::AtomicBool::new(true),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let reply = login_past_the_deadline(&node, "tailscale-00112233445566f7").await;
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(Some("joining")));
        assert_eq!(
            node.detail_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no node-key read starts past the deadline"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A settle wait that reaches the deadline starts no state read.
    ///
    /// The login starts the node of the profile. The node reads
    /// `NoState` at every read, so the settle wait runs until the join
    /// deadline. The login then fails with no state read and no login
    /// call.
    ///
    /// Falsification: drop the deadline check before the state read in
    /// `start_login`. The read then starts past the deadline, and the
    /// read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_settle_wait_to_the_deadline_starts_no_state_read() {
        let node = Arc::new(KeyStack {
            no_state: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566f8";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(stack));
        let started = tokio::time::Instant::now();
        let messages = serve_key(&daemon, std::future::pending()).await;
        assert_eq!(started.elapsed(), crate::NETWORK_JOIN_DEADLINE);
        // A read that starts in the background runs in this time.
        std::thread::sleep(Duration::from_millis(200));
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(None));
        assert!(
            node.detail_reads.load(std::sync::atomic::Ordering::SeqCst) > 1,
            "the settle wait reads the node until the deadline"
        );
        assert_eq!(
            node.state_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no state read starts past the deadline"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A login task that starts past the deadline makes no login call.
    ///
    /// The runtime has one blocking thread. The first state read puts a
    /// task in the pool that holds it past the join deadline. The checks
    /// before the call pass, and the login task then waits behind that
    /// task. The login task starts past the deadline, so it makes no
    /// call, and the login fails with the state word.
    ///
    /// Falsification: drop the deadline check inside the blocking task
    /// of `start_login`. The late task then calls the node, and the
    /// login waits for a join. The detail assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_login_task_that_starts_past_the_deadline_makes_no_call() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("the runtime starts");
        let node = Arc::new(KeyStack {
            block_pool_for: Some(crate::NETWORK_JOIN_DEADLINE + Duration::from_millis(500)),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566f9");
        let (reply, ended) = runtime.block_on(async {
            let started = tokio::time::Instant::now();
            let messages = serve_key(&daemon, std::future::pending()).await;
            (
                messages.last().cloned().expect("a final"),
                started.elapsed(),
            )
        });
        runtime.shutdown_timeout(Duration::from_secs(1));
        let bound = pre_call_bound();
        assert!(ended <= bound, "the login ends within {bound:?}: {ended:?}");
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(Some("needs-auth")));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A runtime in paused time with one blocking thread.
    #[cfg(feature = "net-tailscale")]
    fn one_blocking_thread() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .start_paused(true)
            .enable_all()
            .build()
            .expect("the runtime starts")
    }

    /// Take the one blocking thread of the runtime until `release`.
    ///
    /// The answer comes when the hold runs. A task that the login then
    /// puts in the pool waits behind the hold. The hold ends after 30
    /// seconds at most.
    #[cfg(feature = "net-tailscale")]
    async fn hold_the_blocking_thread(
        release: Arc<std::sync::atomic::AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let running = Arc::new(AtomicBool::new(false));
        let started = Arc::clone(&running);
        let hold = tokio::task::spawn_blocking(move || {
            started.store(true, Ordering::SeqCst);
            let cap = std::time::Instant::now() + Duration::from_secs(30);
            while !release.load(Ordering::SeqCst) && std::time::Instant::now() < cap {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let cap = std::time::Instant::now() + Duration::from_secs(10);
        while !running.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < cap, "the hold must run");
            std::thread::sleep(Duration::from_millis(1));
            tokio::task::yield_now().await;
        }
        hold
    }

    /// A status read that enters its thread past the deadline reads
    /// nothing of the node.
    ///
    /// The runtime has one blocking thread, and a hold takes it. The
    /// first state read of the login queues behind the hold. The clock
    /// then moves past the join deadline, and the login fails with the
    /// deadline error. The hold goes next, and the queued read enters
    /// its thread past the deadline. It makes no call of the node.
    ///
    /// Falsification: let `read_before` run the read without its clock
    /// check. The late read then reads the node, and the read count
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_status_read_that_enters_past_the_deadline_reads_nothing() {
        let runtime = one_blocking_thread();
        let node = Arc::new(KeyStack::moving_to(
            lptr_transport::stack::StackState::Joined,
        ));
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566a1");
        let reply = runtime.block_on(async {
            let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hold = hold_the_blocking_thread(Arc::clone(&release)).await;
            let login = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
            };
            // The login queues its first read behind the hold.
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
            let messages = login.await.expect("the login task");
            release.store(true, std::sync::atomic::Ordering::SeqCst);
            hold.await.expect("the hold ends");
            // The queued read runs before this task on the one thread.
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("the pool drains");
            messages.last().cloned().expect("a final")
        });
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(None));
        assert_eq!(
            node.state_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the late read makes no call of the node"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A node start that enters its thread past the deadline starts no
    /// node.
    ///
    /// The runtime has one blocking thread, and a hold takes it. The
    /// start task of the profile queues behind the hold. The clock then
    /// moves past the join deadline and past the bound of the abandon.
    /// The start fails with the deadline error. The hold goes next, and
    /// the start task enters past the deadline. It starts no node, so
    /// the state folder of the profile stays absent. The control server
    /// of the profile is a closed loopback port.
    ///
    /// Falsification: drop the deadline check inside the start task of
    /// `start_tailscale_node`. The late task then starts a node in the
    /// state folder, and the folder assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_node_start_that_enters_past_the_deadline_starts_no_node() {
        let runtime = one_blocking_thread();
        let id = "tailscale-00112233445566b1";
        let (daemon, tmp) = key_profile(id);
        let folder = tmp.path().join("net").join(id);
        let started = runtime.block_on(async {
            let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hold = hold_the_blocking_thread(Arc::clone(&release)).await;
            let target = login_target_of(&daemon, id);
            let deadline = tokio::time::Instant::now() + crate::NETWORK_JOIN_DEADLINE;
            let start = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move {
                    start_tailscale_node(&daemon, id, &target, deadline)
                        .await
                        .map(|_| ())
                })
            };
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
            // The abandon of the start queues behind the hold too. Its
            // wait ends at its own bound.
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(crate::NETWORK_ABANDON_DEADLINE + Duration::from_secs(1)).await;
            let started = start.await.expect("the start task");
            release.store(true, std::sync::atomic::Ordering::SeqCst);
            hold.await.expect("the hold ends");
            // The queued tasks run before this task on the one thread.
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("the pool drains");
            started
        });
        assert!(
            matches!(started, Err(ref cause) if cause.starts_with(&late_start())),
            "the start fails with the deadline error: {started:?}"
        );
        assert!(
            !folder.exists(),
            "the late start task starts no node in {}",
            folder.display()
        );
    }

    /// A login task that enters its thread past the deadline touches
    /// nothing. This holds also when the wait for it has not ended yet.
    ///
    /// The runtime has one blocking thread, in paused time. The first
    /// state read puts a task of two seconds in the pool. The login task
    /// queues behind it. The clock then moves one second past the join
    /// deadline, inside the margin of the call. The login task enters
    /// past the deadline, so it makes no call, and the login fails with
    /// the deadline error.
    ///
    /// Falsification: drop the deadline check inside the blocking task
    /// of `start_login`. The late task then calls the node, and the call
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_login_task_that_enters_past_the_deadline_touches_nothing() {
        let runtime = one_blocking_thread();
        let node = Arc::new(KeyStack {
            block_pool_for: Some(Duration::from_secs(2)),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566a2");
        let reply = runtime.block_on(async {
            let login = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
            };
            let cap = std::time::Instant::now() + Duration::from_secs(10);
            while node.state_reads.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                assert!(std::time::Instant::now() < cap, "the first read must run");
                std::thread::sleep(Duration::from_millis(1));
                tokio::task::yield_now().await;
            }
            // The login reads the answer and queues its login task
            // behind the task of two seconds.
            for _ in 0..50 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(2));
            }
            tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
            let messages = login.await.expect("the login task");
            messages.last().cloned().expect("a final")
        });
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(Some("needs-auth")));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A stalled read of the key wait loop holds the login only until
    /// the deadline.
    ///
    /// Every status read after the login call stalls on its thread. The
    /// clock moves past the join deadline while the first read of the
    /// wait loop stalls. The login then ends the key login and fails,
    /// while the read still stalls.
    ///
    /// Falsification: run the read of the wait loop in
    /// `serve_key_login` with no bound. The login then waits for the
    /// stalled read, and the end assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stalled_read_of_the_key_wait_loop_keeps_the_bound() {
        let node = Arc::new(KeyStack {
            stall_after_login: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566a3");
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        until_stalled(&node).await;
        tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
        let cap = std::time::Instant::now() + Duration::from_secs(5);
        while !login.is_finished() && std::time::Instant::now() < cap {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(10));
        }
        let ended = login.is_finished();
        let returned = node.returned.load(std::sync::atomic::Ordering::SeqCst);
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(ended, "the login ends while the read stalls");
        assert!(!returned, "the stalled read has not returned");
        let messages = login.await.expect("the login task");
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED);
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A client that goes while the login waits for the lock ends the
    /// login at once.
    ///
    /// Another command holds the lifecycle lock of the profile. The
    /// client goes one second into the wait. The login ends then, with
    /// no message and no call of the node.
    ///
    /// Falsification: wait for the lock in `start_login` without the
    /// client. The login then waits for the lock until its own bound,
    /// and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_goes_during_the_lock_wait_ends_the_login() {
        let node = Arc::new(KeyStack::moving_to(
            lptr_transport::stack::StackState::Joined,
        ));
        let id = "tailscale-00112233445566a4";
        let (daemon, _tmp) = key_daemon(&node, id);
        let held = daemon.profile_lock(id).lock_owned().await;
        let started = tokio::time::Instant::now();
        let messages = serve_key(&daemon, tokio::time::sleep(Duration::from_secs(1))).await;
        let waited = started.elapsed();
        drop(held);
        assert!(
            waited < Duration::from_millis(1500),
            "the login ends within 0.5 s of the close: {waited:?}"
        );
        assert!(messages.is_empty(), "no message: {messages:?}");
        assert!(node.calls().is_empty(), "no call: {:?}", node.calls());
    }

    /// A client that goes during a stalled read before the login call
    /// ends the login at once. The lock goes with it.
    ///
    /// The first state read of the login stalls on its thread. The
    /// client then goes. The login ends with no message and no login
    /// call, and the lock of the profile is free again.
    ///
    /// Falsification: run the state read in `start_login` without the
    /// client. The login then waits for the stalled read, and the end
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_goes_during_a_stalled_read_frees_the_lock() {
        let node = Arc::new(KeyStack {
            stalling: std::sync::atomic::AtomicBool::new(true),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566a5";
        let (daemon, _tmp) = key_daemon(&node, id);
        let (close, closed) = tokio::sync::oneshot::channel::<()>();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                serve_key(&daemon, async move {
                    let _ = closed.await;
                })
                .await
            })
        };
        until_stalled(&node).await;
        let gone_at = std::time::Instant::now();
        let _ = close.send(());
        let cap = gone_at + Duration::from_secs(5);
        while !login.is_finished() && std::time::Instant::now() < cap {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(5));
        }
        let ended = gone_at.elapsed();
        let free = daemon.profile_lock(id).try_lock().is_ok();
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(login.is_finished(), "the login ends while the read stalls");
        assert!(
            ended < Duration::from_millis(500),
            "the login ends within 0.5 s of the close: {ended:?}"
        );
        assert!(free, "the lock of the profile is free");
        let messages = login.await.expect("the login task");
        assert!(messages.is_empty(), "no message: {messages:?}");
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A status read of the key wait loop that stops ends the login at
    /// once, with the cause.
    ///
    /// Every state read after the login call panics. The wait loop reads
    /// the error state of the stopped read, and the login fails at once
    /// with that cause. The end of the login takes the cause too.
    ///
    /// Falsification: let `state_and_ips_before` map a stopped read to
    /// no read. The loop then waits to the join deadline, and the time
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_read_of_the_key_wait_loop_fails_the_login_at_once() {
        let node = Arc::new(KeyStack {
            panic_after_login: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566b2");
        let started = tokio::time::Instant::now();
        let messages = serve_key(&daemon, std::future::pending()).await;
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(1),
            "the login fails at once: {waited:?}"
        );
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.starts_with("the status read stopped"),
            "the reply names the stopped read: {detail}"
        );
        let calls = node.calls();
        assert_eq!(calls.len(), 3, "login, end, clear: {calls:?}");
        assert_eq!(calls[0], "login");
        assert!(
            calls[1].starts_with("end the status read stopped"),
            "the end takes the cause: {calls:?}"
        );
        assert_eq!(calls[2], "clear");
    }

    /// Run a key login whose pre-login read stops. The login must fail
    /// at once with the cause and make no login call.
    #[cfg(feature = "net-tailscale")]
    async fn a_stopped_pre_login_read_fails_the_login(
        daemon: &Arc<crate::Daemon>,
        node: &KeyStack,
    ) {
        let started = tokio::time::Instant::now();
        let messages = serve_key(daemon, std::future::pending()).await;
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(1),
            "the login fails at once: {waited:?}"
        );
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.starts_with("the status read stopped"),
            "the reply names the stopped read: {detail}"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A first state read that stops fails the login before the login
    /// call.
    ///
    /// Falsification: let `start_login` take a stopped first read as the
    /// error state of the node. The login then calls the node, and the
    /// call assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_first_state_read_starts_no_login_call() {
        let node = Arc::new(KeyStack {
            panicking: std::sync::atomic::AtomicBool::new(true),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566c1");
        a_stopped_pre_login_read_fails_the_login(&daemon, &node).await;
    }

    /// A node-key read that stops fails the login before the login call.
    ///
    /// The node reads `joining`, and its node-key read panics.
    ///
    /// Falsification: let `has_node_key_before` count a stopped read as
    /// a late read. The login then fails with the deadline error, and
    /// the detail assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_node_key_read_starts_no_login_call() {
        let node = Arc::new(KeyStack {
            state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joining),
            panic_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566c2");
        a_stopped_pre_login_read_fails_the_login(&daemon, &node).await;
    }

    /// A settle read that stops fails the login before the login call.
    ///
    /// The login starts the node of the profile, and its settle read
    /// panics.
    ///
    /// Falsification: let the settle wait go on after a stopped read.
    /// The wait then runs to the join deadline, and the time assertion
    /// goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_settle_read_starts_no_login_call() {
        let node = Arc::new(KeyStack {
            panic_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566c3";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(stack));
        a_stopped_pre_login_read_fails_the_login(&daemon, &node).await;
    }

    /// Run a key login on `node` in paused time with one blocking
    /// thread. One read of the login queues past the deadline.
    ///
    /// A hold of the double takes the blocking thread for two seconds. The
    /// test waits until `ready` holds, so the read in question waits
    /// behind the hold. The clock then moves one second past the join
    /// deadline. The answer is the final reply, after the late read ran.
    #[cfg(feature = "net-tailscale")]
    fn login_with_a_late_read(
        node: &Arc<KeyStack>,
        id: &str,
        ready: impl Fn(&KeyStack) -> bool,
    ) -> ServerMsg {
        let runtime = one_blocking_thread();
        let (daemon, _tmp) = key_daemon(node, id);
        let reply = runtime.block_on(async {
            let login = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
            };
            let cap = std::time::Instant::now() + Duration::from_secs(10);
            while !ready(node) {
                assert!(
                    std::time::Instant::now() < cap,
                    "the login must reach its read"
                );
                std::thread::sleep(Duration::from_millis(1));
                tokio::task::yield_now().await;
            }
            // The login queues its next read behind the hold.
            for _ in 0..50 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(2));
            }
            tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
            let messages = login.await.expect("the login task");
            // The late read runs before this task on the one thread.
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("the pool drains");
            messages.last().cloned().expect("a final")
        });
        runtime.shutdown_timeout(Duration::from_secs(1));
        reply
    }

    /// A node-key read that enters its thread past the deadline reads
    /// nothing of the node.
    ///
    /// The node reads `joining`, and the first state read holds the
    /// blocking thread. The node-key read queues behind the hold and
    /// enters past the deadline. The login fails with the deadline
    /// error and reads no status detail.
    ///
    /// Falsification: run the read of `has_node_key_before` as a plain
    /// blocking task with no clock check. The late read then reads the
    /// node, and the read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_node_key_read_that_enters_past_the_deadline_reads_nothing() {
        let node = Arc::new(KeyStack {
            state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joining),
            block_pool_for: Some(Duration::from_secs(2)),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let reply = login_with_a_late_read(&node, "tailscale-00112233445566b3", |node| {
            node.state_reads.load(std::sync::atomic::Ordering::SeqCst) > 0
        });
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(Some("joining")));
        assert_eq!(
            node.detail_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the late node-key read makes no call of the node"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A read of the key wait loop that enters its thread past the
    /// deadline reads nothing of the node.
    ///
    /// The login call holds the blocking thread after it. The first read
    /// of the wait loop queues behind the hold and enters past the
    /// deadline. The login then ends the key login and fails, with one
    /// state read only: the one before the login call.
    ///
    /// Falsification: run the read of the wait loop in `serve_key_login`
    /// as a plain blocking task with no clock check. The late read then
    /// reads the node, and the read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_wait_loop_read_that_enters_past_the_deadline_reads_nothing() {
        let node = Arc::new(KeyStack {
            block_pool_after_login: Some(Duration::from_secs(2)),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let reply = login_with_a_late_read(&node, "tailscale-00112233445566b4", |node| {
            !node.calls().is_empty()
        });
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED);
        assert_eq!(
            node.state_reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the late loop read makes no call of the node"
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A late read of the join wait after the key end reads nothing of
    /// the node.
    ///
    /// The node joins, and the end of the login holds the blocking
    /// thread after it. The read of `wait_until_joined` queues behind the
    /// hold and enters past the deadline. The login fails with two state
    /// reads only. One comes before the login call, one from the wait
    /// loop.
    ///
    /// Falsification: run the read of `wait_until_joined` as a plain
    /// blocking task with no clock check. The late read then reads the
    /// node, and the read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_join_wait_read_that_enters_past_the_deadline_reads_nothing() {
        let node = Arc::new(KeyStack {
            block_pool_after_end: Some(Duration::from_secs(2)),
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let reply = login_with_a_late_read(&node, "tailscale-00112233445566b5", |node| {
            node.ended.load(std::sync::atomic::Ordering::SeqCst)
        });
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED);
        assert_eq!(
            node.state_reads.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the late join read makes no call of the node"
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A settle read that enters its thread past the deadline reads
    /// nothing of the node.
    ///
    /// The login starts the node of the profile, and a hold takes the
    /// one blocking thread. The first settle read queues behind the
    /// hold. The clock then moves past the join deadline, and the login
    /// fails with the deadline error. The hold goes next, and the queued
    /// read enters past the deadline. It reads no status detail.
    ///
    /// Falsification: run the read of `settle_new_node` as a plain
    /// blocking task with no clock check. The late read then reads the
    /// node, and the read count assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[test]
    fn a_settle_read_that_enters_past_the_deadline_reads_nothing() {
        let runtime = one_blocking_thread();
        let node = Arc::new(KeyStack {
            no_state: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566b6";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(stack));
        let reply = runtime.block_on(async {
            let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hold = hold_the_blocking_thread(Arc::clone(&release)).await;
            let login = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
            };
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
            let messages = login.await.expect("the login task");
            release.store(true, std::sync::atomic::Ordering::SeqCst);
            hold.await.expect("the hold ends");
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("the pool drains");
            messages.last().cloned().expect("a final")
        });
        runtime.shutdown_timeout(Duration::from_secs(1));
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(None));
        assert_eq!(
            node.detail_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the late settle read makes no call of the node"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A client that goes during the settle wait ends the login at once.
    ///
    /// The login starts the node of the profile, and the node reads
    /// `NoState` at every read. The client goes one second into the
    /// settle wait. The login ends then, with no message, and the lock
    /// of the profile is free.
    ///
    /// Falsification: run the settle wait in `start_login` without the
    /// client. The wait then runs to the join deadline, and the time
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_goes_during_the_settle_wait_ends_the_login() {
        let node = Arc::new(KeyStack {
            no_state: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566b7";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(stack));
        let started = tokio::time::Instant::now();
        let messages = serve_key(&daemon, tokio::time::sleep(Duration::from_secs(1))).await;
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_millis(1500),
            "the login ends within 0.5 s of the close: {waited:?}"
        );
        assert!(messages.is_empty(), "no message: {messages:?}");
        assert!(
            daemon.profile_lock(id).try_lock().is_ok(),
            "the lock of the profile is free"
        );
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A client that goes during a stalled node-key read ends the login
    /// at once. The lock goes with it.
    ///
    /// The node reads `joining`, and its node-key read stalls on its
    /// thread. The client then goes. The login ends with no message and
    /// no login call, and the lock of the profile is free again.
    ///
    /// Falsification: run the node-key read in `start_login` without
    /// the client. The login then waits for the stalled read, and the
    /// end assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_goes_during_a_stalled_node_key_read_frees_the_lock() {
        let node = Arc::new(KeyStack {
            state: std::sync::Mutex::new(lptr_transport::stack::StackState::Joining),
            stall_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566b8";
        let (daemon, _tmp) = key_daemon(&node, id);
        let (close, closed) = tokio::sync::oneshot::channel::<()>();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                serve_key(&daemon, async move {
                    let _ = closed.await;
                })
                .await
            })
        };
        until_stalled(&node).await;
        let gone_at = std::time::Instant::now();
        let _ = close.send(());
        let cap = gone_at + Duration::from_secs(5);
        while !login.is_finished() && std::time::Instant::now() < cap {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(5));
        }
        let ended = gone_at.elapsed();
        let free = daemon.profile_lock(id).try_lock().is_ok();
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(login.is_finished(), "the login ends while the read stalls");
        assert!(
            ended < Duration::from_millis(500),
            "the login ends within 0.5 s of the close: {ended:?}"
        );
        assert!(free, "the lock of the profile is free");
        let messages = login.await.expect("the login task");
        assert!(messages.is_empty(), "no message: {messages:?}");
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A stack double of a node that waits for a login URL that never
    /// comes. The login call takes the request at once.
    #[cfg(feature = "net-tailscale")]
    struct NoUrlStack;

    #[cfg(feature = "net-tailscale")]
    impl lptr_transport::stack::NetworkStack for NoUrlStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::NeedsAuth
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn status_detail(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({ "BackendState": "NeedsLogin", "HaveNodeKey": false }))
        }
        fn login_interactive(
            &self,
            _target: lptr_transport::stack::LoginTarget<'_>,
            _bound: std::time::Duration,
        ) -> Result<(), lptr_transport::TransportError> {
            Ok(())
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A client that goes while a browser login waits for its URL ends
    /// the wait at once.
    ///
    /// The node never gives a login URL. The client goes one second
    /// into the wait. The login ends then, with no message.
    ///
    /// Falsification: wait for the URL in `start_login` without the
    /// client. The wait then runs to the join deadline, and the time
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_goes_during_the_url_wait_ends_the_login() {
        let id = "tailscale-00112233445566a6";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(NoUrlStack);
        assert!(daemon.install_stack(id, &stack), "the stack installs");
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
            network: "ts".to_string(),
            auth_key: None,
        })
        .expect("the params encode");
        let mut out: Vec<u8> = Vec::new();
        let started = tokio::time::Instant::now();
        serve_network_login(
            &daemon,
            &params,
            &mut out,
            tokio::time::sleep(Duration::from_secs(1)),
        )
        .await
        .expect("the login serves");
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_millis(1500),
            "the login ends within 0.5 s of the close: {waited:?}"
        );
        assert!(out.is_empty(), "no message");
    }

    /// A late node start keeps the first join deadline.
    ///
    /// An old node of the profile still closes, and its close takes 15
    /// seconds. The login waits for it and then starts the node. Every
    /// settle read of the new node stalls. The read gives up at the
    /// first deadline, 25 seconds after the lock, not 25 seconds after
    /// its own start. The test runs in paused time.
    ///
    /// Falsification: run the three reads before the login call under
    /// a 25 second window of their own. The login then ends past 40
    /// seconds, and the time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_late_node_start_keeps_the_first_deadline() {
        let node = Arc::new(KeyStack {
            stall_detail: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566fa";
        let (daemon, _tmp) = key_profile(id);
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(stack));
        let close = tokio::spawn(tokio::time::sleep(Duration::from_secs(15)));
        daemon
            .pending_closes
            .lock()
            .unwrap()
            .insert(id.to_string(), vec![close]);
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        // The clock runs to the end of the old close. The settle read
        // then stalls, and the clock stands still.
        let cap = std::time::Instant::now() + Duration::from_secs(10);
        while !node.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < cap,
                "the settle read must stall"
            );
            if started.elapsed() < Duration::from_secs(15) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            } else {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        tokio::time::advance(crate::NETWORK_JOIN_DEADLINE - started.elapsed()).await;
        let cap = std::time::Instant::now() + Duration::from_secs(2);
        while !login.is_finished() && std::time::Instant::now() < cap {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(5));
        }
        if !login.is_finished() {
            // A read with a window of its own ends only later.
            tokio::time::advance(Duration::from_secs(20)).await;
        }
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let ended = started.elapsed();
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            ended <= crate::NETWORK_JOIN_DEADLINE,
            "the login ends at the first deadline: {ended:?}"
        );
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, late_login(None));
        assert!(node.calls().is_empty(), "no login call: {:?}", node.calls());
    }

    /// A writer that takes no byte, as a client that stops reading.
    ///
    /// Each write attempt records its time.
    #[cfg(feature = "net-tailscale")]
    struct StoppedWriter {
        /// The times of the write attempts.
        attempts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
    }

    #[cfg(feature = "net-tailscale")]
    impl tokio::io::AsyncWrite for StoppedWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.attempts
                .lock()
                .unwrap()
                .push(tokio::time::Instant::now());
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Run a key login for a client that stops reading, in paused time.
    ///
    /// The first state read of the wait stalls. The test lets it end
    /// with `joined`. It then moves the clock past the join deadline
    /// before the wait sees the answer. The answer holds the time at
    /// which the lock came free. It also holds the times of the write
    /// attempts and the failure of the final write.
    #[cfg(feature = "net-tailscale")]
    async fn stopped_reader_login(node: &Arc<KeyStack>) -> (Duration, Vec<Duration>, bool) {
        let id = "tailscale-00112233445566fb";
        let (daemon, _tmp) = key_daemon(node, id);
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            let mut writer = StoppedWriter {
                attempts: Arc::clone(&attempts),
            };
            tokio::spawn(async move {
                let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLoginParams {
                    network: "ts".to_string(),
                    auth_key: Some("odd-key-0123".to_string()),
                })
                .expect("the params encode");
                serve_network_login(&daemon, &params, &mut writer, std::future::pending()).await
            })
        };
        until_stalled(node).await;
        let lock = daemon.profile_lock(id);
        let waiter = tokio::spawn(async move {
            let _guard = lock.lock_owned().await;
            tokio::time::Instant::now()
        });
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        node.wait_until_returned();
        tokio::time::advance(crate::NETWORK_JOIN_DEADLINE + Duration::from_secs(1)).await;
        let freed = tokio::time::timeout(Duration::from_secs(120), waiter)
            .await
            .expect("the lock comes free")
            .expect("the lock task");
        let written = tokio::time::timeout(Duration::from_secs(120), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let attempts = attempts
            .lock()
            .unwrap()
            .iter()
            .map(|at| *at - started)
            .collect();
        (freed - started, attempts, written.is_err())
    }

    /// The lock bound of a key login for a client that stops reading.
    ///
    /// The bound is the join deadline, one write stall, and the end of
    /// the login. A failed end adds the close of the node.
    #[cfg(feature = "net-tailscale")]
    fn stopped_reader_bound(failed_end: bool) -> Duration {
        let bound = crate::NETWORK_JOIN_DEADLINE
            + Duration::from_secs(crate::ipc_server::WRITE_STALL_TIMEOUT_SECS)
            + LOGIN_END_BOUND
            + crate::CALL_MARGIN;
        if failed_end {
            bound + crate::NETWORK_CLOSE_DEADLINE
        } else {
            bound
        }
    }

    /// A client that stops reading gets no update write past the
    /// deadline, with a good end.
    ///
    /// The wait reads `joined` past the join deadline. It writes no
    /// update, so the stopped client stalls no write under the lock. The
    /// end succeeds, and the lock comes free within 47 seconds. Only the
    /// final write meets the stopped client, after the lock.
    ///
    /// Falsification: drop the deadline check before the update write
    /// in `serve_key_login`. The update write then stalls under the
    /// lock, and the write assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_reader_stalls_no_write_past_the_deadline() {
        let node = Arc::new(KeyStack {
            stall_after_login: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (freed, attempts, final_failed) = stopped_reader_login(&node).await;
        let bound = stopped_reader_bound(false);
        assert!(
            freed <= bound,
            "the lock comes free within {bound:?}: {freed:?}"
        );
        assert!(
            attempts.iter().all(|at| *at >= freed),
            "no write under the lock: {attempts:?}, free at {freed:?}"
        );
        assert!(final_failed, "the final write meets the stopped client");
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A client that stops reading gets no update write past the
    /// deadline, with a failed end.
    ///
    /// The wait reads `joined` past the join deadline and writes no
    /// update. The end fails, so the node closes. The lock comes free
    /// within 55 seconds. Only the final write meets the stopped client,
    /// after the lock.
    ///
    /// Falsification: drop the deadline check before the update write
    /// in `serve_key_login`. The update write then stalls under the
    /// lock, and the write assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_reader_with_a_failed_end_stalls_no_write_past_the_deadline() {
        let node = Arc::new(KeyStack {
            stall_after_login: true,
            fail_end: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let (freed, attempts, final_failed) = stopped_reader_login(&node).await;
        let bound = stopped_reader_bound(true);
        assert!(
            freed <= bound,
            "the lock comes free within {bound:?}: {freed:?}"
        );
        assert!(
            attempts.iter().all(|at| *at >= freed),
            "no write under the lock: {attempts:?}, free at {freed:?}"
        );
        assert!(final_failed, "the final write meets the stopped client");
        assert_eq!(node.calls(), ["login", "end -", "close"]);
    }

    /// The wait of a key login starts no state read past the deadline.
    ///
    /// The node stays `joining` after the login call, so the wait polls
    /// it until the join deadline. The test runs in paused time. The
    /// last poll step ends at the deadline, and the wait then starts no
    /// read. The login fails with the state word.
    ///
    /// Falsification: drop the deadline check at the top of the wait
    /// loop in `serve_key_login`. A read then starts at the deadline,
    /// and the read time assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(start_paused = true)]
    async fn a_key_wait_starts_no_read_past_the_deadline() {
        let node = Arc::new(KeyStack::moving_to(
            lptr_transport::stack::StackState::Joining,
        ));
        let (daemon, _tmp) = key_daemon(&node, "tailscale-00112233445566fc");
        let started = tokio::time::Instant::now();
        let messages = serve_key(&daemon, std::future::pending()).await;
        // A read that starts in the background runs in this time.
        std::thread::sleep(Duration::from_millis(200));
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.ends_with(": joining"),
            "the reply names the state: {detail}"
        );
        let times = node.read_times.lock().unwrap().clone();
        assert!(times.len() > 2, "the wait polls the node: {times:?}");
        let deadline = started + crate::NETWORK_JOIN_DEADLINE;
        assert!(
            times.iter().all(|at| *at < deadline),
            "no read starts at or past the deadline: {:?}",
            times.last().map(|at| *at - started)
        );
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A key end that returns after its bound wipes no scrub.
    ///
    /// The node joins at once. The end of the login then passes its
    /// bound, so the login closes the node and fails. The test then
    /// lets the end return with success, after the close. Nothing wipes
    /// the exact scrub of the key: it stays until the node closed.
    ///
    /// Falsification: let the blocking task of `end_key_login` wipe the
    /// scrub after a good end. The late end then wipes it, and the call
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_end_past_its_bound_wipes_no_scrub() {
        let node = Arc::new(KeyStack {
            hold_end: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joined)
        });
        let id = "tailscale-00112233445566f2";
        let (daemon, _tmp) = key_daemon(&node, id);
        let messages = serve_key(&daemon, std::future::pending()).await;
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert!(
            detail.contains("did not drop the auth key, so it closed")
                && detail.contains("did not end the login within 10 seconds"),
            "the reply names the late end: {detail}"
        );
        assert!(stack_of(&daemon, id).is_none(), "the node left the Service");
        assert_eq!(node.calls(), ["login", "end -", "close"]);

        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let cap = tokio::time::Instant::now() + Duration::from_secs(5);
        while !node.ended.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < cap, "the late end returns");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            node.calls(),
            ["login", "end -", "close"],
            "the late end wipes no scrub"
        );
    }

    /// The time into the login at which the node of the stop test joins.
    #[cfg(feature = "net-tailscale")]
    const LATE_JOIN: Duration = Duration::from_secs(24);

    /// The Service stop leaves the node of a command past its bound open.
    ///
    /// A key login holds the lock of its profile past the stop bound.
    /// The node joins late, and the end of the login then waits for the
    /// test. The stop gives up on that lock at its bound. The other
    /// profile has a lock entry too, and the stop closes its node. The
    /// stop leaves the node of the login open. The test then lets the end
    /// return on that open node, and the login ends.
    ///
    /// Falsification: let `shutdown_overlays` close the stack of a busy
    /// profile. The close reaches the node of the login, and the call
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stop_leaves_the_node_of_a_command_past_its_bound() {
        let node = Arc::new(KeyStack {
            hold_end: true,
            ..KeyStack::moving_to(lptr_transport::stack::StackState::Joining)
        });
        let id = "tailscale-00112233445566ed";
        let (daemon, _tmp) = key_daemon(&node, id);
        let other_id = "tailscale-00112233445566ee";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                other_id.to_string(),
                crate::network::NetworkType::Tailscale,
                "other".to_string(),
                Some(serde_json::json!({ "control_server": "http://127.0.0.1:9" })),
            )
            .unwrap();
        daemon.profile_lock(other_id);
        let other = Arc::new(KeyStack::moving_to(
            lptr_transport::stack::StackState::Joined,
        ));
        let installed: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&other) as _;
        assert!(
            daemon.install_stack(other_id, &installed),
            "the other installs"
        );
        let started = tokio::time::Instant::now();
        let login = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        node.wait_for_calls(1).await;
        let stop_started = tokio::time::Instant::now();
        let stop = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.shutdown_overlays().await })
        };
        tokio::time::sleep_until(started + LATE_JOIN).await;
        *node.state.lock().unwrap() = lptr_transport::stack::StackState::Joined;

        let bound = crate::PROFILE_LOCK_STOP_WAIT
            + crate::NETWORK_CLOSE_DEADLINE
            + crate::OVERLAY_TASK_DEADLINE;
        tokio::time::timeout(bound + Duration::from_secs(5), stop)
            .await
            .expect("the stop ends")
            .expect("the stop task");
        let stopped = stop_started.elapsed();
        assert!(
            stopped <= bound,
            "the stop ends within {bound:?}: {stopped:?}"
        );
        assert!(
            !login.is_finished(),
            "the login holds its lock past the stop"
        );
        assert_eq!(
            node.calls(),
            ["login", "end -"],
            "the stop closes no node of the login"
        );
        assert_eq!(other.calls(), ["close"], "the stop closes the other node");

        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let messages = tokio::time::timeout(Duration::from_secs(60), login)
            .await
            .expect("the login ends")
            .expect("the login task");
        let (code, detail) = reply_detail(messages.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(detail, NOT_JOINED, "the end returned on the open node");
        assert_eq!(node.calls(), ["login", "end -", "clear"]);
    }

    /// A key login keeps the lifecycle lock after its client left.
    ///
    /// The first client goes right after the login call. The login still
    /// runs, and it
    /// holds the lock. A second login queues behind it and makes no
    /// call. The node then refuses the key. The first login ends it
    /// under the lock and writes nothing. The second login then runs
    /// whole.
    ///
    /// Falsification: let `serve_key_login` drop the lock guard at its
    /// start. The second login then logs in during the first one, and
    /// the call assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_login_keeps_its_lock_after_the_client_left() {
        use lptr_transport::stack::StackState;
        let refusal = "You are logged out. The last login error was: invalid key";
        let node = Arc::new(KeyStack {
            afters: std::sync::Mutex::new(
                [StackState::Joining, StackState::Error(refusal.to_string())].into(),
            ),
            ..KeyStack::moving_to(StackState::Joining)
        });
        let id = "tailscale-00112233445566eb";
        let (daemon, _tmp) = key_daemon(&node, id);
        let (close, closed) = tokio::sync::oneshot::channel::<()>();
        let first = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move {
                serve_key(&daemon, async move {
                    let _ = closed.await;
                })
                .await
            })
        };
        node.wait_for_calls(1).await;
        // The first client goes after the login call.
        let _ = close.send(());
        let second = {
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { serve_key(&daemon, std::future::pending()).await })
        };
        // The map, the first login, and the second login hold the lock.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let holders = daemon
                .profile_locks
                .lock()
                .unwrap()
                .get(id)
                .map(Arc::strong_count);
            if holders == Some(3) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the second login must queue: {holders:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(node.calls(), ["login"], "the second login waits");
        assert!(!first.is_finished(), "the first login still runs");

        *node.state.lock().unwrap() = StackState::Error(refusal.to_string());
        let first = tokio::time::timeout(Duration::from_secs(60), first)
            .await
            .expect("the first login ends")
            .expect("the first login task");
        assert!(
            first
                .iter()
                .all(|msg| matches!(msg, ServerMsg::Update { .. })),
            "the first login writes no final: {first:?}"
        );
        let second = tokio::time::timeout(Duration::from_secs(60), second)
            .await
            .expect("the second login ends")
            .expect("the second login task");
        let (code, _) = reply_detail(second.last().cloned().expect("a final"));
        assert_eq!(code, ERR_LOGIN_FAILED);
        assert_eq!(
            node.calls(),
            [
                "login".to_string(),
                format!("end {refusal}"),
                "clear".to_string(),
                "login".to_string(),
                format!("end {refusal}"),
                "clear".to_string(),
            ]
        );
    }

    /// A failed restore of a failed logout restarts the node.
    ///
    /// The logout fails, and the prefs edit of the restore fails too.
    /// The old node closes, and a new node starts from the state folder
    /// and goes into the overlay state. The reply names the logout
    /// cause, the restore failure, and the restart.
    ///
    /// Falsification: let `handle_network_logout` skip
    /// `recover_after_logout`. The old node stays, and the stack
    /// assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_restore_restarts_the_node() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566e3";
        let node = Arc::new(LifecycleStack {
            fail_logout: true,
            fail_edit: true,
            ..LifecycleStack::joined()
        });
        tailscale_profile_with(&daemon, id, &node);
        let fresh: Arc<dyn lptr_transport::stack::NetworkStack> =
            Arc::new(LifecycleStack::joined());
        daemon.set_rejoin_result(id, Ok(Arc::clone(&fresh)));
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "ts".to_string(),
        })
        .expect("the params encode");
        let reply = tokio::time::timeout(
            Duration::from_secs(20),
            route(&daemon, CMD_NETWORK_LOGOUT, &params),
        )
        .await
        .expect("the logout ends");
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGOUT_FAILED);
        assert!(
            detail.contains("the control server refused the logout"),
            "the detail names the logout cause: {detail}"
        );
        assert!(
            detail.contains("the prefs restore failed: ")
                && detail.contains("the node refused the prefs"),
            "the detail names the restore failure: {detail}"
        );
        assert!(
            detail.ends_with(RECOVERY_RESTARTED),
            "the detail names the restart: {detail}"
        );
        let installed = stack_of(&daemon, id).expect("a node runs");
        assert!(
            Arc::ptr_eq(&installed, &fresh),
            "the new node took the place of the old one"
        );
        assert_eq!(node.calls(), ["logout", "edit", "close"]);
    }

    /// A failed restore on a stopped profile closes the node and starts
    /// none.
    ///
    /// The stopped profile has a node, and its logout and its restore
    /// fail. The node closes, and no new node starts: the next start of
    /// the profile reads the state folder. The reply names the close.
    ///
    /// Falsification: let `recover_after_logout` go on to the restart
    /// for a stopped profile. The injected node then starts, and the
    /// detail assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_restore_of_a_stopped_profile_starts_no_node() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566f5";
        let node = Arc::new(LifecycleStack {
            fail_logout: true,
            fail_edit: true,
            ..LifecycleStack::joined()
        });
        tailscale_profile_with(&daemon, id, &node);
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .set_enabled(id, false)
            .unwrap();
        let fresh: Arc<dyn lptr_transport::stack::NetworkStack> =
            Arc::new(LifecycleStack::joined());
        daemon.set_rejoin_result(id, Ok(fresh));
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "ts".to_string(),
        })
        .expect("the params encode");
        let reply = tokio::time::timeout(
            Duration::from_secs(20),
            route(&daemon, CMD_NETWORK_LOGOUT, &params),
        )
        .await
        .expect("the logout ends");
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGOUT_FAILED);
        assert!(
            detail.ends_with(RECOVERY_CLOSED),
            "the detail names the close: {detail}"
        );
        assert!(stack_of(&daemon, id).is_none(), "no node runs");
        assert!(
            daemon.take_rejoin_result(id).is_some(),
            "no new node starts"
        );
        assert_eq!(node.calls(), ["logout", "edit", "close"]);
    }

    /// A failed restore on a temporary node closes that node.
    ///
    /// The profile has no node, so the logout starts one for its call.
    /// The logout and the restore of that node fail. The temporary node
    /// closes, and the profile keeps no node. The reply names the
    /// stored state for the next start.
    ///
    /// Falsification: drop the close of the temporary node after the
    /// failed logout in `handle_network_logout`. The node stays open,
    /// and the call assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_restore_on_a_temporary_node_closes_it() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566f6";
        daemon
            .network_registry()
            .lock()
            .unwrap()
            .add(
                id.to_string(),
                crate::network::NetworkType::Tailscale,
                "ts".to_string(),
                Some(serde_json::json!({ "control_server": "http://127.0.0.1:9" })),
            )
            .unwrap();
        let node = Arc::new(LifecycleStack {
            fail_logout: true,
            fail_edit: true,
            ..LifecycleStack::joined()
        });
        let temporary: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::clone(&node) as _;
        daemon.set_rejoin_result(id, Ok(temporary));
        let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams {
            network: "ts".to_string(),
        })
        .expect("the params encode");
        let reply = tokio::time::timeout(
            Duration::from_secs(20),
            route(&daemon, CMD_NETWORK_LOGOUT, &params),
        )
        .await
        .expect("the logout ends");
        let (code, detail) = reply_detail(reply);
        assert_eq!(code, ERR_LOGOUT_FAILED);
        assert!(
            detail.ends_with(RECOVERY_NO_NODE),
            "the detail names the stored state: {detail}"
        );
        assert!(stack_of(&daemon, id).is_none(), "the profile keeps no node");
        assert_eq!(node.calls(), ["logout", "edit", "close"]);
    }

    /// The Service stop waits for a removal that runs its logout.
    ///
    /// The removal holds the lifecycle lock in the logout of the node.
    /// The stop then waits for the lock, and it closes no node during
    /// the logout. The removal ends, and the stop ends after it.
    ///
    /// Falsification: drop the `take_profile_locks` call of
    /// `shutdown_overlays`. The stop closes the node during the logout,
    /// and the call assertion goes RED.
    #[cfg(feature = "net-tailscale")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stop_waits_for_a_removal_in_flight() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let id = "tailscale-00112233445566e4";
        let node = Arc::new(LifecycleStack {
            hold_logout: true,
            ..LifecycleStack::joined()
        });
        tailscale_profile_with(&daemon, id, &node);
        let remover = Arc::clone(&daemon);
        let removal = tokio::spawn(async move { remover.remove_profile(id).await });
        node.wait_for_logout().await;
        let stopper = Arc::clone(&daemon);
        let stop = tokio::spawn(async move { stopper.shutdown_overlays().await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!stop.is_finished(), "the stop waits for the lock");
        assert_eq!(
            node.calls(),
            ["logout"],
            "the stop closes no node during the logout"
        );
        node.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        removal
            .await
            .expect("the removal task")
            .expect("the removal");
        tokio::time::timeout(Duration::from_secs(10), stop)
            .await
            .expect("the stop ends")
            .expect("the stop task");
        assert_eq!(
            node.calls(),
            ["logout", "close"],
            "one close, by the removal"
        );
    }

    /// A failed prefs restore gives a cause in each of its three forms.
    ///
    /// A good restore gives none. A failed edit, a stopped task, and a
    /// passed bound each give a cause, so each one reaches the log.
    ///
    /// Falsification: map the passed bound to `None` in
    /// `restore_failure`. The bound assertion goes RED.
    #[tokio::test]
    async fn each_failed_restore_gives_a_cause() {
        assert_eq!(restore_failure(Ok(Ok(Ok(())))), None);
        let edit = restore_failure(Ok(Ok(Err(
            lptr_transport::TransportError::AllAddressesUnreachable,
        ))));
        assert_eq!(
            edit,
            Some(lptr_transport::TransportError::AllAddressesUnreachable.to_string())
        );
        let stopped = tokio::spawn(async { panic!("the edit task stops") })
            .await
            .expect_err("the task panics");
        let task = restore_failure(Ok(Err(stopped)));
        assert!(
            task.as_deref()
                .is_some_and(|cause| cause.starts_with("the prefs edit stopped: ")),
            "{task:?}"
        );
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("the bound passes");
        assert_eq!(
            restore_failure(Err(elapsed)),
            Some("the node did not take the prefs within 5 seconds".to_string())
        );
    }

    /// The add params of a Tailscale profile take the defaults of the
    /// Service. The defaults are the upstream control plane and the
    /// hostname `<computer-name>-looptier`. A given value stays.
    ///
    /// Falsification: keep the hostname `looptier` in
    /// `default_tailscale_hostname`. The hostname assertion goes RED.
    #[test]
    fn the_add_params_fill_the_control_server_and_hostname_defaults() {
        use lptr_identity::keystore::HostnameProvider;
        let filled = tailscale_add_params(None);
        assert_eq!(
            filled.control_server.as_deref(),
            Some("https://controlplane.tailscale.com")
        );
        let computer = lptr_identity::keystore::SystemHostname
            .hostname()
            .expect("the test host has a name");
        assert_eq!(
            filled.hostname.as_deref(),
            Some(format!("{computer}-looptier").as_str())
        );
        let given = tailscale_add_params(Some(lptr_ipc::NetworkAddExtraParams {
            control_server: Some("http://127.0.0.1:1".to_string()),
            hostname: Some("node-a".to_string()),
            network_id: None,
            peer: None,
            peers: None,
            address: None,
            relay: None,
        }));
        assert_eq!(given.control_server.as_deref(), Some("http://127.0.0.1:1"));
        assert_eq!(given.hostname.as_deref(), Some("node-a"));
        let empty = tailscale_add_params(Some(lptr_ipc::NetworkAddExtraParams {
            control_server: Some(String::new()),
            hostname: Some(String::new()),
            network_id: None,
            peer: None,
            peers: None,
            address: None,
            relay: None,
        }));
        assert_eq!(
            empty.control_server, filled.control_server,
            "an empty URL takes the default"
        );
        assert_eq!(
            empty.hostname, filled.hostname,
            "an empty name takes the default"
        );
    }

    /// The show result of a Tailscale node carries the status facts.
    ///
    /// The login URL stands only while the node needs a login. A node
    /// without a status gives the facts of the file entry.
    ///
    /// Falsification: drop the `needs-auth` check of `tailscale_show`.
    /// The joined case carries the URL and goes RED.
    #[test]
    fn the_tailscale_show_reads_the_status() {
        let facts = || TailscaleProfileFacts {
            enabled: true,
            hostname: "stored".to_string(),
            control_server: "http://127.0.0.1:1".to_string(),
        };
        let status = serde_json::json!({
            "AuthURL": "http://127.0.0.1:1/register/abc",
            "Health": ["You are logged out."],
            "Self": { "HostName": "node-a", "Online": false },
            "CurrentTailnet": { "Name": "127.0.0.1" },
        });
        let waiting = tailscale_show("needs-auth".to_string(), Vec::new(), Some(&status), facts());
        assert_eq!(
            waiting.auth_url.as_deref(),
            Some("http://127.0.0.1:1/register/abc")
        );
        assert_eq!(waiting.hostname, "stored", "the hostname of the file entry");
        assert_eq!(waiting.health, ["You are logged out."]);
        assert!(!waiting.control_connected);
        assert_eq!(waiting.control_server, "http://127.0.0.1:1");
        assert_eq!(waiting.tailnet_name, "127.0.0.1");
        let joined = tailscale_show("joined".to_string(), Vec::new(), Some(&status), facts());
        assert!(joined.auth_url.is_none(), "no URL after the login");
        let online = serde_json::json!({ "Self": { "HostName": "node-a", "Online": true } });
        let joined = tailscale_show("joined".to_string(), Vec::new(), Some(&online), facts());
        assert!(joined.control_connected);
        let bare = tailscale_show("stopped".to_string(), Vec::new(), None, facts());
        assert_eq!(bare.hostname, "stored");
        assert!(bare.health.is_empty() && !bare.control_connected);
    }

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

    /// The final error text of a failed join carries no join secret.
    ///
    /// This is the second scrub layer. The node log record removes the
    /// secret from every node log line and from the node error text.
    /// This layer covers the text of any stack, whatever its source,
    /// on the way to the IPC reply.
    ///
    /// Falsification: give the raw message back from
    /// `join_failure_detail` -> the secret survives and the first
    /// assertion fails.
    #[test]
    fn the_join_failure_detail_removes_the_secret() {
        let secret = "aUniqueJoinSecret-9f8e7d";
        let raw = format!("join: the server refused the key {secret}");
        let detail = join_failure_detail(raw, Some(secret));
        assert!(
            !detail.contains(secret),
            "the detail must carry no secret: {detail}"
        );
        assert!(
            detail.contains("***"),
            "the scrub must mark the secret: {detail}"
        );
        assert!(
            detail.starts_with("join: the server refused the key "),
            "the scrub must keep the rest of the text: {detail}"
        );
        // The secret can stand more than one time in one text.
        let twice = join_failure_detail(format!("{secret} and {secret}"), Some(secret));
        assert_eq!(twice, "*** and ***");
        // A profile without a secret keeps its text.
        assert_eq!(
            join_failure_detail("the network did not answer".to_string(), None),
            "the network did not answer"
        );
        // An empty secret removes nothing.
        assert_eq!(
            join_failure_detail("plain text".to_string(), Some("")),
            "plain text"
        );
        // An empty message gives the general text.
        assert_eq!(
            join_failure_detail(String::new(), Some(secret)),
            "the stack failed to start"
        );
    }

    /// Start a Service in a fresh data directory.
    fn test_daemon() -> (crate::Daemon, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            crate::Daemon::start(tmp.path().to_path_buf()).expect("the service must start");
        (daemon, tmp)
    }

    /// Put one Point in the discovery cache of a Service.
    fn cache_point(daemon: &crate::Daemon, id: &DeviceId, port: u16) {
        let mut cache = daemon
            .discovery_cache()
            .lock()
            .expect("the cache lock must hold");
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: id.clone(),
            addrs: vec!["192.0.2.7".parse().expect("the address must parse")],
            port,
            target_capable: true,
            seen_at: std::time::Instant::now(),
        });
    }

    /// Put one record with the control-link marker in the trust store.
    fn record_point(daemon: &crate::Daemon, key: &lptr_identity::SpkiDer) {
        let mut store = daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold");
        store
            .insert(lptr_trust::store::PeerRecord {
                device_id: DeviceId::from_spki(key.as_bytes()),
                public_key_spki: key.clone(),
                display_name: "recorded".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .expect("the record must go in");
    }

    /// Put a linked Point with the name `name` in the trust store.
    #[cfg(feature = "net-tailcat")]
    fn named_point(daemon: &crate::Daemon, seed: u8, name: &str) -> DeviceId {
        let key = lptr_identity::SpkiDer::from(vec![seed; 91]);
        let id = DeviceId::from_spki(key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .insert(lptr_trust::store::PeerRecord {
                device_id: id.clone(),
                public_key_spki: key,
                display_name: name.to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .expect("the record must go in");
        id
    }

    /// Put a node of the profile `profile_id` in the slot of the path
    /// exchange. The node is a stack double, so no Go node starts.
    #[cfg(feature = "net-tailcat")]
    fn run_node(daemon: &crate::Daemon, profile_id: &str, data_dir: &std::path::Path) {
        let dir = data_dir.join("net").join(profile_id);
        std::fs::create_dir_all(&dir).expect("the profile folder must exist");
        let stack: Arc<dyn lptr_transport::stack::NetworkStack> = Arc::new(crate::tests::IdleStack);
        daemon.tailcat_paths().set_node(profile_id, &dir, &stack);
    }

    /// The refused Points of `profile_id`, as pairs of name and cause.
    #[cfg(feature = "net-tailcat")]
    fn refused_pairs(daemon: &crate::Daemon, profile_id: &str) -> Vec<(String, String)> {
        refused_points(daemon.tailcat_paths(), daemon.trust_store(), profile_id)
            .into_iter()
            .map(|entry| (entry.point, entry.cause))
            .collect()
    }

    /// The show of a Tailcat profile lists each Point with a recorded
    /// cause by its name. The names come in their order. A Point with no
    /// cause and a Point outside the trust store give no entry.
    ///
    /// Falsification: drop the sort in `refused_points`. The order then
    /// follows the map. Only 1 of the 24 orders of the four names passes,
    /// so the assertion goes RED in most runs.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn the_refused_points_come_in_the_order_of_the_names() {
        let (daemon, tmp) = test_daemon();
        run_node(&daemon, "cat", tmp.path());
        assert!(
            refused_pairs(&daemon, "cat").is_empty(),
            "no cause, no entry"
        );
        let offers = daemon.tailcat_paths().offers();
        for (seed, name) in [
            (51u8, "delta"),
            (52, "alpha"),
            (53, "charlie"),
            (54, "bravo"),
        ] {
            offers.block_for_test(&named_point(&daemon, seed, name));
        }
        named_point(&daemon, 55, "no cause");
        offers.block_for_test(&DeviceId::from_spki(&[56u8; 91]));
        let differs = |name: &str| (name.to_string(), "relay_differs".to_string());
        assert_eq!(
            refused_pairs(&daemon, "cat"),
            [
                differs("alpha"),
                differs("bravo"),
                differs("charlie"),
                differs("delta"),
            ]
        );
    }

    /// A profile that is removed and added again under the same name
    /// gets a new ID. The show of each of the two profiles lists only the
    /// causes of its own node.
    ///
    /// A reply for the old profile can read its causes after the new
    /// profile took the slot. The reply then reads them with the ID of
    /// the old profile, as the last step of this test does.
    ///
    /// Falsification: read the causes in `causes_of_profile` with no
    /// check of the profile ID. The old profile then lists the cause of
    /// the new one.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn a_profile_added_again_under_its_name_shows_no_cause_of_the_old_profile() {
        let (daemon, tmp) = test_daemon();
        let old_peer = named_point(&daemon, 61, "old peer");
        let new_peer = named_point(&daemon, 62, "new peer");
        let offers = daemon.tailcat_paths().offers();
        let differs = |name: &str| vec![(name.to_string(), "relay_differs".to_string())];

        run_node(&daemon, "cat-first", tmp.path());
        offers.block_for_test(&old_peer);
        assert_eq!(refused_pairs(&daemon, "cat-first"), differs("old peer"));

        daemon.tailcat_paths().clear_node("cat-first");
        run_node(&daemon, "cat-second", tmp.path());
        offers.block_for_test(&new_peer);

        assert_eq!(
            refused_pairs(&daemon, "cat-second"),
            differs("new peer"),
            "the new profile lists no cause of the old profile"
        );
        assert!(
            refused_pairs(&daemon, "cat-first").is_empty(),
            "the old profile lists no cause of the new profile"
        );
    }

    /// Return the error code of a resolution failure.
    fn resolution_code(daemon: &crate::Daemon, point: &str) -> String {
        match resolve_grant_target(daemon, point) {
            Ok(target) => panic!("the resolution must fail: {}", target.device_id.short()),
            Err(error) => error.code,
        }
    }

    /// The target of `grant add` comes from the cache and the records.
    ///
    /// A Point that only the local network reports resolves, and it
    /// carries its address. A Point that only a record holds resolves
    /// without one.
    ///
    /// Falsification: drop the trust records from the candidate list in
    /// `resolve_grant_target`. The second resolution then fails and the
    /// case goes RED.
    #[test]
    fn the_grant_target_reads_the_cache_and_the_records() {
        let (daemon, _tmp) = test_daemon();
        let seen_key = lptr_identity::SpkiDer::from(vec![11u8; 91]);
        let seen = DeviceId::from_spki(seen_key.as_bytes());
        cache_point(&daemon, &seen, 47_100);
        let recorded_key = lptr_identity::SpkiDer::from(vec![12u8; 91]);
        record_point(&daemon, &recorded_key);
        let recorded = DeviceId::from_spki(recorded_key.as_bytes());

        let target = resolve_grant_target(&daemon, &seen.full()[..8])
            .expect("the visible Point must resolve");
        assert_eq!(target.device_id, seen, "the cache entry must resolve");
        let local = target
            .discovered
            .expect("a visible Point must carry its address");
        assert_eq!(local.port, 47_100, "the port must come from the entry");
        assert_eq!(
            local.addrs.len(),
            1,
            "the address of the entry must be there"
        );

        let target = resolve_grant_target(&daemon, &recorded.full()[..8])
            .expect("the recorded Point must resolve");
        assert_eq!(target.device_id, recorded, "the record must resolve");
        assert!(
            target.discovered.is_none(),
            "a Point outside the cache carries no address"
        );
    }

    /// An argument that no source knows answers target not found.
    ///
    /// An argument that two candidates match answers the same error. An
    /// argument that is too short answers the prefix error before any
    /// candidate is read.
    ///
    /// Falsification: map every resolution failure to the prefix error.
    /// The first assertion then goes RED.
    #[test]
    fn a_grant_target_outside_the_two_sources_is_not_found() {
        let (daemon, _tmp) = test_daemon();
        assert_eq!(
            resolution_code(&daemon, "zzzz"),
            ERR_TARGET_NOT_FOUND,
            "an unknown argument must answer target not found"
        );
        assert_eq!(
            resolution_code(&daemon, "zz"),
            ERR_PREFIX_TOO_SHORT,
            "a short argument must answer the prefix error"
        );

        // Two Device IDs that share every character but the last one.
        // The last character of a 52-character identifier carries one
        // significant bit, so both forms decode.
        let base = DeviceId::from_spki(&[13u8; 91]).full();
        let head = &base[..base.len() - 1];
        let first = DeviceId::parse(&format!("{head}a")).expect("the first ID must parse");
        let second = DeviceId::parse(&format!("{head}q")).expect("the second ID must parse");
        cache_point(&daemon, &first, 47_100);
        cache_point(&daemon, &second, 47_101);
        assert_eq!(
            resolution_code(&daemon, &base[..8]),
            ERR_TARGET_NOT_FOUND,
            "an argument that two candidates match must answer target not found"
        );
    }

    /// Put one record with a grant in the trust store.
    ///
    /// `link` adds the control-link marker, so this Point controls the
    /// recorded Point as well.
    fn grant_point(daemon: &crate::Daemon, key: &lptr_identity::SpkiDer, link: bool) -> DeviceId {
        let id = DeviceId::from_spki(key.as_bytes());
        let mut store = daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold");
        store
            .insert(lptr_trust::store::PeerRecord {
                device_id: id.clone(),
                public_key_spki: key.clone(),
                display_name: "controller".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: Some(lptr_trust::store::ControlGrant {
                    controller_id: id.clone(),
                    granted_at: 1_789_000_000,
                    capabilities: Vec::new(),
                }),
                control_link: link.then_some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .expect("the record must go in");
        id
    }

    /// Run one command that names a Point through the router.
    async fn route_point(daemon: &Arc<crate::Daemon>, cmd: &str, point: &str) -> ServerMsg {
        let params = encode_body(&PointParams {
            point: point.to_string(),
            network: None,
        })
        .expect("the params must encode");
        route(daemon, cmd, &params).await
    }

    /// Decode the result of a reply that must succeed.
    fn reply_body<T: DeserializeOwned>(msg: ServerMsg) -> T {
        match msg {
            ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => decode_body(&body).expect("the result must decode"),
            other => panic!("the command must succeed: {other:?}"),
        }
    }

    /// Return the error code of a reply that must fail.
    fn reply_code(msg: ServerMsg) -> String {
        match msg {
            ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            } => error.code,
            other => panic!("the command must fail: {other:?}"),
        }
    }

    /// A point removal whose retire fails still drops the route records
    /// of the removed Device. The command then reports the failure.
    ///
    /// Falsification: return the retire error before the hint removal in
    /// `remove_peer_by_prefix`. The hint then stays, and the hint
    /// assertion goes RED.
    #[tokio::test]
    async fn a_failed_retire_still_drops_the_hints_of_the_removed_point() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let key = lptr_identity::SpkiDer::from(vec![41u8; 91]);
        record_point(&daemon, &key);
        let peer = DeviceId::from_spki(key.as_bytes());
        let profile = "easytier-0011223344556677";
        let mut hints = crate::network::hints::HintStore::load(tmp.path());
        hints.put(&peer.full(), profile, "10.144.0.7", 47_100, 1000, 500);
        hints.save().expect("the hint must reach the store");
        daemon.fail_next_retire();
        let params = encode_body(&PointParams {
            point: peer.full(),
            network: None,
        })
        .expect("the params encode");
        let reply = route(&daemon, CMD_POINT_REMOVE, &params).await;
        assert_eq!(reply_code(reply), "internal_error", "the retire failure");
        assert!(
            daemon.trust_store().lock().unwrap().get(&peer).is_none(),
            "the record is gone"
        );
        assert!(
            crate::network::hints::HintStore::load(tmp.path())
                .get(&peer.full(), profile)
                .is_none(),
            "no hint of the removed Device stays"
        );
    }

    /// Run `grant show` and return the address and the network.
    async fn shown_address(daemon: &Arc<crate::Daemon>, peer: &DeviceId) -> (String, String) {
        let shown: GrantShowResult =
            reply_body(route_point(daemon, CMD_GRANT_SHOW, &peer.full()[..8]).await);
        (shown.address, shown.network)
    }

    /// Replace the Session of a Point in the session table.
    fn open_session(daemon: &crate::Daemon, session: lptr_secure::session::Session) {
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        table.remove(session.peer());
        table.insert(session);
    }

    /// `grant show` reads the Session, the cache, and the hint in order.
    ///
    /// Every source names another address. An overlay Session names its
    /// profile and its address. A Session of the local network names the
    /// local network and the address of the discovery entry. Without a
    /// Session the discovery entry wins over the hint. Without an entry
    /// the hint names its profile. Without a hint both fields hold `-`.
    ///
    /// Falsification: read the hint before the Session in
    /// `last_known_address`. The first assertion then finds the hint and
    /// the case goes RED.
    #[tokio::test]
    async fn grant_show_reads_the_session_then_the_cache_then_the_hint() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let key = lptr_identity::SpkiDer::from(vec![21u8; 91]);
        let peer = grant_point(&daemon, &key, false);
        cache_point(&daemon, &peer, 47_100);
        let mut hints = crate::network::hints::HintStore::load(tmp.path());
        hints.put(
            &peer.full(),
            "hint-profile",
            "100.64.0.77",
            47_100,
            1_789_000_000,
            1,
        );
        hints.save().expect("the hint must reach the store");

        let mut overlay = lptr_secure::session::Session::new(
            peer.clone(),
            lptr_secure::SessionMode::Linked,
            false,
        );
        overlay.set_connected_via(
            "overlay-profile".to_string(),
            "100.64.0.9".to_string(),
            47_100,
        );
        open_session(&daemon, overlay);
        let shown: GrantShowResult =
            reply_body(route_point(&daemon, CMD_GRANT_SHOW, &peer.full()[..8]).await);
        assert_eq!(shown.id, peer.full(), "the reply must name the Point ID");
        assert_eq!(
            shown.short_id,
            peer.short(),
            "the reply must name the short ID"
        );
        assert_eq!(shown.name, "controller", "the reply must name the record");
        assert_eq!(
            shown.granted, 1_789_000_000,
            "the reply must hold the grant time"
        );
        assert!(shown.online, "a Point with a Session is online");
        assert_eq!(shown.processes, 0, "the process hook counts no process");
        assert_eq!(
            (shown.address.as_str(), shown.network.as_str()),
            ("100.64.0.9", "overlay-profile"),
            "an overlay Session must name its own address and profile"
        );

        let local = lptr_secure::session::Session::new(
            peer.clone(),
            lptr_secure::SessionMode::Linked,
            false,
        );
        open_session(&daemon, local);
        assert_eq!(
            shown_address(&daemon, &peer).await,
            ("192.0.2.7".to_string(), "local".to_string()),
            "a local Session must name the address of the discovery entry"
        );

        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .remove(&peer);
        assert_eq!(
            shown_address(&daemon, &peer).await,
            ("192.0.2.7".to_string(), "local".to_string()),
            "without a Session the discovery entry must win over the hint"
        );

        daemon
            .discovery_cache()
            .lock()
            .expect("the cache lock must hold")
            .remove(&peer);
        let shown: GrantShowResult =
            reply_body(route_point(&daemon, CMD_GRANT_SHOW, &peer.full()[..8]).await);
        assert!(
            !shown.online,
            "a Point without a Session or an entry is offline"
        );
        assert_eq!(
            (shown.address.as_str(), shown.network.as_str()),
            ("100.64.0.77", "hint-profile"),
            "without an entry the hint must name its address and profile"
        );

        std::fs::remove_file(tmp.path().join("paths.json")).expect("the hint file must go");
        assert_eq!(
            shown_address(&daemon, &peer).await,
            (ADDRESS_UNKNOWN.to_string(), ADDRESS_UNKNOWN.to_string()),
            "without a source both fields must hold the unknown value"
        );
    }

    /// `grant show` and `grant list` answer for the records with a grant.
    ///
    /// A record that holds the control-link marker alone is no grant. The
    /// list leaves it out, and `grant show` answers `no_grant` for it.
    ///
    /// Falsification: read every record in `granted_points`. The list
    /// then holds two rows and the case goes RED.
    #[tokio::test]
    async fn grant_list_and_show_read_the_grants_only() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let granted = grant_point(
            &daemon,
            &lptr_identity::SpkiDer::from(vec![22u8; 91]),
            false,
        );
        let linked_key = lptr_identity::SpkiDer::from(vec![23u8; 91]);
        record_point(&daemon, &linked_key);
        let linked = DeviceId::from_spki(linked_key.as_bytes());

        let list: GrantListResult = reply_body(route(&daemon, CMD_GRANT_LIST, &[]).await);
        assert_eq!(list.points.len(), 1, "the list must hold the grant only");
        assert_eq!(list.points[0].short_id, granted.short());
        assert_eq!(list.points[0].granted, 1_789_000_000);
        assert!(
            !list.points[0].online,
            "a Point without a source is offline"
        );

        assert_eq!(
            reply_code(route_point(&daemon, CMD_GRANT_SHOW, &linked.full()[..8]).await),
            ERR_NO_GRANT,
            "a Point without a grant must answer no_grant"
        );
    }

    /// `control list` answers for the records with the control-link marker.
    ///
    /// Three records go in. The first one holds a grant alone. The second
    /// one holds both markers with the link time 1000. The third one
    /// holds the marker alone with the link time 500, and the discovery
    /// cache names it. The list holds the two links in the order of the
    /// link time. Each row holds the name, the link time, and the online
    /// state.
    ///
    /// Falsification: read the grant marker in `controlled_points` of
    /// `crates/lptr-daemon/src/router.rs`. The run then fails on "the
    /// list must hold the two links in the order of the link time".
    #[tokio::test]
    async fn control_list_reads_the_links_only() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        grant_point(
            &daemon,
            &lptr_identity::SpkiDer::from(vec![25u8; 91]),
            false,
        );
        let both = grant_point(&daemon, &lptr_identity::SpkiDer::from(vec![26u8; 91]), true);
        let early_key = lptr_identity::SpkiDer::from(vec![27u8; 91]);
        let early = DeviceId::from_spki(early_key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold")
            .insert(lptr_trust::store::PeerRecord {
                device_id: early.clone(),
                public_key_spki: early_key,
                display_name: "early".to_string(),
                linked_at: 500,
                last_seen: 500,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 500 }),
            })
            .expect("the record must go in");
        cache_point(&daemon, &early, 47_100);

        let list: ControlListResult = reply_body(route(&daemon, CMD_CONTROL_LIST, &[]).await);
        let rows: Vec<(String, String, u64, bool)> = list
            .points
            .into_iter()
            .map(|point| (point.short_id, point.name, point.since, point.online))
            .collect();
        assert_eq!(
            rows,
            [
                (early.short(), "early".to_string(), 500, true),
                (both.short(), "controller".to_string(), 1000, false),
            ],
            "the list must hold the two links in the order of the link time"
        );
    }

    /// `grant revoke` closes the Session and keeps a record with a link.
    ///
    /// The record holds both markers. The command removes the grant and
    /// closes the Session row of the table. No Service task owns that
    /// row, so the Service observes no end and counts no Session. The
    /// process hook ends no process. The record keeps its control-link
    /// marker.
    ///
    /// Falsification: skip the `close_row` call in
    /// `revoke_grant_by_prefix`. The Session then stays in the table and
    /// the case goes RED.
    #[tokio::test]
    async fn grant_revoke_closes_the_session_and_keeps_the_link() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let peer = grant_point(&daemon, &lptr_identity::SpkiDer::from(vec![24u8; 91]), true);
        open_session(
            &daemon,
            lptr_secure::session::Session::new(
                peer.clone(),
                lptr_secure::SessionMode::Linked,
                false,
            ),
        );
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        daemon
            .session_channels()
            .lock()
            .expect("the channel lock must hold")
            .insert(peer.clone(), sender);

        let revoked: GrantRevokeResult =
            reply_body(route_point(&daemon, CMD_GRANT_REVOKE, &peer.full()[..8]).await);
        assert_eq!(revoked.short_id, peer.short());
        assert_eq!(revoked.name, "controller");
        assert_eq!(
            revoked.sessions_closed, 0,
            "the count holds only the ends that the Service observed"
        );
        assert_eq!(
            revoked.processes_ended, 0,
            "no synchronous exec child of the peer runs"
        );

        assert!(
            daemon
                .sessions()
                .lock()
                .expect("the table lock must hold")
                .get(&peer)
                .is_none(),
            "the Session must leave the table"
        );
        assert!(
            daemon
                .session_channels()
                .lock()
                .expect("the channel lock must hold")
                .get(&peer)
                .is_none(),
            "the command channel must leave the registry"
        );
        let store = daemon
            .trust_store()
            .lock()
            .expect("the store lock must hold");
        let record = store.get(&peer).expect("the record must stay");
        assert!(record.control_grant.is_none(), "the grant must go");
        assert!(
            record.control_link.is_some(),
            "the control-link marker must stay"
        );
    }

    /// `grant revoke` drops a record without a link.
    ///
    /// The record holds the grant alone. The grant goes, so no marker
    /// stays and the record goes too. The trust file holds no peer.
    ///
    /// Falsification: keep a record without a marker in
    /// `TrustStore::insert`. The record then stays and the case goes RED.
    #[tokio::test]
    async fn grant_revoke_drops_a_record_without_a_link() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let peer = grant_point(
            &daemon,
            &lptr_identity::SpkiDer::from(vec![25u8; 91]),
            false,
        );

        let revoked: GrantRevokeResult =
            reply_body(route_point(&daemon, CMD_GRANT_REVOKE, &peer.full()[..8]).await);
        assert_eq!(revoked.sessions_closed, 0, "no Session was open");
        assert!(
            daemon
                .trust_store()
                .lock()
                .expect("the store lock must hold")
                .get(&peer)
                .is_none(),
            "the record must go with its last marker"
        );
        let file = std::fs::read_to_string(tmp.path().join("trust.json"))
            .expect("the trust file must exist");
        assert!(
            !file.contains(&peer.full()),
            "the trust file must hold no record of the Point: {file}"
        );
    }

    /// `grant revoke` without a grant changes nothing.
    ///
    /// A Point that this Point controls holds no grant. An unknown prefix
    /// names no record. Both answer `no_grant`, and the trust file keeps
    /// its bytes.
    ///
    /// Falsification: resolve the prefix against every record in
    /// `revoke_grant_by_prefix`. The first command then succeeds and the
    /// case goes RED.
    #[tokio::test]
    async fn grant_revoke_without_a_grant_changes_nothing() {
        let (daemon, tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let key = lptr_identity::SpkiDer::from(vec![26u8; 91]);
        record_point(&daemon, &key);
        let linked = DeviceId::from_spki(key.as_bytes());
        let before = std::fs::read(tmp.path().join("trust.json")).expect("the file must exist");

        for point in [&linked.full()[..8], "zzzz"] {
            assert_eq!(
                reply_code(route_point(&daemon, CMD_GRANT_REVOKE, point).await),
                ERR_NO_GRANT,
                "\"{point}\" must answer no_grant"
            );
        }
        let after = std::fs::read(tmp.path().join("trust.json")).expect("the file must stay");
        assert_eq!(
            before, after,
            "the refusal must leave the trust file as it was"
        );
    }

    /// An unknown command returns an error naming the command.
    #[tokio::test]
    async fn unknown_command_returns_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let daemon = std::sync::Arc::new(
            crate::Daemon::start(tmp.path().to_path_buf()).expect("daemon start"),
        );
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

    /// The `network` param names `local` or a profile, and nothing else.
    ///
    /// No param gives no network. `local` in any case gives the Local
    /// network. An unknown name gives `unknown_network`, and the message
    /// args list the known names with `local`.
    ///
    /// Falsification: let `resolve_network` map an unknown name to the
    /// Local network. The last assertion then goes RED.
    #[test]
    fn resolve_network_names_local_and_refuses_unknown() {
        let (daemon, _tmp) = test_daemon();
        assert_eq!(resolve_network(&daemon, None).unwrap(), None);
        for name in ["local", "Local", "LOCAL"] {
            assert_eq!(
                resolve_network(&daemon, Some(name)).unwrap(),
                Some(PathNetwork::Local),
                "{name}"
            );
        }
        let error = resolve_network(&daemon, Some("nosuch")).unwrap_err();
        assert_eq!(error.code, ERR_UNKNOWN_NETWORK);
        assert_eq!(error.args.get("name").map(String::as_str), Some("nosuch"));
        assert_eq!(error.args.get("known").map(String::as_str), Some("local"));
    }

    /// A version answer keeps its own code, both versions, and the Point
    /// to upgrade.
    ///
    /// The peer of version 4 is older, so the peer upgrades. The peer of
    /// version 6 is newer, so this Point upgrades.
    ///
    /// Falsification: let the version answer fall into the handshake
    /// branch of `dial_secure_error`. The code assertion then goes RED.
    #[test]
    fn a_version_answer_names_the_point_with_the_lower_version() {
        let ours = lptr_proto::PROTOCOL_VERSION;
        for (theirs, upgrade) in [(ours - 1, UPGRADE_PEER), (ours + 1, UPGRADE_SELF)] {
            let error = dial_error_to_ipc(crate::dial_secure_error(
                lptr_secure::SecureError::PeerVersion { theirs },
            ));
            assert_eq!(error.code, ERR_PEER_VERSION, "theirs {theirs}");
            assert_eq!(error.key, KEY_PEER_VERSION, "theirs {theirs}");
            let ours_text = ours.to_string();
            let theirs_text = theirs.to_string();
            let expected = BTreeMap::from([
                (PEER_VERSION_OURS.to_string(), ours_text),
                (PEER_VERSION_THEIRS.to_string(), theirs_text),
                (PEER_VERSION_UPGRADE.to_string(), upgrade.to_string()),
            ]);
            assert_eq!(error.args, expected, "theirs {theirs}");
        }
    }

    /// The two dial errors of a named network keep their codes and args.
    ///
    /// Falsification: map `NoPathOnNetwork` to `dial_failed`. The code
    /// assertion then goes RED.
    #[test]
    fn named_network_errors_keep_their_codes() {
        let error = dial_error_to_ipc(DialError::NoPathOnNetwork {
            network: "et-a".to_string(),
            available: vec!["local".to_string(), "ts-a".to_string()],
        });
        assert_eq!(error.code, ERR_NO_PATH_ON_NETWORK);
        assert_eq!(error.key, KEY_NO_PATH_ON_NETWORK);
        assert_eq!(error.args.get("network").map(String::as_str), Some("et-a"));
        assert_eq!(
            error.args.get("available").map(String::as_str),
            Some("local, ts-a")
        );
        let none = dial_error_to_ipc(DialError::NoPathOnNetwork {
            network: "et-a".to_string(),
            available: Vec::new(),
        });
        assert_eq!(none.args.get("available").map(String::as_str), Some("-"));

        let busy = dial_error_to_ipc(DialError::SessionOnOtherNetwork {
            network: "local".to_string(),
        });
        assert_eq!(busy.code, ERR_SESSION_ON_OTHER_NETWORK);
        assert_eq!(busy.key, KEY_SESSION_ON_OTHER_NETWORK);
        assert_eq!(busy.args.get("network").map(String::as_str), Some("local"));
    }

    /// Put one Session in the table with a command channel.
    ///
    /// The answer is the request of the Session. The receiver keeps the
    /// channel open.
    fn register_session(
        daemon: &crate::Daemon,
        session: lptr_secure::session::Session,
    ) -> (SessionRequest, tokio::sync::mpsc::Receiver<SessionCmd>) {
        let peer = session.peer().clone();
        open_session(daemon, session);
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        daemon
            .session_channels()
            .lock()
            .expect("the channel lock must hold")
            .insert(peer.clone(), sender);
        let request = daemon
            .session_request(&peer)
            .expect("the lookup must work")
            .expect("the table must hold the Session");
        (request, receiver)
    }

    /// The Session of a dial passes the check of the named network.
    ///
    /// An overlapping dial can give this dial the Session of the other
    /// dial. A Session on Local with an open stream stops a command for
    /// an overlay, and it stays. A Session on Local with no stream
    /// closes, and one more dial gives the overlay Session.
    ///
    /// Falsification: let `dial_named` answer the dialed Session with no
    /// check. The first call then answers the Local Session and goes RED.
    #[tokio::test]
    async fn dialed_session_meets_the_named_network() {
        let (daemon, _tmp) = test_daemon();
        let key = lptr_identity::SpkiDer::from(vec![31u8; 91]);
        let peer = DeviceId::from_spki(key.as_bytes());
        let wanted = PathNetwork::Profile("et-x".to_string());
        let new_session = || {
            lptr_secure::session::Session::new(peer.clone(), lptr_secure::SessionMode::Linked, true)
        };

        // The other dial made a Session over Local that carries a stream.
        let mut busy = new_session();
        busy.mux_mut()
            .open_stream("terminal")
            .expect("the stream must open");
        let (busy, _busy_rx) = register_session(&daemon, busy);
        let mut dials = 0;
        let refused = dial_named(&daemon, &wanted, || {
            dials += 1;
            let request = busy.clone();
            async move { Ok(request) }
        })
        .await;
        match refused {
            Err(DialError::SessionOnOtherNetwork { network }) => {
                assert_eq!(network, "local", "the error must name the live network");
            }
            other => panic!("a Session with a stream must stop the command: {other:?}"),
        }
        assert_eq!(dials, 1, "a refusal must end the dials");
        assert!(
            daemon.session_path(&busy).expect("the lookup").is_some(),
            "the Session with a stream must stay"
        );

        // The other dial made a Session over Local with no stream.
        let (idle, _idle_rx) = register_session(&daemon, new_session());
        let mut overlay = new_session();
        overlay.set_connected_via("et-x".to_string(), "100.64.0.9".to_string(), 47_100);
        let overlay_id = overlay.id();
        let mut overlay = Some(overlay);
        let mut first = Some(idle.clone());
        let mut receivers = Vec::new();
        let mut closed_before_redial = None;
        let answered = dial_named(&daemon, &wanted, || {
            let request = match first.take() {
                Some(request) => request,
                None => {
                    closed_before_redial = Some(
                        daemon
                            .sessions()
                            .lock()
                            .expect("the table lock must hold")
                            .get(&peer)
                            .is_none(),
                    );
                    let session = overlay.take().expect("two dials at most");
                    let (request, receiver) = register_session(&daemon, session);
                    receivers.push(receiver);
                    request
                }
            };
            async move { Ok(request) }
        })
        .await;
        let answered = answered.expect("the second dial must give the overlay Session");
        assert_eq!(
            answered.id(),
            overlay_id,
            "the answer is the overlay Session"
        );
        assert_eq!(
            closed_before_redial,
            Some(true),
            "the unused Local Session must close before the next dial"
        );
    }

    /// A Target end that accepts every linked dial of one key.
    struct DialerKey(lptr_identity::SpkiDer);

    impl lptr_secure::TrustLookup for DialerKey {
        fn lookup(&self, spki_der: &[u8]) -> lptr_secure::TrustState {
            if self.0.as_bytes() == spki_der {
                lptr_secure::TrustState::Known
            } else {
                lptr_secure::TrustState::Unknown
            }
        }
    }

    /// A link gate that stays closed. The test dials linked only.
    struct ClosedGate;

    impl lptr_secure::LinkGate for ClosedGate {
        fn may_link_now(&self) -> bool {
            false
        }
    }

    /// Accept every connection on the listener as the Target.
    ///
    /// The Target holds each connection open and counts the handshakes.
    fn spawn_target(
        listener: tokio::net::TcpListener,
        signer: Arc<lptr_identity::SoftwareSigner>,
        dialer: lptr_identity::SpkiDer,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            let configs = lptr_secure::ServerConfigs::new(
                signer as Arc<dyn lptr_identity::DeviceSigner>,
                Arc::new(DialerKey(dialer)),
                Arc::new(ClosedGate),
            )
            .expect("the Target configuration must build");
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                if let Ok(connection) = lptr_secure::accept(stream, &configs).await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    held.push(connection);
                }
            }
        });
        (accepted, task)
    }

    /// An overlay stack whose dial waits for a release.
    ///
    /// After the release the dial connects to a loopback listener.
    struct HeldStack {
        port: u16,
        dials: std::sync::atomic::AtomicUsize,
        reached: tokio::sync::Notify,
        release: tokio::sync::watch::Receiver<bool>,
    }

    impl lptr_transport::stack::NetworkStack for HeldStack {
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
            self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.reached.notify_one();
            let mut release = self.release.clone();
            let port = self.port;
            Box::pin(async move {
                let _ = release.wait_for(|open| *open).await;
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .map_err(|source| lptr_transport::TransportError::Io {
                        context: "held dial".into(),
                        source,
                    })?;
                Ok(Box::new(tcp) as Box<dyn lptr_transport::Connection>)
            })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async {
                Err(lptr_transport::TransportError::Io {
                    context: "held stack".into(),
                    source: std::io::Error::other("no listen"),
                })
            })
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// A named ping waits for the dial of a terminal command.
    ///
    /// The ping names an overlay and starts first. A terminal command
    /// holds the dial gate and dials Local. Its Session gets a stream.
    /// Then the gate and the overlay open. The ping finds the Session
    /// and fails with `session_on_other_network`. The overlay gets no
    /// dial, and the Session keeps its stream.
    ///
    /// The ping runs through the router entry. The terminal side holds
    /// the gate here by hand. The case in `ipc_server` runs the terminal
    /// command itself.
    ///
    /// Falsification: let `handle_ping` call `get_or_dial` with no gate.
    /// The ping then dials the overlay at once. Its candidate enters
    /// admission after the Local Session and retires it, so the ping
    /// succeeds and the test goes RED.
    #[tokio::test]
    async fn a_named_ping_waits_for_the_dial_of_a_terminal_command() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let signer = Arc::new(
            lptr_identity::SoftwareSigner::generate().expect("the Target key must generate"),
        );
        let key = lptr_identity::DeviceSigner::public_key(signer.as_ref());
        let peer = DeviceId::from_spki(key.as_bytes());
        record_point(&daemon, &key);
        let dialer = daemon.identity().public_key().clone();

        // The Target answers on Local and on the overlay.
        let local = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the Local listener must bind");
        let local_port = local.local_addr().expect("the Local port").port();
        let (local_accepted, local_task) = spawn_target(local, Arc::clone(&signer), dialer.clone());
        daemon
            .discovery_cache()
            .lock()
            .expect("the cache lock must hold")
            .insert(lptr_transport::DiscoveredPoint {
                device_id: peer.clone(),
                addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                port: local_port,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });
        let overlay = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the overlay listener must bind");
        let overlay_port = overlay.local_addr().expect("the overlay port").port();
        let (overlay_accepted, overlay_task) = spawn_target(overlay, signer, dialer);
        let (open_overlay, release) = tokio::sync::watch::channel(false);
        let stack = Arc::new(HeldStack {
            port: overlay_port,
            dials: std::sync::atomic::AtomicUsize::new(0),
            reached: tokio::sync::Notify::new(),
            release,
        });
        assert!(daemon.insert_test_stack("et-x".to_string(), Arc::clone(&stack) as _));
        add_overlay_profile(&daemon, &peer, "et-x");

        // The terminal command holds the gate. The ping starts behind it.
        let gate = daemon.dial_gate(&peer);
        let hold = gate.lock().await;
        let ping = {
            let daemon = Arc::clone(&daemon);
            let params = ping_params(&peer, Some("et-x"));
            tokio::spawn(async move { route(&daemon, CMD_PING, &params).await })
        };
        // A ping with no gate reaches the overlay dial here.
        let _ = tokio::time::timeout(Duration::from_millis(500), stack.reached.notified()).await;

        // The terminal command dials Local, and its Session gets a stream.
        let terminal = get_or_dial(&daemon, &peer, None)
            .await
            .expect("the terminal dial must succeed");
        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .get_mut(&peer)
            .expect("the table must hold the terminal Session")
            .mux_mut()
            .open_stream("terminal")
            .expect("the stream must open");
        let _ = open_overlay.send(true);
        drop(hold);

        let answer = tokio::time::timeout(Duration::from_secs(20), ping)
            .await
            .expect("the ping must end")
            .expect("the ping task must not fail");
        let error = reply_error(answer);
        assert_eq!(
            error.code, ERR_SESSION_ON_OTHER_NETWORK,
            "the streamed Session must stop the named ping: {error:?}"
        );
        assert_eq!(
            error.args.get("network").map(String::as_str),
            Some("local"),
            "the error must name the live network"
        );
        let live = daemon
            .session_path(&terminal)
            .expect("the lookup must work")
            .expect("the terminal Session must stay");
        assert_eq!(live.open_streams, 1, "the Session must keep its stream");
        assert!(!terminal.is_closed(), "the terminal Session must stay open");
        assert_eq!(
            stack.dials.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the ping must not dial the overlay"
        );
        assert_eq!(
            overlay_accepted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no second connection may reach the Target"
        );
        // The Target ends its handshake after the dialer, so the count
        // can come late.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while local_accepted.load(std::sync::atomic::Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            local_accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the terminal command makes the one connection"
        );
        local_task.abort();
        overlay_task.abort();
    }

    /// Add an overlay profile with a route hint of the peer.
    fn add_overlay_profile(daemon: &crate::Daemon, peer: &DeviceId, name: &str) {
        let mut reg = daemon
            .network_registry()
            .lock()
            .expect("the registry lock must hold");
        reg.add(
            name.to_string(),
            crate::network::NetworkType::Easytier,
            name.to_string(),
            None,
        )
        .expect("the profile must go in");
        let mut hints = crate::network::hints::HintStore::load(reg.data_dir());
        hints.put(&peer.full(), name, "100.64.0.9", 47_100, 2000, 500);
        hints.save().expect("the hints must save");
    }

    /// Encode the params of a ping or a path list.
    fn ping_params(peer: &DeviceId, network: Option<&str>) -> Vec<u8> {
        encode_body(&PointParams {
            point: peer.full(),
            network: network.map(str::to_string),
        })
        .expect("the params must encode")
    }

    /// Return the error of a reply that must fail.
    fn reply_error(msg: ServerMsg) -> IpcError {
        match msg {
            ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            } => error,
            other => panic!("the command must fail: {other:?}"),
        }
    }

    /// An overlay stack with a closed release. Its dial never connects.
    fn held_stack(daemon: &crate::Daemon, name: &str) -> Arc<HeldStack> {
        let (_open, release) = tokio::sync::watch::channel(false);
        let stack = Arc::new(HeldStack {
            port: 9,
            dials: std::sync::atomic::AtomicUsize::new(0),
            reached: tokio::sync::Notify::new(),
            release,
        });
        assert!(daemon.insert_test_stack(name.to_string(), Arc::clone(&stack) as _));
        stack
    }

    /// A path list dials behind the dial gate of the Point.
    ///
    /// Another command holds the gate. The path list then makes no
    /// connection to the Target. After the gate opens, it dials.
    ///
    /// Falsification: let `handle_paths` call `get_or_dial` with no
    /// gate. The connection then reaches the Target while the gate is
    /// held, and the test goes RED.
    #[tokio::test]
    async fn a_path_list_dials_behind_the_dial_gate() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let signer = Arc::new(
            lptr_identity::SoftwareSigner::generate().expect("the Target key must generate"),
        );
        let key = lptr_identity::DeviceSigner::public_key(signer.as_ref());
        let peer = DeviceId::from_spki(key.as_bytes());
        record_point(&daemon, &key);
        let dialer = daemon.identity().public_key().clone();
        let local = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the Local listener must bind");
        let port = local.local_addr().expect("the Local port").port();
        let (accepted, task) = spawn_target(local, signer, dialer);
        daemon
            .discovery_cache()
            .lock()
            .expect("the cache lock must hold")
            .insert(lptr_transport::DiscoveredPoint {
                device_id: peer.clone(),
                addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                port,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });

        let gate = daemon.dial_gate(&peer);
        let hold = gate.lock().await;
        let paths = {
            let daemon = Arc::clone(&daemon);
            let params = ping_params(&peer, None);
            tokio::spawn(async move { route(&daemon, CMD_PATHS, &params).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the path list must not dial while another command holds the gate"
        );
        assert!(!paths.is_finished(), "the path list waits at the gate");
        drop(hold);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while accepted.load(std::sync::atomic::Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the path list dials after the gate opens"
        );
        paths.abort();
        task.abort();
    }

    /// A ping never dials after its gate wait ran out.
    ///
    /// Another command holds the gate past the bound of the ping, and no
    /// Session exists. The ping then fails with the detail of the gate,
    /// not of the admission. The overlay gets no dial.
    ///
    /// Falsification: let `gated_session` dial when the gate wait runs
    /// out. The ping then dials the overlay, and the code assertion goes
    /// RED.
    #[tokio::test(start_paused = true)]
    async fn a_ping_never_dials_after_the_gate_wait_runs_out() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let key = lptr_identity::SpkiDer::from(vec![33u8; 91]);
        let peer = DeviceId::from_spki(key.as_bytes());
        record_point(&daemon, &key);
        add_overlay_profile(&daemon, &peer, "et-x");
        let stack = held_stack(&daemon, "et-x");

        let gate = daemon.dial_gate(&peer);
        let _held = gate.lock().await;
        let started = tokio::time::Instant::now();
        let reply = route(&daemon, CMD_PING, &ping_params(&peer, Some("et-x"))).await;
        let error = reply_error(reply);
        assert_eq!(error.code, ERR_DIAL_FAILED, "the ping fails: {error:?}");
        assert_eq!(
            error.args.get("detail").map(String::as_str),
            Some(GATE_BUSY_DETAIL),
            "the detail names the gate"
        );
        assert!(
            started.elapsed() >= crate::DIAL_GATE_WAIT,
            "the ping waits the whole bound"
        );
        assert_eq!(
            stack.dials.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the ping must not dial the overlay"
        );
    }

    /// A gate wait that runs out takes a live Session after the check.
    ///
    /// Another command holds the gate past the bound. A live Session then
    /// serves a command with no network and a command for its network.
    /// For another network an unused Session stays open, and the command
    /// fails with the gate error. A Session with a stream refuses the
    /// command and names its network.
    ///
    /// Falsification: let `session_without_gate` answer the gate error
    /// for every Session. The second call then goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_gate_wait_that_runs_out_takes_a_live_session() {
        let (daemon, _tmp) = test_daemon();
        let daemon = Arc::new(daemon);
        let key = lptr_identity::SpkiDer::from(vec![35u8; 91]);
        let peer = DeviceId::from_spki(key.as_bytes());
        record_point(&daemon, &key);
        add_overlay_profile(&daemon, &peer, "et-x");
        let stack = held_stack(&daemon, "et-x");
        let overlay = PathNetwork::Profile("et-x".to_string());
        let gate = daemon.dial_gate(&peer);
        let _held = gate.lock().await;
        let wait = crate::DIAL_GATE_WAIT;

        let (none, hold) = gated_session(&daemon, &peer, None, wait).await;
        assert!(hold.is_none(), "the command holds no gate");
        assert!(
            matches!(none, Err(DialError::GateBusy)),
            "no Session gives the gate error: {none:?}"
        );

        let new_session = || {
            lptr_secure::session::Session::new(peer.clone(), lptr_secure::SessionMode::Linked, true)
        };
        let (idle, _idle_rx) = register_session(&daemon, new_session());
        let (taken, _) = gated_session(&daemon, &peer, None, wait).await;
        assert_eq!(
            taken.map(|request| request.id()).ok(),
            Some(idle.id()),
            "a command with no network takes the live Session"
        );
        let local = PathNetwork::Local;
        let (taken, _) = gated_session(&daemon, &peer, Some(&local), wait).await;
        assert_eq!(
            taken.map(|request| request.id()).ok(),
            Some(idle.id()),
            "a command for Local takes the Session over Local"
        );
        let (other, _) = gated_session(&daemon, &peer, Some(&overlay), wait).await;
        assert!(
            matches!(other, Err(DialError::GateBusy)),
            "an unused Session on another network gives the gate error: {other:?}"
        );
        assert!(
            daemon
                .session_path(&idle)
                .expect("the lookup must work")
                .is_some(),
            "the unused Session must stay open"
        );

        daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .remove(&peer);
        let mut busy = new_session();
        busy.mux_mut()
            .open_stream("terminal")
            .expect("the stream must open");
        let (_busy, _busy_rx) = register_session(&daemon, busy);
        let (refused, _) = gated_session(&daemon, &peer, Some(&overlay), wait).await;
        match refused {
            Err(DialError::SessionOnOtherNetwork { network }) => {
                assert_eq!(network, "local", "the error must name the live network");
            }
            other => panic!("a Session with a stream must stop the command: {other:?}"),
        }
        assert_eq!(
            stack.dials.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no call may dial"
        );
    }

    /// The gate error has its own detail.
    ///
    /// Falsification: map `GateBusy` to the detail of the admission. The
    /// second assertion then goes RED.
    #[test]
    fn a_gate_error_has_its_own_detail() {
        let gate = dial_error_to_ipc(DialError::GateBusy);
        let admission = dial_error_to_ipc(DialError::AdmissionBusy);
        assert_eq!(gate.code, ERR_DIAL_FAILED);
        assert_ne!(
            gate.args.get("detail"),
            admission.args.get("detail"),
            "the gate error must not read as a busy admission"
        );
        assert_eq!(
            gate.args.get("detail").map(String::as_str),
            Some("another command of this Point dials the peer")
        );
    }

    /// Both dials of a named network share one deadline.
    ///
    /// The first dial ends on an unused Session over Local, which closes.
    /// The second dial never ends. The call then ends at the shared
    /// deadline with the busy admission. A first dial that never ends
    /// gives a failed connection at the same deadline.
    ///
    /// Falsification: remove the deadline from `dial_named`. The second
    /// dial then holds the call past the outer bound, and the test goes
    /// RED.
    #[tokio::test(start_paused = true)]
    async fn the_dials_of_a_named_network_share_one_deadline() {
        let (daemon, _tmp) = test_daemon();
        let key = lptr_identity::SpkiDer::from(vec![37u8; 91]);
        let peer = DeviceId::from_spki(key.as_bytes());
        let wanted = PathNetwork::Profile("et-x".to_string());
        let outer = crate::NAMED_DIAL_DEADLINE * 3;

        let session = lptr_secure::session::Session::new(
            peer.clone(),
            lptr_secure::SessionMode::Linked,
            true,
        );
        let (idle, _idle_rx) = register_session(&daemon, session);
        let mut first = Some(idle);
        let started = tokio::time::Instant::now();
        let answer = tokio::time::timeout(
            outer,
            dial_named(&daemon, &wanted, || {
                let request = first.take();
                async move {
                    match request {
                        Some(request) => Ok(request),
                        None => std::future::pending().await,
                    }
                }
            }),
        )
        .await
        .expect("the two dials must end at the shared deadline");
        assert!(
            matches!(answer, Err(DialError::AdmissionBusy)),
            "a closed Session before the deadline gives the busy admission: {answer:?}"
        );
        assert_eq!(
            started.elapsed(),
            crate::NAMED_DIAL_DEADLINE,
            "the call ends at the deadline"
        );

        let started = tokio::time::Instant::now();
        let answer =
            tokio::time::timeout(outer, dial_named(&daemon, &wanted, std::future::pending))
                .await
                .expect("one dial must end at the deadline");
        assert!(
            matches!(answer, Err(DialError::ConnectFailed(_))),
            "a dial past the deadline is a failed connection: {answer:?}"
        );
        assert_eq!(started.elapsed(), crate::NAMED_DIAL_DEADLINE);
    }

    /// A Tailcat row of the paths model gives one row of its profile. An
    /// active Session over that profile marks the row active and adds no
    /// second row.
    ///
    /// Falsification: drop the Tailcat profiles from `already_listed`
    /// in `PathsModel::rows`. A second row of the profile then comes,
    /// and the count goes RED.
    #[test]
    fn a_tailcat_row_is_the_row_of_its_active_session() {
        let model = PathsModel {
            active: Some(crate::watch::SessionPath {
                profile: Some("cat-id".to_string()),
                addr: Some(("100.64.0.9".to_string(), lptr_transport::DEFAULT_PORT)),
            }),
            tailcat: vec![crate::watch::HintRow {
                profile: "cat-id".to_string(),
                address: "100.64.0.9".to_string(),
                port: lptr_transport::DEFAULT_PORT,
            }],
            ..PathsModel::default()
        };
        let rows = model.rows(None);
        assert_eq!(rows.len(), 1, "one row of the profile: {rows:?}");
        assert_eq!(rows[0].network, "cat-id");
        assert_eq!(rows[0].address, "100.64.0.9");
        assert_eq!(rows[0].port, lptr_transport::DEFAULT_PORT);
        assert!(rows[0].active, "the Session took the Tailcat profile");
    }
}
