//! Embedded EasyTier stack via the easytier-ffi crate.
//!
//! Each `EasytierNode` owns one no-TUN instance and one long-lived
//! data-plane session. Dial, listen, and accept multiplex over the
//! session with operation IDs. A dedicated completion-dispatcher
//! thread runs `completion_wait` and wakes registered wakers.
//!
//! Every EasyTier FFI lifecycle call (run_network_instance,
//! collect_network_infos, delete_network_instance) runs on a plain OS
//! thread because the vendored FFI context calls Runtime::block_on,
//! which panics inside an existing Tokio runtime.

#![cfg(feature = "net-easytier")]

use crate::TransportError;
use crate::stack::{NetworkStack, OverlayPeer, PathKind, PeerSink, PeerUpdate, StackState};
use easytier_ffi::{DataPlaneCompletion, DataPlaneSocketAddr};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// SessionState and completion dispatcher
// ---------------------------------------------------------------------------

/// The long-lived session state shared between the node, the
/// completion dispatcher, and every stream.
struct SessionState {
    handle: u64,
    pending: Mutex<HashMap<u64, PendingOp>>,
    closing: std::sync::atomic::AtomicBool,
}

struct PendingOp {
    result: Option<DataPlaneCompletion>,
    waker: Option<std::task::Waker>,
    done: bool,
}

impl SessionState {
    fn complete(&self, comp: DataPlaneCompletion) {
        if let Ok(mut map) = self.pending.lock()
            && let Some(entry) = map.get_mut(&comp.operation_id)
        {
            entry.result = Some(comp);
            entry.done = true;
            if let Some(w) = entry.waker.take() {
                w.wake();
            }
        }
    }

    fn poll_op(
        &self,
        op_id: u64,
        waker: &std::task::Waker,
    ) -> std::task::Poll<DataPlaneCompletion> {
        let error_comp = DataPlaneCompletion {
            operation_id: op_id,
            operation_kind: 0,
            status: 1,
        };
        // Fast path: check the closing flag before the lock.
        if self.closing.load(std::sync::atomic::Ordering::Acquire) {
            return std::task::Poll::Ready(error_comp);
        }
        if let Ok(mut map) = self.pending.lock() {
            // Recheck closing while holding the lock. A drain in
            // wake_all_pending runs under this same lock, so if the
            // flag is set and the entry was drained, this branch
            // catches it instead of returning Pending.
            if self.closing.load(std::sync::atomic::Ordering::Acquire) {
                return std::task::Poll::Ready(error_comp);
            }
            if let Some(entry) = map.get_mut(&op_id) {
                if entry.done {
                    let comp = entry.result.unwrap_or(error_comp);
                    map.remove(&op_id);
                    return std::task::Poll::Ready(comp);
                }
                entry.waker = Some(waker.clone());
            }
        }
        std::task::Poll::Pending
    }

    fn cancel_op(&self, op_id: u64) {
        easytier_ffi::data_plane_operation_cancel(self.handle, op_id);
        easytier_ffi::data_plane_operation_free(self.handle, op_id);
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&op_id);
        }
    }

    /// Wake all pending operations with an error (for session close).
    fn wake_all_pending(&self) {
        if let Ok(mut map) = self.pending.lock() {
            for entry in map.values_mut() {
                entry.done = true;
                entry.result = Some(DataPlaneCompletion {
                    operation_id: 0,
                    operation_kind: 0,
                    status: 1,
                });
                if let Some(w) = entry.waker.take() {
                    w.wake();
                }
            }
            map.drain();
        }
    }
}

/// Start the completion dispatcher thread for one session.
fn spawn_completion_dispatcher(state: Arc<SessionState>) -> Result<(), TransportError> {
    std::thread::Builder::new()
        .name("et-completion".into())
        .spawn(move || {
            loop {
                if state.closing.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let ready = easytier_ffi::data_plane_completion_wait(state.handle, 1_000);
                if ready <= 0 {
                    if state.closing.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                let mut comps = [DataPlaneCompletion::default(); 16];
                let drained = unsafe {
                    easytier_ffi::data_plane_completion_drain(
                        state.handle,
                        comps.as_mut_ptr(),
                        comps.len() as u32,
                    )
                };
                for comp in comps.iter().take(drained.max(0) as usize) {
                    state.complete(*comp);
                }
            }
        })
        .map(|_| ())
        .map_err(|e| TransportError::Io {
            context: "spawn completion dispatcher".into(),
            source: std::io::Error::other(e.to_string()),
        })
}

// ---------------------------------------------------------------------------
// EasytierNode
// ---------------------------------------------------------------------------

/// One embedded EasyTier instance with a long-lived data-plane session.
pub struct EasytierNode {
    inst_name: String,
    /// The instance identifier of this instance.
    ///
    /// A peer notice of the core names its instance. The peer watch of
    /// the node follows the notices of this identifier.
    instance_id: [u8; 16],
    session: Arc<SessionState>,
    /// The network secret of this instance.
    ///
    /// The node keeps the value to scrub it out of every stack message
    /// before the message reaches an error, a log, or the user. The
    /// node never writes the value and never prints it.
    secret: String,
    /// The mark of a close call that is in flight.
    ///
    /// [`crate::stack::NetworkStack::close`] sets the mark before it
    /// starts the close, and the drop of the node then leaves the
    /// close alone. Without the mark, a caller that abandons the close
    /// at its own deadline drops the node. The drop then runs the same
    /// close a second time, on its own thread. The service would then
    /// wait for the full close at the end of the process.
    close_started: std::sync::atomic::AtomicBool,
    /// The peer watches of this node: the observer and the thread of
    /// each watch.
    ///
    /// The close drops the observers and joins the threads. A notice
    /// that waits in a channel at the close still reaches its sink
    /// before the join ends. No report of a watch therefore comes
    /// after the close.
    peer_observers: Mutex<Vec<PeerWatch>>,
    /// The mark of a bounded peer read whose worker still runs.
    ///
    /// The worker of [`NetworkStack::peers_within`] can outlive the
    /// bound of its caller. A later bounded read finds the mark and
    /// starts no second worker. A stalled instance thus holds one thread,
    /// not one per dial. The worker clears the mark when it ends.
    peer_read_active: Arc<std::sync::atomic::AtomicBool>,
}

/// One peer watch of a node: its observer and the thread that follows
/// the notices.
struct PeerWatch {
    /// The observer of the core. Its drop closes the channel.
    observer: easytier_core::events::PeerObserverHandle,
    /// The thread that carries the notices to the sink.
    thread: std::thread::JoinHandle<()>,
}

/// The bound for the start check in [`EasytierNode::join`].
///
/// The start call only spawns the startup task. A start failure shows
/// up later, in the info snapshot. The check waits for a definite
/// answer. After this time the join continues, and the state query
/// reports the rest.
const START_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The poll step of the start check.
const START_CHECK_STEP: std::time::Duration = std::time::Duration::from_millis(200);

/// The listener port of a seed instance.
///
/// A seed waits for the first connection, so it must listen. The port
/// is 21010, not the EasyTier default port 11010. A host can run an
/// EasyTier tool of its own on the default port, and the two listeners
/// contend for it. The embedded stack owns its port instead. A joiner
/// dials the seed by URL, so the port choice breaks no interop.
const SEED_PORT: u16 = 21010;

/// The listener URL of a seed instance.
///
/// The port is [`SEED_PORT`], or the port of the test lane under the
/// test feature (see [`test_seed_port`]).
fn seed_listener() -> String {
    format!("tcp://0.0.0.0:{}", test_seed_port().unwrap_or(SEED_PORT))
}

/// The seed port of a test lane (test hook).
///
/// Two test lanes on one host each need a seed of their own, and two
/// seeds cannot share one port. This hook reads the port of the lane
/// from `LPTR_TEST_EASYTIER_SEED_PORT`. The seed listener of the
/// instance then binds that port.
///
/// The hook stands behind the cargo feature `easytier-test-hooks`. A
/// build without that feature holds the empty function below. It
/// never reads the variable. The feature is a test feature. A shipped
/// build must leave it off.
#[cfg(any(test, feature = "easytier-test-hooks"))]
fn test_seed_port() -> Option<u16> {
    std::env::var("LPTR_TEST_EASYTIER_SEED_PORT")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The seed port hook of a build without the test feature.
#[cfg(not(any(test, feature = "easytier-test-hooks")))]
fn test_seed_port() -> Option<u16> {
    None
}

/// Report whether a test turned the direct connections off (test hook).
///
/// A relay case needs two nodes that reach each other through a third
/// one only. This hook reads `LPTR_TEST_EASYTIER_DISABLE_P2P`. A value
/// of `1` sets the `disable_p2p` flag of the instance config. The node
/// then opens no direct connection to a peer that it learned about.
///
/// The hook stands behind the cargo feature `easytier-test-hooks`, as
/// [`test_seed_port`] does. A build without that feature never reads
/// the variable.
#[cfg(any(test, feature = "easytier-test-hooks"))]
fn test_disable_p2p() -> bool {
    std::env::var("LPTR_TEST_EASYTIER_DISABLE_P2P").is_ok_and(|value| value.trim() == "1")
}

/// The p2p hook of a build without the test feature.
#[cfg(not(any(test, feature = "easytier-test-hooks")))]
fn test_disable_p2p() -> bool {
    false
}

/// Read the last FFI error message.
///
/// The FFI keeps the message in thread-local storage. Call this on the
/// thread that received the failed status code. Returns an empty
/// string when the FFI holds no message.
fn last_ffi_error() -> String {
    let mut out: *const c_char = std::ptr::null();
    unsafe { easytier_ffi::get_error_msg(&mut out) };
    if out.is_null() {
        return String::new();
    }
    let msg = unsafe { CStr::from_ptr(out) }
        .to_string_lossy()
        .into_owned();
    easytier_ffi::free_string(out);
    msg
}

/// Replace every copy of the network secret in a message.
///
/// A message from the stack can echo the config content, and the
/// config carries the secret. Scrub the message before it reaches an
/// error, a log, or the user.
fn scrub_secret(msg: &str, secret: &str) -> String {
    if secret.is_empty() {
        return msg.to_string();
    }
    msg.replace(secret, "***")
}

/// Read the failure reason from an info snapshot.
///
/// The snapshot carries `error_msg` for the last start failure. The
/// message is scrubbed before it leaves this function. Returns `None`
/// when the instance reports no failure.
fn error_from_info(info: &serde_json::Value, secret: &str) -> Option<String> {
    let msg = info.get("error_msg").and_then(|v| v.as_str())?.trim();
    if msg.is_empty() {
        return None;
    }
    Some(scrub_secret(msg, secret))
}

/// Report whether an info snapshot comes from a started instance.
///
/// The snapshot carries the node info only after the instance reaches
/// its running state. Before that the stack returns the default
/// snapshot, which holds no node info.
fn info_is_started(info: &serde_json::Value) -> bool {
    info.get("my_node_info")
        .and_then(|v| v.as_object())
        .is_some()
}

/// Wait until the instance reports a start failure or a started state.
///
/// Returns the scrubbed failure reason. Returns `None` when the
/// instance started, or when the wait ran out with no answer.
fn wait_for_start(inst_name: &str, secret: &str) -> Option<String> {
    let deadline = std::time::Instant::now() + START_CHECK_TIMEOUT;
    loop {
        if let Some(info) = collect_info_sync(inst_name) {
            if let Some(reason) = error_from_info(&info, secret) {
                return Some(reason);
            }
            if info_is_started(&info) {
                return None;
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(START_CHECK_STEP);
    }
}

/// Convert an EasyTier `Ipv4Inet` JSON value to an IP address.
///
/// The stack reports the address as a big-endian integer under
/// `address.addr`. The key is absent when the address is zero.
fn inet_to_ip(inet: &serde_json::Value) -> Option<IpAddr> {
    let raw = inet.pointer("/address/addr").and_then(|v| v.as_u64())?;
    let bits = u32::try_from(raw).ok()?;
    if bits == 0 {
        return None;
    }
    Some(IpAddr::V4(std::net::Ipv4Addr::from(bits)))
}

/// Map the collected instance info to overlay peer rows.
///
/// The hostname, the address, and the cost live on the route, not on
/// the peer. The stack publishes the join of the two tables as
/// `peer_route_pairs`.
///
/// The hop count gives the path kind. The relay of a relayed peer is
/// the host name of the route of its next hop. A public server can be
/// that hop.
/// A direct peer takes the latency of its default connection. A
/// relayed peer takes the path latency of the latency-first table, the
/// value that `easytier-cli peer list` prints. [`relayed_latency_ms`]
/// drops a placeholder value.
fn peers_from_info(info: &serde_json::Value) -> Vec<OverlayPeer> {
    let pairs = match info.get("peer_route_pairs").and_then(|v| v.as_array()) {
        Some(p) => p,
        None => return Vec::new(),
    };
    let names: HashMap<u64, &str> = pairs
        .iter()
        .filter_map(|entry| {
            let route = entry.get("route")?;
            let peer_id = route.get("peer_id")?.as_u64()?;
            let name = route.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
            Some((peer_id, name))
        })
        .collect();
    let mut result = Vec::new();
    for entry in pairs {
        let route = match entry.get("route") {
            Some(r) => r,
            None => continue,
        };
        let public_server = route
            .pointer("/feature_flag/is_public_server")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let name = route.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
        // The proto JSON leaves a zero value out, so a missing cost is 0.
        let cost = route.get("cost").and_then(|v| v.as_i64()).unwrap_or(0);
        // An entry carries a live route, so the peer is reachable. A
        // direct connection or a relay hop both count as online.
        let direct = entry
            .pointer("/peer/conns")
            .and_then(|v| v.as_array())
            .is_some_and(|conns| !conns.is_empty());
        let path = PathKind::of_cost(cost);
        let (relay, latency_ms) = match path {
            PathKind::Direct => (None, entry.get("peer").and_then(connection_latency_ms)),
            PathKind::Relay => (
                route
                    .get("next_hop_peer_id")
                    .and_then(|v| v.as_u64())
                    .and_then(|hop| names.get(&hop))
                    .and_then(|name| relay_name(name)),
                route
                    .get("path_latency_latency_first")
                    .and_then(|v| v.as_i64())
                    .and_then(relayed_latency_ms),
            ),
        };
        result.extend(peer_row(
            name,
            route.get("ipv4_addr").and_then(inet_to_ip),
            public_server,
            direct || cost > 0,
            RowPath {
                path,
                relay,
                latency_ms,
            },
        ));
    }
    result
}

/// The cost in milliseconds that the core gives an edge that it did
/// not measure yet.
///
/// The peer center of the core counts such an edge as 500 ms. A path
/// latency of this size or more right after a join is a placeholder.
const UNMEASURED_EDGE_MS: u32 = 500;

/// The latency of a relayed peer from its latency-first path latency.
///
/// A value of [`UNMEASURED_EDGE_MS`] or more gives no value. It can hold
/// the cost of an edge that the core did not measure yet. A
/// real relayed path of that size also gives no value. A negative value
/// gives none. The latency of a direct peer never passes here.
fn relayed_latency_ms(path_latency: i64) -> Option<u32> {
    u32::try_from(path_latency)
        .ok()
        .filter(|ms| *ms < UNMEASURED_EDGE_MS)
}

/// The relay name of a next hop: its host name, or none when it is empty.
fn relay_name(hostname: &str) -> Option<String> {
    (!hostname.is_empty()).then(|| hostname.to_string())
}

/// The latency of the default connection of one peer, in whole
/// milliseconds.
///
/// The rule follows `PeerRoutePair::get_latency_ms` of the EasyTier
/// proto crate. The default connection gives the value. Without it, the
/// lowest latency of the connections gives it. A connection without
/// stats carries no value. The proto JSON writes a `uint64` as a
/// string and leaves a zero value out.
fn connection_latency_ms(peer: &serde_json::Value) -> Option<u32> {
    let conns = peer.get("conns")?.as_array()?;
    let default_id = peer.get("default_conn_id").and_then(proto_uuid_text);
    let mut lowest: Option<u64> = None;
    for conn in conns {
        let Some(stats) = conn.get("stats") else {
            continue;
        };
        let latency_us = stats.get("latency_us").and_then(json_u64).unwrap_or(0);
        let conn_id = conn.get("conn_id").and_then(|v| v.as_str());
        if default_id.is_some()
            && conn_id.map(str::to_ascii_lowercase).as_deref() == default_id.as_deref()
        {
            return u32::try_from(latency_us / 1000).ok();
        }
        lowest = Some(lowest.map_or(latency_us, |low| low.min(latency_us)));
    }
    lowest.and_then(|us| u32::try_from(us / 1000).ok())
}

/// A `uint64` of the proto JSON: a string of digits or a number.
fn json_u64(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

/// The text form of a proto `UUID` message, as the connection ID reads.
///
/// The four parts hold the 128 bits from the high end. A missing part
/// is zero.
fn proto_uuid_text(uuid: &serde_json::Value) -> Option<String> {
    let part = |key: &str| -> Option<u32> {
        match uuid.get(key) {
            None => Some(0),
            Some(value) => u32::try_from(value.as_u64()?).ok(),
        }
    };
    let (p1, p2, p3, p4) = (
        part("part1")?,
        part("part2")?,
        part("part3")?,
        part("part4")?,
    );
    Some(format!(
        "{p1:08x}-{:04x}-{:04x}-{:04x}-{:04x}{p4:08x}",
        p2 >> 16,
        p2 & 0xffff,
        p3 >> 16,
        p3 & 0xffff
    ))
}

/// The path fields of one peer row.
struct RowPath {
    /// The path kind.
    path: PathKind,
    /// The host name of the next hop of a relayed peer.
    relay: Option<String>,
    /// The latency in whole milliseconds.
    latency_ms: Option<u32>,
}

/// Build one overlay peer row from the fields of one route.
///
/// A public server relays a foreign network. It is no member of this
/// network, so it is no overlay peer and no dial target. The function
/// skips it, and it skips every other route without an address.
fn peer_row(
    name: &str,
    address: Option<IpAddr>,
    public_server: bool,
    online: bool,
    path: RowPath,
) -> Option<OverlayPeer> {
    if public_server {
        return None;
    }
    let address = address?;
    Some(OverlayPeer {
        name: name.to_string(),
        address: address.to_string(),
        presence: if online { "online" } else { "offline" }.to_string(),
        path: Some(path.path),
        relay: path.relay,
        latency_ms: path.latency_ms,
    })
}

/// Map the route list of one route notice to the peers and the state of
/// the node.
///
/// The notice carries no connection data, so the hop count alone marks a
/// peer online. A route in the list always has a hop count above zero.
/// The state follows the rule of [`state_from_info`]: a node with a
/// route has joined.
///
/// The hop count gives the path kind, and the next hop gives the relay
/// name, as in [`peers_from_info`]. A relayed row takes the path latency
/// of the latency-first table. The notice holds no connection latency,
/// so a direct row carries no latency. [`with_live_latency`] then puts
/// the live values in.
fn update_from_routes(routes: &[easytier_core::events::PeerRoute]) -> PeerUpdate {
    let names: HashMap<u32, &str> = routes
        .iter()
        .map(|route| (route.peer_id, route.hostname.as_str()))
        .collect();
    PeerUpdate {
        state: if routes.is_empty() {
            StackState::Joining
        } else {
            StackState::Joined
        },
        peers: routes
            .iter()
            .filter_map(|route| {
                let path = PathKind::of_cost(i64::from(route.cost));
                let (relay, latency_ms) = match path {
                    PathKind::Direct => (None, None),
                    PathKind::Relay => (
                        names
                            .get(&route.next_hop_peer_id)
                            .and_then(|name| relay_name(name)),
                        route
                            .path_latency_latency_first
                            .and_then(|ms| relayed_latency_ms(i64::from(ms))),
                    ),
                };
                peer_row(
                    &route.hostname,
                    route
                        .ipv4_addr
                        .filter(|address| !address.is_unspecified())
                        .map(IpAddr::V4),
                    route.public_server,
                    route.cost > 0,
                    RowPath {
                        path,
                        relay,
                        latency_ms,
                    },
                )
            })
            .collect(),
    }
}

/// Put the live latency of each peer into the update of a route notice.
///
/// A route notice holds no connection latency. Its latency-first value
/// can also hold the cost of an edge that the core did not measure yet.
/// The live read of the node gives the values of `network peers`. A row
/// takes the latency of the live row with its address. The kind, the
/// relay, and the rows themselves stay those of the notice. A row keeps
/// the value of the notice when the read failed or has no row of its
/// address.
fn with_live_latency(mut update: PeerUpdate, live: Option<&serde_json::Value>) -> PeerUpdate {
    let Some(info) = live else {
        return update;
    };
    let measured: HashMap<String, Option<u32>> = peers_from_info(info)
        .into_iter()
        .map(|peer| (peer.address, peer.latency_ms))
        .collect();
    for peer in &mut update.peers {
        if let Some(latency_ms) = measured.get(&peer.address) {
            peer.latency_ms = *latency_ms;
        }
    }
    update
}

/// Delete an EasyTier instance on a plain OS thread (the FFI calls
/// Runtime::block_on internally).
fn delete_instance_sync(inst_name: &str) {
    let name = inst_name.to_string();
    let _ = std::thread::spawn(move || {
        let c_name = match CString::new(name.as_str()) {
            Ok(c) => c,
            Err(_) => return,
        };
        let ptrs: [*const c_char; 1] = [c_name.as_ptr()];
        unsafe { easytier_ffi::delete_network_instance(ptrs.as_ptr(), 1) };
    })
    .join();
}

/// The service of the connector list in the management RPC of the core.
const CONNECTOR_SERVICE: &str = "api.instance.ConnectorManageRpcService";

/// Run the `ListConnector` call of one instance on a plain OS thread.
///
/// The call goes through the JSON form of the management RPC. The
/// request selects the instance by its name. The answer is the JSON
/// document of the reply, or nothing when the call failed.
fn list_connectors_sync(inst_name: &str) -> Option<serde_json::Value> {
    let name = inst_name.to_string();
    std::thread::spawn(move || {
        let service = CString::new(CONNECTOR_SERVICE).ok()?;
        let method = CString::new("ListConnector").ok()?;
        let payload = connector_request(&name);
        let payload = CString::new(payload.to_string()).ok()?;
        let mut out: *const c_char = std::ptr::null();
        let rc = unsafe {
            easytier_ffi::call_json_rpc(
                service.as_ptr(),
                method.as_ptr(),
                std::ptr::null(),
                payload.as_ptr(),
                &mut out,
            )
        };
        if rc != 0 || out.is_null() {
            let error = last_ffi_error();
            lptr_log::emit!(
                target: "lptr::easytier",
                lptr_log::catalog::EASYTIER_RPC_FAILED,
                method = "ListConnector",
                error = error
            );
            return None;
        }
        let text = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        easytier_ffi::free_string(out);
        serde_json::from_str(&text).ok()
    })
    .join()
    .ok()
    .flatten()
}

/// The JSON request of an instance RPC that selects the instance by
/// name.
///
/// The proto form is `InstanceIdentifier` with the `instance_selector`
/// arm of its `selector` choice. The JSON mapping of the core keeps
/// the proto field names and writes a choice arm as a plain field.
fn connector_request(inst_name: &str) -> serde_json::Value {
    serde_json::json!({
        "instance": { "instance_selector": { "name": inst_name } }
    })
}

/// The connector rows of a `ListConnector` reply: the URL and the
/// connector word of each configured peer.
///
/// The JSON mapping of the core writes an enum as its proto name and
/// leaves the default value out. A row without a status therefore
/// reads `connected`, the first value of the enum.
fn connector_rows(reply: &serde_json::Value) -> Vec<(String, String)> {
    reply
        .get("connectors")
        .and_then(|value| value.as_array())
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let url = row.pointer("/url/url")?.as_str()?.to_string();
                    let status = match row.get("status").and_then(|value| value.as_str()) {
                        None | Some("CONNECTED") => "connected",
                        Some("CONNECTING") => "connecting",
                        _ => "disconnected",
                    };
                    Some((url, status.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The error text of the newest connect error of one URL in the event
/// journal of an instance.
///
/// The journal holds one JSON document per event, the newest first.
/// A connect error is the `ConnectError` arm with the destination,
/// the IP version, and the error text. A URL without such an event
/// gives nothing. The answer is one line: see [`one_line_cause`].
fn newest_connect_error(events: &[String], url: &str) -> Option<String> {
    let wanted = url.trim_end_matches('/');
    events.iter().find_map(|event| {
        let event: serde_json::Value = serde_json::from_str(event).ok()?;
        let error = event.pointer("/event/ConnectError")?.as_array()?;
        let destination = error.first()?.as_str()?.trim_end_matches('/');
        if destination != wanted {
            return None;
        }
        error.get(2)?.as_str().map(one_line_cause)
    })
}

/// The error text of a connect error in one line.
///
/// The stack writes the text in the multi-line debug form of its error
/// value. Each run of white space, line breaks included, becomes one
/// space. The double quotes around the whole text go.
fn one_line_cause(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(inner) => inner.to_string(),
        None => line,
    }
}

/// The event journal strings of one info document.
fn journal_events(info: &serde_json::Value) -> Vec<String> {
    info.get("events")
        .and_then(|value| value.as_array())
        .map(|events| {
            events
                .iter()
                .filter_map(|event| event.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Collect instance info on a plain OS thread.
fn collect_info_sync(inst_name: &str) -> Option<serde_json::Value> {
    let name = inst_name.to_string();
    run_on_thread(None, move || read_info(&name)).flatten()
}

/// Read the info of one instance through the FFI.
///
/// The call blocks, and it must not run on a Tokio worker thread: the
/// FFI context calls `Runtime::block_on`.
fn read_info(name: &str) -> Option<serde_json::Value> {
    let mut pairs = vec![
        easytier_ffi::KeyValuePair {
            key: std::ptr::null(),
            value: std::ptr::null()
        };
        64
    ];
    // SAFETY: `pairs` holds `pairs.len()` writable slots, and the FFI
    // writes at most that many.
    let count = unsafe { easytier_ffi::collect_network_infos(pairs.as_mut_ptr(), pairs.len()) };
    if count < 0 {
        return None;
    }
    let mut result = None;
    for kv in pairs.iter().take(count as usize) {
        if kv.key.is_null() || kv.value.is_null() {
            continue;
        }
        // SAFETY: the FFI wrote NUL-terminated strings that live until
        // the `free_string` calls below.
        let key = unsafe { CStr::from_ptr(kv.key) }
            .to_string_lossy()
            .into_owned();
        if key == name {
            let val = unsafe { CStr::from_ptr(kv.value) }
                .to_string_lossy()
                .into_owned();
            result = serde_json::from_str(&val).ok();
        }
    }
    for kv in pairs.iter().take(count as usize) {
        if !kv.key.is_null() {
            easytier_ffi::free_string(kv.key);
        }
        if !kv.value.is_null() {
            easytier_ffi::free_string(kv.value);
        }
    }
    result
}

/// Run `read` on a plain OS thread unless an earlier read still runs.
///
/// The call sets `active` and starts the worker. The worker clears the
/// mark when it ends, also by a panic. A call that finds the mark set
/// returns `None` at once and starts no worker. The wait for the result
/// ends at `bound`, as in [`run_on_thread`].
fn read_once<T: Send + 'static>(
    active: &Arc<std::sync::atomic::AtomicBool>,
    bound: std::time::Duration,
    read: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    /// Clear the mark when the worker ends, or when the worker never
    /// starts.
    struct ClearOnDrop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    if active.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return None;
    }
    let clear = ClearOnDrop(Arc::clone(active));
    run_on_thread(Some(bound), move || {
        let _clear = clear;
        read()
    })
}

/// Run `read` on a plain OS thread and wait for its result.
///
/// With a bound, the wait ends at the bound. The thread then runs on
/// alone, and the send of its late result fails, so the result drops.
/// The waiting caller and the thread share no lock: the channel is the
/// only link. `None` means that no result came within the bound, or
/// that the thread panicked.
fn run_on_thread<T: Send + 'static>(
    bound: Option<std::time::Duration>,
    read: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = sender.send(read());
    });
    match bound {
        Some(bound) => receiver.recv_timeout(bound).ok(),
        None => receiver.recv().ok(),
    }
}

/// Build the instance config of one node.
///
/// `peers` holds the URLs that the node dials, in order. A node with
/// one or more peers binds no listener. A joiner and a seed can then
/// run on one host together. A node without a peer is a seed: it listens
/// on the seed port for the first connection.
fn instance_config(
    inst_name: &str,
    instance_id: &[u8; 16],
    network_name: &str,
    secret: &str,
    peers: &[String],
    virtual_addr: Option<&str>,
) -> toml::map::Map<String, toml::Value> {
    let mut config = toml::map::Map::new();
    config.insert(
        "instance_name".into(),
        toml::Value::String(inst_name.into()),
    );
    config.insert(
        "instance_id".into(),
        toml::Value::String(uuid_text(instance_id)),
    );
    // The config schema keeps the network name and the secret in a
    // `network_identity` table. The parser ignores an unknown
    // top-level key. A top-level name or secret therefore makes the
    // node join the default network with an empty secret.
    let mut identity = toml::map::Map::new();
    identity.insert(
        "network_name".into(),
        toml::Value::String(network_name.into()),
    );
    identity.insert("network_secret".into(), toml::Value::String(secret.into()));
    config.insert("network_identity".into(), toml::Value::Table(identity));
    if peers.is_empty() {
        // A seed has no peer to dial, so it must listen for the
        // first connection. The config schema has no listener
        // default. The port 11010 default belongs to the
        // command-line launcher only. The embedded stack uses
        // its own port.
        //
        // Caveat: two seeds on one host contend for this port.
        // The bind happens after the start call returns, so the
        // second seed fails later. The start check of the join
        // reads that failure and turns it into a join error.
        config.insert(
            "listeners".into(),
            toml::Value::Array(vec![toml::Value::String(seed_listener())]),
        );
    } else {
        // The schema wants an array of peer tables, each with a
        // `uri` key. An array of strings fails to parse. The node
        // dials every URL of the list.
        let tables = peers
            .iter()
            .map(|url| {
                let mut peer = toml::map::Map::new();
                peer.insert("uri".into(), toml::Value::String(url.clone()));
                toml::Value::Table(peer)
            })
            .collect();
        config.insert("peer".into(), toml::Value::Array(tables));
        // A joiner dials out only. It binds no listener, so a
        // joiner and a seed can run on one host together.
        config.insert("listeners".into(), toml::Value::Array(Vec::new()));
    }
    match virtual_addr {
        // A CIDR or a plain address pins the virtual address.
        Some(addr) if addr != "auto" => {
            config.insert("ipv4".into(), toml::Value::String(addr.into()));
        }
        // "auto" asks for automatic assignment. The stack assigns
        // an address through its own DHCP mechanism, which stays
        // off by default.
        _ => {
            config.insert("dhcp".into(), toml::Value::Boolean(true));
        }
    }
    let mut flags = toml::map::Map::new();
    flags.insert("no_tun".into(), toml::Value::Boolean(true));
    flags.insert("use_smoltcp".into(), toml::Value::Boolean(true));
    // The stack binds every outgoing socket to the physical
    // interface when this flag stays at its default. That bind
    // makes a loopback dial time out.
    flags.insert("bind_device".into(), toml::Value::Boolean(false));
    if test_disable_p2p() {
        flags.insert("disable_p2p".into(), toml::Value::Boolean(true));
    }
    config.insert("flags".into(), toml::Value::Table(flags));
    config
}

impl EasytierNode {
    /// Start a new embedded EasyTier instance.
    ///
    /// `peers` holds the URLs that the instance dials, in order. An
    /// empty list makes the instance a seed with the seed listener.
    pub fn join(
        inst_name: &str,
        network_name: &str,
        secret: &str,
        peers: &[String],
        virtual_addr: Option<&str>,
    ) -> Result<Self, TransportError> {
        if inst_name.contains('\0') || network_name.contains('\0') || secret.contains('\0') {
            return Err(TransportError::Io {
                context: "easytier config".into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "input contains a NUL byte",
                ),
            });
        }

        let instance_id = new_instance_id()?;
        let config = instance_config(
            inst_name,
            &instance_id,
            network_name,
            secret,
            peers,
            virtual_addr,
        );

        let toml_str =
            toml::to_string(&toml::Value::Table(config)).map_err(|e| TransportError::Io {
                context: "serialize easytier config".into(),
                source: std::io::Error::other(e.to_string()),
            })?;

        // Run the instance start on a plain OS thread (the FFI calls
        // Runtime::block_on internally).
        let start_result = std::thread::spawn(move || {
            let c_cfg = CString::new(toml_str).map_err(|_| "NUL in config".to_string())?;
            let rc = unsafe { easytier_ffi::run_network_instance(c_cfg.as_ptr()) };
            if rc != 0 {
                // The FFI keeps the message on the failing thread, so
                // read it here.
                Err(last_ffi_error())
            } else {
                Ok(())
            }
        })
        .join()
        .map_err(|_| TransportError::Io {
            context: "start thread".into(),
            source: std::io::Error::other("thread panicked"),
        })?;

        if let Err(msg) = start_result {
            // The generic text applies only when the stack gave no
            // message.
            let detail = if msg.is_empty() {
                "the instance failed to start".to_string()
            } else {
                scrub_secret(&msg, secret)
            };
            return Err(TransportError::Io {
                context: "start easytier instance".into(),
                source: std::io::Error::other(detail),
            });
        }

        // The start call only spawns the startup task. A listener bind
        // or a config error lands in the info snapshot, not in the
        // return code. Wait for that answer before the session opens.
        if let Some(reason) = wait_for_start(inst_name, secret) {
            // Remove the failed instance so a later join can reuse the
            // instance name.
            delete_instance_sync(inst_name);
            return Err(TransportError::Io {
                context: "start easytier instance".into(),
                source: std::io::Error::other(reason),
            });
        }

        // Open the data-plane session.
        let c_name = CString::new(inst_name).map_err(|_| TransportError::Io {
            context: "session open".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"),
        })?;
        let mut session_handle: u64 = 0;
        let rc =
            unsafe { easytier_ffi::data_plane_session_open(c_name.as_ptr(), &mut session_handle) };
        if rc != 0 {
            // Read the FFI message on this thread, before any other
            // call replaces it.
            let msg = last_ffi_error();
            // Delete the orphaned instance.
            delete_instance_sync(inst_name);
            let detail = if msg.is_empty() {
                "session open failed".to_string()
            } else {
                scrub_secret(&msg, secret)
            };
            return Err(TransportError::Io {
                context: "open data-plane session".into(),
                source: std::io::Error::other(detail),
            });
        }

        let session = Arc::new(SessionState {
            handle: session_handle,
            pending: Mutex::new(HashMap::new()),
            closing: std::sync::atomic::AtomicBool::new(false),
        });

        if let Err(e) = spawn_completion_dispatcher(Arc::clone(&session)) {
            // Close the session and delete the instance so neither leaks.
            easytier_ffi::data_plane_session_close(session_handle);
            delete_instance_sync(inst_name);
            return Err(e);
        }

        Ok(Self {
            inst_name: inst_name.to_string(),
            instance_id,
            session,
            secret: secret.to_string(),
            close_started: std::sync::atomic::AtomicBool::new(false),
            peer_observers: Mutex::new(Vec::new()),
            peer_read_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }
}

/// A new random instance identifier, in the form of a version 4 UUID.
fn new_instance_id() -> Result<[u8; 16], TransportError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|error| TransportError::Io {
        context: "easytier instance identifier".into(),
        source: std::io::Error::other(error.to_string()),
    })?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}

/// The text form of a UUID: 8-4-4-4-12 hexadecimal digits.
fn uuid_text(id: &[u8; 16]) -> String {
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Map the collected instance info to the state of the node.
fn state_from_info(info: &serde_json::Value, secret: &str) -> StackState {
    // The instance runs its start task after the start call returns, so
    // a start failure reaches the caller only here.
    if let Some(reason) = error_from_info(info, secret) {
        return StackState::Error(reason);
    }
    // The stack adds a route for every reachable peer. An empty route
    // table means the node still looks for the network. A node that is
    // not running yet reports no route either. The run flag therefore
    // needs no branch of its own.
    let routed = info
        .get("routes")
        .and_then(|v| v.as_array())
        .is_some_and(|routes| !routes.is_empty());
    if routed {
        StackState::Joined
    } else {
        StackState::Joining
    }
}

/// Give the sink one update per route notice of the node.
///
/// Each message on `notices` is one peer notice of the core. The core
/// gives the notices of every instance in the process. Only a notice that
/// names `instance_id` belongs to the node. A route notice of the node
/// carries a copy of its route list. The call builds the rows and the
/// state of one update from that copy. A later list thus never stands
/// in for an earlier notice. The latency of each row comes from `read_live`,
/// the live read of the node, through [`with_live_latency`]. Other
/// notices give no update: the peer rows come from the route list. The
/// call returns when every sender of `notices` is gone. It blocks, so a
/// caller runs it on its own thread.
fn follow_notices(
    notices: &std::sync::mpsc::Receiver<easytier_core::events::PeerNotice>,
    instance_id: [u8; 16],
    sink: &PeerSink,
    read_live: &dyn Fn() -> Option<serde_json::Value>,
) {
    for notice in notices.iter() {
        if notice.instance_id != instance_id {
            continue;
        }
        if let easytier_core::events::PeerNoticeKind::RoutesChanged(routes) = &notice.kind {
            let live = read_live();
            sink.send(with_live_latency(update_from_routes(routes), live.as_ref()));
        }
    }
}

impl NetworkStack for EasytierNode {
    fn state_sync(&self) -> StackState {
        match collect_info_sync(&self.inst_name) {
            Some(info) => state_from_info(&info, &self.secret),
            None => StackState::Joining,
        }
    }

    /// Follow the peer notices of the node.
    ///
    /// The core gives every peer notice of every instance in the process
    /// to its observers. A route notice carries a copy of the route list.
    /// A new observer first gets the last list of each running instance.
    /// A thread turns each route notice of this node into one update for
    /// the sink. The rows come from the notice. The latency of each row
    /// comes from a live read of the node, as in `network peers`. The
    /// close of the node drops the observer. The thread then ends.
    fn watch_peers(&self, sink: PeerSink) -> bool {
        // The core sends each notice into the channel of the observer. A
        // send never blocks a core task.
        let (observer, notices) = easytier_core::events::observe_peer_notices();
        let instance_id = self.instance_id;
        let inst_name = self.inst_name.clone();
        let spawned = std::thread::Builder::new()
            .name("et-peers".into())
            .spawn(move || {
                follow_notices(&notices, instance_id, &sink, &|| {
                    collect_info_sync(&inst_name)
                });
            });
        let Ok(thread) = spawned else {
            return false;
        };
        self.peer_observers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(PeerWatch { observer, thread });
        true
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        let info = match collect_info_sync(&self.inst_name) {
            Some(v) => v,
            None => return Vec::new(),
        };
        // The node reports its own address under my_node_info.
        info.pointer("/my_node_info/virtual_ipv4")
            .and_then(inet_to_ip)
            .into_iter()
            .collect()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        match collect_info_sync(&self.inst_name) {
            Some(info) => peers_from_info(&info),
            None => Vec::new(),
        }
    }

    /// Read the peers with a bound on the wait for the instance info.
    ///
    /// The info read runs on its own OS thread. At the bound the call
    /// returns `None` and leaves the thread to end alone. While that
    /// thread runs, a later call returns `None` at once. A read that
    /// ends in time gives the rows of [`NetworkStack::peers_sync`].
    fn peers_within(&self, bound: std::time::Duration) -> Option<Vec<OverlayPeer>> {
        let name = self.inst_name.clone();
        read_once(&self.peer_read_active, bound, move || read_info(&name))
            .map(|info| info.map(|info| peers_from_info(&info)).unwrap_or_default())
    }

    fn status_detail(&self) -> Option<serde_json::Value> {
        collect_info_sync(&self.inst_name)
    }

    /// The dial state of each configured peer URL.
    ///
    /// The status comes from the connector list of the instance. The
    /// cause of a URL that is not connected comes from the event
    /// journal. It is the newest connect error of that URL.
    fn peer_dials_sync(&self) -> Vec<crate::stack::PeerDial> {
        let Some(reply) = list_connectors_sync(&self.inst_name) else {
            return Vec::new();
        };
        let rows = connector_rows(&reply);
        if rows.is_empty() {
            return Vec::new();
        }
        let events = collect_info_sync(&self.inst_name)
            .map(|info| journal_events(&info))
            .unwrap_or_default();
        rows.into_iter()
            .map(|(url, status)| {
                let cause = if status == "connected" {
                    None
                } else {
                    newest_connect_error(&events, &url)
                };
                crate::stack::PeerDial { url, status, cause }
            })
            .collect()
    }

    /// Report whether the close of the node started.
    ///
    /// The close sets the mark before it closes the data-plane session.
    /// An accept that the close ended therefore always finds the mark.
    fn is_closed(&self) -> bool {
        self.close_started
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn dial(&self, addr: &str, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let addr = addr.to_string();
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            let peer_addr = parse_ipv4_addr(&addr, port)?;
            // Hold the pending-map mutex across submit and register so a
            // fast completion from the dispatcher cannot arrive before
            // the entry exists. The dispatcher takes the same mutex to
            // deliver completions, so it waits for the insert. No await
            // exists under this lock, so holding a std::sync::Mutex is
            // safe.
            let mut op_id: u64 = 0;
            {
                let mut map = session.pending.lock().map_err(|_| TransportError::Io {
                    context: "pending lock".into(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_connect_submit(
                        session.handle,
                        peer_addr,
                        30_000,
                        &mut op_id,
                    )
                };
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: "tcp connect submit".into(),
                        source: std::io::Error::other("submit failed"),
                    });
                }
                map.insert(
                    op_id,
                    PendingOp {
                        result: None,
                        waker: None,
                        done: false,
                    },
                );
            }

            let guard = OpGuard::new(session.handle, op_id);
            let mut oc = OpFuture::new(Arc::clone(&session), guard).await;
            if oc.comp.status != 0 {
                return Err(TransportError::Io {
                    context: "tcp connect".into(),
                    source: std::io::Error::other("connect failed"),
                });
            }

            let mut stream: u64 = 0;
            let mut la = DataPlaneSocketAddr::default();
            let mut pa = DataPlaneSocketAddr::default();
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_connect_result_take(
                    session.handle,
                    op_id,
                    &mut stream,
                    &mut la,
                    &mut pa,
                )
            };
            if rc != 0 {
                return Err(TransportError::Io {
                    context: "tcp connect result".into(),
                    source: std::io::Error::other("result take failed"),
                });
            }
            oc.guard.defuse();

            Ok(Box::new(DataPlaneStream::new(session, stream)) as Box<dyn crate::Connection>)
        })
    }

    /// Accept one inbound connection of the node.
    ///
    /// The data plane names the peer of the accepted connection. The
    /// result therefore carries the virtual address of that peer.
    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::AcceptResult> {
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            let mut bind_op: u64 = 0;
            {
                let mut map = session.pending.lock().map_err(|_| TransportError::Io {
                    context: "pending lock".into(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_bind_submit(
                        session.handle,
                        port,
                        30_000,
                        &mut bind_op,
                    )
                };
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: "tcp bind submit".into(),
                        source: std::io::Error::other("bind submit failed"),
                    });
                }
                map.insert(
                    bind_op,
                    PendingOp {
                        result: None,
                        waker: None,
                        done: false,
                    },
                );
            }
            let bind_guard = OpGuard::new(session.handle, bind_op);
            let mut bind_oc = OpFuture::new(Arc::clone(&session), bind_guard).await;
            if bind_oc.comp.status != 0 {
                return Err(TransportError::Io {
                    context: "tcp bind".into(),
                    source: std::io::Error::other("bind failed"),
                });
            }
            let mut listener: u64 = 0;
            let mut la = DataPlaneSocketAddr::default();
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_bind_result_take(
                    session.handle,
                    bind_op,
                    &mut listener,
                    &mut la,
                )
            };
            if rc != 0 {
                return Err(TransportError::Io {
                    context: "tcp bind result".into(),
                    source: std::io::Error::other("bind result failed"),
                });
            }
            bind_oc.guard.defuse();

            // Guard the listener immediately so a poisoned lock or a
            // cancelled future closes it.
            let mut lg = ListenerGuard::new(session.handle, listener);

            let mut accept_op: u64 = 0;
            {
                let mut map = session.pending.lock().map_err(|_| TransportError::Io {
                    context: "pending lock".into(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_accept_submit(
                        session.handle,
                        listener,
                        u64::MAX,
                        &mut accept_op,
                    )
                };
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: "tcp accept submit".into(),
                        source: std::io::Error::other("accept submit failed"),
                    });
                }
                map.insert(
                    accept_op,
                    PendingOp {
                        result: None,
                        waker: None,
                        done: false,
                    },
                );
            }
            let accept_guard = OpGuard::new(session.handle, accept_op);
            let mut accept_oc = OpFuture::new(Arc::clone(&session), accept_guard).await;
            // Close the listener now that accept completed.
            lg.defuse();
            easytier_ffi::data_plane_resource_close(session.handle, listener);
            if accept_oc.comp.status != 0 {
                return Err(TransportError::Io {
                    context: "tcp accept".into(),
                    source: std::io::Error::other("accept failed"),
                });
            }

            let mut stream: u64 = 0;
            let mut la2 = DataPlaneSocketAddr::default();
            let mut pa = DataPlaneSocketAddr::default();
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_accept_result_take(
                    session.handle,
                    accept_op,
                    &mut stream,
                    &mut la2,
                    &mut pa,
                )
            };
            if rc != 0 {
                return Err(TransportError::Io {
                    context: "tcp accept result".into(),
                    source: std::io::Error::other("accept result failed"),
                });
            }
            accept_oc.guard.defuse();

            Ok(crate::stack::OverlayAccept {
                conn: Box::new(DataPlaneStream::new(session, stream)) as Box<dyn crate::Connection>,
                peer_address: socket_addr_ip(&pa),
            })
        })
    }

    /// Close the node on a blocking thread.
    ///
    /// The instance delete waits for the shutdown of the instance. It
    /// runs on a plain OS thread, and this call waits for that thread.
    /// The call therefore blocks its own thread for as long as the
    /// shutdown needs. A tokio worker must not carry it, so the call
    /// runs on a blocking thread. The caller can then bound its wait
    /// with a timeout.
    ///
    /// The call marks the node right before it starts the blocking
    /// close. A caller that gives up at its own deadline then drops
    /// the node. The drop leaves the close to the blocking thread.
    ///
    /// The mark stands inside the returned future. A caller that
    /// drops that future without a poll therefore leaves no mark. The
    /// drop of the node then runs the close itself.
    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        let inst_name = self.inst_name.clone();
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            self.close_started
                .store(true, std::sync::atomic::Ordering::Release);
            // The peer watches end with their observers. The join of
            // each thread waits for the drain of its channel, so no
            // report comes after this close.
            let watches = std::mem::take(
                &mut *self
                    .peer_observers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let closed = tokio::task::spawn_blocking(move || {
                for watch in watches {
                    drop(watch.observer);
                    let _ = watch.thread.join();
                }
                close_node_resources(&inst_name, &session)
            })
            .await;
            if let Err(e) = closed {
                // The blocking task did not finish the close: it
                // panicked, or the runtime stopped before the task
                // ran. The mark stays. The instance leaks by design.
                // A second close from the drop of the node would block
                // the thread of that drop. It could also run beside
                // the first close.
                lptr_log::emit!(target: "lptr::easytier", lptr_log::catalog::NODE_CLOSE_STOPPED, error = e);
            }
        })
    }
}

impl Drop for EasytierNode {
    /// Close a node that the close call never reached.
    ///
    /// [`NetworkStack::close`] is the ordinary path of a node of the
    /// service. This drop is the backstop for every other path. Two
    /// such paths are a node that no registry took, and a node of a
    /// startup that failed. It runs the close on the thread of the
    /// drop. A drop cannot wait for a blocking task, so it takes the
    /// block itself.
    ///
    /// A close that is in flight owns the node. The drop then returns
    /// at once. A second close would otherwise block the thread of the
    /// drop for the full close. The deadline of the caller would then
    /// count for nothing.
    fn drop(&mut self) {
        if self
            .close_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        close_node_resources(&self.inst_name, &self.session);
    }
}

/// Close the data-plane session of one node, then delete its instance.
///
/// The closing flag stops the completion dispatcher and every stream.
/// The wake call then gives every pending operation an error. No
/// future then waits for a completion that the session will never
/// send.
///
/// The function blocks its thread. The instance delete runs on a plain
/// OS thread, and this function waits for that thread. A second call
/// for the same node finds no session and no instance, and it leaves
/// both.
fn close_node_resources(inst_name: &str, session: &SessionState) {
    session
        .closing
        .store(true, std::sync::atomic::Ordering::Release);
    session.wake_all_pending();
    easytier_ffi::data_plane_session_close(session.handle);
    // The test hook of the shutdown bound. It holds this thread, so
    // the close of the node runs past the deadline of the service.
    crate::stack::hold_close_for_test();
    delete_instance_sync(inst_name);
}

// ---------------------------------------------------------------------------
// OpGuard: RAII free for submitted operations
// ---------------------------------------------------------------------------

/// Frees the operation handle on drop. Call `defuse` after a
/// successful result-take to prevent the double free.
struct OpGuard {
    session_handle: u64,
    op_id: u64,
    active: bool,
}

impl OpGuard {
    fn new(session_handle: u64, op_id: u64) -> Self {
        Self {
            session_handle,
            op_id,
            active: true,
        }
    }

    /// Prevent the destructor from freeing the operation.
    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        if self.active {
            easytier_ffi::data_plane_operation_free(self.session_handle, self.op_id);
        }
    }
}

/// Closes a bound listener on drop. Call `defuse` after a successful
/// accept to prevent the close.
struct ListenerGuard {
    session_handle: u64,
    listener: u64,
    active: bool,
}

impl ListenerGuard {
    fn new(session_handle: u64, listener: u64) -> Self {
        Self {
            session_handle,
            listener,
            active: true,
        }
    }

    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        if self.active {
            easytier_ffi::data_plane_resource_close(self.session_handle, self.listener);
        }
    }
}

// ---------------------------------------------------------------------------
// OpFuture
// ---------------------------------------------------------------------------

struct OpFuture {
    session: Arc<SessionState>,
    guard: OpGuard,
    completed: bool,
}

impl OpFuture {
    fn new(session: Arc<SessionState>, guard: OpGuard) -> Self {
        Self {
            session,
            guard,
            completed: false,
        }
    }
}

impl std::future::Future for OpFuture {
    type Output = OpCompletion;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.session.poll_op(self.guard.op_id, cx.waker()) {
            std::task::Poll::Ready(comp) => {
                self.completed = true;
                // Take the guard out so the caller can defuse it
                // after a successful result-take.
                let mut g = OpGuard::new(0, 0);
                g.defuse(); // placeholder — will be replaced
                std::mem::swap(&mut self.guard, &mut g);
                std::task::Poll::Ready(OpCompletion { comp, guard: g })
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// The result of a completed operation: the completion status and the
/// guard that owns the FFI operation handle. Call `guard.defuse()`
/// after a successful result-take.
struct OpCompletion {
    comp: DataPlaneCompletion,
    guard: OpGuard,
}

impl Drop for OpFuture {
    fn drop(&mut self) {
        if !self.completed {
            // Cancel the in-flight operation. The guard handles the free.
            easytier_ffi::data_plane_operation_cancel(self.session.handle, self.guard.op_id);
            if let Ok(mut map) = self.session.pending.lock() {
                map.remove(&self.guard.op_id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DataPlaneStream
// ---------------------------------------------------------------------------

struct DataPlaneStream {
    session: Arc<SessionState>,
    stream: u64,
    closed: bool,
    read_op: Option<u64>,
    write_op: Option<u64>,
}

impl DataPlaneStream {
    fn new(session: Arc<SessionState>, stream: u64) -> Self {
        Self {
            session,
            stream,
            closed: false,
            read_op: None,
            write_op: None,
        }
    }
}

impl Drop for DataPlaneStream {
    fn drop(&mut self) {
        if !self.closed {
            if let Some(op) = self.read_op.take() {
                self.session.cancel_op(op);
            }
            if let Some(op) = self.write_op.take() {
                self.session.cancel_op(op);
            }
            easytier_ffi::data_plane_resource_close(self.session.handle, self.stream);
            self.closed = true;
        }
    }
}

impl tokio::io::AsyncRead for DataPlaneStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let op_id = match self.read_op {
            Some(op) => op,
            None => {
                let max_len = buf.remaining().min(65535) as u32;
                let mut op: u64 = 0;
                // Hold the pending-map mutex across submit and insert
                // so a fast completion waits for registration.
                let mut map = match self.session.pending.lock() {
                    Ok(m) => m,
                    Err(_) => {
                        return std::task::Poll::Ready(Err(std::io::Error::other("lock poisoned")));
                    }
                };
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_read_submit(
                        self.session.handle,
                        self.stream,
                        max_len,
                        &mut op,
                    )
                };
                if rc != 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "read submit failed",
                    )));
                }
                map.insert(
                    op,
                    PendingOp {
                        result: None,
                        waker: None,
                        done: false,
                    },
                );
                drop(map);
                self.read_op = Some(op);
                op
            }
        };
        match self.session.poll_op(op_id, cx.waker()) {
            std::task::Poll::Ready(comp) => {
                self.read_op = None;
                if comp.status != 0 {
                    easytier_ffi::data_plane_operation_free(self.session.handle, op_id);
                    return std::task::Poll::Ready(Err(std::io::Error::other("read failed")));
                }
                let mut size: u32 = 0;
                let rc = unsafe {
                    easytier_ffi::data_plane_result_size(self.session.handle, op_id, &mut size)
                };
                if rc != 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "result size failed",
                    )));
                }
                let mut tmp = vec![0u8; size as usize];
                let mut out_len: u32 = 0;
                let mut out_eof = false;
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_read_result_take(
                        self.session.handle,
                        op_id,
                        tmp.as_mut_ptr(),
                        tmp.len() as u32,
                        &mut out_len,
                        &mut out_eof,
                    )
                };
                if rc != 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "read result take failed",
                    )));
                }
                let n = out_len as usize;
                if n == 0 && out_eof {
                    return std::task::Poll::Ready(Ok(()));
                }
                buf.put_slice(&tmp[..n]);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for DataPlaneStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let op_id = match self.write_op {
            Some(op) => op,
            None => {
                let mut op: u64 = 0;
                // Hold the pending-map mutex across submit and insert
                // so a fast completion waits for registration.
                let mut map = match self.session.pending.lock() {
                    Ok(m) => m,
                    Err(_) => {
                        return std::task::Poll::Ready(Err(std::io::Error::other("lock poisoned")));
                    }
                };
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_write_submit(
                        self.session.handle,
                        self.stream,
                        data.as_ptr(),
                        data.len() as u32,
                        &mut op,
                    )
                };
                if rc != 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "write submit failed",
                    )));
                }
                map.insert(
                    op,
                    PendingOp {
                        result: None,
                        waker: None,
                        done: false,
                    },
                );
                drop(map);
                self.write_op = Some(op);
                op
            }
        };
        match self.session.poll_op(op_id, cx.waker()) {
            std::task::Poll::Ready(comp) => {
                self.write_op = None;
                if comp.status != 0 {
                    easytier_ffi::data_plane_operation_free(self.session.handle, op_id);
                    return std::task::Poll::Ready(Err(std::io::Error::other("write failed")));
                }
                let mut written: u32 = 0;
                let rc = unsafe {
                    easytier_ffi::data_plane_tcp_write_result_take(
                        self.session.handle,
                        op_id,
                        &mut written,
                    )
                };
                if rc != 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "write result take failed",
                    )));
                }
                std::task::Poll::Ready(Ok(written as usize))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.closed {
            if let Some(op) = self.read_op.take() {
                self.session.cancel_op(op);
            }
            if let Some(op) = self.write_op.take() {
                self.session.cancel_op(op);
            }
            easytier_ffi::data_plane_resource_close(self.session.handle, self.stream);
            self.closed = true;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Render the IP of a data-plane address, without its port.
///
/// The data plane writes the family in every address that it hands
/// back. Family 4 holds an IPv4 address in the first four bytes.
/// Family 6 holds an IPv6 address in all sixteen. Every other value is
/// an address that this build does not know, and it gives `None`.
fn socket_addr_ip(addr: &DataPlaneSocketAddr) -> Option<String> {
    match addr.family {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&addr.address[..4]);
            Some(std::net::Ipv4Addr::from(octets).to_string())
        }
        6 => Some(std::net::Ipv6Addr::from(addr.address).to_string()),
        _ => None,
    }
}

fn parse_ipv4_addr(addr: &str, port: u16) -> Result<DataPlaneSocketAddr, TransportError> {
    let ip: std::net::Ipv4Addr = addr.parse().map_err(|_| TransportError::Io {
        context: "parse address".into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid IPv4"),
    })?;
    let octets = ip.octets();
    let mut address = [0u8; 16];
    address[..4].copy_from_slice(&octets);
    Ok(DataPlaneSocketAddr {
        family: 4,
        port,
        address,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        EasytierNode, SEED_PORT, collect_info_sync, connector_request, connector_rows,
        follow_notices, instance_config, newest_connect_error, one_line_cause, peers_from_info,
        read_once, relayed_latency_ms, run_on_thread, scrub_secret, test_seed_port,
        update_from_routes,
    };
    use crate::stack::{NetworkStack, OverlayPeer, PathKind, PeerSink, PeerUpdate, StackState};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    /// The instance name of the close mark test.
    const CLOSE_MARK_INSTANCE: &str = "lptr-close-mark-test";

    /// A node runs one bounded peer read at a time.
    ///
    /// The first read stalls past its bound and gives `None`. Its worker
    /// still runs, so a second read gives `None` at once and starts no
    /// worker. After the first worker ends, a third read gives its
    /// result.
    ///
    /// Falsification: let `read_once` clear the mark when the wait of
    /// the caller ends, not when the worker ends. The second read then
    /// starts a worker and gives its result. The mark, the `None`, and
    /// the worker count assertions go RED.
    #[test]
    fn a_stalled_peer_read_blocks_a_second_worker_until_it_ends() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let active = Arc::new(AtomicBool::new(false));
        let workers = Arc::new(AtomicUsize::new(0));
        let (release, stalled) = mpsc::channel::<()>();

        let count = Arc::clone(&workers);
        let first = read_once(&active, Duration::from_millis(100), move || {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = stalled.recv_timeout(Duration::from_secs(10));
            1
        });
        assert_eq!(first, None, "the stalled read gives no result");
        assert!(active.load(Ordering::SeqCst), "the worker still runs");

        let count = Arc::clone(&workers);
        let start = Instant::now();
        let second = read_once(&active, Duration::from_secs(5), move || {
            count.fetch_add(1, Ordering::SeqCst);
            2
        });
        let elapsed = start.elapsed();
        assert_eq!(
            second, None,
            "a read beside a running worker gives no result"
        );
        assert!(
            elapsed < Duration::from_millis(50),
            "the second read returns at once, took {elapsed:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(workers.load(Ordering::SeqCst), 1, "no second worker starts");

        release.send(()).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while active.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !active.load(Ordering::SeqCst),
            "the worker clears the mark at its end"
        );
        assert_eq!(
            read_once(&active, Duration::from_secs(5), || 3),
            Some(3),
            "a read after the end of the worker gives its result"
        );
        assert!(
            !active.load(Ordering::SeqCst),
            "the read in time clears the mark"
        );
    }

    /// The bounded wait of a blocking read ends at its bound.
    ///
    /// A read that sleeps past the bound gives `None` at the bound, not
    /// at its end. Its later result never reaches the caller: the send
    /// fails, and the value drops on the thread. A read that ends in
    /// time gives its result.
    ///
    /// Falsification: make `run_on_thread` wait with `recv()` also when
    /// a bound is set. The call then returns after the read, with the
    /// result, and the elapsed and the `None` assertions go RED.
    #[test]
    fn a_bounded_read_returns_at_its_bound_and_drops_the_late_result() {
        /// A result that records its drop.
        struct Late(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Late {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        let bound = Duration::from_millis(200);
        let start = Instant::now();
        let result = run_on_thread(Some(bound), move || {
            std::thread::sleep(Duration::from_secs(2));
            Late(flag)
        });
        let elapsed = start.elapsed();
        assert!(result.is_none(), "a late read gives no result");
        assert!(
            elapsed < Duration::from_secs(1),
            "the wait ends at the bound, took {elapsed:?}"
        );
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "the read still runs at the bound"
        );
        let wait_end = Instant::now() + Duration::from_secs(10);
        while !dropped.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < wait_end {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "the late result drops on the thread"
        );

        assert_eq!(
            run_on_thread(Some(Duration::from_secs(5)), || 7),
            Some(7),
            "a read in time gives its result"
        );
        assert_eq!(run_on_thread(None, || 8), Some(8), "no bound waits");
    }

    /// A close future that no caller polls leaves the close to the
    /// drop.
    ///
    /// The close call marks the node, and the drop of the node then
    /// leaves the close alone. The mark stands inside the returned
    /// future. A caller that drops that future without a poll
    /// therefore leaves no mark behind. The drop of the node then
    /// closes it.
    ///
    /// The node of this test dials a port that no peer answers. It
    /// binds no listener, so it needs no port of its own.
    ///
    /// Falsification: move the `close_started.store(true, ...)` call
    /// of `EasytierNode::close` out of the async block, in front of
    /// `Box::pin`. The drop then finds the mark, it deletes nothing,
    /// and the instance stays.
    #[test]
    fn an_unpolled_close_future_leaves_the_close_to_the_drop() {
        let node = EasytierNode::join(
            CLOSE_MARK_INSTANCE,
            "lptr-close-mark-net",
            "the-secret-of-the-close-mark-test",
            &["tcp://127.0.0.1:1".to_string()],
            Some("198.51.100.9"),
        )
        .expect("the instance must start");
        assert!(
            collect_info_sync(CLOSE_MARK_INSTANCE).is_some(),
            "the new node must hold one instance"
        );

        // The future never reaches its first poll.
        let close = node.close();
        drop(close);
        assert!(
            collect_info_sync(CLOSE_MARK_INSTANCE).is_some(),
            "a close future without a poll must delete no instance"
        );

        drop(node);
        assert!(
            collect_info_sync(CLOSE_MARK_INSTANCE).is_none(),
            "the drop must delete the instance of an unpolled close future"
        );
    }

    /// One route notice of one instance with the given addresses.
    fn route_notice(instance: u8, addresses: &[[u8; 4]]) -> easytier_core::events::PeerNotice {
        easytier_core::events::PeerNotice {
            instance_id: [instance; 16],
            network_name: "net".to_string(),
            kind: easytier_core::events::PeerNoticeKind::RoutesChanged(
                addresses
                    .iter()
                    .enumerate()
                    .map(|(index, address)| easytier_core::events::PeerRoute {
                        peer_id: index as u32 + 2,
                        hostname: format!("node-{}", address[3]),
                        ipv4_addr: Some(std::net::Ipv4Addr::from(*address)),
                        cost: 1,
                        public_server: false,
                        next_hop_peer_id: index as u32 + 2,
                        path_latency_latency_first: None,
                    })
                    .collect(),
            ),
        }
    }

    /// Each route notice of the node gives one update, built from the
    /// list that the notice carries. A burst with no wait between the
    /// notices keeps every list: an add and then a remove give both
    /// updates. Other notices and other instances of the same network
    /// give none. The end of the notices ends the follower.
    ///
    /// Falsification: skip the `send` call in `follow_notices`. The
    /// update list stays empty and goes RED. Or drop the instance check
    /// in `follow_notices`, the filter of the production watch. The list
    /// of the other instance then reaches the sink, and the case goes RED.
    #[test]
    fn each_route_notice_gives_one_update_with_its_own_list() {
        let (sender, notices) = mpsc::channel();
        let updates = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&updates);
        let sink = PeerSink::new(move |update: PeerUpdate| {
            let addresses: Vec<String> =
                update.peers.into_iter().map(|peer| peer.address).collect();
            seen.lock()
                .expect("the updates")
                .push((update.state, addresses));
        });
        // The whole burst waits in the channel before the follower runs.
        let burst = [
            route_notice(1, &[]),
            easytier_core::events::PeerNotice {
                instance_id: [1; 16],
                network_name: "net".to_string(),
                kind: easytier_core::events::PeerNoticeKind::PeerAdded(2),
            },
            route_notice(1, &[[198, 51, 100, 2]]),
            route_notice(2, &[[198, 51, 100, 9]]),
            route_notice(1, &[]),
        ];
        for notice in burst {
            sender.send(notice).expect("a notice");
        }
        drop(sender);
        follow_notices(&notices, [1; 16], &sink, &|| None);
        assert_eq!(
            *updates.lock().expect("the updates"),
            [
                (StackState::Joining, Vec::<String>::new()),
                (StackState::Joined, vec!["198.51.100.2".to_string()]),
                (StackState::Joining, Vec::new()),
            ],
            "one update per route notice of the node, in order"
        );
    }

    /// A new instance identifier is a version 4 UUID, and its text form
    /// has the five groups of a UUID.
    #[test]
    fn an_instance_identifier_is_a_random_uuid() {
        let first = super::new_instance_id().expect("an identifier");
        let second = super::new_instance_id().expect("an identifier");
        assert_ne!(first, second, "two identifiers differ");
        assert_eq!(first[6] >> 4, 4, "version 4");
        assert_eq!(first[8] >> 6, 2, "the RFC variant");
        assert_eq!(
            super::uuid_text(&[0xab; 16]),
            "abababab-abab-abab-abab-abababababab"
        );
    }

    /// The instance name of the seed of the peer watch test.
    const WATCH_SEED_INSTANCE: &str = "lptr-peer-watch-seed";
    /// The instance name of the joiner of the peer watch test.
    const WATCH_JOIN_INSTANCE: &str = "lptr-peer-watch-joiner";
    /// The virtual address of the joiner of the peer watch test.
    const WATCH_JOIN_ADDR: &str = "198.51.100.32";

    /// The peer watch of a seed shows a joiner come and go.
    ///
    /// Two nodes of one network run in this process. The seed listens on
    /// the port of every seed. The watch of the seed must report the
    /// joiner after its join and must drop it after its close. The case
    /// reads only what the watch reports. It never reads the node.
    ///
    /// The close must also wait for the end of the watch thread. The
    /// sink holds an end mark. The thread drops the sink as its last
    /// act, and the drop of the mark takes 2 s. The mark must be set
    /// when the close returns.
    ///
    /// Falsification: drop the thread handle in `close` in place of
    /// the join. The close then returns before the mark, and the mark
    /// assertion goes RED.
    #[test]
    fn lan_peer_watch_follows_a_join_and_a_leave() {
        /// The last act of the watch thread: a slow drop that sets a flag.
        struct EndMark(Arc<std::sync::atomic::AtomicBool>);

        impl Drop for EndMark {
            fn drop(&mut self) {
                std::thread::sleep(Duration::from_secs(2));
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        let seed = EasytierNode::join(
            WATCH_SEED_INSTANCE,
            "lptr-peer-watch-net",
            "the-secret-of-the-peer-watch-test",
            &[],
            Some("198.51.100.31"),
        )
        .expect("the seed must start");
        let (sender, updates) = mpsc::channel::<Vec<String>>();
        let sender = Mutex::new(sender);
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mark = EndMark(Arc::clone(&ended));
        assert!(
            seed.watch_peers(PeerSink::new(move |update: PeerUpdate| {
                let _ = &mark;
                let addresses = update.peers.into_iter().map(|peer| peer.address).collect();
                let _ = sender.lock().expect("the sender").send(addresses);
            })),
            "the node offers a peer watch"
        );
        let joiner = EasytierNode::join(
            WATCH_JOIN_INSTANCE,
            "lptr-peer-watch-net",
            "the-secret-of-the-peer-watch-test",
            &[format!(
                "tcp://127.0.0.1:{}",
                test_seed_port().unwrap_or(SEED_PORT)
            )],
            Some(WATCH_JOIN_ADDR),
        )
        .expect("the joiner must start");
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let peers = updates
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("the watch reports the joiner; seen {seen:?}"));
            let found = peers.iter().any(|address| address == WATCH_JOIN_ADDR);
            seen.push(peers);
            if found {
                break;
            }
        }

        drop(joiner);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let peers = updates
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("the watch drops the joiner; seen {seen:?}"));
            let gone = !peers.iter().any(|address| address == WATCH_JOIN_ADDR);
            seen.push(peers);
            if gone {
                break;
            }
        }

        // The close joins the thread of the watch. No report therefore
        // comes after the close returns. The case drains the reports of
        // the close, and the channel then stays quiet.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime of the close");
        runtime.block_on(seed.close());
        assert!(
            ended.load(std::sync::atomic::Ordering::Acquire),
            "the close waits for the end of the watch thread"
        );
        while updates.try_recv().is_ok() {}
        assert!(
            updates.recv_timeout(Duration::from_millis(500)).is_err(),
            "no report comes after the close"
        );
        drop(seed);
    }

    /// The instance name of the seed of the connector list test.
    const DIAL_SEED_INSTANCE: &str = "lptr-dial-seed";
    /// The instance name of the joiner of the connector list test.
    const DIAL_JOIN_INSTANCE: &str = "lptr-dial-joiner";

    /// The connector list of a joiner names the seed URL as connected.
    ///
    /// Two nodes of one network run in this process. The joiner dials
    /// the seed URL and an unreachable URL. The dial state of the
    /// joiner must read `connected` for the seed URL within 30 s. The
    /// unreachable URL must read `connecting` or `disconnected` with a
    /// cause within the same bound. The case pins the live form of
    /// the management call. A wrong request or reply form gives no
    /// row at all.
    #[test]
    fn lan_the_connector_list_names_the_seed_url() {
        let seed = EasytierNode::join(
            DIAL_SEED_INSTANCE,
            "lptr-dial-net",
            "the-secret-of-the-dial-test",
            &[],
            Some("198.51.100.41"),
        )
        .expect("the seed must start");
        let seed_url = format!("tcp://127.0.0.1:{}", test_seed_port().unwrap_or(SEED_PORT));
        let dead_url = "tcp://192.0.2.1:21010".to_string();
        let joiner = EasytierNode::join(
            DIAL_JOIN_INSTANCE,
            "lptr-dial-net",
            "the-secret-of-the-dial-test",
            &[seed_url.clone(), dead_url.clone()],
            Some("198.51.100.42"),
        )
        .expect("the joiner must start");
        let deadline = Instant::now() + Duration::from_secs(30);
        let dials = loop {
            let dials = joiner.peer_dials_sync();
            let seed_connected = dials
                .iter()
                .any(|dial| dial.url == seed_url && dial.status == "connected");
            let dead_failed = dials.iter().any(|dial| {
                dial.url == dead_url && dial.status != "connected" && dial.cause.is_some()
            });
            if seed_connected && dead_failed {
                break dials;
            }
            assert!(
                Instant::now() < deadline,
                "the dial state of both URLs within 30 s: {dials:?}"
            );
            std::thread::sleep(Duration::from_millis(500));
        };
        let seed_dial = dials.iter().find(|dial| dial.url == seed_url).unwrap();
        assert_eq!(seed_dial.cause, None, "a connected URL carries no cause");
        drop(joiner);
        drop(seed);
    }

    /// The request of an instance call selects the instance by name.
    ///
    /// The form keeps the proto field names of the core. The choice
    /// arm `instance_selector` is a plain field with its `name`.
    #[test]
    fn the_connector_request_selects_the_instance_by_name() {
        let request = connector_request("lptr-x");
        assert_eq!(
            request,
            serde_json::json!({ "instance": { "instance_selector": { "name": "lptr-x" } } })
        );
    }

    /// The connector rows read the status words of the reply. A row
    /// without a status is connected, the default of the enum.
    #[test]
    fn the_connector_rows_read_the_status_words() {
        let reply = serde_json::json!({
            "connectors": [
                { "url": { "url": "tcp://a:1" } },
                { "url": { "url": "tcp://b:1" }, "status": "DISCONNECTED" },
                { "url": { "url": "tcp://c:1" }, "status": "CONNECTING" },
                { "status": "CONNECTED" },
            ]
        });
        assert_eq!(
            connector_rows(&reply),
            [
                ("tcp://a:1".to_string(), "connected".to_string()),
                ("tcp://b:1".to_string(), "disconnected".to_string()),
                ("tcp://c:1".to_string(), "connecting".to_string()),
            ]
        );
        assert!(connector_rows(&serde_json::json!({})).is_empty());
    }

    /// The cause of a URL is the error text of its newest connect
    /// error. The journal is the newest first. A URL without an error
    /// gives nothing.
    ///
    /// Falsification: search the journal from its end. The cause of
    /// the first URL then reads the older text, and the first
    /// assertion goes RED.
    #[test]
    fn the_dial_cause_is_the_newest_connect_error_of_the_url() {
        let event = |dst: &str, text: &str| {
            serde_json::json!({
                "time": "2026-10-17T10:00:00+00:00",
                "event": { "ConnectError": [dst, "V4", text] }
            })
            .to_string()
        };
        let events = vec![
            event("tcp://192.0.2.1:21010", "connection timed out"),
            serde_json::json!({ "time": "t", "event": { "Connecting": "tcp://a:1" } }).to_string(),
            event("tcp://192.0.2.1:21010", "connection refused"),
            event("tcp://198.51.100.1:21010", "the secret is wrong"),
        ];
        assert_eq!(
            newest_connect_error(&events, "tcp://192.0.2.1:21010").as_deref(),
            Some("connection timed out")
        );
        assert_eq!(
            newest_connect_error(&events, "tcp://198.51.100.1:21010/").as_deref(),
            Some("the secret is wrong"),
            "a trailing slash of the URL does not matter"
        );
        assert_eq!(newest_connect_error(&events, "tcp://a:1"), None);
    }

    /// A multi-line cause of the stack reads as one line.
    ///
    /// The samples are the journal texts of a refused connection and of
    /// a timeout. The refused text loses its line breaks and indents.
    /// The timeout text loses its outer quotes. A quote inside the
    /// text stays.
    ///
    /// Falsification: pass the text through unchanged in
    /// `newest_connect_error`. The first assertion goes RED.
    #[test]
    fn a_multi_line_cause_reads_as_one_line() {
        let refused = "IOError(\n    Os {\n        code: 111,\n        kind: ConnectionRefused,\n        message: \"Connection refused\",\n    },\n)";
        let timeout = "\"connect timeout after 1.999922265s\"";
        let event = |dst: &str, text: &str| {
            serde_json::json!({
                "time": "2026-10-17T10:00:00+00:00",
                "event": { "ConnectError": [dst, "V4", text] }
            })
            .to_string()
        };
        let events = vec![
            event("tcp://127.0.0.1:1", refused),
            event("tcp://192.0.2.1:21010", timeout),
        ];
        assert_eq!(
            newest_connect_error(&events, "tcp://127.0.0.1:1").as_deref(),
            Some(
                "IOError( Os { code: 111, kind: ConnectionRefused, message: \"Connection refused\", }, )"
            )
        );
        assert_eq!(
            newest_connect_error(&events, "tcp://192.0.2.1:21010").as_deref(),
            Some("connect timeout after 1.999922265s")
        );
        assert_eq!(one_line_cause("\""), "\"", "one quote alone stays");
    }

    /// Build one peer_route_pair fixture.
    fn route_entry(hostname: &str, addr: Option<u32>, public_server: bool) -> serde_json::Value {
        let mut route = serde_json::json!({
            "hostname": hostname,
            "cost": 1,
            "feature_flag": { "is_public_server": public_server },
        });
        if let Some(bits) = addr {
            route["ipv4_addr"] = serde_json::json!({
                "address": { "addr": bits },
                "network_length": 24,
            });
        }
        serde_json::json!({ "route": route, "peer": { "conns": [ { "conn_id": "c" } ] } })
    }

    /// A route of a network member becomes one peer row.
    #[test]
    fn peer_row_carries_the_route_data() {
        // 198.51.100.2 in big-endian integer form.
        let info = serde_json::json!({
            "peer_route_pairs": [route_entry("node-two", Some(3325256706), false)],
        });
        let rows = peers_from_info(&info);
        assert_eq!(rows.len(), 1, "one route must give one row: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
        assert_eq!(rows[0].address, "198.51.100.2");
        assert_eq!(rows[0].presence, "online");
    }

    /// A public server relays a foreign network. It is no peer, even
    /// with an address on the route.
    #[test]
    fn peer_rows_skip_a_public_server_and_a_route_without_an_address() {
        let info = serde_json::json!({
            "peer_route_pairs": [
                route_entry("relay", Some(3325256705), true),
                route_entry("no-address", None, false),
                route_entry("node-two", Some(3325256706), false),
            ],
        });
        let rows = peers_from_info(&info);
        assert_eq!(rows.len(), 1, "only the member must remain: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
    }

    /// The facts of one route entry of the snapshot fixture.
    struct RouteFacts {
        peer_id: u32,
        hostname: &'static str,
        addr: Option<u32>,
        cost: i64,
        next_hop: u32,
        latency_first: Option<i64>,
        public_server: bool,
        peer: serde_json::Value,
    }

    /// Build one `peer_route_pairs` entry in the proto JSON form.
    fn route_facts_entry(facts: RouteFacts) -> serde_json::Value {
        let mut route = serde_json::json!({
            "peer_id": facts.peer_id,
            "hostname": facts.hostname,
            "cost": facts.cost,
            "next_hop_peer_id": facts.next_hop,
            "feature_flag": { "is_public_server": facts.public_server },
        });
        if let Some(bits) = facts.addr {
            route["ipv4_addr"] = serde_json::json!({
                "address": { "addr": bits },
                "network_length": 24,
            });
        }
        if let Some(ms) = facts.latency_first {
            route["path_latency_latency_first"] = serde_json::json!(ms);
        }
        serde_json::json!({ "route": route, "peer": facts.peer })
    }

    /// The peer of a direct route: two connections, the default one at
    /// 3200 us. The proto JSON writes the `uint64` as a string.
    fn direct_peer() -> serde_json::Value {
        serde_json::json!({
            "conns": [
                { "conn_id": "00000001-0000-0002-0000-000300000004",
                  "stats": { "latency_us": "900" } },
                { "conn_id": "0000000a-0000-000b-0000-000c0000000d",
                  "stats": { "latency_us": "3200" } },
            ],
            "default_conn_id": { "part1": 10, "part2": 11, "part3": 12, "part4": 13 },
        })
    }

    /// The path fields of one row: the kind word, the relay, the latency.
    type PathFields<'a> = (Option<&'static str>, Option<&'a str>, Option<u32>);

    /// The path fields of one row.
    fn path_of(row: &OverlayPeer) -> PathFields<'_> {
        (
            row.path.map(PathKind::word),
            row.relay.as_deref(),
            row.latency_ms,
        )
    }

    /// The snapshot of a direct route, a relayed route, and the public
    /// server that relays. Two routes without a latency value follow.
    fn route_snapshot() -> serde_json::Value {
        serde_json::json!({ "peer_route_pairs": [
            route_facts_entry(RouteFacts { peer_id: 2, hostname: "direct-node", addr: Some(3325256706), cost: 1,
                next_hop: 2, latency_first: Some(7), public_server: false, peer: direct_peer() }),
            route_facts_entry(RouteFacts { peer_id: 3, hostname: "relayed-node", addr: Some(3325256707), cost: 2,
                next_hop: 9, latency_first: Some(41), public_server: false,
                peer: serde_json::json!({}) }),
            route_facts_entry(RouteFacts { peer_id: 9, hostname: "public-node", addr: Some(3325256709), cost: 1,
                next_hop: 9, latency_first: Some(20), public_server: true,
                peer: serde_json::json!({ "conns": [ { "conn_id": "c" } ] }) }),
            route_facts_entry(RouteFacts { peer_id: 4, hostname: "quiet-direct", addr: Some(3325256708), cost: 1,
                next_hop: 4, latency_first: None, public_server: false,
                peer: serde_json::json!({ "conns": [ { "conn_id": "c" } ] }) }),
            route_facts_entry(RouteFacts { peer_id: 5, hostname: "quiet-relayed", addr: Some(3325256710), cost: 3,
                next_hop: 9, latency_first: None, public_server: false,
                peer: serde_json::json!({}) }),
        ]})
    }

    /// A direct route reads `direct` with the latency of its default
    /// connection. A relayed route reads `relay` with the host name of
    /// the public server and the latency-first value. The public server
    /// is no row. A route without a value gives no latency.
    ///
    /// Falsification: take the lowest connection latency in
    /// `connection_latency_ms`, not the default one. The direct row then
    /// reads 0 and goes RED.
    #[test]
    fn path_and_latency_of_a_route_pair() {
        let rows = peers_from_info(&route_snapshot());
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "direct-node",
                "relayed-node",
                "quiet-direct",
                "quiet-relayed"
            ],
            "the public server is no row"
        );
        assert_eq!(path_of(&rows[0]), (Some("direct"), None, Some(3)));
        assert_eq!(
            path_of(&rows[1]),
            (Some("relay"), Some("public-node"), Some(41))
        );
        assert_eq!(path_of(&rows[2]), (Some("direct"), None, None));
        assert_eq!(
            path_of(&rows[3]),
            (Some("relay"), Some("public-node"), None)
        );
    }

    /// A relayed route names the host name of its next hop. The hop can
    /// be a member of the network.
    ///
    /// Falsification: read the relay name from the route itself in
    /// `peers_from_info`. The relayed row then names itself and goes RED.
    #[test]
    fn a_relayed_route_names_its_next_hop() {
        let info = serde_json::json!({ "peer_route_pairs": [
            route_facts_entry(RouteFacts { peer_id: 2, hostname: "hop-node", addr: Some(3325256706), cost: 1,
                next_hop: 2, latency_first: Some(2), public_server: false,
                peer: direct_peer() }),
            route_facts_entry(RouteFacts { peer_id: 3, hostname: "far-node", addr: Some(3325256707), cost: 2,
                next_hop: 2, latency_first: Some(5), public_server: false,
                peer: serde_json::json!({}) }),
            route_facts_entry(RouteFacts { peer_id: 4, hostname: "lost-hop", addr: Some(3325256708), cost: 2,
                next_hop: 77, latency_first: Some(5), public_server: false,
                peer: serde_json::json!({}) }),
        ]});
        let rows = peers_from_info(&info);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[1].name, "far-node");
        assert_eq!(
            path_of(&rows[1]),
            (Some("relay"), Some("hop-node"), Some(5))
        );
        assert_eq!(
            path_of(&rows[2]),
            (Some("relay"), None, Some(5)),
            "an unknown next hop gives no relay name"
        );
    }

    /// The route notice of the same routes gives the same path kinds
    /// and relay names. A relayed row takes the latency-first value. The
    /// notice holds no connection latency, so the direct row has none.
    ///
    /// Falsification: give every notice row the `direct` kind in
    /// `update_from_routes`. The relayed rows then go RED.
    #[test]
    fn a_route_notice_gives_the_path_and_the_relay() {
        let route = |peer_id, hostname: &str, last: u8, cost, next_hop, latency, public_server| {
            easytier_core::events::PeerRoute {
                peer_id,
                hostname: hostname.to_string(),
                ipv4_addr: Some(std::net::Ipv4Addr::new(198, 51, 100, last)),
                cost,
                public_server,
                next_hop_peer_id: next_hop,
                path_latency_latency_first: latency,
            }
        };
        let update = update_from_routes(&[
            route(2, "direct-node", 2, 1, 2, Some(7), false),
            route(3, "relayed-node", 3, 2, 9, Some(41), false),
            route(9, "public-node", 9, 1, 9, Some(20), true),
            route(5, "quiet-relayed", 10, 3, 9, None, false),
        ]);
        let rows: Vec<(String, PathFields<'_>)> = update
            .peers
            .iter()
            .map(|row| (row.name.clone(), path_of(row)))
            .collect();
        assert_eq!(
            rows,
            [
                ("direct-node".to_string(), (Some("direct"), None, None)),
                (
                    "relayed-node".to_string(),
                    (Some("relay"), Some("public-node"), Some(41))
                ),
                (
                    "quiet-relayed".to_string(),
                    (Some("relay"), Some("public-node"), None)
                ),
            ],
            "the notice rows of the three member routes"
        );
    }

    /// The update of a route notice takes the live latency of each row.
    ///
    /// The notice lists a direct peer with no latency. It also lists a
    /// relayed peer with 501, the placeholder of an unmeasured edge. A third row
    /// has no row in the live read. The live read is the route snapshot
    /// of `network peers`. The direct row then reads 3, and the relayed
    /// row reads 41, the values of `network peers`. The third row keeps
    /// the value of its notice. The kind and the relay stay those of the
    /// notice. A failed read keeps every value of the notice. The notice
    /// value of the relayed peer is then no value: 501 is a placeholder.
    ///
    /// Falsification: send `update_from_routes` alone in
    /// `follow_notices`. The direct row then reads no latency, and the
    /// first assertion goes RED.
    #[test]
    fn a_route_notice_takes_the_live_latency() {
        let route = |peer_id, last: u8, cost, next_hop, latency| easytier_core::events::PeerRoute {
            peer_id,
            hostname: format!("node-{last}"),
            ipv4_addr: Some(std::net::Ipv4Addr::new(198, 51, 100, last)),
            cost,
            public_server: false,
            next_hop_peer_id: next_hop,
            path_latency_latency_first: latency,
        };
        let notice = || easytier_core::events::PeerNotice {
            instance_id: [1; 16],
            network_name: "net".to_string(),
            kind: easytier_core::events::PeerNoticeKind::RoutesChanged(vec![
                route(2, 2, 1, 2, None),
                route(3, 3, 2, 2, Some(501)),
                route(6, 20, 2, 2, Some(9)),
            ]),
        };
        let follow = |read_live: &dyn Fn() -> Option<serde_json::Value>| {
            let (sender, notices) = mpsc::channel();
            sender.send(notice()).expect("a notice");
            drop(sender);
            let updates = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&updates);
            let sink = PeerSink::new(move |update: PeerUpdate| {
                seen.lock().expect("the updates").push(update);
            });
            follow_notices(&notices, [1; 16], &sink, read_live);
            let updates = updates.lock().expect("the updates");
            assert_eq!(updates.len(), 1, "one update per notice");
            updates[0]
                .peers
                .iter()
                .map(|row| {
                    (
                        row.address.clone(),
                        row.path.map(PathKind::word),
                        row.relay.clone(),
                        row.latency_ms,
                    )
                })
                .collect::<Vec<_>>()
        };
        let relay = Some("node-2".to_string());
        assert_eq!(
            follow(&|| Some(route_snapshot())),
            [
                ("198.51.100.2".to_string(), Some("direct"), None, Some(3)),
                (
                    "198.51.100.3".to_string(),
                    Some("relay"),
                    relay.clone(),
                    Some(41)
                ),
                (
                    "198.51.100.20".to_string(),
                    Some("relay"),
                    relay.clone(),
                    Some(9)
                ),
            ],
            "the live latency of each row"
        );
        assert_eq!(
            follow(&|| None),
            [
                ("198.51.100.2".to_string(), Some("direct"), None, None),
                (
                    "198.51.100.3".to_string(),
                    Some("relay"),
                    relay.clone(),
                    None
                ),
                ("198.51.100.20".to_string(), Some("relay"), relay, Some(9)),
            ],
            "a failed read keeps the values of the notice"
        );
    }

    /// A relayed latency of 500 ms or more reads no value. A direct
    /// latency keeps its value.
    ///
    /// The core counts an edge that it did not measure yet as 500 ms. The
    /// live read and the route notice give relayed rows of 501 and 1000.
    /// These read no value. A relayed row of 499 keeps 499. A direct peer
    /// whose default connection reads 600 ms keeps 600. Its other
    /// connection reads 550 ms, so the value comes from the default
    /// connection.
    ///
    /// Falsification: let `relayed_latency_ms` keep every value. The
    /// relayed rows of 501 and 1000 then keep their values, and the
    /// first assertion goes RED. Filter the value of the default
    /// connection at 500 ms in `connection_latency_ms`. The direct row
    /// then reads no value, and the first assertion goes RED.
    #[test]
    fn a_placeholder_relayed_latency_reads_no_value() {
        let slow_direct = serde_json::json!({
            "conns": [
                { "conn_id": "00000001-0000-0002-0000-000300000004",
                  "stats": { "latency_us": "550000" } },
                { "conn_id": "0000000a-0000-000b-0000-000c0000000d",
                  "stats": { "latency_us": "600000" } },
            ],
            "default_conn_id": { "part1": 10, "part2": 11, "part3": 12, "part4": 13 },
        });
        let info = serde_json::json!({ "peer_route_pairs": [
            route_facts_entry(RouteFacts { peer_id: 2, hostname: "hop-node", addr: Some(3325256706), cost: 1,
                next_hop: 2, latency_first: Some(2), public_server: false, peer: slow_direct }),
            route_facts_entry(RouteFacts { peer_id: 3, hostname: "new-node", addr: Some(3325256707), cost: 2,
                next_hop: 2, latency_first: Some(501), public_server: false, peer: serde_json::json!({}) }),
            route_facts_entry(RouteFacts { peer_id: 4, hostname: "far-node", addr: Some(3325256708), cost: 3,
                next_hop: 2, latency_first: Some(1000), public_server: false, peer: serde_json::json!({}) }),
            route_facts_entry(RouteFacts { peer_id: 5, hostname: "slow-node", addr: Some(3325256709), cost: 2,
                next_hop: 2, latency_first: Some(499), public_server: false, peer: serde_json::json!({}) }),
        ]});
        let latencies: Vec<Option<u32>> = peers_from_info(&info)
            .iter()
            .map(|row| row.latency_ms)
            .collect();
        assert_eq!(
            latencies,
            [Some(600), None, None, Some(499)],
            "the live read: direct 600, relayed 501 and 1000, relayed 499"
        );

        let route = |peer_id, last: u8, cost, latency| easytier_core::events::PeerRoute {
            peer_id,
            hostname: format!("node-{last}"),
            ipv4_addr: Some(std::net::Ipv4Addr::new(198, 51, 100, last)),
            cost,
            public_server: false,
            next_hop_peer_id: 2,
            path_latency_latency_first: latency,
        };
        let notice: Vec<Option<u32>> = update_from_routes(&[
            route(3, 3, 2, Some(501)),
            route(4, 4, 3, Some(1000)),
            route(5, 5, 2, Some(499)),
        ])
        .peers
        .iter()
        .map(|row| row.latency_ms)
        .collect();
        assert_eq!(notice, [None, None, Some(499)], "the route notice");

        assert_eq!(relayed_latency_ms(500), None, "500 is the placeholder");
        assert_eq!(relayed_latency_ms(-1), None, "a negative value");
        assert_eq!(relayed_latency_ms(0), Some(0));
    }

    /// The scrub must remove every copy of the secret.
    #[test]
    fn scrub_removes_the_secret() {
        let msg = "failed to parse config: network_secret = \"top-secret\" on line 4";
        let out = scrub_secret(msg, "top-secret");
        assert!(
            !out.contains("top-secret"),
            "the secret must not survive the scrub: {out}"
        );
        assert!(
            out.contains("***"),
            "the scrub must mark the removal: {out}"
        );
    }

    /// An empty secret leaves the message unchanged.
    #[test]
    fn scrub_keeps_the_message_for_an_empty_secret() {
        assert_eq!(scrub_secret("plain message", ""), "plain message");
    }

    /// The peer tables of the config, in the order of the list.
    fn peer_uris(config: &toml::map::Map<String, toml::Value>) -> Vec<String> {
        config
            .get("peer")
            .and_then(|value| value.as_array())
            .map(|tables| {
                tables
                    .iter()
                    .filter_map(|table| table.get("uri").and_then(|uri| uri.as_str()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The listeners of the config.
    fn listeners(config: &toml::map::Map<String, toml::Value>) -> Vec<String> {
        config
            .get("listeners")
            .and_then(|value| value.as_array())
            .map(|urls| {
                urls.iter()
                    .filter_map(|url| url.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Two peers give two peer tables in order and no listener.
    ///
    /// Falsification: keep the first URL alone in `instance_config`.
    /// The table assertion then goes RED.
    #[test]
    fn two_peers_give_two_peer_tables() {
        let peers = ["tcp://a:21010".to_string(), "tcp://b:21010".to_string()];
        let config = instance_config("inst", &[7; 16], "net", "secret", &peers, Some("auto"));
        assert_eq!(peer_uris(&config), peers, "one table per URL, in order");
        assert!(listeners(&config).is_empty(), "a joiner binds no listener");
        // The config parses as a toml document with the array form of
        // the peer tables.
        let text = toml::to_string(&toml::Value::Table(config)).expect("the config serializes");
        assert!(text.contains("[[peer]]"), "{text}");
    }

    /// No peer gives no peer table and the seed listener.
    ///
    /// The listener is the seed port of the embedded stack, not the
    /// EasyTier default port. Under the test feature the port of the
    /// lane replaces it. The case leaves the variable to the lane, so
    /// it asserts the lane port when one is set.
    #[test]
    fn no_peer_gives_the_seed_listener() {
        let config = instance_config("inst", &[7; 16], "net", "secret", &[], Some("auto"));
        assert!(config.get("peer").is_none(), "a seed dials no peer");
        let expected = format!("tcp://0.0.0.0:{}", test_seed_port().unwrap_or(SEED_PORT));
        assert_eq!(listeners(&config), vec![expected], "the seed listener");
        assert_eq!(SEED_PORT, 21010, "the seed port of the embedded stack");
    }
}
