//! Embedded Tailscale stack via the libtailscale c-archive FFI.
//!
//! Each `TailscaleNode` owns one tsnet instance. Blocking FFI calls
//! (dial, listen, accept) run on a dedicated thread via
//! `spawn_blocking`. The node runs entirely in userspace: no TUN
//! device, no root, no external daemon.
//!
//! The dial uses `TsnetDialTimeout` from the overlay Go file
//! `go/looptier_dial.go`, not the upstream `tailscale_dial`. The
//! upstream form dials with `context.Background()`, so a peer that
//! never answers holds the FFI call and its blocking thread forever.

#![cfg(feature = "net-tailscale")]

use crate::stack::{NetworkStack, OverlayPeer, StackState};
use crate::{Connection, TransportError};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// FFI declarations from tailscale.h
// ---------------------------------------------------------------------------

type TailscaleHandle = c_int;
type TailscaleConn = c_int;
type TailscaleListener = c_int;

// SAFETY: these are the stable C functions exported by the libtailscale
// c-archive. The Go runtime serializes access to the global handle
// table. Each function's preconditions are documented at the call site.
unsafe extern "C" {
    fn tailscale_new() -> TailscaleHandle;
    fn tailscale_up(sd: TailscaleHandle) -> c_int;
    fn tailscale_close(sd: TailscaleHandle) -> c_int;
    fn tailscale_set_dir(sd: TailscaleHandle, dir: *const c_char) -> c_int;
    fn tailscale_set_hostname(sd: TailscaleHandle, hostname: *const c_char) -> c_int;
    fn tailscale_set_authkey(sd: TailscaleHandle, authkey: *const c_char) -> c_int;
    fn tailscale_set_control_url(sd: TailscaleHandle, control_url: *const c_char) -> c_int;
    fn tailscale_set_ephemeral(sd: TailscaleHandle, ephemeral: c_int) -> c_int;
    fn tailscale_set_logfd(sd: TailscaleHandle, fd: c_int) -> c_int;
    fn tailscale_getips(sd: TailscaleHandle, buf: *mut c_char, buflen: usize) -> c_int;
    /// The bounded dial from the overlay file `go/looptier_dial.go`.
    ///
    /// The upstream `tailscale_dial` dials with `context.Background()`,
    /// so the call never returns while the node retries a peer. This
    /// function takes a deadline. The upstream `tailscale.c` has no
    /// wrapper for it, so the binding uses the name of the Go export.
    /// The archive exports the symbol with C linkage, the same way as
    /// every other `//export` function of the package.
    #[link_name = "TsnetDialTimeout"]
    fn tailscale_dial_timeout(
        sd: TailscaleHandle,
        network: *const c_char,
        addr: *const c_char,
        timeout_ms: c_int,
        conn_out: *mut TailscaleConn,
    ) -> c_int;
    fn tailscale_listen(
        sd: TailscaleHandle,
        network: *const c_char,
        addr: *const c_char,
        listener_out: *mut TailscaleListener,
    ) -> c_int;
    fn tailscale_accept(listener: TailscaleListener, conn_out: *mut TailscaleConn) -> c_int;
    fn tailscale_status_json(sd: TailscaleHandle, json_out: *mut *mut c_char) -> c_int;
    fn tailscale_errmsg(sd: TailscaleHandle, buf: *mut c_char, buflen: usize) -> c_int;
}

/// Map one status snapshot to a stack state.
///
/// The vendored node reports the backend state as one of seven strings:
/// "NoState", "InUseOtherUser", "NeedsLogin", "NeedsMachineAuth",
/// "Stopped", "Starting", and "Running". Only "NoState" and "Starting"
/// are transitional. The other states hold until the operator acts, so
/// they map to an error with a reason.
///
/// Known gap: the node reports "Starting" both for a slow join and for
/// an unreachable control server. The status offers no field that
/// separates the two, so a dead control server keeps the join state.
fn state_from_status(status: &serde_json::Value) -> StackState {
    let backend = status
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("NoState");
    match backend {
        "Running" => StackState::Joined,
        // "NoState" means the backend holds no profile yet. Both
        // states can still become "Running".
        "NoState" | "Starting" => StackState::Joining,
        "NeedsLogin" | "NeedsMachineAuth" => StackState::NeedsAuth,
        // The backend stopped. It does not retry by itself.
        "Stopped" => StackState::Error(health_reason(status, "the node is stopped")),
        // Another user account holds the backend.
        "InUseOtherUser" => {
            StackState::Error(health_reason(status, "another user account holds the node"))
        }
        // A state that this version does not know. Report it instead
        // of hiding it behind a join state.
        other => StackState::Error(health_reason(
            status,
            &format!("the node reports an unknown state: {other}"),
        )),
    }
}

/// Map the peer table of one status snapshot to overlay peer rows.
///
/// A peer without a tailnet address is no dial candidate, so it gets no
/// row. That rule holds the `OverlayPeer` address invariant at the
/// source.
fn peers_from_status(status: &serde_json::Value) -> Vec<OverlayPeer> {
    let peer_map = match status.get("Peer").and_then(|v| v.as_object()) {
        Some(m) => m,
        None => return Vec::new(),
    };
    peer_map
        .values()
        .filter_map(|peer| {
            let address = peer
                .get("TailscaleIPs")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if address.is_empty() {
                return None;
            }
            let name = peer
                .get("HostName")
                .and_then(|v| v.as_str())
                .or_else(|| peer.get("DNSName").and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            let online = peer
                .get("Online")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Some(OverlayPeer {
                name,
                address,
                presence: if online { "online" } else { "offline" }.to_string(),
            })
        })
        .collect()
}

/// Build the reason text for a failed backend state.
///
/// The status carries a health list. An empty list means the node
/// found no known problem, so the caller's default text applies.
fn health_reason(status: &serde_json::Value, default: &str) -> String {
    let problems: Vec<&str> = status
        .get("Health")
        .and_then(|v| v.as_array())
        .map(|items| items.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if problems.is_empty() {
        return default.to_string();
    }
    format!("{default}: {}", problems.join("; "))
}

fn errmsg(sd: TailscaleHandle) -> String {
    let mut buf = vec![0u8; 1024];
    let rc = unsafe { tailscale_errmsg(sd, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc != 0 {
        return "unknown error".to_string();
    }
    let c_str = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
    c_str.to_string_lossy().into_owned()
}

// SAFETY: libc free is always available when linking the Go runtime.
unsafe extern "C" {
    #[link_name = "free"]
    fn libc_free(ptr: *mut std::ffi::c_void);
}

// ---------------------------------------------------------------------------
// TailscaleNode
// ---------------------------------------------------------------------------

/// One embedded Tailscale node backed by libtailscale.
///
/// The handle (`sd`) is a plain integer index into a global Go-side
/// table. It is Send and Sync because the Go runtime serializes access.
pub struct TailscaleNode {
    sd: TailscaleHandle,
    #[allow(dead_code)]
    state_dir: PathBuf,
    /// The persistent listener handle, created once per listen port.
    ///
    /// Invariant: the daemon calls `listen` with one port only
    /// (`DEFAULT_PORT`). The `listen_port` field records the first
    /// port and asserts that later calls use the same value.
    persistent_listener: Arc<std::sync::Mutex<Option<TailscaleListener>>>,
    /// The port the persistent listener is bound to (`None` before the
    /// first `listen` call). Used only for the single-port assertion.
    listen_port: Arc<std::sync::Mutex<Option<u16>>>,
}

fn setup_node(
    sd: TailscaleHandle,
    state_dir: &std::path::Path,
    control_url: &str,
    hostname: &str,
) -> Result<(), TransportError> {
    std::fs::create_dir_all(state_dir).map_err(|e| TransportError::Io {
        context: "create state dir".into(),
        source: e,
    })?;
    unsafe { tailscale_set_logfd(sd, -1) };

    let c_dir =
        CString::new(state_dir.to_string_lossy().as_ref()).map_err(|_| TransportError::Io {
            context: "dir path".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
        })?;
    if unsafe { tailscale_set_dir(sd, c_dir.as_ptr()) } != 0 {
        let m = errmsg(sd);
        unsafe { tailscale_close(sd) };
        return Err(TransportError::Io {
            context: "set dir".into(),
            source: std::io::Error::other(m),
        });
    }

    let c_url = CString::new(control_url).map_err(|_| TransportError::Io {
        context: "URL".into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
    })?;
    if unsafe { tailscale_set_control_url(sd, c_url.as_ptr()) } != 0 {
        let m = errmsg(sd);
        unsafe { tailscale_close(sd) };
        return Err(TransportError::Io {
            context: "set URL".into(),
            source: std::io::Error::other(m),
        });
    }

    let c_host = CString::new(hostname).map_err(|_| TransportError::Io {
        context: "hostname".into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
    })?;
    if unsafe { tailscale_set_hostname(sd, c_host.as_ptr()) } != 0 {
        let m = errmsg(sd);
        unsafe { tailscale_close(sd) };
        return Err(TransportError::Io {
            context: "set hostname".into(),
            source: std::io::Error::other(m),
        });
    }

    unsafe { tailscale_set_ephemeral(sd, 0) };
    Ok(())
}

impl TailscaleNode {
    /// Create and join a new embedded Tailscale node.
    pub fn join(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let sd = unsafe { tailscale_new() };
        setup_node(sd, &state_dir, control_url, hostname)?;

        let c_key = CString::new(auth_key).map_err(|_| TransportError::Io {
            context: "key".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
        })?;
        if unsafe { tailscale_set_authkey(sd, c_key.as_ptr()) } != 0 {
            let m = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set key".into(),
                source: std::io::Error::other(m),
            });
        }

        if unsafe { tailscale_up(sd) } != 0 {
            let m = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "tailscale up".into(),
                source: std::io::Error::other(m),
            });
        }

        Ok(Self {
            sd,
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Rejoin from an existing state directory (no auth key needed).
    pub fn rejoin(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let sd = unsafe { tailscale_new() };
        setup_node(sd, &state_dir, control_url, hostname)?;

        if unsafe { tailscale_up(sd) } != 0 {
            let m = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "rejoin".into(),
                source: std::io::Error::other(m),
            });
        }

        Ok(Self {
            sd,
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Return the Tailscale IPs as strings.
    pub fn get_ips(&self) -> Vec<String> {
        let mut buf = vec![0u8; 256];
        let rc = unsafe { tailscale_getips(self.sd, buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if rc != 0 {
            return Vec::new();
        }
        let c_str = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
        c_str
            .to_string_lossy()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    /// Return the status JSON from the embedded node.
    pub fn status_json(&self) -> Option<serde_json::Value> {
        let mut json_ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { tailscale_status_json(self.sd, &mut json_ptr) };
        if rc != 0 || json_ptr.is_null() {
            return None;
        }
        let c_str = unsafe { CStr::from_ptr(json_ptr) };
        let value = serde_json::from_str(&c_str.to_string_lossy()).ok();
        unsafe { libc_free(json_ptr as *mut std::ffi::c_void) };
        value
    }
}

impl NetworkStack for TailscaleNode {
    fn state_sync(&self) -> StackState {
        match self.status_json() {
            Some(json) => state_from_status(&json),
            None => StackState::Error("status unavailable".to_string()),
        }
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        self.get_ips()
            .into_iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        match self.status_json() {
            Some(json) => peers_from_status(&json),
            None => Vec::new(),
        }
    }

    fn status_detail(&self) -> Option<serde_json::Value> {
        self.status_json()
    }

    fn dial(&self, addr: &str, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let addr = addr.to_string();
        let sd = self.sd;
        Box::pin(async move {
            let target = format!("{addr}:{port}");
            // Run the blocking dial on a dedicated thread. The fd is
            // wrapped in OwnedRawFd so a cancelled future closes it.
            //
            // The dial carries its own deadline. A tokio timeout would
            // only drop the future: the blocking thread would stay in
            // the FFI call, and the thread would leak for the life of
            // the process. The Go side cancels the dial context
            // instead, so the call returns and the thread ends.
            let owned_fd = tokio::task::spawn_blocking(move || {
                let c_net = CString::new("tcp").unwrap();
                let c_addr = CString::new(target.as_str()).map_err(|_| TransportError::Io {
                    context: "addr".into(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
                })?;
                let mut conn: TailscaleConn = 0;
                let timeout_ms = (crate::TAILSCALE_DIAL_TIMEOUT_SECS * 1000) as c_int;
                let rc = unsafe {
                    tailscale_dial_timeout(
                        sd,
                        c_net.as_ptr(),
                        c_addr.as_ptr(),
                        timeout_ms,
                        &mut conn,
                    )
                };
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: format!("dial {target}"),
                        source: std::io::Error::other(errmsg(sd)),
                    });
                }
                Ok(OwnedRawFd(conn))
            })
            .await
            .map_err(|e| TransportError::Io {
                context: "dial join".into(),
                source: std::io::Error::other(e.to_string()),
            })??;

            // Take ownership of the fd from the wrapper so wrap_fd can
            // consume it. Prevent the OwnedRawFd destructor from
            // closing the fd by forgetting it.
            let raw = owned_fd.0;
            std::mem::forget(owned_fd);
            let stream = wrap_fd(raw)?;
            Ok(Box::new(stream) as Box<dyn Connection>)
        })
    }

    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        // Assert the single-port invariant: every call must use the
        // same port, because the persistent listener is not keyed.
        if let Ok(mut lp) = self.listen_port.lock() {
            match *lp {
                Some(p) => debug_assert_eq!(
                    p, port,
                    "TailscaleNode::listen called with port {port} but bound to {p}"
                ),
                None => *lp = Some(port),
            }
        }
        let listener_cache = self.persistent_listener.clone();
        let sd = self.sd;
        Box::pin(async move {
            // Run the blocking listen+accept on a dedicated thread.
            // The fd is wrapped in OwnedRawFd so a cancelled future
            // closes it.
            let owned_fd = tokio::task::spawn_blocking(move || {
                // Ensure the persistent listener exists.
                let mut guard = listener_cache.lock().map_err(|_| TransportError::Io {
                    context: "listener lock".into(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let listener = match *guard {
                    Some(l) => l,
                    None => {
                        let bind = format!(":{port}");
                        let c_net = CString::new("tcp").unwrap();
                        let c_addr = CString::new(bind.as_str()).unwrap();
                        let mut l: TailscaleListener = 0;
                        let rc = unsafe {
                            tailscale_listen(sd, c_net.as_ptr(), c_addr.as_ptr(), &mut l)
                        };
                        if rc != 0 {
                            return Err(TransportError::Io {
                                context: format!("listen {bind}"),
                                source: std::io::Error::other(errmsg(sd)),
                            });
                        }
                        *guard = Some(l);
                        l
                    }
                };
                drop(guard);
                // Accept one connection.
                let mut conn: TailscaleConn = 0;
                let rc = unsafe { tailscale_accept(listener, &mut conn) };
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: "accept".into(),
                        source: std::io::Error::other(errmsg(sd)),
                    });
                }
                Ok(OwnedRawFd(conn))
            })
            .await
            .map_err(|e| TransportError::Io {
                context: "accept join".into(),
                source: std::io::Error::other(e.to_string()),
            })??;

            let raw = owned_fd.0;
            std::mem::forget(owned_fd);
            let stream = wrap_fd(raw)?;
            Ok(Box::new(stream) as Box<dyn Connection>)
        })
    }

    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        Box::pin(async move {
            if let Ok(mut guard) = self.persistent_listener.lock()
                && let Some(l) = guard.take()
            {
                unsafe { libc::close(l) };
            }
            unsafe { tailscale_close(self.sd) };
        })
    }
}

impl Drop for TailscaleNode {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.persistent_listener.lock()
            && let Some(l) = guard.take()
        {
            unsafe { libc::close(l) };
        }
        unsafe { tailscale_close(self.sd) };
    }
}

/// Wrap a libtailscale fd in a tokio TcpStream with nonblocking mode.
/// An owned raw fd that closes on drop.
///
/// This prevents fd leaks when an async future holding a raw fd is
/// cancelled between `spawn_blocking` and `wrap_fd`.
#[cfg(unix)]
struct OwnedRawFd(c_int);

#[cfg(unix)]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        // SAFETY: the fd is valid and we own it.
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
fn wrap_fd(fd: c_int) -> Result<tokio::net::TcpStream, TransportError> {
    use std::os::unix::io::FromRawFd;
    // SAFETY: the fd is valid and we take ownership.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| TransportError::Io {
            context: "set nonblocking".into(),
            source: e,
        })?;
    tokio::net::TcpStream::from_std(std_stream).map_err(|e| TransportError::Io {
        context: "wrap fd".into(),
        source: e,
    })
}

#[cfg(not(unix))]
fn wrap_fd(_fd: c_int) -> Result<tokio::net::TcpStream, TransportError> {
    Err(TransportError::Io {
        context: "fd wrap".into(),
        source: std::io::Error::other("not supported"),
    })
}

#[cfg(test)]
mod tests {
    use super::{peers_from_status, state_from_status};
    use crate::stack::StackState;

    /// Build a status fixture with one backend state.
    fn status(backend: &str) -> serde_json::Value {
        serde_json::json!({ "BackendState": backend, "Health": [] })
    }

    /// A running node is joined; the two transitional states are joins.
    #[test]
    fn running_and_transitional_states_map_to_join_words() {
        assert_eq!(state_from_status(&status("Running")), StackState::Joined);
        assert_eq!(state_from_status(&status("Starting")), StackState::Joining);
        assert_eq!(state_from_status(&status("NoState")), StackState::Joining);
    }

    /// The two login states ask the user for an auth key.
    #[test]
    fn login_states_map_to_needs_auth() {
        assert_eq!(
            state_from_status(&status("NeedsLogin")),
            StackState::NeedsAuth
        );
        assert_eq!(
            state_from_status(&status("NeedsMachineAuth")),
            StackState::NeedsAuth
        );
    }

    /// A hard state maps to an error, never to a join word.
    ///
    /// Falsification: map "Stopped" to the join state again -> the
    /// state word changes and these assertions fail.
    #[test]
    fn hard_states_map_to_an_error_with_a_reason() {
        match state_from_status(&status("Stopped")) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("stopped"),
                    "the reason must name the state: {reason}"
                );
            }
            other => panic!("a stopped node must report an error, got {other}"),
        }
        match state_from_status(&status("InUseOtherUser")) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("user"),
                    "the reason must name the cause: {reason}"
                );
            }
            other => panic!("a held node must report an error, got {other}"),
        }
    }

    /// A state outside the vendored set becomes an error that names it.
    #[test]
    fn an_unknown_state_becomes_an_error() {
        match state_from_status(&status("Frobnicating")) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("Frobnicating"),
                    "the reason must carry the raw state: {reason}"
                );
            }
            other => panic!("an unknown state must report an error, got {other}"),
        }
    }

    /// The health list gives the reason when the node reports one.
    ///
    /// Falsification: drop the health list from the reason -> the
    /// message keeps the default text only and this assertion fails.
    #[test]
    fn the_health_list_feeds_the_error_reason() {
        let json = serde_json::json!({
            "BackendState": "Stopped",
            "Health": ["control server unreachable"],
        });
        match state_from_status(&json) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("control server unreachable"),
                    "the reason must carry the health text: {reason}"
                );
            }
            other => panic!("a stopped node must report an error, got {other}"),
        }
    }

    /// A peer with a tailnet address becomes one row.
    #[test]
    fn a_peer_row_carries_the_status_data() {
        let status = serde_json::json!({
            "Peer": {
                "key-one": {
                    "HostName": "node-two",
                    "TailscaleIPs": ["100.64.0.2"],
                    "Online": true,
                },
            },
        });
        let rows = peers_from_status(&status);
        assert_eq!(rows.len(), 1, "one peer must give one row: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
        assert_eq!(rows[0].address, "100.64.0.2");
        assert_eq!(rows[0].presence, "online");
    }

    /// A peer without a tailnet address is no dial candidate, so it
    /// gets no row. This rule holds the OverlayPeer address invariant.
    ///
    /// Falsification: map an address-less peer to an empty address
    /// again -> the row count rises and this assertion fails.
    #[test]
    fn a_peer_without_an_address_gets_no_row() {
        let status = serde_json::json!({
            "Peer": {
                "key-one": { "HostName": "no-address", "Online": true },
                "key-two": {
                    "HostName": "node-two",
                    "TailscaleIPs": ["100.64.0.2"],
                    "Online": false,
                },
            },
        });
        let rows = peers_from_status(&status);
        assert_eq!(rows.len(), 1, "only the addressed peer must stay: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
        assert_eq!(rows[0].presence, "offline");
        assert!(
            rows.iter().all(|row| !row.address.is_empty()),
            "no row may carry an empty address: {rows:?}"
        );
    }
}
