//! Embedded Tailscale stack via the libtailscale c-archive FFI.
//!
//! Each `TailscaleNode` owns one tsnet instance. The node runs entirely
//! in userspace: no TUN device, no root, no external daemon.

#![cfg(feature = "net-tailscale")]

use crate::stack::{NetworkStack, OverlayPeer, StackState};
use crate::{Connection, TransportError};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// FFI declarations from tailscale.h
// ---------------------------------------------------------------------------

type Tailscale = c_int;
type TailscaleConn = c_int;
type TailscaleListener = c_int;

// SAFETY: these are the stable C functions exported by the libtailscale
// c-archive. The Go runtime serializes access to the global handle
// table. Each function's preconditions are documented at the call site.
unsafe extern "C" {
    fn tailscale_new() -> Tailscale;
    fn tailscale_up(sd: Tailscale) -> c_int;
    fn tailscale_close(sd: Tailscale) -> c_int;
    fn tailscale_set_dir(sd: Tailscale, dir: *const c_char) -> c_int;
    fn tailscale_set_hostname(sd: Tailscale, hostname: *const c_char) -> c_int;
    fn tailscale_set_authkey(sd: Tailscale, authkey: *const c_char) -> c_int;
    fn tailscale_set_control_url(sd: Tailscale, control_url: *const c_char) -> c_int;
    fn tailscale_set_ephemeral(sd: Tailscale, ephemeral: c_int) -> c_int;
    fn tailscale_set_logfd(sd: Tailscale, fd: c_int) -> c_int;
    fn tailscale_getips(sd: Tailscale, buf: *mut c_char, buflen: usize) -> c_int;
    fn tailscale_dial(
        sd: Tailscale,
        network: *const c_char,
        addr: *const c_char,
        conn_out: *mut TailscaleConn,
    ) -> c_int;
    fn tailscale_listen(
        sd: Tailscale,
        network: *const c_char,
        addr: *const c_char,
        listener_out: *mut TailscaleListener,
    ) -> c_int;
    fn tailscale_accept(listener: TailscaleListener, conn_out: *mut TailscaleConn) -> c_int;
    fn tailscale_status_json(sd: Tailscale, json_out: *mut *mut c_char) -> c_int;
    fn tailscale_errmsg(sd: Tailscale, buf: *mut c_char, buflen: usize) -> c_int;
}

/// Read the last error message from the tailscale handle.
fn errmsg(sd: Tailscale) -> String {
    let mut buf = vec![0u8; 1024];
    // SAFETY: the buffer is valid for the specified length, and the C
    // function writes a NUL-terminated string within bounds.
    let rc = unsafe { tailscale_errmsg(sd, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc != 0 {
        return "unknown error".to_string();
    }
    let c_str = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
    c_str.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// TailscaleNode
// ---------------------------------------------------------------------------

/// One embedded Tailscale node backed by libtailscale.
pub struct TailscaleNode {
    sd: Tailscale,
    #[allow(dead_code)]
    state_dir: PathBuf,
}

// SAFETY: the libtailscale C handle is a plain integer index into a
// global Go-side table. The Go runtime serializes access. The handle
// is safe to send across threads.
unsafe impl Send for TailscaleNode {}
unsafe impl Sync for TailscaleNode {}

impl TailscaleNode {
    /// Create and join a new embedded Tailscale node.
    ///
    /// The auth key is used once during `tailscale_up` and never stored.
    /// The state directory holds the node state for restart-rejoin.
    pub fn join(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        // SAFETY: tailscale_new returns a valid handle or panics inside
        // the Go runtime (which aborts the process).
        let sd = unsafe { tailscale_new() };

        // Discard logs (fd = -1).
        // SAFETY: valid handle, -1 is the documented "discard" sentinel.
        unsafe {
            tailscale_set_logfd(sd, -1);
        }

        // Set the state directory.
        std::fs::create_dir_all(&state_dir).map_err(|e| TransportError::Io {
            context: "create tailscale state dir".to_string(),
            source: e,
        })?;

        let c_dir =
            CString::new(state_dir.to_string_lossy().as_ref()).map_err(|_| TransportError::Io {
                context: "state dir path".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"),
            })?;
        // SAFETY: the CString is valid for the duration of the call.
        if unsafe { tailscale_set_dir(sd, c_dir.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set dir".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        // Set the control URL.
        let c_url = CString::new(control_url).map_err(|_| TransportError::Io {
            context: "control URL".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in URL"),
        })?;
        if unsafe { tailscale_set_control_url(sd, c_url.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set control URL".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        // Set the auth key (one-time use, never stored).
        let c_key = CString::new(auth_key).map_err(|_| TransportError::Io {
            context: "auth key".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in key"),
        })?;
        if unsafe { tailscale_set_authkey(sd, c_key.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set auth key".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        // Set the hostname.
        let c_host = CString::new(hostname).map_err(|_| TransportError::Io {
            context: "hostname".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in hostname"),
        })?;
        if unsafe { tailscale_set_hostname(sd, c_host.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set hostname".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        // Not ephemeral: the node persists across restarts.
        unsafe { tailscale_set_ephemeral(sd, 0) };

        // Connect and wait for the node to be usable.
        if unsafe { tailscale_up(sd) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "tailscale up".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        Ok(Self { sd, state_dir })
    }

    /// Rejoin from an existing state directory (no auth key needed).
    pub fn rejoin(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let sd = unsafe { tailscale_new() };
        unsafe { tailscale_set_logfd(sd, -1) };

        let c_dir =
            CString::new(state_dir.to_string_lossy().as_ref()).map_err(|_| TransportError::Io {
                context: "state dir path".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"),
            })?;
        if unsafe { tailscale_set_dir(sd, c_dir.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set dir".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        let c_url = CString::new(control_url).map_err(|_| TransportError::Io {
            context: "control URL".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in URL"),
        })?;
        if unsafe { tailscale_set_control_url(sd, c_url.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set control URL".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        let c_host = CString::new(hostname).map_err(|_| TransportError::Io {
            context: "hostname".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in hostname"),
        })?;
        if unsafe { tailscale_set_hostname(sd, c_host.as_ptr()) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "set hostname".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        unsafe { tailscale_set_ephemeral(sd, 0) };

        if unsafe { tailscale_up(sd) } != 0 {
            let msg = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "tailscale rejoin".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        Ok(Self { sd, state_dir })
    }

    /// Return the Tailscale IPs as strings.
    pub fn get_ips(&self) -> Vec<String> {
        let mut buf = vec![0u8; 256];
        // SAFETY: the buffer is valid for the specified length.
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
        // SAFETY: json_out receives a malloc'd string; we free it after
        // parsing.
        let rc = unsafe { tailscale_status_json(self.sd, &mut json_ptr) };
        if rc != 0 || json_ptr.is_null() {
            return None;
        }
        let c_str = unsafe { CStr::from_ptr(json_ptr) };
        let json_str = c_str.to_string_lossy();
        let value = serde_json::from_str(&json_str).ok();
        // SAFETY: the string was malloc'd by the Go runtime.
        unsafe { libc_free(json_ptr as *mut std::ffi::c_void) };
        value
    }
}

// SAFETY: libc free is always available when linking the Go runtime.
unsafe extern "C" {
    #[link_name = "free"]
    fn libc_free(ptr: *mut std::ffi::c_void);
}

impl NetworkStack for TailscaleNode {
    fn state(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StackState> + Send + '_>> {
        Box::pin(async move {
            match self.status_json() {
                Some(json) => {
                    let backend = json
                        .get("BackendState")
                        .and_then(|v| v.as_str())
                        .unwrap_or("NoState");
                    match backend {
                        "Running" => StackState::Joined,
                        "Starting" => StackState::Joining,
                        "NeedsLogin" | "NeedsMachineAuth" => StackState::NeedsAuth,
                        _ => StackState::Joining,
                    }
                }
                None => StackState::Error("status unavailable".to_string()),
            }
        })
    }

    fn self_addrs(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<IpAddr>> + Send + '_>> {
        Box::pin(async move {
            self.get_ips()
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect()
        })
    }

    fn peers(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<OverlayPeer>> + Send + '_>> {
        Box::pin(async move {
            let json = match self.status_json() {
                Some(j) => j,
                None => return Vec::new(),
            };
            let peer_map = match json.get("Peer").and_then(|v| v.as_object()) {
                Some(m) => m,
                None => return Vec::new(),
            };
            let mut result = Vec::new();
            for (_key, peer) in peer_map {
                let name = peer
                    .get("HostName")
                    .and_then(|v| v.as_str())
                    .or_else(|| peer.get("DNSName").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_string();
                let addr = peer
                    .get("TailscaleIPs")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let online = peer
                    .get("Online")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                result.push(OverlayPeer {
                    name,
                    address: addr,
                    presence: if online { "online" } else { "offline" }.to_string(),
                });
            }
            result
        })
    }

    fn dial(
        &self,
        addr: &str,
        port: u16,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Box<dyn Connection>, TransportError>>
                + Send
                + '_,
        >,
    > {
        let addr = addr.to_string();
        Box::pin(async move {
            let target = format!("{addr}:{port}");
            let c_net = CString::new("tcp").unwrap();
            let c_addr = CString::new(target.as_str()).map_err(|_| TransportError::Io {
                context: "dial addr".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in addr"),
            })?;
            let mut conn: TailscaleConn = 0;
            // SAFETY: the CStrings are valid for the call duration.
            let rc = unsafe { tailscale_dial(self.sd, c_net.as_ptr(), c_addr.as_ptr(), &mut conn) };
            if rc != 0 {
                let msg = errmsg(self.sd);
                return Err(TransportError::Io {
                    context: format!("dial {target}"),
                    source: std::io::Error::other(msg),
                });
            }
            // Wrap the fd in a tokio async stream.
            // SAFETY: the fd is a valid, open pipe descriptor returned by
            // libtailscale. We take ownership.
            let std_stream = unsafe { fd_to_stream(conn) };
            let async_stream =
                tokio::net::TcpStream::from_std(std_stream).map_err(|e| TransportError::Io {
                    context: "wrap dial fd".to_string(),
                    source: e,
                })?;
            Ok(Box::new(async_stream) as Box<dyn Connection>)
        })
    }

    fn listen(
        &self,
        port: u16,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Box<dyn Connection>, TransportError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            let bind_addr = format!(":{port}");
            let c_net = CString::new("tcp").unwrap();
            let c_addr = CString::new(bind_addr.as_str()).map_err(|_| TransportError::Io {
                context: "listen addr".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in addr"),
            })?;
            let mut listener: TailscaleListener = 0;
            let rc = unsafe {
                tailscale_listen(self.sd, c_net.as_ptr(), c_addr.as_ptr(), &mut listener)
            };
            if rc != 0 {
                let msg = errmsg(self.sd);
                return Err(TransportError::Io {
                    context: format!("listen {bind_addr}"),
                    source: std::io::Error::other(msg),
                });
            }
            // Accept one connection.
            let mut conn: TailscaleConn = 0;
            let rc = unsafe { tailscale_accept(listener, &mut conn) };
            if rc != 0 {
                let msg = errmsg(self.sd);
                return Err(TransportError::Io {
                    context: "accept".to_string(),
                    source: std::io::Error::other(msg),
                });
            }
            let std_stream = unsafe { fd_to_stream(conn) };
            let async_stream =
                tokio::net::TcpStream::from_std(std_stream).map_err(|e| TransportError::Io {
                    context: "wrap accept fd".to_string(),
                    source: e,
                })?;
            Ok(Box::new(async_stream) as Box<dyn Connection>)
        })
    }

    fn close(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            // SAFETY: valid handle. tailscale_close is idempotent.
            unsafe { tailscale_close(self.sd) };
        })
    }
}

impl Drop for TailscaleNode {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and close is idempotent.
        unsafe { tailscale_close(self.sd) };
    }
}

/// Convert a libtailscale fd (a pipe endpoint) to a std TcpStream.
///
/// # Safety
///
/// `fd` must be a valid, open file descriptor. Ownership transfers to
/// the returned stream.
#[cfg(unix)]
unsafe fn fd_to_stream(fd: c_int) -> std::net::TcpStream {
    use std::os::unix::io::FromRawFd;
    // SAFETY: the caller guarantees fd is a valid, open descriptor
    // whose ownership transfers to the returned stream.
    unsafe { std::net::TcpStream::from_raw_fd(fd) }
}

#[cfg(not(unix))]
unsafe fn fd_to_stream(_fd: c_int) -> std::net::TcpStream {
    unimplemented!("libtailscale fd wrapping is only supported on Unix")
}
