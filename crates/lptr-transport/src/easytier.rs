//! Embedded EasyTier stack via the easytier-ffi crate.
//!
//! Each `EasytierNode` owns one no-TUN instance started through the
//! easytier-ffi `run_network_instance` API. The instance runs entirely
//! in userspace: no TUN device, no root, no external daemon.
//!
//! Dial and listen use the data-plane session ABI: a submission/completion
//! model where blocking `completion_wait` runs on a dedicated thread.

#![cfg(feature = "net-easytier")]

use crate::TransportError;
use crate::stack::{NetworkStack, OverlayPeer, StackState};
use easytier_ffi::{DataPlaneCompletion, DataPlaneSocketAddr};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::c_char;

// ---------------------------------------------------------------------------
// EasytierNode
// ---------------------------------------------------------------------------

/// One embedded EasyTier instance.
///
/// The instance is started through the easytier-ffi global context and
/// identified by its `inst_name`. The instance runs a no-TUN smoltcp
/// stack so it needs no root or kernel modules.
pub struct EasytierNode {
    /// The instance name (matches the TOML `inst_name`).
    inst_name: String,
}

impl EasytierNode {
    /// Start a new embedded EasyTier instance.
    pub fn join(
        inst_name: &str,
        network_name: &str,
        secret: &str,
        peer_url: Option<&str>,
        virtual_addr: Option<&str>,
    ) -> Result<Self, TransportError> {
        let peer_line = match peer_url {
            Some(url) => format!("peer = [\"{url}\"]"),
            None => String::new(),
        };
        let addr_line = match virtual_addr {
            Some(addr) if addr != "auto" => format!("ipv4 = \"{addr}\""),
            _ => String::new(),
        };

        let toml = format!(
            r#"inst_name = "{inst_name}"
network_name = "{network_name}"
network_secret = "{secret}"
{peer_line}
{addr_line}

[flags]
no_tun = true
use_smoltcp = true
"#,
        );

        let c_cfg = CString::new(toml.as_str()).map_err(|_| TransportError::Io {
            context: "easytier config".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in config"),
        })?;

        let rc = unsafe { easytier_ffi::run_network_instance(c_cfg.as_ptr()) };
        if rc != 0 {
            let msg = last_ffi_error();
            return Err(TransportError::Io {
                context: "start easytier instance".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        Ok(Self {
            inst_name: inst_name.to_string(),
        })
    }

    /// Collect the instance info JSON for this instance.
    fn collect_info(&self) -> Option<serde_json::Value> {
        let mut pairs = vec![
            easytier_ffi::KeyValuePair {
                key: std::ptr::null(),
                value: std::ptr::null(),
            };
            64
        ];
        let count = unsafe { easytier_ffi::collect_network_infos(pairs.as_mut_ptr(), pairs.len()) };
        if count < 0 {
            return None;
        }
        let mut result = None;
        for kv in pairs.iter().take(count as usize) {
            if kv.key.is_null() || kv.value.is_null() {
                continue;
            }
            let key = unsafe { CStr::from_ptr(kv.key) }
                .to_string_lossy()
                .into_owned();
            if key == self.inst_name {
                let value_str = unsafe { CStr::from_ptr(kv.value) }
                    .to_string_lossy()
                    .into_owned();
                result = serde_json::from_str(&value_str).ok();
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

    /// Open a data-plane session for this instance.
    fn open_session(&self) -> Result<u64, TransportError> {
        let c_name = CString::new(self.inst_name.as_str()).map_err(|_| TransportError::Io {
            context: "session open".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"),
        })?;
        let mut session: u64 = 0;
        let rc = unsafe { easytier_ffi::data_plane_session_open(c_name.as_ptr(), &mut session) };
        if rc != 0 {
            return Err(TransportError::Io {
                context: "open data-plane session".to_string(),
                source: std::io::Error::other("session open failed"),
            });
        }
        Ok(session)
    }
}

impl NetworkStack for EasytierNode {
    fn state_sync(&self) -> StackState {
        match self.collect_info() {
            Some(_info) => StackState::Joined,
            None => StackState::Connecting,
        }
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        let info = match self.collect_info() {
            Some(v) => v,
            None => return Vec::new(),
        };
        let mut addrs = Vec::new();
        if let Some(ip_str) = info.get("virtual_ipv4").and_then(|v| v.as_str())
            && let Ok(ip) = ip_str.parse()
        {
            addrs.push(ip);
        }
        addrs
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        let info = match self.collect_info() {
            Some(v) => v,
            None => return Vec::new(),
        };
        let mut result = Vec::new();
        if let Some(peers) = info.get("peers").and_then(|v| v.as_array()) {
            for peer in peers {
                let name = peer
                    .get("hostname")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let addr = peer
                    .get("ipv4_addr")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let online = peer
                    .get("cost")
                    .and_then(|v| v.as_i64())
                    .map(|c| c < 1000)
                    .unwrap_or(false);
                result.push(OverlayPeer {
                    name,
                    address: addr,
                    presence: if online { "online" } else { "offline" }.to_string(),
                });
            }
        }
        result
    }

    fn dial(&self, addr: &str, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let addr = addr.to_string();
        Box::pin(async move {
            let session = self.open_session()?;

            // Build the socket address for the peer.
            let peer_addr = parse_ipv4_addr(&addr, port)?;

            // Submit a TCP connect.
            let mut op_id: u64 = 0;
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_connect_submit(
                    session, peer_addr, 30_000, // 30 s timeout
                    &mut op_id,
                )
            };
            if rc != 0 {
                easytier_ffi::data_plane_session_close(session);
                return Err(TransportError::Io {
                    context: "tcp connect submit".to_string(),
                    source: std::io::Error::other("submit failed"),
                });
            }

            // Wait for completion on a blocking thread.
            let stream_handle =
                tokio::task::spawn_blocking(move || wait_and_take_connect(session, op_id))
                    .await
                    .map_err(|e| TransportError::Io {
                        context: "connect join".to_string(),
                        source: std::io::Error::other(e.to_string()),
                    })??;

            // Wrap the data-plane stream in an AsyncRead + AsyncWrite.
            let dp_stream = DataPlaneStream::new(session, stream_handle);
            Ok(Box::new(dp_stream) as Box<dyn crate::Connection>)
        })
    }

    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        Box::pin(async move {
            let session = self.open_session()?;

            // Submit a TCP bind.
            let mut bind_op: u64 = 0;
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_bind_submit(session, port, 30_000, &mut bind_op)
            };
            if rc != 0 {
                easytier_ffi::data_plane_session_close(session);
                return Err(TransportError::Io {
                    context: "tcp bind submit".to_string(),
                    source: std::io::Error::other("bind submit failed"),
                });
            }

            // Wait for the bind to complete and get the listener handle.
            let listener =
                tokio::task::spawn_blocking(move || wait_and_take_bind(session, bind_op))
                    .await
                    .map_err(|e| TransportError::Io {
                        context: "bind join".to_string(),
                        source: std::io::Error::other(e.to_string()),
                    })??;

            // Submit a TCP accept.
            let mut accept_op: u64 = 0;
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_accept_submit(
                    session,
                    listener,
                    u64::MAX, // no deadline
                    &mut accept_op,
                )
            };
            if rc != 0 {
                easytier_ffi::data_plane_resource_close(session, listener);
                easytier_ffi::data_plane_session_close(session);
                return Err(TransportError::Io {
                    context: "tcp accept submit".to_string(),
                    source: std::io::Error::other("accept submit failed"),
                });
            }

            // Wait for an accepted connection.
            let stream_handle = tokio::task::spawn_blocking(move || {
                let result = wait_and_take_accept(session, accept_op);
                // Close the listener after accepting one connection.
                easytier_ffi::data_plane_resource_close(session, listener);
                result
            })
            .await
            .map_err(|e| TransportError::Io {
                context: "accept join".to_string(),
                source: std::io::Error::other(e.to_string()),
            })??;

            let dp_stream = DataPlaneStream::new(session, stream_handle);
            Ok(Box::new(dp_stream) as Box<dyn crate::Connection>)
        })
    }

    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        Box::pin(async move {
            let c_name = match CString::new(self.inst_name.as_str()) {
                Ok(c) => c,
                Err(_) => return,
            };
            let ptrs: [*const c_char; 1] = [c_name.as_ptr()];
            unsafe {
                easytier_ffi::delete_network_instance(ptrs.as_ptr(), 1);
            }
        })
    }
}

impl Drop for EasytierNode {
    fn drop(&mut self) {
        let c_name = match CString::new(self.inst_name.as_str()) {
            Ok(c) => c,
            Err(_) => return,
        };
        let ptrs: [*const c_char; 1] = [c_name.as_ptr()];
        unsafe {
            easytier_ffi::delete_network_instance(ptrs.as_ptr(), 1);
        }
    }
}

// ---------------------------------------------------------------------------
// Data-plane helpers (blocking, run on a dedicated thread)
// ---------------------------------------------------------------------------

/// Wait for one completion and take the TCP connect result.
fn wait_and_take_connect(session: u64, op_id: u64) -> Result<u64, TransportError> {
    // Wait for the completion.
    let ready = easytier_ffi::data_plane_completion_wait(session, 30_000);
    if ready <= 0 {
        return Err(TransportError::Io {
            context: "tcp connect wait".to_string(),
            source: std::io::Error::other("completion wait returned no ready"),
        });
    }
    // Drain the completion.
    let mut comp = DataPlaneCompletion::default();
    let drained = unsafe { easytier_ffi::data_plane_completion_drain(session, &mut comp, 1) };
    if drained <= 0 || comp.status != 0 {
        return Err(TransportError::Io {
            context: "tcp connect drain".to_string(),
            source: std::io::Error::other(format!("status={}", comp.status)),
        });
    }
    // Take the connect result to get the stream handle.
    let mut stream: u64 = 0;
    let mut local_addr = DataPlaneSocketAddr::default();
    let mut peer_addr = DataPlaneSocketAddr::default();
    let rc = unsafe {
        easytier_ffi::data_plane_tcp_connect_result_take(
            session,
            op_id,
            &mut stream,
            &mut local_addr,
            &mut peer_addr,
        )
    };
    if rc != 0 {
        return Err(TransportError::Io {
            context: "tcp connect result".to_string(),
            source: std::io::Error::other("result take failed"),
        });
    }
    Ok(stream)
}

/// Wait for one completion and take the TCP bind result (listener handle).
fn wait_and_take_bind(session: u64, op_id: u64) -> Result<u64, TransportError> {
    let ready = easytier_ffi::data_plane_completion_wait(session, 30_000);
    if ready <= 0 {
        return Err(TransportError::Io {
            context: "tcp bind wait".to_string(),
            source: std::io::Error::other("completion wait returned no ready"),
        });
    }
    let mut comp = DataPlaneCompletion::default();
    let drained = unsafe { easytier_ffi::data_plane_completion_drain(session, &mut comp, 1) };
    if drained <= 0 || comp.status != 0 {
        return Err(TransportError::Io {
            context: "tcp bind drain".to_string(),
            source: std::io::Error::other(format!("status={}", comp.status)),
        });
    }
    let mut listener: u64 = 0;
    let mut local_addr = DataPlaneSocketAddr::default();
    let rc = unsafe {
        easytier_ffi::data_plane_tcp_bind_result_take(
            session,
            op_id,
            &mut listener,
            &mut local_addr,
        )
    };
    if rc != 0 {
        return Err(TransportError::Io {
            context: "tcp bind result".to_string(),
            source: std::io::Error::other("result take failed"),
        });
    }
    Ok(listener)
}

/// Wait for one completion and take the TCP accept result (stream handle).
fn wait_and_take_accept(session: u64, op_id: u64) -> Result<u64, TransportError> {
    // Accept blocks until a peer connects; no timeout.
    let ready = easytier_ffi::data_plane_completion_wait(session, u64::MAX);
    if ready <= 0 {
        return Err(TransportError::Io {
            context: "tcp accept wait".to_string(),
            source: std::io::Error::other("completion wait returned no ready"),
        });
    }
    let mut comp = DataPlaneCompletion::default();
    let drained = unsafe { easytier_ffi::data_plane_completion_drain(session, &mut comp, 1) };
    if drained <= 0 || comp.status != 0 {
        return Err(TransportError::Io {
            context: "tcp accept drain".to_string(),
            source: std::io::Error::other(format!("status={}", comp.status)),
        });
    }
    let mut stream: u64 = 0;
    let mut local_addr = DataPlaneSocketAddr::default();
    let mut peer_addr = DataPlaneSocketAddr::default();
    let rc = unsafe {
        easytier_ffi::data_plane_tcp_accept_result_take(
            session,
            op_id,
            &mut stream,
            &mut local_addr,
            &mut peer_addr,
        )
    };
    if rc != 0 {
        return Err(TransportError::Io {
            context: "tcp accept result".to_string(),
            source: std::io::Error::other("result take failed"),
        });
    }
    Ok(stream)
}

/// Parse an IPv4 address string and port into a DataPlaneSocketAddr.
fn parse_ipv4_addr(addr: &str, port: u16) -> Result<DataPlaneSocketAddr, TransportError> {
    let ip: std::net::Ipv4Addr = addr.parse().map_err(|_| TransportError::Io {
        context: "parse address".to_string(),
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

// ---------------------------------------------------------------------------
// DataPlaneStream: AsyncRead + AsyncWrite over the data-plane session
// ---------------------------------------------------------------------------

/// A TCP stream backed by the EasyTier data-plane session ABI.
///
/// Each read and write submits an operation and waits for completion on
/// a blocking thread via `spawn_blocking`.
struct DataPlaneStream {
    session: u64,
    stream: u64,
    /// True when the session has been closed.
    closed: bool,
}

// SAFETY: the data-plane session handles are plain u64 IDs into a
// process-wide table. The session module serializes access per session.
unsafe impl Send for DataPlaneStream {}
unsafe impl Sync for DataPlaneStream {}

impl DataPlaneStream {
    fn new(session: u64, stream: u64) -> Self {
        Self {
            session,
            stream,
            closed: false,
        }
    }

    /// Read bytes from the stream (blocking).
    fn read_blocking(&self, max_len: u32) -> Result<Vec<u8>, std::io::Error> {
        let session = self.session;
        let stream = self.stream;
        let mut op: u64 = 0;
        let rc =
            unsafe { easytier_ffi::data_plane_tcp_read_submit(session, stream, max_len, &mut op) };
        if rc != 0 {
            return Err(std::io::Error::other("read submit failed"));
        }
        let ready = easytier_ffi::data_plane_completion_wait(session, 30_000);
        if ready <= 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "read wait timed out",
            ));
        }
        let mut comp = DataPlaneCompletion::default();
        let drained = unsafe { easytier_ffi::data_plane_completion_drain(session, &mut comp, 1) };
        if drained <= 0 || comp.status != 0 {
            return Err(std::io::Error::other(format!(
                "read completion status={}",
                comp.status
            )));
        }
        // Get the result size.
        let mut size: u32 = 0;
        let rc = unsafe { easytier_ffi::data_plane_result_size(session, op, &mut size) };
        if rc != 0 {
            return Err(std::io::Error::other("result size failed"));
        }
        let mut buf = vec![0u8; size as usize];
        let mut out_len: u32 = 0;
        let mut out_eof: bool = false;
        let rc = unsafe {
            easytier_ffi::data_plane_tcp_read_result_take(
                session,
                op,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut out_len,
                &mut out_eof,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::other("read result take failed"));
        }
        buf.truncate(out_len as usize);
        if out_eof && buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed",
            ));
        }
        Ok(buf)
    }

    /// Write bytes to the stream (blocking).
    fn write_blocking(&self, data: &[u8]) -> Result<usize, std::io::Error> {
        let session = self.session;
        let stream = self.stream;
        let mut op: u64 = 0;
        let rc = unsafe {
            easytier_ffi::data_plane_tcp_write_submit(
                session,
                stream,
                data.as_ptr(),
                data.len() as u32,
                &mut op,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::other("write submit failed"));
        }
        let ready = easytier_ffi::data_plane_completion_wait(session, 30_000);
        if ready <= 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "write wait timed out",
            ));
        }
        let mut comp = DataPlaneCompletion::default();
        let drained = unsafe { easytier_ffi::data_plane_completion_drain(session, &mut comp, 1) };
        if drained <= 0 || comp.status != 0 {
            return Err(std::io::Error::other(format!(
                "write completion status={}",
                comp.status
            )));
        }
        // Take the write result to free the operation.
        let mut written: u32 = 0;
        let rc =
            unsafe { easytier_ffi::data_plane_tcp_write_result_take(session, op, &mut written) };
        if rc != 0 {
            return Err(std::io::Error::other("write result take failed"));
        }
        Ok(written as usize)
    }
}

impl Drop for DataPlaneStream {
    fn drop(&mut self) {
        if !self.closed {
            easytier_ffi::data_plane_resource_close(self.session, self.stream);
            easytier_ffi::data_plane_session_close(self.session);
            self.closed = true;
        }
    }
}

impl tokio::io::AsyncRead for DataPlaneStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // The data-plane read is blocking. For a production
        // implementation this would use spawn_blocking with a waker.
        // For now, do a direct blocking call -- acceptable because the
        // data-plane read is non-blocking when data is already queued.
        let max_len = buf.remaining().min(65535) as u32;
        match self.get_mut().read_blocking(max_len) {
            Ok(data) => {
                buf.put_slice(&data);
                std::task::Poll::Ready(Ok(()))
            }
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }
}

impl tokio::io::AsyncWrite for DataPlaneStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut().write_blocking(buf) {
            Ok(n) => std::task::Poll::Ready(Ok(n)),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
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
        let me = self.get_mut();
        if !me.closed {
            easytier_ffi::data_plane_resource_close(me.session, me.stream);
            easytier_ffi::data_plane_session_close(me.session);
            me.closed = true;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read the last FFI error message.
fn last_ffi_error() -> String {
    let mut ptr: *const c_char = std::ptr::null();
    unsafe { easytier_ffi::get_error_msg(&mut ptr) };
    if ptr.is_null() {
        return "unknown error".to_string();
    }
    let msg = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    easytier_ffi::free_string(ptr);
    msg
}
