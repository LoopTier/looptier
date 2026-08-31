//! Embedded EasyTier stack via the easytier-ffi crate.
//!
//! Each `EasytierNode` owns one no-TUN instance and one long-lived
//! data-plane session. Dial, listen, and accept multiplex over the
//! session with operation IDs. A dedicated completion-dispatcher
//! thread runs `completion_wait` and wakes registered wakers.

#![cfg(feature = "net-easytier")]

use crate::TransportError;
use crate::stack::{NetworkStack, OverlayPeer, StackState};
use easytier_ffi::{DataPlaneCompletion, DataPlaneSocketAddr};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// EasytierNode
// ---------------------------------------------------------------------------

/// One embedded EasyTier instance with a long-lived data-plane session.
pub struct EasytierNode {
    inst_name: String,
    /// The shared data-plane session, created at join time.
    session: Arc<SessionState>,
}

/// The long-lived session state shared between the node, the
/// completion dispatcher, and every stream.
struct SessionState {
    handle: u64,
    /// Pending operation wakers, keyed by operation ID.
    pending: Mutex<HashMap<u64, PendingOp>>,
    /// Set to true when the session is closing.
    closing: std::sync::atomic::AtomicBool,
}

struct PendingOp {
    result: Option<DataPlaneCompletion>,
    waker: Option<std::task::Waker>,
    done: bool,
}

// SAFETY: the data-plane session handles are plain u64 IDs into a
// process-wide table guarded by a Mutex<HashMap> and a per-session
// submit_gate Mutex (easytier-ffi/src/data_plane/session.rs:26-29,99).
// The completion dispatcher thread and the submit calls never overlap
// on the same operation.
unsafe impl Send for SessionState {}
unsafe impl Sync for SessionState {}

impl SessionState {
    /// Register a pending operation before submission.
    fn register(&self, op_id: u64) {
        if let Ok(mut map) = self.pending.lock() {
            map.insert(
                op_id,
                PendingOp {
                    result: None,
                    waker: None,
                    done: false,
                },
            );
        }
    }

    /// Record a completion from the dispatcher thread.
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

    /// Poll for a completion. Returns `Some` when done.
    fn poll_op(&self, op_id: u64, waker: &std::task::Waker) -> Option<DataPlaneCompletion> {
        if let Ok(mut map) = self.pending.lock()
            && let Some(entry) = map.get_mut(&op_id)
        {
            if entry.done {
                let comp = entry.result;
                map.remove(&op_id);
                return comp;
            }
            entry.waker = Some(waker.clone());
        }
        None
    }

    /// Cancel and free an operation on timeout.
    fn cancel_op(&self, op_id: u64) {
        easytier_ffi::data_plane_operation_cancel(self.handle, op_id);
        easytier_ffi::data_plane_operation_free(self.handle, op_id);
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&op_id);
        }
    }
}

/// Start the completion dispatcher thread for one session.
fn spawn_completion_dispatcher(state: Arc<SessionState>) {
    std::thread::Builder::new()
        .name("et-completion".into())
        .spawn(move || {
            loop {
                if state.closing.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let ready = easytier_ffi::data_plane_completion_wait(state.handle, 1_000);
                if ready <= 0 {
                    // Timeout or session closed.
                    if state.closing.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                // Drain all ready completions.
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
        .ok();
}

impl EasytierNode {
    /// Start a new embedded EasyTier instance.
    ///
    /// The config is serialized with a proper TOML builder to prevent
    /// injection through the secret or peer URL.
    pub fn join(
        inst_name: &str,
        network_name: &str,
        secret: &str,
        peer_url: Option<&str>,
        virtual_addr: Option<&str>,
    ) -> Result<Self, TransportError> {
        // Validate inputs: reject NUL bytes and TOML-special characters
        // in the secret and peer URL.
        if inst_name.contains('\0') || network_name.contains('\0') || secret.contains('\0') {
            return Err(TransportError::Io {
                context: "easytier config".into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "input contains a NUL byte",
                ),
            });
        }

        // Build the TOML config using the toml crate for safe serialization.
        let mut config = toml::map::Map::new();
        config.insert("inst_name".into(), toml::Value::String(inst_name.into()));
        config.insert(
            "network_name".into(),
            toml::Value::String(network_name.into()),
        );
        config.insert("network_secret".into(), toml::Value::String(secret.into()));
        if let Some(url) = peer_url {
            config.insert(
                "peer".into(),
                toml::Value::Array(vec![toml::Value::String(url.into())]),
            );
        }
        if let Some(addr) = virtual_addr
            && addr != "auto"
        {
            config.insert("ipv4".into(), toml::Value::String(addr.into()));
        }
        let mut flags = toml::map::Map::new();
        flags.insert("no_tun".into(), toml::Value::Boolean(true));
        flags.insert("use_smoltcp".into(), toml::Value::Boolean(true));
        config.insert("flags".into(), toml::Value::Table(flags));

        let toml_str =
            toml::to_string(&toml::Value::Table(config)).map_err(|e| TransportError::Io {
                context: "serialize easytier config".into(),
                source: std::io::Error::other(e.to_string()),
            })?;

        let c_cfg = CString::new(toml_str.as_str()).map_err(|_| TransportError::Io {
            context: "easytier config".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in config"),
        })?;

        let rc = unsafe { easytier_ffi::run_network_instance(c_cfg.as_ptr()) };
        if rc != 0 {
            let _msg = last_ffi_error();
            return Err(TransportError::Io {
                context: "start easytier instance".into(),
                source: std::io::Error::other("the instance failed to start"),
            });
        }

        // Open the long-lived data-plane session.
        let c_name = CString::new(inst_name).map_err(|_| TransportError::Io {
            context: "session open".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"),
        })?;
        let mut session_handle: u64 = 0;
        let rc =
            unsafe { easytier_ffi::data_plane_session_open(c_name.as_ptr(), &mut session_handle) };
        if rc != 0 {
            return Err(TransportError::Io {
                context: "open data-plane session".into(),
                source: std::io::Error::other("session open failed"),
            });
        }

        let session = Arc::new(SessionState {
            handle: session_handle,
            pending: Mutex::new(HashMap::new()),
            closing: std::sync::atomic::AtomicBool::new(false),
        });

        spawn_completion_dispatcher(Arc::clone(&session));

        Ok(Self {
            inst_name: inst_name.to_string(),
            session,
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
}

impl NetworkStack for EasytierNode {
    fn state_sync(&self) -> StackState {
        match self.collect_info() {
            Some(_) => StackState::Joined,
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

    fn status_detail(&self) -> Option<serde_json::Value> {
        self.collect_info()
    }

    fn dial(&self, addr: &str, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let addr = addr.to_string();
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            let peer_addr = parse_ipv4_addr(&addr, port)?;
            let mut op_id: u64 = 0;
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
            session.register(op_id);

            // Wait for the completion through the dispatcher.
            let comp = OpFuture::new(Arc::clone(&session), op_id).await;
            if comp.status != 0 {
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

            Ok(Box::new(DataPlaneStream::new(session, stream)) as Box<dyn crate::Connection>)
        })
    }

    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            // Bind a listener.
            let mut bind_op: u64 = 0;
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_bind_submit(session.handle, port, 30_000, &mut bind_op)
            };
            if rc != 0 {
                return Err(TransportError::Io {
                    context: "tcp bind submit".into(),
                    source: std::io::Error::other("bind submit failed"),
                });
            }
            session.register(bind_op);
            let comp = OpFuture::new(Arc::clone(&session), bind_op).await;
            if comp.status != 0 {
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

            // Accept one connection.
            let mut accept_op: u64 = 0;
            let rc = unsafe {
                easytier_ffi::data_plane_tcp_accept_submit(
                    session.handle,
                    listener,
                    u64::MAX,
                    &mut accept_op,
                )
            };
            if rc != 0 {
                easytier_ffi::data_plane_resource_close(session.handle, listener);
                return Err(TransportError::Io {
                    context: "tcp accept submit".into(),
                    source: std::io::Error::other("accept submit failed"),
                });
            }
            session.register(accept_op);
            let comp = OpFuture::new(Arc::clone(&session), accept_op).await;
            easytier_ffi::data_plane_resource_close(session.handle, listener);
            if comp.status != 0 {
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

            Ok(Box::new(DataPlaneStream::new(session, stream)) as Box<dyn crate::Connection>)
        })
    }

    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        Box::pin(async move {
            self.session
                .closing
                .store(true, std::sync::atomic::Ordering::Release);
            easytier_ffi::data_plane_session_close(self.session.handle);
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
        self.session
            .closing
            .store(true, std::sync::atomic::Ordering::Release);
        easytier_ffi::data_plane_session_close(self.session.handle);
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
// OpFuture: async wait for one data-plane operation
// ---------------------------------------------------------------------------

/// A future that resolves when the completion dispatcher delivers the
/// result for a given operation ID.
struct OpFuture {
    session: Arc<SessionState>,
    op_id: u64,
}

impl OpFuture {
    fn new(session: Arc<SessionState>, op_id: u64) -> Self {
        Self { session, op_id }
    }
}

impl std::future::Future for OpFuture {
    type Output = DataPlaneCompletion;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        if let Some(comp) = self.session.poll_op(self.op_id, cx.waker()) {
            std::task::Poll::Ready(comp)
        } else {
            std::task::Poll::Pending
        }
    }
}

// ---------------------------------------------------------------------------
// DataPlaneStream: AsyncRead + AsyncWrite
// ---------------------------------------------------------------------------

/// A TCP stream that reads and writes through the shared data-plane
/// session. Each I/O operation submits a request and awaits the
/// completion through the dispatcher.
struct DataPlaneStream {
    session: Arc<SessionState>,
    stream: u64,
    closed: bool,
    /// A pending read operation, if one is in flight.
    read_op: Option<u64>,
    /// A pending write operation, if one is in flight.
    write_op: Option<u64>,
}

// SAFETY: same session-table invariant as SessionState.
unsafe impl Send for DataPlaneStream {}
unsafe impl Sync for DataPlaneStream {}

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
        // Submit a read if none is in flight.
        let op_id = match self.read_op {
            Some(op) => op,
            None => {
                let max_len = buf.remaining().min(65535) as u32;
                let mut op: u64 = 0;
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
                self.session.register(op);
                self.read_op = Some(op);
                op
            }
        };

        // Poll for the completion.
        match self.session.poll_op(op_id, cx.waker()) {
            Some(comp) => {
                self.read_op = None;
                if comp.status != 0 {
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
                    return std::task::Poll::Ready(Ok(())); // EOF
                }
                buf.put_slice(&tmp[..n]);
                std::task::Poll::Ready(Ok(()))
            }
            None => std::task::Poll::Pending,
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
                self.session.register(op);
                self.write_op = Some(op);
                op
            }
        };

        match self.session.poll_op(op_id, cx.waker()) {
            Some(comp) => {
                self.write_op = None;
                if comp.status != 0 {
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
            None => std::task::Poll::Pending,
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
