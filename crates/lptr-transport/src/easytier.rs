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
use crate::stack::{NetworkStack, OverlayPeer, StackState};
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
    session: Arc<SessionState>,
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

/// Collect instance info on a plain OS thread.
fn collect_info_sync(inst_name: &str) -> Option<serde_json::Value> {
    let name = inst_name.to_string();
    std::thread::spawn(move || {
        let mut pairs = vec![
            easytier_ffi::KeyValuePair {
                key: std::ptr::null(),
                value: std::ptr::null()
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
    })
    .join()
    .ok()
    .flatten()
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
        if inst_name.contains('\0') || network_name.contains('\0') || secret.contains('\0') {
            return Err(TransportError::Io {
                context: "easytier config".into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "input contains a NUL byte",
                ),
            });
        }

        let mut config = toml::map::Map::new();
        config.insert(
            "instance_name".into(),
            toml::Value::String(inst_name.into()),
        );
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
        // The EasyTier default listeners bind port 11010. When a
        // second instance runs on the same machine, the port collides.
        // This is a known limitation of the embedded stack on a single
        // host without network namespace isolation.
        let mut flags = toml::map::Map::new();
        flags.insert("no_tun".into(), toml::Value::Boolean(true));
        flags.insert("use_smoltcp".into(), toml::Value::Boolean(true));
        config.insert("flags".into(), toml::Value::Table(flags));

        let toml_str =
            toml::to_string(&toml::Value::Table(config)).map_err(|e| TransportError::Io {
                context: "serialize easytier config".into(),
                source: std::io::Error::other(e.to_string()),
            })?;

        // Run the instance start on a plain OS thread (the FFI calls
        // Runtime::block_on internally).
        let toml_owned = toml_str.clone();
        let start_result = std::thread::spawn(move || {
            let c_cfg = CString::new(toml_owned.as_str()).map_err(|_| "NUL in config")?;
            let rc = unsafe { easytier_ffi::run_network_instance(c_cfg.as_ptr()) };
            if rc != 0 {
                Err("the instance failed to start".to_string())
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
            return Err(TransportError::Io {
                context: "start easytier instance".into(),
                source: std::io::Error::other(msg),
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
            // Delete the orphaned instance.
            delete_instance_sync(inst_name);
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

        if let Err(e) = spawn_completion_dispatcher(Arc::clone(&session)) {
            // Close the session and delete the instance so neither leaks.
            easytier_ffi::data_plane_session_close(session_handle);
            delete_instance_sync(inst_name);
            return Err(e);
        }

        Ok(Self {
            inst_name: inst_name.to_string(),
            session,
        })
    }
}

impl NetworkStack for EasytierNode {
    fn state_sync(&self) -> StackState {
        match collect_info_sync(&self.inst_name) {
            Some(_) => StackState::Joined,
            None => StackState::Connecting,
        }
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        let info = match collect_info_sync(&self.inst_name) {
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
        let info = match collect_info_sync(&self.inst_name) {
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
                    .is_some_and(|c| c < 1000);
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
        collect_info_sync(&self.inst_name)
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

    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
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

            Ok(Box::new(DataPlaneStream::new(session, stream)) as Box<dyn crate::Connection>)
        })
    }

    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        let inst_name = self.inst_name.clone();
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            session
                .closing
                .store(true, std::sync::atomic::Ordering::Release);
            session.wake_all_pending();
            easytier_ffi::data_plane_session_close(session.handle);
            delete_instance_sync(&inst_name);
        })
    }
}

impl Drop for EasytierNode {
    fn drop(&mut self) {
        self.session
            .closing
            .store(true, std::sync::atomic::Ordering::Release);
        self.session.wake_all_pending();
        easytier_ffi::data_plane_session_close(self.session.handle);
        delete_instance_sync(&self.inst_name);
    }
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
