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
//!
//! Each node writes its own log into a [`NodeLog`]. The record keeps
//! the last lines in memory and names the cause of a failed join.
//! Nothing writes the node log to a file.

#![cfg(feature = "net-tailscale")]

use crate::stack::{NetworkStack, OverlayPeer, StackState};
use crate::{Connection, TransportError};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
// The node log route
// ---------------------------------------------------------------------------

/// The most log lines that one node record holds.
const LOG_RING_LINES: usize = 32;

/// The most bytes that one recorded log line holds.
const LOG_LINE_BYTES: usize = 256;

/// The most log lines that one failure cause carries.
const CAUSE_RING_LINES: usize = 3;

/// The most bytes that one failure cause carries.
const CAUSE_BYTES: usize = 512;

/// The most bytes that the reader takes for one log line.
///
/// The node writes the line text and the newline in two calls, so a
/// crash between the two can leave a line without an end. The bound
/// keeps the reader buffer small in that case.
const READ_LINE_BYTES: u64 = 8 * 1024;

/// The stack size of one log reader thread (bytes).
const LOG_THREAD_STACK: usize = 128 * 1024;

/// The text that separates two cause lines in one message.
const CAUSE_SEPARATOR: &str = " | ";

/// The words that name a dial failure in a node log line.
const DIAL_FAILURE_WORDS: [&str; 6] = [
    "connect:",
    "dial ",
    "no route to host",
    "connection refused",
    "i/o timeout",
    "unreachable",
];

/// The bounded log record of one embedded node.
///
/// The embedded node writes its own log to a pipe. A reader thread
/// drains the pipe and calls [`NodeLog::record`] for each line. The
/// record keeps the last lines only, so the memory cost stays fixed.
/// Nothing writes the node log to a file.
///
/// A join that ends on a deadline leaves its blocking thread alive.
/// The caller therefore holds the record itself, and reads the cause
/// through the shared handle instead of the thread result.
pub struct NodeLog {
    /// The `host:port` of the control server, or the host alone.
    endpoint: String,
    /// The line rings behind one lock.
    lines: Mutex<LogLines>,
}

/// The bounded line rings of one node log.
#[derive(Default)]
struct LogLines {
    /// The last lines of any kind.
    recent: VecDeque<String>,
    /// The last lines that name the control endpoint.
    endpoint_hits: VecDeque<String>,
    /// The last lines that name a dial failure without the endpoint.
    failure_hits: VecDeque<String>,
}

impl NodeLog {
    /// Create an empty record for a node with this control URL.
    ///
    /// The record keeps the endpoint of the URL. A log line that names
    /// the endpoint is the first candidate for a failure cause.
    pub fn new(control_url: &str) -> Self {
        Self {
            endpoint: control_endpoint(control_url),
            lines: Mutex::new(LogLines::default()),
        }
    }

    /// Record one raw log line from the node.
    ///
    /// The line loses every auth key first. It then goes to the tracing
    /// sink at debug level, and into the bounded rings. A line longer
    /// than 256 bytes enters the rings cut.
    pub fn record(&self, raw: &str) {
        let line = scrub_auth_keys(raw);
        tracing::debug!(target: "tsnet", "{line}");
        let kept = cut_bytes(&line, LOG_LINE_BYTES).to_string();
        let Ok(mut lines) = self.lines.lock() else {
            return;
        };
        push_bounded(&mut lines.recent, kept.clone(), LOG_RING_LINES);
        if !self.endpoint.is_empty() && line.contains(&self.endpoint) {
            push_cause(&mut lines.endpoint_hits, kept);
        } else if DIAL_FAILURE_WORDS.iter().any(|word| line.contains(word)) {
            push_cause(&mut lines.failure_hits, kept);
        }
    }

    /// Return the last recorded lines, oldest line first.
    pub fn recent(&self) -> Vec<String> {
        match self.lines.lock() {
            Ok(lines) => lines.recent.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Return the cause of a failed join, or `None`.
    ///
    /// The cause holds the last lines that name the control endpoint.
    /// When the node named no endpoint, the lines that name a dial
    /// failure take their place. The text carries at most three
    /// lines and 512 bytes. A node that logged neither kind of line
    /// gives `None`, and the caller then keeps its own message.
    pub fn cause(&self) -> Option<String> {
        let lines = self.lines.lock().ok()?;
        let picked = if lines.endpoint_hits.is_empty() {
            &lines.failure_hits
        } else {
            &lines.endpoint_hits
        };
        // Walk from the newest line backwards, then restore the log
        // order. The newest line names the last failure.
        let mut chosen: Vec<&str> = Vec::new();
        let mut bytes = 0usize;
        for line in picked.iter().rev() {
            let separator = if chosen.is_empty() {
                0
            } else {
                CAUSE_SEPARATOR.len()
            };
            let cost = line.len() + separator;
            if !chosen.is_empty() && bytes + cost > CAUSE_BYTES {
                break;
            }
            chosen.push(line.as_str());
            bytes += cost;
        }
        if chosen.is_empty() {
            return None;
        }
        chosen.reverse();
        let text = chosen.join(CAUSE_SEPARATOR);
        Some(cut_bytes(&text, CAUSE_BYTES).to_string())
    }
}

/// Add the node log cause to a join failure message.
///
/// The node log is English, so the cause text stays English. The
/// message keeps its own text when the node logged no cause.
fn with_cause(message: &str, log: &NodeLog) -> String {
    match log.cause() {
        Some(cause) => format!("{message}; the node log shows: {cause}"),
        None => message.to_string(),
    }
}

/// Return the `host:port` part of a control server URL.
///
/// The port stays in the result. Two control servers on one host
/// differ by the port only.
fn control_endpoint(control_url: &str) -> String {
    let rest = control_url
        .split_once("://")
        .map_or(control_url, |(_, after)| after);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string()
}

/// Replace every auth key in one text.
///
/// A Tailscale auth key starts with `tskey-` and continues with key
/// characters: letters, digits, the hyphen, and the underscore. The
/// upstream forms are `tskey-auth-`, `tskey-client-`, `tskey-api-`,
/// and `tskey-webhook-`. An id part follows each prefix. The scrub
/// keeps the prefix and removes the rest, so the text stays readable.
///
/// A control server that mints another key shape needs the caller's
/// own scrub. The service removes the exact secret of the request
/// from every join error.
///
/// The function is idempotent. A prefix without key characters after
/// it stays as it is.
fn scrub_auth_keys(text: &str) -> String {
    const PREFIX: &str = "tskey-";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(PREFIX) {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let body = &tail[PREFIX.len()..];
        // Key characters are ASCII, so the index is a char boundary.
        let end = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(body.len());
        if end == 0 {
            out.push_str(PREFIX);
            rest = body;
            continue;
        }
        out.push_str("tskey-***");
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

/// Cut a text at a byte limit on a character boundary.
fn cut_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Push one line into a ring and drop the oldest line above the cap.
fn push_bounded(ring: &mut VecDeque<String>, line: String, cap: usize) {
    while ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(line);
}

/// Push one cause line into a ring, without a repeat.
///
/// The node retries a dead control server, so it logs the same line
/// again and again. A repeat costs one place in the ring and tells the
/// user nothing new, so the ring keeps distinct lines only.
fn push_cause(ring: &mut VecDeque<String>, line: String) {
    if ring.iter().any(|kept| kept == &line) {
        return;
    }
    push_bounded(ring, line, CAUSE_RING_LINES);
}

/// Give one node a log route into `log`.
///
/// The vendored `TsnetSetLogFD` wraps the file descriptor in an
/// `os.File` and writes each log line with `fmt.Fprintf`. The Go
/// runtime owns the descriptor after the call, so this function gives
/// the write end away and keeps no copy. The reader thread drains the
/// read end and ends when the write end closes.
///
/// The route never blocks the node:
///
/// 1. The reader drains the pipe for the life of the node, so the pipe
///    buffer never fills.
/// 2. A write to a broken pipe on a descriptor other than 1 or 2
///    returns `EPIPE` and takes no signal action. The Go runtime
///    raises `SIGPIPE` for standard output and standard error only
///    (`os.epipecheck` in `os/file_unix.go`), and the `os/signal`
///    documentation states the same rule. The c-archive build
///    installs the Go `SIGPIPE` handler at global constructor time, so
///    the rule holds in this process.
///
/// A descriptor of -1 makes the node discard its log. The function
/// falls back to that value when it cannot build the route.
#[cfg(unix)]
fn attach_log_route(sd: TailscaleHandle, log: Arc<NodeLog>) {
    use std::os::fd::{IntoRawFd, OwnedFd};

    let (reader, writer) = match std::io::pipe() {
        Ok(pair) => pair,
        Err(e) => {
            tracing::debug!(target: "tsnet", "the node log route is unavailable: {e}");
            unsafe { tailscale_set_logfd(sd, -1) };
            return;
        }
    };
    let write_fd = OwnedFd::from(writer).into_raw_fd();
    // SAFETY: the handle comes from tailscale_new, and the descriptor
    // is open. The Go side takes ownership of the descriptor.
    if unsafe { tailscale_set_logfd(sd, write_fd) } != 0 {
        // The node kept no copy, so this side closes the descriptor.
        // SAFETY: this side still owns the descriptor.
        unsafe { libc::close(write_fd) };
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("tsnet-log".to_string())
        .stack_size(LOG_THREAD_STACK)
        .spawn(move || drain_node_log(reader, &log));
    if let Err(e) = spawned {
        // Without a reader the pipe would fill and the node would
        // block on its own log. Send the node back to the discard
        // logger. The Go runtime frees the descriptor with the file.
        tracing::debug!(target: "tsnet", "the node log reader did not start: {e}");
        unsafe { tailscale_set_logfd(sd, -1) };
    }
}

/// Give one node a log route on a platform without file descriptors.
///
/// The node discards its log there. The vendored FFI takes a file
/// descriptor, which only a Unix host offers.
#[cfg(not(unix))]
fn attach_log_route(sd: TailscaleHandle, _log: Arc<NodeLog>) {
    unsafe { tailscale_set_logfd(sd, -1) };
}

/// Drain the node log pipe until the write end closes.
///
/// The node writes the line text and the newline in two calls, so two
/// of its goroutines can mix one line. The reader keeps the mixed
/// line as it is. A mixed line still gives the user a hint.
#[cfg(unix)]
fn drain_node_log(reader: std::io::PipeReader, log: &NodeLog) {
    use std::io::{BufRead, Read};

    let mut buffered = std::io::BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut buffered)
            .take(READ_LINE_BYTES)
            .read_until(b'\n', &mut line);
        match read {
            // The write end closed: the node is gone.
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        log.record(&String::from_utf8_lossy(&line));
    }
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
    log: &Arc<NodeLog>,
) -> Result<(), TransportError> {
    std::fs::create_dir_all(state_dir).map_err(|e| TransportError::Io {
        context: "create state dir".into(),
        source: e,
    })?;
    attach_log_route(sd, Arc::clone(log));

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
    ///
    /// The node gets its own log record. A caller that must read the
    /// cause of a failed join at its own deadline calls
    /// [`TailscaleNode::join_with_log`] instead.
    pub fn join(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let log = Arc::new(NodeLog::new(control_url));
        Self::join_with_log(state_dir, control_url, auth_key, hostname, log)
    }

    /// Create and join a new node, and record its log in `log`.
    ///
    /// The join call blocks until the node joins or fails. A caller
    /// that bounds the wait keeps the log handle: the blocking call
    /// stays alive after that bound, and the record still names the
    /// cause.
    pub fn join_with_log(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
        log: Arc<NodeLog>,
    ) -> Result<Self, TransportError> {
        let sd = unsafe { tailscale_new() };
        setup_node(sd, &state_dir, control_url, hostname, &log)?;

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
                source: std::io::Error::other(with_cause(&m, &log)),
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
    ///
    /// A failed rejoin carries the cause from the node log.
    pub fn rejoin(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let log = Arc::new(NodeLog::new(control_url));
        let sd = unsafe { tailscale_new() };
        setup_node(sd, &state_dir, control_url, hostname, &log)?;

        if unsafe { tailscale_up(sd) } != 0 {
            let m = errmsg(sd);
            unsafe { tailscale_close(sd) };
            return Err(TransportError::Io {
                context: "rejoin".into(),
                source: std::io::Error::other(with_cause(&m, &log)),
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
    /// Close the node, then let the log reader end.
    ///
    /// The node closes first. Its log route stays open until the Go
    /// runtime frees the log file, and the reader thread ends at that
    /// point. This order keeps the last lines of the shutdown.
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
    use super::{
        CAUSE_BYTES, CAUSE_RING_LINES, LOG_LINE_BYTES, LOG_RING_LINES, NodeLog, control_endpoint,
        peers_from_status, scrub_auth_keys, state_from_status, with_cause,
    };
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

    /// The URL of the fixture control server in these tests.
    const TEST_CONTROL_URL: &str = "http://127.0.0.1:39657";

    /// One control dial failure line from the node.
    fn refused_line(port: u16) -> String {
        format!(
            "Received error: fetch control key: Get \
             \"http://127.0.0.1:{port}/key?v=118\": dial tcp 127.0.0.1:{port}: \
             connect: connection refused"
        )
    }

    /// The endpoint keeps the host and the port of the control URL.
    #[test]
    fn the_endpoint_carries_the_host_and_the_port() {
        assert_eq!(control_endpoint(TEST_CONTROL_URL), "127.0.0.1:39657");
        assert_eq!(
            control_endpoint("https://control.example.com/path"),
            "control.example.com"
        );
        assert_eq!(control_endpoint(""), "");
    }

    /// The ring keeps the last lines and drops the older ones.
    ///
    /// Falsification: remove the cap from `push_bounded` -> the ring
    /// grows past the limit and the length assertion fails.
    #[test]
    fn the_ring_keeps_the_last_lines() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for i in 0..(LOG_RING_LINES * 2) {
            log.record(&format!("line {i}"));
        }
        let lines = log.recent();
        assert_eq!(
            lines.len(),
            LOG_RING_LINES,
            "the ring must hold the cap only: {lines:?}"
        );
        assert_eq!(lines[0], format!("line {}", LOG_RING_LINES));
        assert_eq!(
            lines[LOG_RING_LINES - 1],
            format!("line {}", LOG_RING_LINES * 2 - 1)
        );
    }

    /// A long line enters the ring cut to the byte limit.
    #[test]
    fn a_long_line_enters_the_ring_cut() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record(&"a".repeat(LOG_LINE_BYTES * 4));
        let lines = log.recent();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0].len(),
            LOG_LINE_BYTES,
            "the ring must cut a long line"
        );
    }

    /// A cut never splits a character.
    #[test]
    fn a_cut_line_stays_valid_text() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        // Each character takes 3 bytes, so the limit falls inside one.
        log.record(&"中".repeat(LOG_LINE_BYTES));
        let lines = log.recent();
        assert!(
            lines[0].len() <= LOG_LINE_BYTES,
            "the cut must hold the limit: {}",
            lines[0].len()
        );
        assert!(
            lines[0].chars().all(|c| c == '中'),
            "the cut must keep whole characters: {}",
            lines[0]
        );
    }

    /// The scrub removes every auth key and keeps the rest.
    ///
    /// Falsification: return the text unchanged from `scrub_auth_keys`
    /// -> the key survives and the first assertion fails.
    #[test]
    fn the_scrub_removes_an_auth_key() {
        let text = "register with tskey-auth-k123CNTRL-abcDEF_09 failed";
        let out = scrub_auth_keys(text);
        assert!(
            !out.contains("k123CNTRL"),
            "the key must not survive the scrub: {out}"
        );
        assert!(out.contains("tskey-***"), "the scrub must mark it: {out}");
        assert!(
            out.starts_with("register with ") && out.ends_with(" failed"),
            "the scrub must keep the rest of the line: {out}"
        );
        // A second pass changes nothing.
        assert_eq!(scrub_auth_keys(&out), out, "the scrub must be idempotent");
        // Two keys in one line both go.
        let two = scrub_auth_keys("tskey-client-aa1 and tskey-api-bb2");
        assert_eq!(two, "tskey-*** and tskey-***");
        // A text without a key stays as it is.
        assert_eq!(scrub_auth_keys("no key here"), "no key here");
    }

    /// A recorded line carries no auth key.
    #[test]
    fn the_ring_holds_no_auth_key() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("control: key tskey-auth-kSECRET1CNTRL-9f8e7d rejected");
        let lines = log.recent();
        assert!(
            !lines[0].contains("kSECRET1CNTRL"),
            "the ring must hold no key: {lines:?}"
        );
    }

    /// The cause names the control endpoint and the connect failure.
    ///
    /// Falsification: drop the endpoint ring from `NodeLog::record` ->
    /// the cause loses the endpoint line and the assertion fails.
    #[test]
    fn the_cause_names_the_control_endpoint() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record(&refused_line(39657));
        // Noise after the failure must not hide it.
        for i in 0..LOG_RING_LINES {
            log.record(&format!("netcheck: probe {i}"));
        }
        let cause = log.cause().expect("the node named a cause");
        assert!(
            cause.contains("127.0.0.1:39657"),
            "the cause must name the control endpoint: {cause}"
        );
        assert!(
            cause.contains("connection refused"),
            "the cause must name the connect failure: {cause}"
        );
    }

    /// A repeated line takes one place in the cause only.
    ///
    /// The node retries the control server, so the same failure line
    /// comes again and again.
    ///
    /// Falsification: push every cause line without the repeat check
    /// -> the cause holds three copies of one line and the second
    /// assertion fails.
    #[test]
    fn a_repeated_line_takes_one_place_in_the_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for _ in 0..5 {
            log.record(&refused_line(39657));
        }
        log.record("control: [v1] TryLogin: dial tcp 127.0.0.1:39657: connect: refused");
        let cause = log.cause().expect("the node named a cause");
        assert_eq!(
            cause.split(" | ").count(),
            2,
            "the cause must hold the distinct lines only: {cause}"
        );
        assert!(
            cause.contains("TryLogin"),
            "the newest line must stay in the cause: {cause}"
        );
    }

    /// A dial failure without the endpoint still gives a cause.
    #[test]
    fn a_dial_failure_alone_gives_a_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record("control: dial tcp 100.64.0.5:443: connect: no route to host");
        let cause = log.cause().expect("a dial failure is a cause");
        assert!(
            cause.contains("no route to host"),
            "the cause must carry the dial failure: {cause}"
        );
    }

    /// A log without a failure line gives no cause.
    ///
    /// The caller then keeps its own message.
    ///
    /// Falsification: return the last line of the ring as the cause ->
    /// the cause is no longer `None` and the assertion fails.
    #[test]
    fn a_log_without_a_failure_gives_no_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record("netcheck: report: udp=true v4=true");
        assert!(log.cause().is_none(), "a healthy log names no cause");
        assert_eq!(
            with_cause("the network did not answer", &log),
            "the network did not answer",
            "the message must stay as it is without a cause"
        );
    }

    /// The cause stays inside the line and byte bounds.
    #[test]
    fn the_cause_stays_bounded() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for i in 0..10 {
            // The index keeps the lines distinct after the cut.
            log.record(&format!("{i} {} 127.0.0.1:39657", "x".repeat(300 + i)));
        }
        let cause = log.cause().expect("the node named a cause");
        assert!(
            cause.len() <= CAUSE_BYTES,
            "the cause must hold the byte bound: {}",
            cause.len()
        );
        let count = cause.split(" | ").count();
        assert!(
            count <= CAUSE_RING_LINES,
            "the cause must hold the line bound: {count}"
        );
    }

    /// The cause enters the failure message after the caller's text.
    #[test]
    fn the_cause_follows_the_caller_message() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record(&refused_line(39657));
        let message = with_cause("the network did not answer within 25 seconds", &log);
        assert!(
            message.starts_with("the network did not answer within 25 seconds"),
            "the caller message must stay first: {message}"
        );
        assert!(
            message.contains("127.0.0.1:39657") && message.contains("connection refused"),
            "the message must carry the cause: {message}"
        );
    }
}
