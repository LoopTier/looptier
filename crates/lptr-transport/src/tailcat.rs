//! The Tailcat node: one tunnel server and the tunnel clients of one
//! profile.
//!
//! The Tailcat library joins the Go archive of the Tailscale stack. The
//! exports of `go/looptier_tailcat.go` wrap its tunnel server and its
//! tunnel client. [`TailcatNode`] owns one server and one tunnel client
//! for each peer entry. The tunnel server of a peer knows one tunnel
//! for each client key. The node therefore makes the client of an
//! entry at its first dial, and each later dial to that entry uses the
//! same client. The removal of the entry and the close of the node end
//! the client and each connection of it.
//!
//! The tunnel server admits a tunnel client by its public key. The
//! allow list holds the client key of each linked Point and the check
//! key of the node. The Service gives the entries of the linked Points
//! with [`TailcatNode::set_peers`].
//!
//! The node runs two threads beside its calls. The log reader reads
//! the log route of the server until the end of the stream. The watch
//! thread reads the path of each tunnel every 5 s, and it checks the
//! relay server of the node every 30 s.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::CStr;
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayAccept, OverlayPeer, PathKind, PeerSink,
    PeerUpdate, StackState,
};
use crate::tailscale::key_buffer;
use crate::{Connection, DEFAULT_PORT, TransportError};

// SAFETY: these functions are the exports of the overlay file
// `go/looptier_tailcat.go`. Each one takes C strings that end with a
// NUL byte, or null pointers where its comment allows them. Each one
// takes buffers with their length, and it writes at most that length
// into a buffer. Each one copies its input texts and keeps no pointer
// of the caller.
unsafe extern "C" {
    fn TailcatNewKeys(
        key_out: *mut c_char,
        key_len: c_int,
        psk_out: *mut c_char,
        psk_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatKeyPublic(
        private_key: *const c_char,
        pub_out: *mut c_char,
        pub_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatPresharedKeyCheck(psk: *const c_char, err_out: *mut c_char, err_len: c_int) -> c_int;
    fn TailcatServerStart(
        node_key: *const c_char,
        psk: *const c_char,
        region: *const c_char,
        region_id: c_int,
        map_url: *const c_char,
        log_fd: c_int,
        region_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerToken(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAddr(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerRelays(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAllow(
        server: c_int,
        keys: *const c_char,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerDrop(
        server: c_int,
        key: *const c_char,
        dropped_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerListen(
        server: c_int,
        port: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerAccept(
        server: c_int,
        conn_out: *mut c_int,
        key_out: *mut c_char,
        key_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerStatus(
        server: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatServerClose(server: c_int) -> c_int;
    fn TailcatClientNew(
        token: *const c_char,
        node_key: *const c_char,
        log_server: c_int,
        client_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientDial(
        client: c_int,
        port: c_int,
        timeout_ms: c_int,
        conn_out: *mut c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientPath(
        client: c_int,
        timeout_ms: c_int,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatClientClose(client: c_int) -> c_int;
    fn TailcatServerOpenConns(server: c_int, key: *const c_char) -> c_int;
    fn TailcatClientOpenConns(client: c_int) -> c_int;
    fn TailcatTokenInfo(
        token: *const c_char,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
}

// SAFETY: this function is an export of the overlay file
// `go/looptier_tailcat_testhooks.go`. Only a build with the test hooks
// holds it. It takes a C string that ends with a NUL byte and buffers
// with their length. It writes at most that length into a buffer, and
// it keeps no pointer of the caller.
#[cfg(looptier_test_hooks)]
unsafe extern "C" {
    fn TailcatTestToken(
        spec: *const c_char,
        out: *mut c_char,
        out_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatTestForceRelay(on: c_int);
}

/// Hold each tunnel of the process on the relay server, or lift the
/// hold. Test use only.
///
/// The hold drops each path ping that does not pass the relay server,
/// so no direct path forms. One end with the hold is enough. The hold
/// acts on each node of the process, also on a live tunnel. Only a build
/// with the test hooks holds this call.
#[cfg(looptier_test_hooks)]
pub fn set_test_force_relay(on: bool) {
    // SAFETY: the export takes one integer and keeps nothing.
    unsafe { TailcatTestForceRelay(c_int::from(on)) };
}

/// The size of each text buffer of a call. A token has at most a few
/// hundred bytes. The relays answer of the server holds about 1,000
/// regions of a relay map in this size. A status holds about 1,500
/// rows, one short row for each client.
const TEXT_BYTES: usize = 256 * 1024;

/// The size of the error buffer of a call.
const ERROR_BYTES: usize = 1024;

/// The code of the start export for a failed fetch of the relay map.
const MAP_FAILED_CODE: c_int = -2;

/// The bound of one dial of the node, and of one relay check.
pub const DIAL_BOUND: Duration = Duration::from_secs(15);

/// The interval of the path reads of the watch thread.
pub const PATH_INTERVAL: Duration = Duration::from_secs(5);

/// The bound of one path read of a tunnel client.
const PATH_BOUND: Duration = Duration::from_secs(2);

/// The interval of the relay checks of a joined node.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The bound of the TCP connect to the relay server after two failed
/// checks.
const RELAY_CONNECT_BOUND: Duration = Duration::from_secs(5);

/// The count of failed checks that change the state.
const FAILED_CHECKS: u32 = 2;

/// The count of accepted connections that wait for a listen call.
const ACCEPT_QUEUE: usize = 64;

/// The wait of the accept thread after a failed accept.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// The time between two reads of the open connections in
/// [`TailcatNode::wait_for_closes`].
const CLOSE_POLL: Duration = Duration::from_millis(10);

/// The size of the queue between the log reader and its sink thread.
const LOG_QUEUE_LINES: usize = 256;

/// The longest log line that the reader takes, in bytes.
const LOG_LINE_BYTES: usize = 8 * 1024;

/// The stack size of the threads of the node.
const THREAD_STACK: usize = 256 * 1024;

/// The cause of a failed fetch of the relay map at a start.
pub const CAUSE_MAP_FAILED: &str = "relay_map_failed";

/// The cause of a relay server that takes no TCP connection.
pub const CAUSE_UNREACHABLE: &str = "relay_unreachable";

/// The cause of a relay server that takes a TCP connection but does
/// not carry the check.
pub const CAUSE_REFUSED: &str = "relay_refused";

/// The test variable of the address of the relay map.
///
/// Only a build with the test hooks reads it.
#[cfg(looptier_test_hooks)]
pub const MAP_URL_VAR: &str = "LPTR_TEST_TAILCAT_MAP_URL";

/// The test variable of the relay region of the test relay server.
///
/// Only a build with the test hooks reads it. [`host_region`] then keeps
/// the address, the ports, and the pin of that region.
#[cfg(looptier_test_hooks)]
pub const RELAY_VAR: &str = "LPTR_TEST_TAILCAT_RELAY";

/// The region of the test relay server for the Service of this process.
///
/// A test sets it with [`set_test_relay_region`]. Only a build with the
/// test hooks holds it.
#[cfg(looptier_test_hooks)]
static TEST_RELAY_REGION: Mutex<Option<String>> = Mutex::new(None);

/// Give the region of the test relay server to the Service of this
/// process. Test use only.
///
/// A child Service reads the region from [`RELAY_VAR`] in the
/// environment of its command. A Service in the test process reads this
/// value first. So the test writes nothing into the environment of its
/// process. Only a build with the test hooks holds this call.
#[cfg(looptier_test_hooks)]
pub fn set_test_relay_region(region: &str) {
    if let Ok(mut slot) = TEST_RELAY_REGION.lock() {
        *slot = Some(region.to_string());
    }
}

/// The address of the relay map for the Service of this process.
///
/// A test sets it with [`set_test_map_url`]. Only a build with the test
/// hooks holds it.
#[cfg(looptier_test_hooks)]
static TEST_MAP_URL: Mutex<Option<String>> = Mutex::new(None);

/// Give the address of a test relay map to the Service of this process.
/// Test use only.
///
/// A child Service reads the address from [`MAP_URL_VAR`] in the
/// environment of its command. A Service in the test process reads this
/// value first. Only a build with the test hooks holds this call.
#[cfg(looptier_test_hooks)]
pub fn set_test_map_url(url: &str) {
    if let Ok(mut slot) = TEST_MAP_URL.lock() {
        *slot = Some(url.to_string());
    }
}

/// The region of the test relay server: the value of
/// [`set_test_relay_region`], else the value of [`RELAY_VAR`].
#[cfg(looptier_test_hooks)]
fn test_relay_region() -> Option<String> {
    let set = TEST_RELAY_REGION.lock().ok().and_then(|slot| slot.clone());
    set.or_else(|| std::env::var(RELAY_VAR).ok())
}

/// The number of the relay region of a relay server of the user.
///
/// Tailscale keeps the numbers 900 to 999 for the relay servers of a
/// user.
pub const OWN_REGION_ID: i32 = 900;

/// The TCP port of a relay server of the user.
const OWN_RELAY_PORT: u16 = 443;

/// The UDP port of the STUN server of a relay server of the user.
const OWN_STUN_PORT: u16 = 3478;

/// The size of the buffer of one key text.
const KEY_BYTES: usize = 256;

/// The relay source of a tunnel server.
#[derive(Debug, Clone)]
pub enum TailcatRelay {
    /// A region of the public relay map. `None` picks the nearest
    /// region at the start, and the node then names it.
    Public {
        /// The number of the saved region.
        region_id: Option<i32>,
    },
    /// One relay region, as its JSON text. The server fetches no map.
    Region(String),
}

/// The keys and the relay source of one node.
///
/// Each key is a secret. The node clears its copies at its drop.
pub struct TailcatConfig {
    /// The text of the private node key of the tunnel server.
    pub node_key: Zeroizing<String>,
    /// The text of the pre-shared key of the tunnel server.
    pub psk: Zeroizing<String>,
    /// The text of the private key of the relay check client.
    pub check_key: Zeroizing<String>,
    /// The relay source of the server.
    pub relay: TailcatRelay,
}

/// One linked Point of a node.
pub struct TailcatPeer {
    /// The name of the Point.
    pub name: String,
    /// The token of the tunnel server of the Point.
    pub token: Zeroizing<String>,
    /// The public key of the tunnel client of the Point. The allow list
    /// of the node takes it.
    pub client_key: String,
    /// The private key of the tunnel client of this node for the Point.
    pub own_client_key: Zeroizing<String>,
}

/// One peer entry of the node, with its tunnel address and its tunnel
/// client.
struct PeerEntry {
    name: String,
    address: String,
    token: Zeroizing<String>,
    client_key: String,
    own_client_key: Zeroizing<String>,
    /// The handle of the tunnel client of the entry, after its first
    /// dial. The entry owns it.
    client: Option<c_int>,
    /// True after a dial on `client` passed.
    passed: bool,
    /// True when the token holds the relay nodes of the own server. The
    /// far server then uses the relay region of this node.
    own_relay: bool,
    /// The region number of the own relay map for the token. A token
    /// with a number keeps it. Else the number is that of the region that
    /// holds the relay nodes of the token, or 0.
    region_id: i64,
    /// The direction of the last connection with the entry: a passed
    /// dial or an accept.
    carrier: Option<Side>,
    /// The direction of the tunnel of the last Session that became
    /// active over the entry. The Service gives it. It comes before
    /// `carrier`.
    session: Option<Side>,
}

/// The direction of a tunnel of one peer entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// A tunnel out: the client of this node dialed the far server.
    Out,
    /// A tunnel in: the client of the far node dialed this server.
    In,
}

impl PeerEntry {
    /// Give whether `other` dials with the same token and the same own
    /// client key. Such an entry can keep the client of this one.
    fn same_dial(&self, other: &PeerEntry) -> bool {
        self.address == other.address
            && *self.token == *other.token
            && *self.own_client_key == *other.own_client_key
    }
}

/// The peer entry that one dial takes.
enum DialTarget {
    /// The first entry with this tunnel address.
    Address(String),
    /// The entry with this token and this own client key. Two entries
    /// can hold one token, but each one has its own client key.
    Entry {
        token: Zeroizing<String>,
        own_client_key: Zeroizing<String>,
    },
}

impl DialTarget {
    /// Give whether the dial takes the entry `peer`.
    fn takes(&self, peer: &PeerEntry) -> bool {
        match self {
            Self::Address(addr) => peer.address == *addr,
            Self::Entry {
                token,
                own_client_key,
            } => *peer.token == **token && *peer.own_client_key == **own_client_key,
        }
    }

    /// The error of a dial that finds no entry. The text holds no token
    /// and no key.
    fn missing(&self) -> TransportError {
        match self {
            Self::Address(addr) => io_error("dial", format!("no peer has the address {addr}")),
            Self::Entry { .. } => io_error("dial", "no peer entry has the token and the key"),
        }
    }

    /// The error of a dial whose entry left or changed before its end.
    /// The text holds no token and no key.
    fn removed(&self) -> TransportError {
        match self {
            Self::Address(addr) => io_error(
                "dial",
                format!("the peer {addr} was removed during the dial"),
            ),
            Self::Entry { .. } => io_error("dial", "the peer entry was removed during the dial"),
        }
    }
}

/// The path of one tunnel, as the watch thread read it last.
#[derive(Debug, Clone, PartialEq)]
struct PathRow {
    path: PathKind,
    relay: Option<String>,
    latency_ms: Option<u32>,
}

/// The last passed path read of one tunnel out.
#[derive(Debug, Clone, PartialEq)]
struct OutPath {
    /// The values of the last passed read.
    row: PathRow,
    /// The count of failed reads in sequence after the last passed read.
    misses: u8,
}

/// The count of failed path reads in sequence that ends a tunnel out.
const OUT_READ_MISSES: u8 = 3;

/// The state of the node behind one lock.
struct Inner {
    /// True after the close started. No call starts after it.
    closed: bool,
    /// The port of the listener, after the first listen.
    port: Option<u16>,
    /// The peer entries, in the order of the Service.
    peers: Vec<PeerEntry>,
    /// The client keys on the allow list, without the check key.
    allowed: BTreeSet<String>,
    /// The client keys of removed entries whose drop did not pass yet.
    /// A later call of `set_peers` tries them again. The close of the
    /// server ends them all.
    owed_drops: BTreeSet<String>,
    /// The path of each tunnel out, by the tunnel address of the peer.
    out_paths: HashMap<String, OutPath>,
    /// The path of each tunnel in, by the client key of the peer.
    in_paths: HashMap<String, PathRow>,
    /// The state of the relay check.
    state: StackState,
    /// The tunnel clients that a failed dial or a peer list call gave
    /// up. Each one stays until its close ended. The node owns them.
    /// The close of the node waits until the list is empty.
    given_up: Vec<c_int>,
}

/// The shared part of a node. The connections of the dials hold it too.
struct Shared {
    server: c_int,
    region_id: i32,
    address: String,
    token: Zeroizing<String>,
    check_key: Zeroizing<String>,
    check_public: String,
    relay_target: Option<(String, u16)>,
    /// The relay nodes of the relay source of the server.
    relays: Vec<RelayNode>,
    /// The code of the relay region of a server on a region of the
    /// caller. A server of the public map has `None`.
    region_code: Option<String>,
    /// Each region of the relay map of the server. A server with no map
    /// has no region.
    map_regions: Vec<MapRegion>,
    closed: AtomicBool,
    inner: Mutex<Inner>,
    /// Serializes the calls of `set_peers`.
    peers_call: Mutex<()>,
    /// Lets one relay check run at a time.
    check_call: Mutex<()>,
    /// The stop of the watch thread. The close takes it.
    stop: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    /// The connections that the accept thread took, with the client
    /// key of each one. A listen call takes them in order. The drop of
    /// the queue closes each connection in it.
    accepted: Mutex<Option<VecDeque<(ConnFd, String)>>>,
    /// Wakes each waiting listen call after a change of the queue and
    /// at the close.
    accept_ready: tokio::sync::Notify,
    /// Wakes the close of the node after the close of a given-up
    /// client.
    given_up_closed: Condvar,
    /// The receiver of the peer reports. The close takes it.
    sink: Mutex<Option<PeerSink>>,
}

/// The descriptor of one connection that this side owns.
///
/// The drop closes the descriptor. A dial or a listen call that its
/// caller dropped therefore leaves no open descriptor.
struct ConnFd(c_int);

impl ConnFd {
    /// Give the descriptor to a new owner.
    fn into_raw(self) -> c_int {
        let fd = self.0;
        std::mem::forget(self);
        fd
    }
}

impl Drop for ConnFd {
    fn drop(&mut self) {
        close_fd(self.0);
    }
}

/// One Tailcat node: a tunnel server and one tunnel client for each
/// peer entry.
///
/// The node owns its server handle and the client handle of each
/// entry. The close of the node closes each one. A call beside the
/// close gets the refusal of the export, and the node gives it as an
/// error. A closed node never starts again: a new node replaces it.
pub struct TailcatNode {
    shared: Arc<Shared>,
}

/// The error of a call of the node.
fn io_error(context: impl Into<String>, detail: impl Into<String>) -> TransportError {
    TransportError::Io {
        context: context.into(),
        source: std::io::Error::other(detail.into()),
    }
}

/// The error of a call on a closed node.
fn closed_error(context: &str) -> TransportError {
    io_error(context, "the node closed")
}

/// The text of a NUL-terminated buffer.
fn text_of(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A text for the C side, or the error of a text with a NUL byte.
fn c_text(text: &str, context: &str) -> Result<std::ffi::CString, TransportError> {
    std::ffi::CString::new(text).map_err(|_| io_error(context, "the text holds a NUL byte"))
}

/// The length of a buffer as the C side reads it.
fn c_len(buf: &[u8]) -> c_int {
    c_int::try_from(buf.len()).unwrap_or(c_int::MAX)
}

/// A bound in milliseconds for the C side, at least one.
fn bound_ms(bound: Duration) -> c_int {
    c_int::try_from(bound.as_millis())
        .unwrap_or(c_int::MAX)
        .max(1)
}

/// Run one call that writes a text into an out buffer.
///
/// The out buffer is cleared at its drop, so a secret text leaves no
/// copy. The call gives the text, or the code and the error text.
fn text_call(
    call: impl FnOnce(*mut c_char, c_int, *mut c_char, c_int) -> c_int,
) -> Result<Zeroizing<String>, (c_int, String)> {
    let mut out = Zeroizing::new(vec![0u8; TEXT_BYTES]);
    let mut err = vec![0u8; ERROR_BYTES];
    let rc = call(
        out.as_mut_ptr().cast(),
        c_len(&out),
        err.as_mut_ptr().cast(),
        c_len(&err),
    );
    if rc == 0 {
        Ok(Zeroizing::new(text_of(&out)))
    } else {
        Err((rc, text_of(&err)))
    }
}

/// Run one call that writes only into the error buffer.
fn plain_call(call: impl FnOnce(*mut c_char, c_int) -> c_int) -> Result<(), (c_int, String)> {
    let mut err = vec![0u8; ERROR_BYTES];
    let rc = call(err.as_mut_ptr().cast(), c_len(&err));
    if rc == 0 {
        Ok(())
    } else {
        Err((rc, text_of(&err)))
    }
}

/// The error of a failed export call.
///
/// EBADF names a handle that a close took: the node closed.
fn call_error(context: &str, (rc, text): (c_int, String)) -> TransportError {
    if rc == libc::EBADF {
        closed_error(context)
    } else {
        io_error(context, format!("code {rc}: {text}"))
    }
}

/// Make one private node key and one pre-shared key, as texts.
///
/// Both texts are secrets. The call clears its buffers at their drop.
pub fn new_keys() -> Result<(Zeroizing<String>, Zeroizing<String>), TransportError> {
    let mut key = Zeroizing::new(vec![0u8; KEY_BYTES]);
    let mut psk = Zeroizing::new(vec![0u8; KEY_BYTES]);
    let mut err = vec![0u8; ERROR_BYTES];
    // SAFETY: the three buffers are writable and carry their true
    // length.
    let rc = unsafe {
        TailcatNewKeys(
            key.as_mut_ptr().cast(),
            c_len(&key),
            psk.as_mut_ptr().cast(),
            c_len(&psk),
            err.as_mut_ptr().cast(),
            c_len(&err),
        )
    };
    if rc != 0 {
        return Err(call_error("make the keys", (rc, text_of(&err))));
    }
    Ok((Zeroizing::new(text_of(&key)), Zeroizing::new(text_of(&psk))))
}

/// The relay region of one relay server of the user, as its JSON text.
///
/// The region names `host` on TCP port 443 and on UDP port 3478. A
/// build with the test hooks reads the region of the test relay server
/// from [`set_test_relay_region`] or from [`RELAY_VAR`]. It keeps that
/// region and puts `host` in as the host name.
pub fn host_region(host: &str) -> String {
    #[cfg(looptier_test_hooks)]
    if let Some(mut region) =
        test_relay_region().and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
    {
        region["Nodes"][0]["HostName"] = serde_json::Value::from(host);
        return region.to_string();
    }
    serde_json::json!({
        "RegionID": OWN_REGION_ID,
        "RegionCode": "own",
        "Nodes": [{
            "Name": "1",
            "RegionID": OWN_REGION_ID,
            "HostName": host,
            "DERPPort": OWN_RELAY_PORT,
            "STUNPort": OWN_STUN_PORT,
        }],
    })
    .to_string()
}

/// Give the public key of a private key text.
fn key_public(private_key: &str) -> Result<String, TransportError> {
    let key = key_buffer(private_key, "the public key")?;
    // SAFETY: the key buffer ends with a NUL byte. Both buffers are
    // writable and carry their true length.
    text_call(|out, len, err, err_len| unsafe {
        TailcatKeyPublic(key.as_ptr().cast(), out, len, err, err_len)
    })
    .map(|text| text.to_string())
    .map_err(|e| call_error("the public key", e))
}

/// Whether the three key texts of a tunnel server are valid.
///
/// The texts are the node key, the pre-shared key, and the private key
/// of the relay check client. The check runs the parse of
/// [`TailcatNode::start`] on each text. The call clears its key buffers
/// at their drop.
pub fn keys_are_valid(node_key: &str, psk: &str, check_key: &str) -> bool {
    if key_public(node_key).is_err() || key_public(check_key).is_err() {
        return false;
    }
    let Ok(psk) = key_buffer(psk, "the pre-shared key") else {
        return false;
    };
    // SAFETY: the key buffer ends with a NUL byte. The error buffer is
    // writable and carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatPresharedKeyCheck(psk.as_ptr().cast(), err, err_len)
    })
    .is_ok()
}

/// The public facts of a token.
#[derive(serde::Deserialize)]
struct TokenInfo {
    #[serde(default)]
    node_key: String,
    address: String,
    #[serde(default)]
    region_id: i64,
    relays: Vec<RelayNode>,
    #[serde(default)]
    insecure_for_tests: bool,
}

/// One relay node of a token: the fields that decide the relay server
/// and its certificate.
///
/// The values are public. No value of this type is a secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RelayNode {
    /// The host name of the relay server.
    pub host: String,
    /// The IPv4 address of the relay server, or an empty text. The text
    /// `none` turns IPv4 off.
    #[serde(default)]
    pub ipv4: String,
    /// The IPv6 address of the relay server, or an empty text. The text
    /// `none` turns IPv6 off.
    #[serde(default)]
    pub ipv6: String,
    /// The TCP port of the relay server. A token without a port reads
    /// 443.
    pub port: u16,
    /// The name that the certificate of the relay server holds. The text
    /// is empty when that name is the host name.
    #[serde(default)]
    pub cert_name: String,
}

/// Read the public facts of a token.
fn token_info(token: &str) -> Result<TokenInfo, TransportError> {
    let token = key_buffer(token, "the token")?;
    // SAFETY: the token buffer ends with a NUL byte. Both buffers are
    // writable and carry their true length.
    let text = text_call(|out, len, err, err_len| unsafe {
        TailcatTokenInfo(token.as_ptr().cast(), out, len, err, err_len)
    })
    .map_err(|e| call_error("the token", e))?;
    serde_json::from_str(&text).map_err(|e| io_error("the token", e.to_string()))
}

/// The relay nodes of the relay map of a server.
#[derive(serde::Deserialize)]
struct ServerRelays {
    /// True when the start of the server fetched a relay map.
    map: bool,
    /// Each relay node of that map.
    relays: Vec<RelayNode>,
    /// Each region of that map.
    #[serde(default)]
    regions: Vec<MapRegion>,
}

/// One region of the relay map of a server.
#[derive(Debug, Clone, serde::Deserialize)]
struct MapRegion {
    /// The region number.
    id: i64,
    /// The region code.
    code: String,
    /// The relay nodes of the region.
    relays: Vec<RelayNode>,
}

/// Read the relay map of a server. A server with no map gives no node
/// and no region.
fn server_relays(server: c_int) -> Result<ServerRelays, TransportError> {
    // SAFETY: both buffers are writable and carry their true length.
    let text = text_call(|out, len, err, err_len| unsafe {
        TailcatServerRelays(server, out, len, err, err_len)
    })
    .map_err(|e| call_error("the relay map", e))?;
    serde_json::from_str(&text).map_err(|e| io_error("the relay map", e.to_string()))
}

/// The values of a token that the Service checks.
///
/// The values are public: no value of this type is a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFacts {
    /// The text of the public node key of the tunnel server.
    pub node_key: String,
    /// The number of the region of the public relay map that the token
    /// names. A token that holds its relay nodes has the number 0.
    pub region_id: i64,
    /// Each relay node that the token names.
    pub relays: Vec<RelayNode>,
    /// True when a relay server of the token skips the check of its
    /// certificate.
    pub insecure: bool,
}

/// The error text of a token that the library does not read.
///
/// The text is fixed. The error of the library can quote a part of the
/// token. The call therefore gives this text in its place.
pub const TOKEN_NOT_VALID: &str = "the token is not valid";

/// Whether the node reads the token `token`.
///
/// [`TailcatNode::set_peers`] refuses a whole list when the node does not
/// read one token of it. The answer gives no text, so it holds no part of
/// the token.
pub fn token_reads(token: &str) -> bool {
    token_info(token).is_ok()
}

/// Read the tunnel address of the node that a token names.
///
/// A dial of the node gives this address. The address is no secret. The
/// error text is [`TOKEN_NOT_VALID`] and holds no part of the token.
pub fn token_address(token: &str) -> Result<String, TransportError> {
    let info = token_info(token).map_err(|_| io_error("the token", TOKEN_NOT_VALID))?;
    if info.address.is_empty() {
        return Err(io_error("the token", TOKEN_NOT_VALID));
    }
    Ok(info.address)
}

/// Read the values of a token that the Service checks.
///
/// The library reads the token. Core keeps the token as an opaque text.
/// The call clears its buffer of the token at its drop. The error text
/// is [`TOKEN_NOT_VALID`] and holds no part of the token.
pub fn token_facts(token: &str) -> Result<TokenFacts, TransportError> {
    let info = token_info(token).map_err(|_| io_error("the token", TOKEN_NOT_VALID))?;
    if info.node_key.is_empty() {
        return Err(io_error("the token", TOKEN_NOT_VALID));
    }
    Ok(TokenFacts {
        node_key: info.node_key,
        region_id: info.region_id,
        relays: info.relays,
        insecure: info.insecure_for_tests,
    })
}

/// Make a token of the library with new keys. Test use only.
///
/// `region_id` names a region of the public relay map. `nodes` is a JSON
/// array of relay nodes in the form of the relay map. A token with nodes
/// holds one region of them. No server runs, and the call uses no
/// network. Only a build with the test hooks holds this call.
#[cfg(looptier_test_hooks)]
pub fn test_token(
    region_id: i64,
    nodes: &serde_json::Value,
) -> Result<Zeroizing<String>, TransportError> {
    let spec = serde_json::json!({ "region_id": region_id, "nodes": nodes }).to_string();
    let spec = c_text(&spec, "the token spec")?;
    // SAFETY: the spec ends with a NUL byte. Both buffers are writable
    // and carry their true length.
    text_call(|out, len, err, err_len| unsafe {
        TailcatTestToken(spec.as_ptr(), out, len, err, err_len)
    })
    .map_err(|e| call_error("the test token", e))
}

/// Give the text of the public key of a private client key.
///
/// The path offer names the tunnel client that a Point keeps for a peer
/// by this key. The call clears its buffer of the private key at its
/// drop. The error text names no key.
pub fn client_public_key(private_key: &str) -> Result<String, TransportError> {
    key_public(private_key)
}

/// The test variable that takes the `path` purpose out of the stream
/// table of a Service.
///
/// The Service then acts as a build before the path exchange.
///
/// Only a build with the test hooks reads it.
#[cfg(looptier_test_hooks)]
pub const NO_PATH_PURPOSE_VAR: &str = "LPTR_TEST_TAILCAT_NO_PATH_PURPOSE";

/// Whether the stream table of this Service leaves out the `path`
/// purpose.
///
/// A release build gives false. A build with the test hooks gives true
/// when [`NO_PATH_PURPOSE_VAR`] is set.
pub fn path_purpose_removed() -> bool {
    #[cfg(looptier_test_hooks)]
    {
        std::env::var_os(NO_PATH_PURPOSE_VAR).is_some()
    }
    #[cfg(not(looptier_test_hooks))]
    {
        false
    }
}

/// The host and the port of the first relay server of a token.
fn relay_target(info: &TokenInfo) -> Option<(String, u16)> {
    let relay = info.relays.first()?;
    let host = if relay.ipv4.is_empty() || relay.ipv4 == "none" {
        relay.host.clone()
    } else {
        relay.ipv4.clone()
    };
    Some((host, relay.port))
}

/// The address of the relay map for a start of the public source.
///
/// A release build gives none, so the library takes its default map. A
/// build with the test hooks reads the value of [`set_test_map_url`],
/// else the test variable.
fn map_url() -> Option<String> {
    #[cfg(looptier_test_hooks)]
    {
        let set = TEST_MAP_URL.lock().ok().and_then(|slot| slot.clone());
        set.or_else(|| std::env::var(MAP_URL_VAR).ok())
    }
    #[cfg(not(looptier_test_hooks))]
    {
        None
    }
}

/// Close a descriptor of this side.
fn close_fd(fd: c_int) {
    // SAFETY: the caller owns the descriptor, and nothing else reads
    // its number after this call.
    unsafe { libc::close(fd) };
}

/// Turn the descriptor of one connection into a stream.
///
/// The descriptor is the C end of a Unix socketpair that the overlay
/// made. The stream owns it.
#[cfg(unix)]
fn stream_of(fd: ConnFd) -> Result<tokio::net::UnixStream, TransportError> {
    use std::os::fd::FromRawFd;
    // SAFETY: the overlay gave this descriptor to the caller, and the
    // owner gives it up here. No other value owns it.
    let stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd.into_raw()) };
    stream
        .set_nonblocking(true)
        .map_err(|e| TransportError::Io {
            context: "set nonblocking".into(),
            source: e,
        })?;
    tokio::net::UnixStream::from_std(stream).map_err(|e| TransportError::Io {
        context: "wrap the connection".into(),
        source: e,
    })
}

/// The cut of a log stream into whole lines.
///
/// The cut keeps at most [`LOG_LINE_BYTES`] of one line. It gives a
/// line only after its line end came. A longer line is dropped whole,
/// through its line end. So the sink never gets a part of a line.
struct LineCut {
    /// The bytes of the current line, without its line end.
    line: Vec<u8>,
    /// True while the current line is over the bound. The cut drops
    /// its bytes until the line end.
    skipping: bool,
}

impl LineCut {
    /// A cut with an empty line.
    fn new() -> Self {
        Self {
            line: Vec::with_capacity(LOG_LINE_BYTES),
            skipping: false,
        }
    }

    /// Take one chunk of the stream, and give each whole line to
    /// `each`. A line with a carriage return before its line end loses
    /// it. An empty line gives nothing.
    fn take(&mut self, mut chunk: &[u8], each: &mut impl FnMut(String)) {
        while !chunk.is_empty() {
            let (part, rest, ended) = match chunk.iter().position(|b| *b == b'\n') {
                Some(end) => (&chunk[..end], &chunk[end + 1..], true),
                None => (chunk, &chunk[chunk.len()..], false),
            };
            if !self.skipping {
                if self.line.len() + part.len() > LOG_LINE_BYTES {
                    self.skipping = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(part);
                }
            }
            if ended {
                let text = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
                if !self.skipping && !text.is_empty() {
                    each(String::from_utf8_lossy(text).into_owned());
                }
                self.skipping = false;
                self.line.clear();
            }
            chunk = rest;
        }
    }
}

/// Read each whole line of a log route until the end of the stream.
///
/// The function gives each line that ends with a line end to `each`.
/// It drops a last line with no line end: the close of a route can cut
/// a line. It drops a line above [`LOG_LINE_BYTES`] whole, so it never
/// gives a part of a line. Its memory stays at that bound. The function
/// returns at the end of the stream and at a read error.
fn read_log_lines(mut reader: impl std::io::Read, mut each: impl FnMut(String)) {
    let mut cut = LineCut::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(read) => cut.take(&buf[..read], &mut each),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Start the log reader of a route, and give the write end.
///
/// The reader reads the pipe until the end of the stream, and it never
/// stops while the route is open. It gives each line to
/// a bounded queue and never waits for it. A sink thread writes the
/// lines to the tracing log. A full queue drops a line.
///
/// It gives -1 when the route does not start. The server then logs
/// nothing.
#[cfg(unix)]
fn start_log_reader() -> c_int {
    use std::os::fd::{IntoRawFd, OwnedFd};
    let Ok((reader, writer)) = std::io::pipe() else {
        return -1;
    };
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE_LINES);
    let sink = std::thread::Builder::new()
        .name("tailcat-log-sink".to_string())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            while let Ok(line) = receiver.recv() {
                tracing::debug!(target: "lptr::tailcat", "{line}");
            }
        });
    if sink.is_err() {
        return -1;
    }
    let spawned = std::thread::Builder::new()
        .name("tailcat-log".to_string())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            read_log_lines(reader, |line| {
                let _ = sender.try_send(line);
            });
        });
    if spawned.is_err() {
        // The reader thread did not start and dropped the read end.
        // The sink ends with the dropped sender.
        return -1;
    }
    OwnedFd::from(writer).into_raw_fd()
}

/// A log route on a platform without file descriptors: none.
#[cfg(not(unix))]
fn start_log_reader() -> c_int {
    -1
}

/// Turn a descriptor into a stream on a platform without Unix sockets.
#[cfg(not(unix))]
fn stream_of(fd: ConnFd) -> Result<tokio::net::TcpStream, TransportError> {
    drop(fd);
    Err(io_error("wrap the connection", "not supported"))
}

impl TailcatNode {
    /// Start a node: its tunnel server, its log reader, and its watch
    /// thread.
    ///
    /// The call blocks up to the bound of the start export (30 s). The
    /// node listens on [`DEFAULT_PORT`] at once, so the relay check of
    /// the start finds its listener. A failed fetch of the relay map
    /// gives an error whose text carries [`CAUSE_MAP_FAILED`].
    ///
    /// The allow list of a new node holds the check key only.
    ///
    /// The start first adds the alternate stack flag to each signal
    /// handler of the process (see [`crate::signal_stack`]). This
    /// comes before its first Go call.
    pub fn start(config: &TailcatConfig) -> Result<Self, TransportError> {
        crate::signal_stack::add_onstack_flag();
        let node_key = key_buffer(&config.node_key, "the node key")?;
        let psk = key_buffer(&config.psk, "the pre-shared key")?;
        let (region, region_id) = match &config.relay {
            TailcatRelay::Public { region_id } => (None, region_id.unwrap_or(0)),
            TailcatRelay::Region(text) => (Some(c_text(text, "the relay region")?), 0),
        };
        let map = match &config.relay {
            TailcatRelay::Public { .. } => map_url()
                .map(|url| c_text(&url, "the relay map"))
                .transpose()?,
            TailcatRelay::Region(_) => None,
        };
        let check_public = key_public(&config.check_key)?;
        let log_fd = start_log_reader();
        let mut region_out: c_int = 0;
        let mut err = vec![0u8; ERROR_BYTES];
        // SAFETY: each text is null or ends with a NUL byte. The out
        // value and the buffer are writable, and the buffer carries its
        // true length. The overlay owns the log descriptor after the
        // call, also after a failure.
        let server = unsafe {
            TailcatServerStart(
                node_key.as_ptr().cast(),
                psk.as_ptr().cast(),
                region.as_ref().map_or(std::ptr::null(), |r| r.as_ptr()),
                region_id,
                map.as_ref().map_or(std::ptr::null(), |m| m.as_ptr()),
                log_fd,
                &mut region_out,
                err.as_mut_ptr().cast(),
                c_len(&err),
            )
        };
        drop((node_key, psk));
        if server == MAP_FAILED_CODE {
            return Err(io_error(
                "start the tunnel server",
                format!("{CAUSE_MAP_FAILED}: {}", text_of(&err)),
            ));
        }
        if server <= 0 {
            return Err(io_error("start the tunnel server", text_of(&err)));
        }
        let node = Self::from_server(server, region_out, config, check_public);
        // A failed step after the start closes the server through the
        // drop of the node.
        let node = node?;
        node.allow_list(&BTreeSet::new())?;
        node.open_listener(DEFAULT_PORT)?;
        node.start_accept()?;
        node.start_watch();
        Ok(node)
    }

    /// Build the node of a started server. A failure closes the server.
    fn from_server(
        server: c_int,
        region_id: c_int,
        config: &TailcatConfig,
        check_public: String,
    ) -> Result<Self, TransportError> {
        let facts = (|| {
            // SAFETY: both buffers are writable and carry their true
            // length.
            let token = text_call(|out, len, err, err_len| unsafe {
                TailcatServerToken(server, out, len, err, err_len)
            })
            .map_err(|e| call_error("the token", e))?;
            // SAFETY: both buffers are writable and carry their true
            // length.
            let address = text_call(|out, len, err, err_len| unsafe {
                TailcatServerAddr(server, out, len, err, err_len)
            })
            .map_err(|e| call_error("the tunnel address", e))?;
            let info = token_info(&token)?;
            // The source `public` gives each node of the fetched map. A
            // start on a region of the caller has no map. The source then
            // gives the nodes of the own token.
            let map = server_relays(server)?;
            let relays = if map.map {
                map.relays
            } else {
                info.relays.clone()
            };
            Ok::<_, TransportError>((
                token,
                address.to_string(),
                relay_target(&info),
                relays,
                map.regions,
            ))
        })();
        let (token, address, relay_target, relays, map_regions) = match facts {
            Ok(facts) => facts,
            Err(e) => {
                // SAFETY: the handle comes from the start above, and
                // nothing else holds it.
                unsafe { TailcatServerClose(server) };
                return Err(e);
            }
        };
        Ok(Self {
            shared: Arc::new(Shared {
                server,
                region_id,
                address,
                token,
                check_key: config.check_key.clone(),
                check_public,
                relay_target,
                relays,
                region_code: region_code_of(&config.relay),
                map_regions,
                closed: AtomicBool::new(false),
                inner: Mutex::new(Inner {
                    closed: false,
                    port: None,
                    peers: Vec::new(),
                    allowed: BTreeSet::new(),
                    owed_drops: BTreeSet::new(),
                    out_paths: HashMap::new(),
                    in_paths: HashMap::new(),
                    state: StackState::Joining,
                    given_up: Vec::new(),
                }),
                peers_call: Mutex::new(()),
                check_call: Mutex::new(()),
                stop: Mutex::new(None),
                accepted: Mutex::new(None),
                accept_ready: tokio::sync::Notify::new(),
                given_up_closed: Condvar::new(),
                sink: Mutex::new(None),
            }),
        })
    }

    /// The token of the tunnel server. It is a secret of the Point.
    pub fn token(&self) -> Zeroizing<String> {
        self.shared.token.clone()
    }

    /// The tunnel address of the node.
    pub fn address(&self) -> &str {
        &self.shared.address
    }

    /// The relay nodes of the relay source of the server.
    ///
    /// The node reads the list one time, at its start. For the source
    /// `public`, the list holds each relay node of the relay map that
    /// the start fetched. A start on a region of the caller fetches no
    /// map. The list then holds the relay nodes of the own token. The
    /// check of a path offer reads this list and calls no library
    /// function.
    pub fn relay_nodes(&self) -> &[RelayNode] {
        &self.shared.relays
    }

    /// The number of the relay region of the server. The Service saves
    /// it for the next start.
    pub fn region_id(&self) -> i32 {
        self.shared.region_id
    }

    /// Name the tunnel that carries the active Session with the entries
    /// of the tunnel address `address`.
    ///
    /// The Service calls this when a Session becomes active over the
    /// node. `initiator` is true when this end dialed the Session: the
    /// tunnel out carries it. Else the tunnel in carries it. With a
    /// tunnel in each direction, the row of the entry then shows that
    /// tunnel, also after a later connection. Before the first such
    /// call, the row shows the tunnel of the last connection.
    pub fn carry_session(&self, address: &str, initiator: bool) {
        let side = if initiator { Side::Out } else { Side::In };
        let changed = {
            let mut inner = lock(&self.shared.inner);
            let mut changed = false;
            for peer in inner.peers.iter_mut().filter(|p| p.address == address) {
                changed |= peer.session.replace(side) != Some(side);
            }
            changed
        };
        if changed {
            report(&self.shared);
        }
    }

    /// Set the peer entries of the node.
    ///
    /// The call gives the new allow list to the server first. A failed
    /// list changes nothing: the call then gives the error, and the old
    /// entries, clients, and connections stay. The call then changes
    /// the entries. It gives up the tunnel client of a removed entry. It
    /// also gives up the client of an entry with a new token or key. A
    /// thread of the node closes each given-up client, and the close of
    /// the node waits for each such close. The call drops the client key
    /// of each removed entry, and the export closes each connection of
    /// that key. A connection of such an entry then reads
    /// the end of the stream, which is a normal close. An entry with the
    /// same token and the same own client key keeps its client and its
    /// connections.
    ///
    /// A failed drop stops no other drop and no client close. The call
    /// then gives the first error, and it keeps the failed drop. A later
    /// call tries it again, unless the key is back on the list.
    pub fn set_peers(&self, entries: Vec<TailcatPeer>) -> Result<(), TransportError> {
        let _serial = lock(&self.shared.peers_call);
        let mut peers = Vec::with_capacity(entries.len());
        for entry in entries {
            let info = token_info(&entry.token)?;
            peers.push(PeerEntry {
                name: entry.name,
                address: info.address,
                token: entry.token,
                client_key: entry.client_key,
                own_client_key: entry.own_client_key,
                client: None,
                passed: false,
                own_relay: info.region_id == 0 && info.relays == self.shared.relays,
                region_id: map_region_of(info.region_id, &info.relays, &self.shared.map_regions),
                carrier: None,
                session: None,
            });
        }
        let allowed: BTreeSet<String> = peers.iter().map(|p| p.client_key.clone()).collect();
        let addresses: BTreeSet<String> = peers.iter().map(|p| p.address.clone()).collect();
        if self.is_closed() {
            return Err(closed_error("set the peers"));
        }
        self.allow_list(&allowed)?;
        let (owed, unstarted) = {
            let mut inner = lock(&self.shared.inner);
            if inner.closed {
                return Err(closed_error("set the peers"));
            }
            // An entry can have the same address and the same client
            // key as an old entry. It then keeps the direction of the
            // last connection and of the last Session of that entry.
            for new in &mut peers {
                if let Some(old) = inner
                    .peers
                    .iter()
                    .find(|old| old.address == new.address && old.client_key == new.client_key)
                {
                    new.carrier = old.carrier;
                    new.session = old.session;
                }
            }
            let removed: Vec<String> = inner.allowed.difference(&allowed).cloned().collect();
            inner.owed_drops.extend(removed);
            inner.owed_drops.retain(|key| !allowed.contains(key));
            let mut stale = Vec::new();
            for old in &mut inner.peers {
                let Some(handle) = old.client.take() else {
                    continue;
                };
                match peers
                    .iter_mut()
                    .find(|new| new.client.is_none() && new.same_dial(old))
                {
                    Some(new) => {
                        new.client = Some(handle);
                        new.passed = old.passed;
                    }
                    None => stale.push(handle),
                }
            }
            inner.allowed = allowed;
            inner.peers = peers;
            inner
                .out_paths
                .retain(|address, _| addresses.contains(address));
            // The list of the given-up clients takes each stale client,
            // so the close of the node waits for its close.
            let unstarted: Vec<c_int> = stale
                .into_iter()
                .filter(|&handle| !give_up_client(&self.shared, &mut inner, handle))
                .collect();
            (std::mem::take(&mut inner.owed_drops), unstarted)
        };
        for handle in unstarted {
            close_given_up(&self.shared, handle);
        }
        let mut first_error = None;
        let mut failed = BTreeSet::new();
        for key in owed {
            if let Err(e) = self.drop_client(&key) {
                first_error.get_or_insert(e);
                failed.insert(key);
            }
        }
        lock(&self.shared.inner).owed_drops.extend(failed);
        first_error.map_or(Ok(()), Err)
    }

    /// Wait until no connection of the Points with the client keys
    /// `client_keys` is open, or until `deadline`.
    ///
    /// The connections are of two kinds. The server accepted some from
    /// each key. The own client of each entry with such a key dialed the
    /// others. A connection of the tunnel stays open after the
    /// close of its own end, until the far end closes too. So the end of
    /// each connection shows that its close reached the far Point. A
    /// connection that stays open ends after a bound of its own.
    ///
    /// The call blocks. The answer is true when no such connection is
    /// open. A closed node has no open connection.
    pub fn wait_for_closes(&self, client_keys: &[String], deadline: Instant) -> bool {
        loop {
            if self.is_closed() || self.open_conns(client_keys) == 0 {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            std::thread::sleep(left.min(CLOSE_POLL));
        }
    }

    /// The count of the open connections of the client keys
    /// `client_keys`. See [`Self::wait_for_closes`].
    fn open_conns(&self, client_keys: &[String]) -> usize {
        let clients: Vec<c_int> = lock(&self.shared.inner)
            .peers
            .iter()
            .filter(|peer| client_keys.contains(&peer.client_key))
            .filter_map(|peer| peer.client)
            .collect();
        let server = self.shared.server;
        let accepted = client_keys
            .iter()
            .filter_map(|key| c_text(key, "the key").ok())
            // SAFETY: the inputs are the handle `server` and the key
            // `key`. `c_text` made the key: it ends with a NUL byte and
            // lives until the call returns. The call copies the key and
            // keeps no pointer. The call checks the handle: an unknown
            // handle gives -1, and the sum below counts it as 0.
            .map(|key| unsafe { TailcatServerOpenConns(server, key.as_ptr()) });
        let dialed = clients.into_iter().map(|client| {
            // SAFETY: the only input is the handle `client`, a number.
            // The call checks it: an unknown handle gives -1, and the sum
            // below counts it as 0.
            unsafe { TailcatClientOpenConns(client) }
        });
        accepted
            .chain(dialed)
            .map(|count| usize::try_from(count).unwrap_or(0))
            .sum()
    }

    /// Dial the peer entry with the token `token` and the own client key
    /// `own_client_key`.
    ///
    /// Two entries can hold one token, so they have one tunnel address.
    /// Each entry has its own client key. The dial of one Point therefore
    /// names its entry by the token and the own client key of that Point.
    ///
    /// The first dial of an entry makes its tunnel client. The client
    /// uses the saved token and the own client key of the entry. Each later dial
    /// uses the same client. Many dials to one entry can run at one
    /// time. A dial gives up after [`DIAL_BOUND`]. A dial whose entry
    /// left or changed before its end gives an error, and it keeps no
    /// connection.
    ///
    /// A failed dial on a client that passed a dial before gives that
    /// client up. The next dial of the entry makes a new one. The far
    /// server can restart with the same keys. It then has no record of
    /// the client, and the client does not register again. A thread of
    /// the node closes the given-up client, and the close also ends
    /// each open connection of it. The failed dial gives its error at
    /// once, inside its bound. The close of the node waits for the
    /// close of each given-up client.
    pub fn dial_entry(
        &self,
        token: &str,
        own_client_key: &str,
        port: u16,
    ) -> BoxFut<'_, ConnResult> {
        let target = DialTarget::Entry {
            token: Zeroizing::new(token.to_string()),
            own_client_key: Zeroizing::new(own_client_key.to_string()),
        };
        self.dial_target(target, port)
    }

    /// Dial the peer entry that `target` takes. See
    /// [`TailcatNode::dial_entry`].
    fn dial_target(&self, target: DialTarget, port: u16) -> BoxFut<'_, ConnResult> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            let dialed = tokio::task::spawn_blocking(move || {
                let client = {
                    let mut inner = lock(&shared.inner);
                    if inner.closed {
                        return Err(closed_error("dial"));
                    }
                    let peer = inner
                        .peers
                        .iter_mut()
                        .find(|p| target.takes(p))
                        .ok_or_else(|| target.missing())?;
                    match peer.client {
                        Some(handle) => handle,
                        None => {
                            let handle =
                                new_client(&peer.token, &peer.own_client_key, shared.server)?;
                            peer.client = Some(handle);
                            handle
                        }
                    }
                };
                // The owner of the descriptor closes it when the caller
                // dropped the dial before its end.
                let dialed = client_dial(client, port);
                let (owned, unstarted) = {
                    let mut inner = lock(&shared.inner);
                    if inner.closed {
                        // The close of the node ran beside the dial.
                        return Err(closed_error("dial"));
                    }
                    let (owned, broken) = match inner
                        .peers
                        .iter_mut()
                        .find(|p| target.takes(p) && p.client == Some(client))
                    {
                        None => (false, false),
                        Some(peer) if dialed.is_ok() => {
                            peer.passed = true;
                            peer.carrier = Some(Side::Out);
                            (true, false)
                        }
                        Some(peer) if peer.passed => {
                            // The entry gives up its client. The next
                            // dial makes a new one.
                            peer.client = None;
                            peer.passed = false;
                            (true, true)
                        }
                        Some(_) => (true, false),
                    };
                    let unstarted = broken && !give_up_client(&shared, &mut inner, client);
                    (owned, unstarted)
                };
                if unstarted {
                    // No thread took the close. The node still lists
                    // the client, so its close waits for this one.
                    close_given_up(&shared, client);
                }
                if !owned {
                    // A removal or a change of the entry ran beside the
                    // dial. The entry no longer owns this client. Its
                    // new owner closes it. That owner is the thread of a
                    // given-up client or the close of the node. A close
                    // here could run beside that close, and the node
                    // close could then miss it. A failed dial keeps
                    // its own error. A dial that passed drops its
                    // connection.
                    drop(dialed?);
                    return Err(target.removed());
                }
                dialed
            })
            .await
            .map_err(|e| io_error("dial join", e.to_string()))?;
            Ok(Box::new(stream_of(dialed?)?) as Box<dyn Connection>)
        })
    }

    /// Give an allow list to the server: the check key and the client
    /// keys `allowed`.
    fn allow_list(&self, allowed: &BTreeSet<String>) -> Result<(), TransportError> {
        let mut keys: Vec<&str> = allowed.iter().map(String::as_str).collect();
        keys.push(&self.shared.check_public);
        let list =
            serde_json::to_string(&keys).map_err(|e| io_error("the allow list", e.to_string()))?;
        let list = c_text(&list, "the allow list")?;
        let server = self.shared.server;
        // SAFETY: the list ends with a NUL byte. The buffer is writable
        // and carries its true length.
        plain_call(|err, err_len| unsafe {
            TailcatServerAllow(server, list.as_ptr(), err, err_len)
        })
        .map_err(|e| call_error("the allow list", e))
    }

    /// Drop the client of one removed key.
    fn drop_client(&self, public_key: &str) -> Result<(), TransportError> {
        let key = c_text(public_key, "the drop")?;
        let server = self.shared.server;
        let mut dropped: c_int = 0;
        // SAFETY: the key ends with a NUL byte. The out value and the
        // buffer are writable, and the buffer carries its true length.
        plain_call(|err, err_len| unsafe {
            TailcatServerDrop(server, key.as_ptr(), &mut dropped, err, err_len)
        })
        .map_err(|e| call_error("the drop", e))
    }

    /// Open the listener of the server on one port, once.
    fn open_listener(&self, port: u16) -> Result<(), TransportError> {
        let mut inner = lock(&self.shared.inner);
        if inner.closed {
            return Err(closed_error("listen"));
        }
        match inner.port {
            Some(open) if open == port => return Ok(()),
            Some(open) => {
                return Err(io_error(
                    "listen",
                    format!("the node listens on port {open}, not on {port}"),
                ));
            }
            None => {}
        }
        let server = self.shared.server;
        // SAFETY: the buffer is writable and carries its true length.
        plain_call(|err, err_len| unsafe {
            TailcatServerListen(server, c_int::from(port), err, err_len)
        })
        .map_err(|e| call_error("listen", e))?;
        inner.port = Some(port);
        Ok(())
    }

    /// Run one relay check, and give its result.
    ///
    /// A new tunnel client with the check key dials the own tunnel
    /// server through the own token. The bound is [`DIAL_BOUND`]. The
    /// server admits the check key, and the accept of the node closes
    /// that connection at once. The check then closes its client.
    ///
    /// One lock lets one check run at a time, for this call and for the
    /// watch thread. The server knows one tunnel for each client key.
    /// Two clients of the check key at one time therefore fail.
    pub fn check_relay(&self) -> Result<(), TransportError> {
        check_relay(&self.shared)
    }

    /// Start the accept thread of the node.
    ///
    /// The thread takes each connection of the listener. It closes a
    /// connection of the check key at once. A relay check then needs no
    /// listen call of the Service. The thread puts each other
    /// connection into a queue of [`ACCEPT_QUEUE`] places, and it wakes
    /// the waiting listen calls. It closes a connection that finds the
    /// queue full or closed. The thread ends at the close of the server.
    fn start_accept(&self) -> Result<(), TransportError> {
        *lock(&self.shared.accepted) = Some(VecDeque::new());
        let shared = Arc::clone(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("tailcat-accept".to_string())
            .stack_size(THREAD_STACK)
            .spawn(move || accept_loop(&shared));
        spawned
            .map(|_| ())
            .map_err(|e| io_error("start the accept thread", e.to_string()))
    }

    /// Start the watch thread of the node.
    fn start_watch(&self) {
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let shared = Arc::clone(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("tailcat-watch".to_string())
            .stack_size(THREAD_STACK)
            .spawn(move || watch(&shared, &stopped));
        // The close does not join the thread: a check can stand in its
        // dial up to its bound. The thread ends after that step.
        match spawned {
            Ok(_) => *lock(&self.shared.stop) = Some(stop),
            Err(e) => {
                lock(&self.shared.inner).state = StackState::Error(format!("the watch: {e}"));
            }
        }
    }
}

/// Take a lock, also after a panic of another holder.
///
/// The sections of the node keep their data whole at each step, so a
/// poisoned lock holds valid data.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Make a tunnel client for a token and a client key, and give its
/// handle.
///
/// The call starts no engine. The logs of the client go to the route
/// of the server `log_server`.
fn new_client(token: &str, key: &str, log_server: c_int) -> Result<c_int, TransportError> {
    let token = key_buffer(token, "the token")?;
    let key = key_buffer(key, "the client key")?;
    let mut client: c_int = -1;
    // SAFETY: both texts end with a NUL byte. The out value and the
    // buffer are writable, and the buffer carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatClientNew(
            token.as_ptr().cast(),
            key.as_ptr().cast(),
            log_server,
            &mut client,
            err,
            err_len,
        )
    })
    .map_err(|e| call_error("the tunnel client", e))?;
    Ok(client)
}

/// Dial one port through a live tunnel client, and give the descriptor
/// of the connection. The dial gives up after [`DIAL_BOUND`].
fn client_dial(client: c_int, port: u16) -> Result<ConnFd, TransportError> {
    let mut conn: c_int = -1;
    // SAFETY: the out value and the buffer are writable, and the buffer
    // carries its true length.
    plain_call(|err, err_len| unsafe {
        TailcatClientDial(
            client,
            c_int::from(port),
            bound_ms(DIAL_BOUND),
            &mut conn,
            err,
            err_len,
        )
    })
    .map_err(|e| call_error("dial", e))?;
    Ok(ConnFd(conn))
}

/// Dial one port of a token with a new tunnel client.
///
/// It gives the descriptor and the handle of the client. A failed dial
/// closes its client.
fn dial_token(
    token: &str,
    key: &str,
    port: u16,
    log_server: c_int,
) -> Result<(ConnFd, c_int), TransportError> {
    let client = new_client(token, key, log_server)?;
    match client_dial(client, port) {
        Ok(fd) => Ok((fd, client)),
        Err(e) => {
            close_client(client);
            Err(e)
        }
    }
}

/// The body of the accept thread. See [`TailcatNode::start_accept`].
///
/// A failed accept of one connection costs a short wait, and the
/// thread goes on. Examples are a key that left the allow list and a
/// connection that names no client. EBADF names a server in close: the thread ends.
fn accept_loop(shared: &Shared) {
    let server = shared.server;
    loop {
        let mut conn: c_int = -1;
        // SAFETY: the out value and both buffers are writable, and the
        // buffers carry their true length.
        let accepted = text_call(|out, len, err, err_len| unsafe {
            TailcatServerAccept(server, &mut conn, out, len, err, err_len)
        });
        let key = match accepted {
            Ok(key) => key,
            Err((rc, _)) if rc == libc::EBADF => return,
            Err(_) => {
                std::thread::sleep(ACCEPT_RETRY);
                continue;
            }
        };
        let conn = ConnFd(conn);
        if key.as_str() == shared.check_public {
            continue;
        }
        if let Some(queue) = lock(&shared.accepted).as_mut()
            && queue.len() < ACCEPT_QUEUE
        {
            queue.push_back((conn, key.to_string()));
        }
        shared.accept_ready.notify_waiters();
    }
}

/// Run one relay check of the node of `shared`.
///
/// See [`TailcatNode::check_relay`].
fn check_relay(shared: &Shared) -> Result<(), TransportError> {
    let _one = lock(&shared.check_call);
    if shared.closed.load(Ordering::Acquire) {
        return Err(closed_error("the relay check"));
    }
    let (fd, client) = dial_token(
        &shared.token,
        &shared.check_key,
        DEFAULT_PORT,
        shared.server,
    )?;
    drop(fd);
    close_client(client);
    Ok(())
}

/// Close one tunnel client. A handle that a close took answers EBADF,
/// and the call ignores it.
fn close_client(client: c_int) {
    // SAFETY: the call takes one number.
    unsafe { TailcatClientClose(client) };
}

/// Give up the tunnel client `client` of a failed dial or of a removed
/// entry.
///
/// The caller holds the lock of `inner`, and no entry holds the client.
/// The call puts the handle into the list of the given-up clients. A
/// thread of the node then closes the client. After the close ended,
/// the thread takes the handle out of the list. So the dial or the peer
/// list call returns without a wait for the close. The close of the node
/// waits for each client in the list.
///
/// The call gives false when the thread does not start. The caller then
/// closes the client itself, with [`close_given_up`].
fn give_up_client(shared: &Arc<Shared>, inner: &mut Inner, client: c_int) -> bool {
    inner.given_up.push(client);
    let owner = Arc::clone(shared);
    std::thread::Builder::new()
        .name("tailcat-give-up".to_string())
        .stack_size(THREAD_STACK)
        .spawn(move || close_given_up(&owner, client))
        .is_ok()
}

/// Close a given-up client. Then take it out of the list of the node,
/// and wake the close of the node.
fn close_given_up(shared: &Shared, client: c_int) {
    close_client(client);
    lock(&shared.inner)
        .given_up
        .retain(|handle| *handle != client);
    shared.given_up_closed.notify_all();
}

/// The body of the watch thread.
///
/// The thread runs a relay check at the start, then every
/// [`CHECK_INTERVAL`]. A path sweep never runs past the time of the
/// next check. A failed check runs again at the next step.
/// After [`FAILED_CHECKS`] failures in a row, the thread connects to
/// the relay server, and the state names the cause. Every
/// [`PATH_INTERVAL`], it reads the path of each tunnel. The thread ends
/// when the close drops the stop sender.
fn watch(shared: &Shared, stopped: &std::sync::mpsc::Receiver<()>) {
    let mut failures = 0;
    let mut next_check = Instant::now();
    let mut next_client = 0;
    loop {
        if Instant::now() >= next_check {
            match check_relay(shared) {
                Ok(()) => {
                    failures = 0;
                    publish(shared, StackState::Joined);
                    next_check = Instant::now() + CHECK_INTERVAL;
                }
                Err(_) if shared.closed.load(Ordering::Acquire) => break,
                Err(_) => {
                    failures += 1;
                    if failures >= FAILED_CHECKS {
                        let cause = relay_cause(shared.relay_target.as_ref());
                        publish(shared, StackState::Error(cause.to_string()));
                        next_check = Instant::now() + CHECK_INTERVAL;
                    }
                }
            }
        }
        // One path sweep ends inside one interval, and before a check
        // that is due later. The rest of the clients wait for the next
        // sweep. So the path reads never move the relay check.
        let start = Instant::now();
        let mut end = start + PATH_INTERVAL;
        if next_check > start {
            end = end.min(next_check);
        }
        next_client = read_paths(shared, end, next_client);
        report(shared);
        match stopped.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            _ => break,
        }
    }
}

/// Publish a state of the watch thread, unless the node closed.
///
/// The check and the mark of the close use the lock of the state. A
/// result that arrives after the close therefore changes nothing.
fn publish(shared: &Shared, state: StackState) {
    let mut inner = lock(&shared.inner);
    if !inner.closed {
        inner.state = state;
    }
}

/// Name the cause of failed relay checks.
///
/// A TCP connection to the relay server gives [`CAUSE_REFUSED`]. No
/// connection gives [`CAUSE_UNREACHABLE`]. One bound of
/// [`RELAY_CONNECT_BOUND`] covers the name resolution and each connect
/// attempt.
fn relay_cause(target: Option<&(String, u16)>) -> &'static str {
    let Some((host, port)) = target else {
        return CAUSE_UNREACHABLE;
    };
    let (host, port) = (host.clone(), *port);
    cause_within(
        RELAY_CONNECT_BOUND,
        |bound| resolve_within(host, port, bound),
        |addr, bound| std::net::TcpStream::connect_timeout(addr, bound).is_ok(),
    )
}

/// True while a resolver thread of a cause check runs.
///
/// The call of the system has no bound, so a resolver thread can live
/// past its check. A later check then starts no second thread.
static RESOLVING: AtomicBool = AtomicBool::new(false);

/// The mark of the one resolver thread. The drop clears
/// [`RESOLVING`], also after a panic of the thread and after a failed
/// start of it.
struct ResolverMark;

impl Drop for ResolverMark {
    fn drop(&mut self) {
        RESOLVING.store(false, Ordering::Release);
    }
}

/// Resolve a host name inside `bound`.
///
/// See [`resolve_on_thread`].
fn resolve_within(host: String, port: u16, bound: Duration) -> Option<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    resolve_on_thread(bound, move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .ok()
            .map(|addrs| addrs.collect())
    })
}

/// Run the resolution `lookup` on its own thread, and wait for it
/// inside `bound`.
///
/// The call of the system has no bound. A thread that passes the bound
/// ends by itself later. One resolver thread lives at a time: while
/// one runs, the call starts no thread and gives `None` at once. It
/// gives `None` at the bound and at a failed resolution too. Each
/// `None` names the relay unreachable.
fn resolve_on_thread(
    bound: Duration,
    lookup: impl FnOnce() -> Option<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Option<Vec<std::net::SocketAddr>> {
    if RESOLVING.swap(true, Ordering::AcqRel) {
        return None;
    }
    let mark = ResolverMark;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("tailcat-resolve".to_string())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            let _mark = mark;
            let _ = sender.send(lookup());
        })
        .ok()?;
    receiver.recv_timeout(bound).ok()?
}

/// Name the cause inside one bound: `resolve` gets the whole bound, and
/// each `connect` gets the rest of it.
fn cause_within(
    bound: Duration,
    resolve: impl FnOnce(Duration) -> Option<Vec<std::net::SocketAddr>>,
    connect: impl Fn(&std::net::SocketAddr, Duration) -> bool,
) -> &'static str {
    let deadline = Instant::now() + bound;
    let Some(addrs) = resolve(bound) else {
        return CAUSE_UNREACHABLE;
    };
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if connect(&addr, left) {
            return CAUSE_REFUSED;
        }
    }
    CAUSE_UNREACHABLE
}

/// One row of the status of the server.
#[derive(serde::Deserialize)]
struct StatusRow {
    key: String,
    addr: String,
    relay: String,
    /// The time of the last handshake with the client, in Unix seconds.
    /// A client with no handshake has 0.
    #[serde(default)]
    handshake: i64,
}

/// One answer of a path read of a client.
#[derive(serde::Deserialize)]
struct ClientPath {
    endpoint: String,
    relay: String,
    latency_ms: f64,
}

/// Give one overlay peer for each entry of the node.
///
/// The address is the tunnel address of the entry. The presence is
/// `online` while a tunnel to or from the entry is up, else `unknown`.
/// With a tunnel in each direction, the row shows the tunnel of the last
/// active Session of the entry. Before such a Session, it shows the
/// tunnel of the last connection. Without
/// such a connection, the tunnel out comes first. A tunnel out
/// gives the path, the relay, and the latency. A tunnel in gives the
/// path and the relay.
///
/// The client numbers the region of a token by its place in the token,
/// so it names no region. A relayed tunnel out therefore takes its relay
/// text from [`out_relay`].
fn overlay_peers(shared: &Shared, inner: &Inner) -> Vec<OverlayPeer> {
    inner
        .peers
        .iter()
        .map(|peer| {
            let out = inner
                .out_paths
                .get(&peer.address)
                .map(|out| (&out.row, Side::Out));
            let tunnel_in = inner
                .in_paths
                .get(&peer.client_key)
                .map(|row| (row, Side::In));
            let row = match peer.session.or(peer.carrier) {
                Some(Side::In) => tunnel_in.or(out),
                _ => out.or(tunnel_in),
            };
            let relay = row.and_then(|(row, side)| match side {
                Side::Out => out_relay(shared, peer, row),
                Side::In => row.relay.clone(),
            });
            OverlayPeer {
                name: peer.name.clone(),
                address: peer.address.clone(),
                presence: if row.is_some() { "online" } else { "unknown" }.to_string(),
                path: row.map(|(row, _)| row.path),
                relay,
                latency_ms: row.and_then(|(row, _)| row.latency_ms),
            }
        })
        .collect()
}

/// Give the relay text of the tunnel out of `peer` on the path `row`.
fn out_relay(shared: &Shared, peer: &PeerEntry, row: &PathRow) -> Option<String> {
    relay_text(
        row,
        peer.region_id,
        &shared.map_regions,
        shared.region_code.as_deref().filter(|_| peer.own_relay),
    )
}

/// Give the relay text of a tunnel out on the path `row`.
///
/// A relayed tunnel out has the region number `region_id` of the own
/// map. It takes the code of the region of that number in `regions`.
/// With no such region, it takes the number. A relayed tunnel out on the relay
/// nodes of the own server takes the code `own_code`. Any other row
/// keeps the relay text of the client.
fn relay_text(
    row: &PathRow,
    region_id: i64,
    regions: &[MapRegion],
    own_code: Option<&str>,
) -> Option<String> {
    if row.path != PathKind::Relay {
        return row.relay.clone();
    }
    if region_id != 0 {
        return Some(
            regions
                .iter()
                .find(|region| region.id == region_id)
                .map_or_else(|| region_id.to_string(), |region| region.code.clone()),
        );
    }
    own_code.map(str::to_string).or_else(|| row.relay.clone())
}

/// Give the region number of the own map for a token. The token names
/// the region number `region_id` and the relay nodes `relays`.
///
/// A token with a region number keeps it. The token of a tunnel server
/// holds the relay nodes of its region and the number 0. Such a token
/// takes the number of the region of `regions` that holds each of its
/// relay nodes. Any other token gives 0.
fn map_region_of(region_id: i64, relays: &[RelayNode], regions: &[MapRegion]) -> i64 {
    if region_id != 0 || relays.is_empty() {
        return region_id;
    }
    regions
        .iter()
        .find(|region| relays.iter().all(|node| region.relays.contains(node)))
        .map_or(0, |region| region.id)
}

/// The state and the peers of the node, or `None` after the close.
fn peer_update(shared: &Shared) -> Option<PeerUpdate> {
    let inner = lock(&shared.inner);
    if inner.closed {
        return None;
    }
    Some(PeerUpdate {
        state: inner.state.clone(),
        peers: overlay_peers(shared, &inner),
    })
}

/// Give the sink of the node one report of its state and its peers.
///
/// The sink lock keeps the reports in order. The close takes the sink
/// under the same lock, so no report follows the close.
fn report(shared: &Shared) {
    let slot = lock(&shared.sink);
    if let (Some(sink), Some(update)) = (slot.as_ref(), peer_update(shared)) {
        sink.send(update);
    }
}

/// The code of the relay region of a source of the caller.
fn region_code_of(relay: &TailcatRelay) -> Option<String> {
    let TailcatRelay::Region(text) = relay else {
        return None;
    };
    let region: serde_json::Value = serde_json::from_str(text).ok()?;
    region["RegionCode"].as_str().map(str::to_string)
}

/// The age of the last handshake at which a tunnel in ends. WireGuard
/// rejects a session key at this age.
const HANDSHAKE_BOUND: Duration = Duration::from_secs(180);

/// Give whether a tunnel in whose last handshake is `age` old is up.
fn handshake_is_fresh(age: Duration) -> bool {
    age < HANDSHAKE_BOUND
}

/// Give the path of each tunnel in of the status `rows` at the time
/// `now`, by the client key.
///
/// A tunnel in is up while the last handshake of its client is younger
/// than [`HANDSHAKE_BOUND`]. A row with an older handshake or with no
/// handshake gives no path. A row with no current address is relayed.
fn in_paths_of(rows: Vec<StatusRow>, now: SystemTime) -> HashMap<String, PathRow> {
    rows.into_iter()
        .filter(|row| {
            let secs = match u64::try_from(row.handshake) {
                Ok(secs) if secs > 0 => secs,
                _ => return false,
            };
            let age = now
                .duration_since(UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap_or(Duration::ZERO);
            handshake_is_fresh(age)
        })
        .map(|row| {
            let path = if row.addr.is_empty() {
                PathRow {
                    path: PathKind::Relay,
                    relay: Some(row.relay).filter(|r| !r.is_empty()),
                    latency_ms: None,
                }
            } else {
                PathRow {
                    path: PathKind::Direct,
                    relay: None,
                    latency_ms: None,
                }
            };
            (row.key, path)
        })
        .collect()
}

/// Read the path of each tunnel in and of the tunnels out, until `end`.
///
/// The sweep of the tunnels out starts at the place `first`. It gives
/// the place of the first client of the next sweep.
fn read_paths(shared: &Shared, end: Instant, first: usize) -> usize {
    let server = shared.server;
    // SAFETY: both buffers are writable and carry their true length.
    let status = text_call(|out, len, err, err_len| unsafe {
        TailcatServerStatus(server, out, len, err, err_len)
    });
    let rows: Vec<StatusRow> = status
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let in_paths = in_paths_of(rows, SystemTime::now());
    let clients: Vec<(c_int, String)> = {
        let inner = lock(&shared.inner);
        inner
            .peers
            .iter()
            .filter_map(|peer| peer.client.map(|handle| (handle, peer.address.clone())))
            .collect()
    };
    let (rows, next) = sweep(&clients, first, end, read_client_path);
    let mut inner = lock(&shared.inner);
    if inner.closed {
        // A read that ran beside the close publishes nothing.
        return next;
    }
    inner.in_paths = in_paths;
    // A client that this sweep did not reach keeps its last row.
    let live: BTreeSet<&String> = clients.iter().map(|(_, address)| address).collect();
    inner.out_paths.retain(|address, _| live.contains(address));
    for (address, read) in rows {
        take_read(&mut inner.out_paths, address, read);
    }
    next
}

/// Apply one path read of the tunnel out to `address`.
///
/// A passed read sets the row. A tunnel out is up until three reads in
/// sequence fail. After one or two failed reads, the row keeps the
/// values of the last passed read. The third failed read in sequence
/// removes it.
fn take_read(paths: &mut HashMap<String, OutPath>, address: String, read: Option<PathRow>) {
    match read {
        Some(row) => {
            paths.insert(address, OutPath { row, misses: 0 });
        }
        None => {
            if let Some(out) = paths.get_mut(&address) {
                out.misses = out.misses.saturating_add(1);
                if out.misses >= OUT_READ_MISSES {
                    paths.remove(&address);
                }
            }
        }
    }
}

/// Read the path of the clients in turn, from the place `first` on.
///
/// A read starts only when its bound of [`PATH_BOUND`] ends before
/// `end`. The function gives the row of each read client, and the place
/// of the first client of the next sweep.
fn sweep<T: Clone>(
    clients: &[(c_int, T)],
    first: usize,
    end: Instant,
    mut read: impl FnMut(c_int) -> Option<PathRow>,
) -> (Vec<(T, Option<PathRow>)>, usize) {
    let count = clients.len();
    let mut rows = Vec::new();
    if count == 0 {
        return (rows, 0);
    }
    for step in 0..count {
        let place = (first + step) % count;
        if Instant::now() + PATH_BOUND > end {
            return (rows, place);
        }
        let (client, key) = &clients[place];
        rows.push((key.clone(), read(*client)));
    }
    (rows, first % count)
}

/// Read the path of one tunnel client, with the bound [`PATH_BOUND`].
fn read_client_path(client: c_int) -> Option<PathRow> {
    // SAFETY: both buffers are writable and carry their true length.
    let read = text_call(|out, len, err, err_len| unsafe {
        TailcatClientPath(client, bound_ms(PATH_BOUND), out, len, err, err_len)
    });
    let path = read
        .ok()
        .and_then(|text| serde_json::from_str::<ClientPath>(&text).ok())?;
    let latency_ms = Some(path.latency_ms.round().clamp(0.0, f64::from(u32::MAX)) as u32);
    Some(if path.endpoint.is_empty() {
        PathRow {
            path: PathKind::Relay,
            relay: Some(path.relay).filter(|r| !r.is_empty()),
            latency_ms,
        }
    } else {
        PathRow {
            path: PathKind::Direct,
            relay: None,
            latency_ms,
        }
    })
}

/// Close each handle of the node.
///
/// The close marks the node first, under the lock of its state. It
/// publishes the state `Stopped` and clears the paths under the same
/// lock. A watch result after the mark is dropped. A dial
/// that ends after the mark closes its own connection. The close then
/// ends the watch thread and the server. The close of the server ends a
/// blocked accept, and it waits for the calls that still run. The close
/// then closes each connection of the accept queue and the client of
/// each entry. Last, it waits until the close of each client that a
/// failed dial gave up ended.
fn close_all(shared: &Shared) {
    let clients: Vec<c_int> = {
        let mut inner = lock(&shared.inner);
        if inner.closed {
            return;
        }
        inner.closed = true;
        inner.state = StackState::Stopped;
        inner.in_paths.clear();
        inner.out_paths.clear();
        shared.closed.store(true, Ordering::Release);
        inner
            .peers
            .iter_mut()
            .filter_map(|peer| peer.client.take())
            .collect()
    };
    drop(lock(&shared.stop).take());
    // A report that runs now ends first. No report comes after this.
    drop(lock(&shared.sink).take());
    // SAFETY: the handle comes from the start of the node. A second
    // close answers EBADF.
    unsafe { TailcatServerClose(shared.server) };
    // The accept thread ends at the close of the server. Each connection
    // that still waits in the queue closes here, with the queue. A later
    // connection of the thread finds no queue and closes too.
    drop(lock(&shared.accepted).take());
    shared.accept_ready.notify_waiters();
    for client in clients {
        close_client(client);
    }
    let mut inner = lock(&shared.inner);
    while !inner.given_up.is_empty() {
        inner = shared
            .given_up_closed
            .wait(inner)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

impl NetworkStack for TailcatNode {
    fn as_tailcat(&self) -> Option<&TailcatNode> {
        Some(self)
    }

    fn state_sync(&self) -> StackState {
        lock(&self.shared.inner).state.clone()
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        self.shared.address.parse().into_iter().collect()
    }

    /// Give one overlay peer for each entry.
    ///
    /// The presence is `online` while a tunnel to or from the entry is
    /// up. With a tunnel in each direction, the row is that of the last
    /// connection, which carries the active Session.
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        overlay_peers(&self.shared, &lock(&self.shared.inner))
    }

    /// Keep the sink, and give it the current peers at once.
    ///
    /// The library gives no path event. The watch thread therefore gives
    /// one report after each path read, every [`PATH_INTERVAL`]. A closed
    /// node keeps no sink and answers false.
    fn watch_peers(&self, sink: PeerSink) -> bool {
        let mut slot = lock(&self.shared.sink);
        let Some(update) = peer_update(&self.shared) else {
            return false;
        };
        sink.send(update);
        *slot = Some(sink);
        true
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Dial the first peer entry with the tunnel address `addr`.
    ///
    /// Two entries can hold one token, and then they have one address.
    /// The dial of one Point therefore uses [`TailcatNode::dial_entry`].
    /// Each other rule of that call holds for this one.
    fn dial(&self, addr: &str, port: u16) -> BoxFut<'_, ConnResult> {
        self.dial_target(DialTarget::Address(addr.to_string()), port)
    }

    /// Take one connection of the accept thread.
    ///
    /// The node listens on one port only. The accept thread closes each
    /// connection of the check key. The result names the tunnel address
    /// of the entry whose client key opened the connection.
    fn listen(&self, port: u16) -> BoxFut<'_, AcceptResult> {
        let shared = Arc::clone(&self.shared);
        let opened = self.open_listener(port);
        Box::pin(async move {
            opened?;
            // The wait takes nothing from the queue. A caller that drops
            // the call therefore loses no connection: the next listen
            // call takes it.
            let (fd, key) = loop {
                let ready = shared.accept_ready.notified();
                tokio::pin!(ready);
                ready.as_mut().enable();
                if shared.closed.load(Ordering::Acquire) {
                    return Err(closed_error("accept"));
                }
                {
                    let mut queue = lock(&shared.accepted);
                    let queue = queue.as_mut().ok_or_else(|| closed_error("accept"))?;
                    if let Some(taken) = queue.pop_front() {
                        break taken;
                    }
                }
                ready.await;
            };
            let peer_address = lock(&shared.inner)
                .peers
                .iter_mut()
                .find(|p| p.client_key == key)
                .map(|p| {
                    p.carrier = Some(Side::In);
                    p.address.clone()
                });
            Ok(OverlayAccept {
                conn: Box::new(stream_of(fd)?) as Box<dyn Connection>,
                peer_address,
            })
        })
    }

    /// Close the node on a blocking thread.
    fn close(&self) -> BoxFut<'_, ()> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || close_all(&shared)).await;
        })
    }
}

impl std::fmt::Debug for TailcatNode {
    /// Show the tunnel address and the close mark. The form holds no
    /// key and no token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailcatNode")
            .field("address", &self.shared.address)
            .field("closed", &self.shared.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Drop for TailcatNode {
    /// Close a node that the close call never reached.
    fn drop(&mut self) {
        close_all(&self.shared);
    }
}

#[cfg(test)]
mod tests {
    use super::{CAUSE_REFUSED, CAUSE_UNREACHABLE, LOG_LINE_BYTES, LineCut};
    use super::{MapRegion, RelayNode, handshake_is_fresh, in_paths_of, map_region_of, relay_text};
    use super::{PATH_BOUND, PathKind, PathRow, StatusRow, sweep, take_read};
    use super::{RESOLVING, cause_within, read_log_lines, resolve_on_thread};
    use std::collections::HashMap;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    /// The region of a relay server of the user names the host and the
    /// ports of the spec. The test variable is not set, so the region
    /// takes the form of a release build.
    #[test]
    fn the_region_of_an_own_relay_names_the_host_and_its_ports() {
        let region: serde_json::Value =
            serde_json::from_str(&super::host_region("relay.example.org")).expect("JSON");
        assert_eq!(region["RegionID"], super::OWN_REGION_ID);
        let node = &region["Nodes"][0];
        assert_eq!(node["HostName"], "relay.example.org");
        assert_eq!(node["RegionID"], super::OWN_REGION_ID);
        assert_eq!(node["DERPPort"], 443);
        assert_eq!(node["STUNPort"], 3478);
        assert!(node.get("CertName").is_none(), "no pin in this form");
    }

    /// The key check takes the parse of the start. Made keys pass. A
    /// damaged text, a zero pre-shared key, and a key of the wrong kind
    /// each fail.
    ///
    /// Falsification: let `keys_are_valid` skip the check of the
    /// pre-shared key. The damaged pre-shared key then passes, and the
    /// second assertion goes RED.
    #[test]
    fn the_key_check_takes_the_parse_of_the_start() {
        let (node, psk) = super::new_keys().expect("the keys");
        let (check, _) = super::new_keys().expect("the check key");
        assert!(super::keys_are_valid(&node, &psk, &check), "made keys");
        assert!(!super::keys_are_valid(&node, "damaged", &check), "psk");
        assert!(!super::keys_are_valid("damaged", &psk, &check), "node key");
        assert!(!super::keys_are_valid(&node, &psk, "damaged"), "check key");
        let zero = format!("psk:{}", "0".repeat(64));
        assert!(!super::keys_are_valid(&node, &zero, &check), "zero psk");
        assert!(!super::keys_are_valid(&node, &node, &check), "wrong kind");
        assert!(!super::keys_are_valid(&psk, &psk, &check), "wrong kind");
    }

    /// A path sweep ends at its bound, and the next sweep goes on with
    /// the next client.
    ///
    /// Each stand-in read takes 400 ms. The window holds the bound of
    /// one read and one second more.
    #[test]
    fn a_path_sweep_ends_at_its_bound_and_goes_on_at_the_next() {
        let clients: Vec<(i32, usize)> = (0..10).map(|n| (n, n as usize)).collect();
        let read = |_| {
            std::thread::sleep(Duration::from_millis(400));
            Some(PathRow {
                path: PathKind::Relay,
                relay: None,
                latency_ms: None,
            })
        };
        let started = Instant::now();
        let window = PATH_BOUND + Duration::from_secs(1);
        let (rows, next) = sweep(&clients, 0, started + window, read);
        let took = started.elapsed();
        assert!(
            took <= window,
            "the sweep must end inside {window:?}: {took:?}"
        );
        assert!(
            !rows.is_empty() && rows.len() < clients.len(),
            "the sweep must read a part of the clients: {}",
            rows.len()
        );
        assert_eq!(
            next,
            rows.len(),
            "the next sweep starts after the last read"
        );
        let (later, _) = sweep(&clients, next, Instant::now() + window, read);
        assert_eq!(later.first().map(|(key, _)| *key), Some(next));
    }

    /// One or two failed reads keep the row of a tunnel out with its last
    /// values. A passed read after them starts the count again. Three
    /// failed reads in sequence remove the row. A failed read with no row
    /// adds none.
    ///
    /// The reads are passed direct, failed, failed, and passed relay. That
    /// order comes at a move from a direct path to a relay. The row stays after the
    /// second failed read, and the relay read then sets it.
    ///
    /// Falsification: let `take_read` remove the row at the second
    /// failed read in sequence. The check after the second failed read
    /// then goes RED.
    #[test]
    fn a_tunnel_out_leaves_after_three_failed_reads_in_sequence() {
        let address = "100.64.0.2".to_string();
        let relayed = PathRow {
            path: PathKind::Relay,
            relay: Some("test".to_string()),
            latency_ms: Some(12),
        };
        let direct = PathRow {
            path: PathKind::Direct,
            relay: None,
            latency_ms: Some(3),
        };
        let mut paths = HashMap::new();
        take_read(&mut paths, address.clone(), Some(direct.clone()));
        take_read(&mut paths, address.clone(), None);
        assert_eq!(
            paths.get(&address).map(|out| &out.row),
            Some(&direct),
            "one failed read keeps the last values"
        );
        take_read(&mut paths, address.clone(), None);
        assert_eq!(
            paths.get(&address).map(|out| &out.row),
            Some(&direct),
            "two failed reads in sequence keep the last values"
        );
        take_read(&mut paths, address.clone(), Some(relayed.clone()));
        assert_eq!(
            paths.get(&address).map(|out| &out.row),
            Some(&relayed),
            "a passed read sets the row"
        );
        take_read(&mut paths, address.clone(), None);
        take_read(&mut paths, address.clone(), None);
        assert_eq!(
            paths.get(&address).map(|out| &out.row),
            Some(&relayed),
            "the count started again at the passed read"
        );
        take_read(&mut paths, address.clone(), None);
        assert!(paths.is_empty(), "three failed reads remove the row");
        take_read(&mut paths, address, None);
        assert!(paths.is_empty(), "a failed read adds no row");
    }

    /// A relay node with the host name `host`.
    fn node(host: &str) -> RelayNode {
        RelayNode {
            host: host.to_string(),
            ipv4: String::new(),
            ipv6: String::new(),
            port: 443,
            cert_name: String::new(),
        }
    }

    /// A region of a relay map with one relay node of the host `host`.
    fn region(id: i64, code: &str, host: &str) -> MapRegion {
        MapRegion {
            id,
            code: code.to_string(),
            relays: vec![node(host)],
        }
    }

    /// A token with a region number keeps it. A token with the number 0
    /// takes the region of the own map that holds its relay nodes. A
    /// token with other relay nodes or with no relay node gives 0.
    ///
    /// Falsification: let `map_region_of` give the number of the token.
    /// The second check then reads 0 and goes RED.
    #[test]
    fn a_token_takes_the_region_of_the_own_map_that_holds_its_relays() {
        let regions = [region(900, "test", "a"), region(901, "other", "b")];
        assert_eq!(map_region_of(902, &[node("a")], &regions), 902);
        assert_eq!(map_region_of(0, &[node("b")], &regions), 901);
        assert_eq!(map_region_of(0, &[node("c")], &regions), 0);
        assert_eq!(map_region_of(0, &[], &regions), 0);
    }

    /// A relayed tunnel out takes the code of the own map for the region
    /// number of its token. With no such region, it takes the number. A
    /// direct row has no relay.
    ///
    /// Falsification: let a relayed row keep the relay text of the
    /// client. The first check then reads `1` and goes RED.
    #[test]
    fn a_relayed_tunnel_out_names_the_region_of_the_own_map() {
        let codes = [region(900, "test", "a"), region(901, "other", "b")];
        let relayed = PathRow {
            path: PathKind::Relay,
            relay: Some("1".to_string()),
            latency_ms: Some(5),
        };
        let direct = PathRow {
            path: PathKind::Direct,
            relay: None,
            latency_ms: Some(1),
        };
        let text = |row: &PathRow, id: i64, own: Option<&str>| relay_text(row, id, &codes, own);
        assert_eq!(text(&relayed, 901, None).as_deref(), Some("other"));
        assert_eq!(text(&relayed, 902, None).as_deref(), Some("902"));
        assert_eq!(text(&direct, 901, None), None);
        assert_eq!(text(&relayed, 0, Some("own")).as_deref(), Some("own"));
        assert_eq!(text(&relayed, 0, None).as_deref(), Some("1"));
    }

    /// A tunnel in with a handshake of 179 s is up. One with a
    /// handshake of 181 s is not.
    ///
    /// Falsification: let `handshake_is_fresh` give true for each age.
    /// The 181 s check goes RED. Reverse the compare. The 179 s check
    /// goes RED.
    #[test]
    fn a_tunnel_in_is_up_while_its_handshake_is_younger_than_180_s() {
        assert!(handshake_is_fresh(Duration::from_secs(179)), "179 s");
        assert!(!handshake_is_fresh(Duration::from_secs(181)), "181 s");
    }

    /// The row filter of the tunnels in keeps a row with a handshake of
    /// 179 s. It drops a row with a handshake of 181 s. It also drops a
    /// row with no handshake. The kept row with no current address is
    /// relayed with the relay of the row.
    ///
    /// Falsification: let `in_paths_of` keep each row. The test then
    /// gets three rows and goes RED.
    #[test]
    fn the_row_filter_of_the_tunnels_in_drops_an_old_handshake() {
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let row = |key: &str, age: u64| StatusRow {
            key: key.to_string(),
            addr: String::new(),
            relay: "test".to_string(),
            handshake: i64::try_from(2_000_000_000 - age).expect("a time"),
        };
        let mut none = row("none", 0);
        none.handshake = 0;
        let paths = in_paths_of(vec![row("young", 179), row("old", 181), none], now);
        let keys: Vec<&String> = paths.keys().collect();
        assert_eq!(keys, ["young"], "only the young row stays");
        assert_eq!(
            paths.get("young"),
            Some(&PathRow {
                path: PathKind::Relay,
                relay: Some("test".to_string()),
                latency_ms: None,
            })
        );
    }

    /// A name with two addresses that do not answer ends inside the one
    /// bound of the cause check. The resolution takes a part of it.
    ///
    /// Each stand-in connect waits for its whole bound, as a connect to
    /// an address that does not answer.
    #[test]
    fn the_cause_check_keeps_one_bound() {
        let bound = Duration::from_millis(900);
        let addrs = vec![
            "127.0.0.1:9".parse().expect("an address"),
            "127.0.0.2:9".parse().expect("an address"),
        ];
        let started = Instant::now();
        let cause = cause_within(
            bound,
            |_| {
                std::thread::sleep(Duration::from_millis(300));
                Some(addrs)
            },
            |_, left| {
                std::thread::sleep(left);
                false
            },
        );
        let took = started.elapsed();
        assert_eq!(cause, CAUSE_UNREACHABLE);
        assert!(
            took < bound + Duration::from_millis(300),
            "the check must end inside its bound of {bound:?}: {took:?}"
        );
    }

    /// The count of cause checks while one resolver thread blocks.
    const HELD_CHECKS: usize = 5;

    /// A cause check starts no resolver thread while an older one still
    /// blocks. It names the relay unreachable at once.
    ///
    /// A stand-in resolution blocks until the test lets it go. Five
    /// cause checks then run. Only the first one starts a thread. After
    /// the release, the next check starts a thread again.
    #[test]
    fn a_blocked_resolver_starts_no_second_thread() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        let started = Arc::new(AtomicUsize::new(0));
        let (release, released) = mpsc::channel::<()>();
        let released = Arc::new(Mutex::new(released));
        // The first check waits for the start of its thread inside this
        // bound. A busy host can start a thread late.
        let bound = Duration::from_secs(2);
        let connect = |_: &std::net::SocketAddr, _| true;
        let mut causes = Vec::new();
        let checks = Instant::now();
        for _ in 0..HELD_CHECKS {
            let started = Arc::clone(&started);
            let released = Arc::clone(&released);
            causes.push(cause_within(
                bound,
                |bound| {
                    resolve_on_thread(bound, move || {
                        started.fetch_add(1, Ordering::SeqCst);
                        let _ = released.lock().map(|r| r.recv());
                        None
                    })
                },
                connect,
            ));
        }
        let took = checks.elapsed();
        assert_eq!(started.load(Ordering::SeqCst), 1, "one resolver thread");
        assert!(
            causes.iter().all(|cause| *cause == CAUSE_UNREACHABLE),
            "each check names the relay unreachable: {causes:?}"
        );
        assert!(
            took < bound * 2,
            "the checks after the first one wait for no bound: {took:?}"
        );
        drop(release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while RESOLVING.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let addr: std::net::SocketAddr = "127.0.0.1:9".parse().expect("an address");
        let after = cause_within(
            bound,
            |bound| resolve_on_thread(bound, move || Some(vec![addr])),
            connect,
        );
        assert_eq!(after, CAUSE_REFUSED, "a check after the release resolves");
    }

    /// A stream at the bound of 8192 bytes or over it with no line end
    /// gives no line. A line of 100,000 bytes with a line end gives
    /// nothing, and the next line arrives whole. A line of exactly 8192
    /// bytes arrives. A line of 8193 bytes with a line end gives nothing.
    /// The test names the bound as a number, so a change of the constant
    /// fails it.
    ///
    /// Falsification: give a full part of the bound to the callback.
    /// The first case then gets a line and goes RED.
    #[test]
    fn the_log_reader_gives_no_part_of_a_long_line() {
        for len in [8192, 8193] {
            let mut lines = Vec::new();
            read_log_lines(&vec![b'x'; len][..], |line| lines.push(line));
            assert!(
                lines.is_empty(),
                "a stream of {len} bytes with no line end gave {} lines",
                lines.len()
            );
        }
        let mut stream = vec![b'y'; 100_000];
        stream.push(b'\n');
        stream.extend_from_slice(b"after\n");
        stream.extend(vec![b'w'; 8192]);
        stream.push(b'\n');
        stream.extend(vec![b'v'; 8193]);
        stream.push(b'\n');
        stream.extend_from_slice(b"last\n");
        let mut lines = Vec::new();
        read_log_lines(&stream[..], |line| lines.push(line));
        assert_eq!(lines.len(), 3, "three whole lines: {:?}", lines.first());
        assert_eq!(lines[0], "after");
        assert_eq!(lines[1].len(), 8192, "a line of the bound arrives");
        assert_eq!(lines[2], "last", "a line of 8193 bytes gives nothing");
    }

    /// The buffer of the reader stays at the bound while a long line
    /// passes in many chunks.
    #[test]
    fn the_log_reader_keeps_a_bounded_buffer() {
        let mut cut = LineCut::new();
        let mut lines = Vec::new();
        for _ in 0..100 {
            cut.take(&[b'z'; 1000], &mut |line| lines.push(line));
            assert!(
                cut.line.capacity() <= LOG_LINE_BYTES,
                "the buffer grew to {}",
                cut.line.capacity()
            );
        }
        cut.take(b"\nend\n", &mut |line| lines.push(line));
        assert_eq!(lines, ["end"]);
    }

    /// Each whole line arrives, and a last line with no line end does
    /// not.
    ///
    /// Falsification: give the last part to the callback. The list then
    /// holds the cut part and goes RED.
    #[test]
    fn the_log_reader_drops_a_cut_last_line() {
        let mut lines = Vec::new();
        read_log_lines(&b"one\r\ntwo\n\nthree"[..], |line| lines.push(line));
        assert_eq!(lines, ["one", "two"]);
    }

    /// The handle table refuses a new handle after the largest number of
    /// its type. A handle thus never wraps to a number in use.
    ///
    /// The test sets the last handle one below that number. The first new
    /// client takes the largest number, and the second new client gets a
    /// refusal. The test then puts the old number back.
    ///
    /// Falsification: drop the limit check of `newTailcatHandle`
    /// (`go/looptier_tailcat.go`). The second client then takes a
    /// negative handle, and the refusal assertion goes RED.
    #[cfg(looptier_test_hooks)]
    #[test]
    fn the_handle_table_refuses_a_handle_past_the_largest_number() {
        use std::os::raw::c_int;

        // SAFETY: this function is an export of the overlay file
        // `go/looptier_tailcat_testhooks.go`. It takes one number,
        // gives one number, and keeps nothing of the caller.
        unsafe extern "C" {
            fn TailcatTestHandleLast(last: c_int) -> c_int;
        }
        let token = super::test_token(1, &serde_json::json!([])).expect("the token");
        let (key, _) = super::new_keys().expect("the keys");
        // SAFETY: the call takes one number.
        let old = unsafe { TailcatTestHandleLast(c_int::MAX - 1) };
        let last = super::new_client(&token, &key, 0);
        let refused = super::new_client(&token, &key, 0);
        for client in [&last, &refused].into_iter().flatten() {
            super::close_client(*client);
        }
        // SAFETY: the call takes one number.
        unsafe { TailcatTestHandleLast(old) };
        assert_eq!(last.expect("the largest handle"), c_int::MAX);
        let error = refused.expect_err("no handle after the largest number");
        assert!(error.to_string().contains("no free handle"), "{error}");
    }
}
