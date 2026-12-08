//! The `NetworkStack` trait: a common interface for embedded network
//! stacks (Tailscale, EasyTier).
//!
//! Each stack instance owns one profile's embedded node. The trait
//! surface covers the lifecycle (join, state) and the data plane
//! (dial, listen).

use std::net::IpAddr;

/// A peer visible on the overlay network.
///
/// Overlay peers carry no Device ID and must not appear as Points.
///
/// Invariant: the address is never empty. Every producer of this type
/// drops a route that carries no address, so a consumer needs no
/// second filter.
#[derive(Debug, Clone)]
pub struct OverlayPeer {
    /// The peer's hostname or display name.
    pub name: String,
    /// The overlay address.
    ///
    /// Never empty. See the type invariant.
    pub address: String,
    /// A presence hint word (e.g. "online", "offline").
    pub presence: String,
    /// The path kind of the route to the peer. `None` when the node
    /// gives no path.
    pub path: Option<PathKind>,
    /// The host name of the next hop of a relayed peer. `None` for a
    /// direct peer and for a node that gives no path.
    pub relay: Option<String>,
    /// The latency to the peer in whole milliseconds. `None` without a
    /// value.
    pub latency_ms: Option<u32>,
}

/// How the route of a node reaches one overlay peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// The route has one hop: the node reaches the peer itself.
    Direct,
    /// The route has more than one hop: another node relays the traffic.
    Relay,
}

impl PathKind {
    /// The kind of a route with this hop count.
    ///
    /// A hop count above 1 is a relay. Every other count is direct.
    pub fn of_cost(cost: i64) -> Self {
        if cost > 1 { Self::Relay } else { Self::Direct }
    }

    /// The English word of the kind: `direct` or `relay`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
        }
    }
}

/// The dial state of one configured peer URL of a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDial {
    /// The peer URL, as the node reports it.
    pub url: String,
    /// The connector word: `connected`, `connecting`, or `disconnected`.
    pub status: String,
    /// The error text of the newest connect error of the URL. It is
    /// present when the URL is not connected and the node holds such
    /// an error.
    pub cause: Option<String>,
}

/// The runtime state of an embedded network stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackState {
    /// The node has joined the network and is reachable.
    Joined,
    /// The node is connecting to the control server or to its peers.
    Joining,
    /// The node awaits admin approval.
    WaitingForApproval,
    /// The node needs an auth key.
    NeedsAuth,
    /// The node is up and does not run: its owner turned it off.
    ///
    /// The node keeps its keys and its state. A Tailscale node reports
    /// this state when its prefs do not want it to run. The Service
    /// renders the state by the enabled flag of the profile.
    Stopped,
    /// The stack hit an error.
    Error(String),
}

/// One edit of the prefs of a node.
///
/// A field with `None` stays as it is. The node changes the fields with
/// a value only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodePrefs {
    /// Whether the node wants to run.
    pub want_running: Option<bool>,
    /// Whether the node counts as logged out.
    ///
    /// The value `false` is the restore of a failed logout. A Tailscale
    /// node then also builds its control client again from the stored
    /// prefs. The new client takes the node key back.
    pub logged_out: Option<bool>,
    /// The hostname that the node shows to the control server.
    pub hostname: Option<String>,
}

/// The control server and the hostname of one login.
///
/// A logout deletes the login profile of a node, and the profile after
/// it holds neither value. A login therefore carries both.
#[derive(Debug, Clone, Copy)]
pub struct LoginTarget<'a> {
    /// The control server URL of the profile.
    pub control_url: &'a str,
    /// The hostname of the profile.
    pub hostname: &'a str,
}

/// The error of a login call on a stack without a login.
fn no_login(operation: &str) -> super::TransportError {
    super::TransportError::Io {
        context: operation.to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the network stack has no login",
        ),
    }
}

/// The peers and the state of one stack after a change.
#[derive(Debug, Clone)]
pub struct PeerUpdate {
    /// The state of the stack after the change.
    pub state: StackState,
    /// The overlay peers after the change.
    pub peers: Vec<OverlayPeer>,
}

/// The receiver of the peer changes of one stack.
///
/// A stack that offers a peer subscription calls the receiver once with
/// its current peers. After that it calls the receiver once per change
/// that its node reports. The calls of one stack come one at a time and
/// in order. A call must not block.
pub struct PeerSink(Box<dyn Fn(PeerUpdate) + Send + Sync>);

impl PeerSink {
    /// Wrap a receiver function.
    pub fn new(receiver: impl Fn(PeerUpdate) + Send + Sync + 'static) -> Self {
        Self(Box::new(receiver))
    }

    /// Give one update to the receiver.
    pub fn send(&self, update: PeerUpdate) {
        (self.0)(update);
    }
}

impl std::fmt::Debug for PeerSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSink").finish_non_exhaustive()
    }
}

/// The largest frame that [`follow_frames`] takes, in bytes.
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Give the sink one update per frame of the node.
///
/// A node writes one frame to `reports` per change that it reports. A
/// frame is a four-byte big-endian length and that many bytes. Each
/// frame holds the state of the node after its change, so `parse` builds
/// the update from the frame alone. The call never reads the node. A
/// frame that `parse` refuses gives no update. The call returns at the
/// end of `reports`: the node closed its end. It also returns at a read
/// error or at a frame above the size bound. The call blocks, so a
/// caller runs it on its own thread.
pub fn follow_frames(
    mut reports: impl std::io::Read,
    parse: impl Fn(&[u8]) -> Option<PeerUpdate>,
    sink: &PeerSink,
) {
    let mut length = [0u8; 4];
    let mut body = Vec::new();
    loop {
        if reports.read_exact(&mut length).is_err() {
            return;
        }
        let Ok(size) = usize::try_from(u32::from_be_bytes(length)) else {
            return;
        };
        if size > MAX_FRAME_BYTES {
            return;
        }
        body.resize(size, 0);
        if reports.read_exact(&mut body).is_err() {
            return;
        }
        if let Some(update) = parse(&body) {
            sink.send(update);
        }
    }
}

/// A boxed future that is Send and tied to the lifetime of the
/// receiver.
pub type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The result type for connection operations.
pub type ConnResult = Result<Box<dyn super::Connection>, super::TransportError>;

/// One inbound connection of an overlay stack.
///
/// The stream carries the bytes of the connection. The address names
/// the peer that opened it. A responder that authenticates the peer
/// records that address as the route back to it.
pub struct OverlayAccept {
    /// The byte stream of the connection.
    pub conn: Box<dyn super::Connection>,
    /// The overlay address of the peer, without a port.
    ///
    /// The value is `None` when the stack cannot name the address.
    /// The responder then records no route.
    pub peer_address: Option<String>,
}

impl OverlayAccept {
    /// Build an accept result that names no peer address.
    pub fn without_address(conn: Box<dyn super::Connection>) -> Self {
        Self {
            conn,
            peer_address: None,
        }
    }
}

/// The result type of one overlay accept.
pub type AcceptResult = Result<OverlayAccept, super::TransportError>;

/// Hold the close of an embedded node (test hook).
///
/// The positive control of the shutdown bound needs a close that runs
/// past the deadline of the service. This hook reads the number of
/// seconds from `LPTR_TEST_SLOW_CLOSE_SECS` and blocks its thread for
/// that time. The close of the node then follows.
///
/// The hook stands behind the cargo feature `close-test-hooks`. A
/// backend build without that feature holds the empty function below.
/// It never reads the variable.
///
/// The feature is a test feature. A shipped build must leave it off.
/// See the crate documentation for the limit of that rule.
#[cfg(all(
    any(feature = "net-tailscale", feature = "net-easytier"),
    any(test, feature = "close-test-hooks")
))]
pub(crate) fn hold_close_for_test() {
    let Ok(value) = std::env::var("LPTR_TEST_SLOW_CLOSE_SECS") else {
        return;
    };
    let Ok(secs) = value.parse::<u64>() else {
        return;
    };
    if secs == 0 {
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs(secs));
}

/// The close hook of a backend build without the test feature.
#[cfg(all(
    any(feature = "net-tailscale", feature = "net-easytier"),
    not(any(test, feature = "close-test-hooks"))
))]
pub(crate) fn hold_close_for_test() {}

impl std::fmt::Display for StackState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Joined => write!(f, "joined"),
            Self::Joining => write!(f, "joining"),
            Self::WaitingForApproval => write!(f, "waiting-for-approval"),
            Self::NeedsAuth => write!(f, "needs-auth"),
            Self::Stopped => write!(f, "stopped"),
            Self::Error(msg) => write!(f, "error: {msg}"),
        }
    }
}

/// The common interface for embedded network stacks.
///
/// Each stack instance is created by the `network add` flow and lives
/// for the lifetime of the service. The trait is dyn-compatible so the
/// registry can hold heterogeneous stacks.
///
/// The `_sync` methods are non-blocking queries used by synchronous IPC
/// handlers. The async methods are for the data-plane (dial, listen).
pub trait NetworkStack: Send + Sync {
    /// Return the current state (sync, non-blocking).
    fn state_sync(&self) -> StackState;

    /// Return the overlay IP addresses (sync, non-blocking).
    fn self_addrs_sync(&self) -> Vec<IpAddr>;

    /// Return the overlay peers (sync, non-blocking).
    fn peers_sync(&self) -> Vec<OverlayPeer>;

    /// Return the overlay peers, or `None` when the read does not end
    /// within `bound` (sync, blocking up to the bound).
    ///
    /// The dial walk calls this method with the remaining time of its
    /// budget. A stack whose peer read can block overrides it. The
    /// override returns at the bound and drops a later result. It holds
    /// no lock of the caller past the bound.
    ///
    /// The default calls [`NetworkStack::peers_sync`] and ignores the
    /// bound. The caller then bounds its own wait.
    fn peers_within(&self, bound: std::time::Duration) -> Option<Vec<OverlayPeer>> {
        let _ = bound;
        Some(self.peers_sync())
    }

    /// Dial a peer address through the overlay and return a byte stream.
    fn dial(&self, addr: &str, port: u16) -> BoxFut<'_, ConnResult>;

    /// Accept one inbound connection on the overlay.
    ///
    /// The result carries the byte stream and the address of the peer.
    /// A stack that cannot name that address answers with
    /// [`OverlayAccept::without_address`].
    ///
    /// A failed listen of an open stack can succeed on a later call.
    /// An accept loop therefore listens again after a wait. It stops
    /// when [`NetworkStack::is_closed`] reports true.
    fn listen(&self, port: u16) -> BoxFut<'_, AcceptResult>;

    /// Report whether the close of the stack started.
    ///
    /// A closed stack takes no new connection, so every later listen
    /// fails. An accept loop reads this value after a failed listen,
    /// and it ends when the value is true.
    ///
    /// The default answers false. A stack whose close ends its listen
    /// overrides the method. An accept loop of a stack without that
    /// override listens again until its task ends.
    fn is_closed(&self) -> bool {
        false
    }

    /// Subscribe to the peer changes of the node.
    ///
    /// A stack whose node reports its peer changes keeps the sink and
    /// answers true. Each report of the node carries the state and the
    /// peers after its change. The stack builds one update from that
    /// report alone. A Tailscale node writes one frame per IPN bus
    /// message (see [`follow_frames`]). An EasyTier node gives one route
    /// notice at its first route-table rebuild. A later rebuild gives one
    /// when it changes the routed peers or their info versions. A notice
    /// carries a copy of the route table at its read. A state that a
    /// later rebuild replaced before that read gives no notice. The
    /// first report holds the current peers. A thread of the stack calls
    /// the sink once per report, in order, until the node closes. A
    /// Tailscale or an EasyTier stack never reads its node for an
    /// update, and never at an interval. The Tailcat library gives no
    /// path event, so a Tailcat node reports after each path read.
    ///
    /// The default answers false: the node reports no peer change. A
    /// caller then reads the peers with [`NetworkStack::peers_sync`].
    fn watch_peers(&self, _sink: PeerSink) -> bool {
        false
    }

    /// Return the Tailcat node behind this stack, if it is one.
    ///
    /// The Service gives the peer entries of the linked Points to that
    /// node. It also reads the token of the node. The default answers
    /// `None`: the stack is of another type.
    #[cfg(feature = "net-tailcat")]
    fn as_tailcat(&self) -> Option<&crate::tailcat::TailcatNode> {
        None
    }

    /// Return the dial state of each configured peer URL (sync, blocking).
    ///
    /// The default answers an empty list: the stack dials no configured
    /// URL, or it does not report the dials.
    fn peer_dials_sync(&self) -> Vec<PeerDial> {
        Vec::new()
    }

    /// Return the raw status as a JSON value for detailed queries.
    ///
    /// The Tailscale wrapper returns the ipnstate.Status JSON. The
    /// EasyTier wrapper returns the collected instance info. Returns
    /// `None` when status is unavailable.
    fn status_detail(&self) -> Option<serde_json::Value> {
        None
    }

    /// Start a login through the browser (sync, blocking up to `bound`).
    ///
    /// The node asks its control server for a login URL, or it reuses a
    /// valid one. The status detail of the node then carries the URL.
    /// The default fails: the stack has no login.
    fn login_interactive(
        &self,
        target: LoginTarget<'_>,
        bound: std::time::Duration,
    ) -> Result<(), super::TransportError> {
        let _ = (target, bound);
        Err(no_login("login"))
    }

    /// Log the node in with an auth key (sync, blocking up to `bound`).
    ///
    /// The node applies the key without a browser. The default fails:
    /// the stack has no login.
    fn login_with_key(
        &self,
        key: &str,
        target: LoginTarget<'_>,
        bound: std::time::Duration,
    ) -> Result<(), super::TransportError> {
        let _ = (key, target, bound);
        Err(no_login("login"))
    }

    /// End a login with an auth key (sync, blocking up to `bound`).
    ///
    /// The caller calls this once the login with the key ended, on a
    /// join and on a failure. The node then drops the key, so no later
    /// request of the node carries it. `refused` is the cause of a key
    /// that the control server refused. The node keeps that cause as
    /// its login error until its next login or logout. A failed end can
    /// leave the key with the node, so the caller then closes the node.
    /// The end keeps the exact scrub of the key: the caller wipes it
    /// with [`NetworkStack::clear_login_secret`]. The default does
    /// nothing: the stack has no login.
    fn end_login_with_key(
        &self,
        refused: Option<&str>,
        bound: std::time::Duration,
    ) -> Result<(), super::TransportError> {
        let _ = (refused, bound);
        Ok(())
    }

    /// Wipe the exact scrub of the key of a login with an auth key.
    ///
    /// The caller calls this only when it received a good end of the
    /// login ([`NetworkStack::end_login_with_key`]) within its own
    /// bound. An end that failed, or that returned after that bound, can
    /// leave the key with the node. The scrub then stays until the node
    /// closes. The default does nothing: the stack has no login.
    fn clear_login_secret(&self) {}

    /// Log the node out (sync, blocking up to `bound`).
    ///
    /// The control server expires the node key. The default fails: the
    /// stack has no login.
    fn logout(&self, bound: std::time::Duration) -> Result<(), super::TransportError> {
        let _ = bound;
        Err(no_login("logout"))
    }

    /// Apply one prefs edit to the node (sync, blocking up to `bound`).
    ///
    /// The default fails: the stack has no prefs.
    fn edit_prefs(
        &self,
        prefs: &NodePrefs,
        bound: std::time::Duration,
    ) -> Result<(), super::TransportError> {
        let _ = (prefs, bound);
        Err(no_login("prefs edit"))
    }

    /// Shut down the embedded node.
    fn close(&self) -> BoxFut<'_, ()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// Write one frame with the given text.
    fn frame(writer: &mut impl Write, text: &str) {
        let length = u32::try_from(text.len()).expect("a short frame");
        writer.write_all(&length.to_be_bytes()).expect("a length");
        writer.write_all(text.as_bytes()).expect("a body");
    }

    /// Each frame gives one update, built from the frame alone. A burst
    /// with no wait between the frames keeps every frame: an add and then
    /// a remove give both updates. The end of the pipe ends the reader.
    ///
    /// Falsification: skip the `send` call in `follow_frames`. The
    /// update list stays empty and goes RED.
    #[test]
    fn each_frame_gives_one_update() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        // The whole burst waits in the pipe before the reader runs.
        frame(&mut writer, "100.64.0.1");
        frame(&mut writer, "");
        frame(&mut writer, "refused");
        frame(&mut writer, "100.64.0.2");
        drop(writer);
        let updates = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&updates);
        let sink = PeerSink::new(move |update: PeerUpdate| {
            let addresses: Vec<String> =
                update.peers.into_iter().map(|peer| peer.address).collect();
            seen.lock().expect("the updates").push(addresses);
        });
        follow_frames(
            reader,
            |body| {
                let text = std::str::from_utf8(body).ok()?;
                if text == "refused" {
                    return None;
                }
                Some(PeerUpdate {
                    state: StackState::Joined,
                    peers: text
                        .split_terminator(',')
                        .map(|address| OverlayPeer {
                            name: "node".to_string(),
                            address: address.to_string(),
                            presence: "online".to_string(),
                            path: None,
                            relay: None,
                            latency_ms: None,
                        })
                        .collect(),
                })
            },
            &sink,
        );
        assert_eq!(
            *updates.lock().expect("the updates"),
            [
                vec!["100.64.0.1".to_string()],
                Vec::new(),
                vec!["100.64.0.2".to_string()],
            ],
            "one update per frame, in order"
        );
    }
}
