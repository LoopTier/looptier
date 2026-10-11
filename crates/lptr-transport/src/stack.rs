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
}

/// The runtime state of an embedded network stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackState {
    /// The node has joined the network and is reachable.
    Joined,
    /// The node is connecting to the control server or peer.
    Joining,
    /// The node awaits admin approval.
    WaitingForApproval,
    /// The node needs an auth key.
    NeedsAuth,
    /// The node is connecting to its peers (EasyTier).
    Connecting,
    /// The stack hit an error.
    Error(String),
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

/// Give the sink one reading of the node per batch of reports.
///
/// A node writes one byte to `reports` per change that it reports. The
/// call reads every byte that waits, reads the node once with `read`,
/// and gives the reading to the sink. It returns at the end of
/// `reports`: the node closed its end. A failed read of the node gives
/// no update. The call blocks, so a caller runs it on its own thread.
pub fn follow_reports(
    mut reports: impl std::io::Read,
    read: impl Fn() -> Option<PeerUpdate>,
    sink: &PeerSink,
) {
    let mut batch = [0u8; 64];
    loop {
        match reports.read(&mut batch) {
            Ok(0) => return,
            Ok(_) => {
                if let Some(update) = read() {
                    sink.send(update);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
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
            Self::Connecting => write!(f, "connecting"),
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
    /// answers true. It then calls the sink with the current peers, and
    /// once per change after that, until the node closes. The stack
    /// reads its node at each reported change and never at an interval.
    ///
    /// The default answers false: the node reports no peer change. A
    /// caller then reads the peers with [`NetworkStack::peers_sync`].
    fn watch_peers(&self, _sink: PeerSink) -> bool {
        false
    }

    /// Return the raw status as a JSON value for detailed queries.
    ///
    /// The Tailscale wrapper returns the ipnstate.Status JSON. The
    /// EasyTier wrapper returns the collected instance info. Returns
    /// `None` when status is unavailable.
    fn status_detail(&self) -> Option<serde_json::Value> {
        None
    }

    /// Shut down the embedded node.
    fn close(&self) -> BoxFut<'_, ()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// Each report gives one reading of the node and one update. The
    /// end of the pipe ends the reader.
    ///
    /// Falsification: skip the `send` call in `follow_reports`. The
    /// update count goes RED.
    #[test]
    fn each_report_gives_one_update() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let updates = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&updates);
        let sink = PeerSink::new(move |update: PeerUpdate| {
            seen.lock().expect("the updates").push(update.peers.len());
        });
        let reads = Arc::new(Mutex::new(0usize));
        let counted = Arc::clone(&reads);
        let thread = std::thread::spawn(move || {
            follow_reports(
                reader,
                move || {
                    let mut reads = counted.lock().expect("the reads");
                    *reads += 1;
                    Some(PeerUpdate {
                        state: StackState::Joined,
                        peers: vec![
                            OverlayPeer {
                                name: "node".to_string(),
                                address: "100.64.0.1".to_string(),
                                presence: "online".to_string(),
                            };
                            *reads
                        ],
                    })
                },
                &sink,
            );
        });
        for _ in 0..3 {
            writer.write_all(&[1]).expect("a report");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let before = *reads.lock().expect("the reads");
            while *reads.lock().expect("the reads") == before {
                assert!(std::time::Instant::now() < deadline, "the report is read");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        drop(writer);
        thread
            .join()
            .expect("the reader ends at the end of the pipe");
        assert_eq!(
            *updates.lock().expect("the updates"),
            [1, 2, 3],
            "one update per report, in order"
        );
    }
}
