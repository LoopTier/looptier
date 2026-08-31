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
#[derive(Debug, Clone)]
pub struct OverlayPeer {
    /// The peer's hostname or display name.
    pub name: String,
    /// The overlay address.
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

/// A boxed future that is Send and tied to the lifetime of the
/// receiver.
pub type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The result type for connection operations.
pub type ConnResult = Result<Box<dyn super::Connection>, super::TransportError>;

/// The common interface for embedded network stacks.
///
/// Each stack instance is created by the `network add` flow and lives
/// for the lifetime of the service. The trait is dyn-compatible so the
/// registry can hold heterogeneous stacks.
pub trait NetworkStack: Send + Sync {
    /// Return the current state of the stack.
    fn state(&self) -> BoxFut<'_, StackState>;

    /// Return the overlay IP addresses assigned to this node.
    fn self_addrs(&self) -> BoxFut<'_, Vec<IpAddr>>;

    /// Return the overlay peers.
    fn peers(&self) -> BoxFut<'_, Vec<OverlayPeer>>;

    /// Dial a peer address through the overlay and return a byte stream.
    fn dial(&self, addr: &str, port: u16) -> BoxFut<'_, ConnResult>;

    /// Listen for inbound connections on the overlay and return an
    /// accept stream.
    fn listen(&self, port: u16) -> BoxFut<'_, ConnResult>;

    /// Shut down the embedded node.
    fn close(&self) -> BoxFut<'_, ()>;
}
