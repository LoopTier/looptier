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

/// The common interface for embedded network stacks.
///
/// Each stack instance is created by the `network add` flow and lives
/// for the lifetime of the service. The trait is dyn-compatible so the
/// registry can hold heterogeneous stacks.
pub trait NetworkStack: Send + Sync {
    /// Return the current state of the stack.
    fn state(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StackState> + Send + '_>>;

    /// Return the overlay IP addresses assigned to this node.
    fn self_addrs(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<IpAddr>> + Send + '_>>;

    /// Return the overlay peers.
    fn peers(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<OverlayPeer>> + Send + '_>>;

    /// Dial a peer address through the overlay and return a byte stream.
    fn dial(
        &self,
        addr: &str,
        port: u16,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Box<dyn super::Connection>, super::TransportError>>
                + Send
                + '_,
        >,
    >;

    /// Listen for inbound connections on the overlay and return an
    /// accept stream.
    fn listen(
        &self,
        port: u16,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        Box<dyn super::Connection>,
                        super::TransportError,
                    >,
                > + Send
                + '_,
        >,
    >;

    /// Shut down the embedded node.
    fn close(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>;
}
