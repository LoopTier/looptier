//! Overlay transport: dial and listen through embedded network stacks.
//!
//! The `OverlayTransport` wraps a `NetworkStack` instance and
//! implements the `Transport` trait for connecting through overlay
//! networks (Tailscale, EasyTier).

use crate::stack::NetworkStack;
use crate::{Connection, TransportError};
use std::sync::Arc;

/// A transport backed by one overlay network stack.
///
/// The daemon creates one `OverlayTransport` per running stack and
/// uses it for dialing peers that are reachable through that overlay.
pub struct OverlayTransport {
    /// The profile ID that owns this transport.
    profile_id: String,
    /// The embedded stack.
    stack: Arc<dyn NetworkStack>,
}

impl OverlayTransport {
    /// Create an overlay transport for the given profile and stack.
    pub fn new(profile_id: String, stack: Arc<dyn NetworkStack>) -> Self {
        Self { profile_id, stack }
    }

    /// Return the profile ID.
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Dial a peer through the overlay.
    pub async fn dial(&self, addr: &str, port: u16) -> Result<Box<dyn Connection>, TransportError> {
        self.stack.dial(addr, port).await
    }

    /// Accept one inbound connection through the overlay.
    ///
    /// The result carries the stream and the address of the peer.
    pub async fn accept(&self, port: u16) -> crate::stack::AcceptResult {
        self.stack.listen(port).await
    }

    /// Return the stack for state queries.
    pub fn stack(&self) -> &dyn NetworkStack {
        self.stack.as_ref()
    }
}
