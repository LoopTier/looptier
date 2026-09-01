//! Trait definition for cross-platform browser

use crate::{EventLoop, NetworkInterface, Result, ServiceType, TxtRecord};
use std::any::Any;
use std::sync::Arc;

/// Event from [`MdnsBrowser`] received by the `ServiceBrowserCallback`.
///
/// [`MdnsBrowser`]: type.MdnsBrowser.html
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserEvent {
    Add(ServiceDiscovery),
    Remove(ServiceRemoval),
    /// One browse add did not produce a service. The browse session stays
    /// alive. The Avahi implementation never sends this event.
    AddFailed(ServiceFailure),
}

/// Interface for interacting with underlying mDNS implementation service browsing capabilities.
pub trait TMdnsBrowser {
    /// Creates a new `MdnsBrowser` that browses for the specified `kind` (e.g. `_http._tcp`)
    fn new(service_type: ServiceType) -> Self;

    /// Sets the network interface on which to browse for services on.
    ///
    /// Most applications will want to use the default value `NetworkInterface::Unspec` to browse
    /// on all available interfaces.
    fn set_network_interface(&mut self, interface: NetworkInterface);

    /// Returns the network interface on which to browse for services on.
    fn network_interface(&self) -> NetworkInterface;

    /// Sets the [`ServiceBrowserCallback`] that is invoked when the browser has discovered and
    /// resolved or removed a service.
    ///
    /// [`ServiceBrowserCallback`]: ../type.ServiceBrowserCallback.html
    fn set_service_callback(&mut self, service_callback: Box<ServiceBrowserCallback>);

    /// Sets the optional user context to pass through to the callback. This is useful if you need
    /// to share state between pre and post-callback. The context type must implement `Any`.
    fn set_context(&mut self, context: Box<dyn Any + Send + Sync>);

    /// Returns the optional user context to pass through to the callback.
    fn context(&self) -> Option<&(dyn Any + Send + Sync)>;

    /// Starts the browser. Returns an `EventLoop` which can be called to keep the browser alive.
    fn browse_services(&mut self) -> Result<EventLoop>;
}

/// Callback invoked from [`MdnsBrowser`] once a service has been discovered and resolved or
/// removed.
///
/// # Arguments
/// * `browser_event` - The event received from Zeroconf
/// * `context` - The optional user context passed through
///
/// [`MdnsBrowser`]: type.MdnsBrowser.html
pub type ServiceBrowserCallback =
    dyn Fn(Result<BrowserEvent>, Option<Arc<dyn Any + Send + Sync>>) + Send + Sync;

/// Represents a service that has been discovered by a [`MdnsBrowser`].
///
/// [`MdnsBrowser`]: type.MdnsBrowser.html
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Getters, Builder, BuilderDelegate, Clone, PartialEq, Eq)]
pub struct ServiceDiscovery {
    name: String,
    service_type: ServiceType,
    domain: String,
    host_name: String,
    address: String,
    port: u16,
    txt: Option<TxtRecord>,
    /// The network interface index that reported the service. The removal
    /// event of the same service carries the same index, so a consumer can
    /// match an add to its removal. The Avahi implementation leaves the
    /// default value 0.
    #[builder(default)]
    interface_index: u32,
}

/// Represents a service that has been removed by a [`MdnsBrowser`].
///
/// [`MdnsBrowser`]: type.MdnsBrowser.html
#[derive(Debug, Getters, Builder, BuilderDelegate, Clone, PartialEq, Eq)]
pub struct ServiceRemoval {
    /// The "abc" part in "abc._http._udp.local"
    name: String,
    /// The "_http._udp" part in "abc._http._udp.local"
    kind: String,
    /// The "local" part in "abc._http._udp.local"
    domain: String,
    /// The network interface index that reported the removal. Bonjour
    /// fires one remove event per interface; the consumer should evict
    /// the cache entry only when the last interface withdraws the name.
    /// The Avahi implementation leaves the default value 0.
    #[builder(default)]
    interface_index: u32,
}

/// Represents a browse add that a [`MdnsBrowser`] could not turn into a
/// service.
///
/// The browser sends this event when the resolve chain of one add fails.
/// The browse session stays alive, and the other services keep their
/// events. The consumer reads `name` and `interface_index` to hold the
/// service in its cache, because a failed resolve is no proof that the
/// service left the network.
///
/// [`MdnsBrowser`]: type.MdnsBrowser.html
#[derive(Debug, Getters, Builder, BuilderDelegate, Clone, PartialEq, Eq)]
pub struct ServiceFailure {
    /// The "abc" part in "abc._http._udp.local"
    name: String,
    /// The network interface index that reported the add.
    interface_index: u32,
    /// A description of the failure.
    detail: String,
}
