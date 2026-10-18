use std::sync::Arc;

use cidr::{Ipv4Cidr, Ipv6Inet};
use url::Url;

use crate::{
    config::{PeerId, gateway::PortForwardConfig},
    socket::{IpVersion, ListenerConnectionCounter},
};

/// Notifications emitted by the portable core runtime to its host.
#[derive(Debug, Clone)]
pub enum CoreEvent {
    PeerAdded(PeerId),
    PeerRemoved(PeerId),
    PeerConnAdded(easytier_proto::core_peer::peer::PeerConnInfo),
    PeerConnRemoved(easytier_proto::core_peer::peer::PeerConnInfo),
    CredentialChanged,

    ManualConnecting {
        url: Url,
    },
    ManualConnectError {
        url: Url,
        ip_version: IpVersion,
        error: String,
    },

    ListenerPlanFailed {
        url: Url,
        error: String,
    },
    ListenerAdded {
        url: Url,
        connection_counter: Arc<dyn ListenerConnectionCounter>,
    },
    ListenerRemoved {
        url: Url,
    },
    ListenerAddFailed {
        url: Url,
        error: String,
        retry_count: usize,
        will_retry: bool,
    },
    ListenerAcceptFailed {
        url: Url,
        error: String,
    },
    ListenerSocketAccepted {
        url: Url,
    },
    ListenerAcceptedSocketHandleFailed {
        url: Url,
        error: String,
    },

    TunnelAccepted {
        local_url: String,
        remote_url: String,
    },
    TunnelAdmissionFailed {
        local_url: String,
        remote_url: String,
        error: String,
    },
    UdpPortMappingEstablished {
        local_listener: Url,
        mapped_listener: Url,
        backend: String,
    },

    ProxyCidrsUpdated {
        added: Vec<Ipv4Cidr>,
        removed: Vec<Ipv4Cidr>,
    },
    PublicIpv6LeaseChanged {
        old: Option<Ipv6Inet>,
        new: Option<Ipv6Inet>,
    },
    PublicIpv6RoutesChanged {
        added: Vec<Ipv6Inet>,
        removed: Vec<Ipv6Inet>,
    },

    VpnPortalStarted(String),
    VpnPortalClientConnected {
        portal: String,
        client: String,
    },
    VpnPortalClientDisconnected {
        portal: String,
        client: String,
    },
    GatewayPortForwardAdded(PortForwardConfig),
}

pub trait CoreEventSink: Send + Sync + 'static {
    fn emit(&self, event: CoreEvent);
}

impl CoreEventSink for () {
    fn emit(&self, _event: CoreEvent) {}
}

// LoopTier patch: the process-wide peer notices, to the end of the file.
// `PATCHES.md` ("Process-wide peer notices") describes them.

/// One peer change of one running instance, for a process-wide observer.
///
/// The instance sink of [`CoreEventSink`] belongs to the host that built
/// the instance. A host that reaches the instances only through a foreign
/// interface cannot install that sink. It observes these notices instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNotice {
    /// The instance identifier of the instance that raised the change.
    ///
    /// Two instances of one network in one process tell their notices
    /// apart by this value.
    pub instance_id: [u8; 16],
    /// The network name of the instance that raised the change.
    pub network_name: String,
    /// The change itself.
    pub kind: PeerNoticeKind,
}

/// One route of the route list in a [`PeerNoticeKind::RoutesChanged`]
/// notice.
///
/// The fields copy the route that `list_routes` gives for the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRoute {
    /// The peer at the end of the route.
    pub peer_id: PeerId,
    /// The host name of the peer.
    pub hostname: String,
    /// The virtual IPv4 address of the peer, when it has one.
    pub ipv4_addr: Option<std::net::Ipv4Addr>,
    /// The hop count of the route.
    pub cost: i32,
    /// Whether the peer is a public server of a foreign network.
    pub public_server: bool,
    /// The peer of the first hop of the route. A direct route names the
    /// peer itself.
    pub next_hop_peer_id: PeerId,
    /// The latency of the latency-first path in milliseconds, when the
    /// latency-first table holds the peer.
    pub path_latency_latency_first: Option<i32>,
}

/// The kind of one [`PeerNotice`].
///
/// The first four kinds match the peer events of [`CoreEvent`]. A
/// connection notice carries no connection data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum PeerNoticeKind {
    /// A peer joined the peer map.
    PeerAdded(PeerId),
    /// A peer left the peer map.
    PeerRemoved(PeerId),
    /// A connection to a peer opened.
    PeerConnAdded,
    /// A connection to a peer closed.
    PeerConnRemoved,
    /// The route list changed: a route came or went, or a listed peer
    /// has new info.
    ///
    /// No [`CoreEvent`] matches this kind. The route service raises it
    /// after a rebuild of its route table that changed the list. The
    /// notice carries a copy of the new list, in peer order.
    RoutesChanged(Vec<PeerRoute>),
}

/// The observers of every instance in this process.
///
/// LoopTier patch: each observer is the sender of an unbounded channel.
/// A send never blocks, so no host code runs on a core task.
struct PeerObservers {
    /// The key of the next observer or route list.
    next_key: u64,
    /// The sender of each observer, by its key.
    senders: Vec<(u64, std::sync::mpsc::Sender<PeerNotice>)>,
    /// The last route notice of each route service, by its key.
    ///
    /// A new observer gets these notices first. It then holds the route
    /// list of every instance without a read of its own.
    route_lists: Vec<(u64, PeerNotice)>,
}

static PEER_OBSERVERS: std::sync::Mutex<PeerObservers> = std::sync::Mutex::new(PeerObservers {
    next_key: 0,
    senders: Vec::new(),
    route_lists: Vec::new(),
});

fn peer_observers() -> std::sync::MutexGuard<'static, PeerObservers> {
    PEER_OBSERVERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The registration of one peer observer.
///
/// The drop of the value removes the observer. Its receiver then ends
/// after the notices that wait in it.
#[derive(Debug)]
pub struct PeerObserverHandle(u64);

impl Drop for PeerObserverHandle {
    fn drop(&mut self) {
        peer_observers().senders.retain(|(key, _)| *key != self.0);
    }
}

/// Give every later peer notice of every instance to a new observer.
///
/// The answer is the registration and the receiver of the notices. The
/// receiver first gets the last route notice of each running route
/// service. After that it gets the notices in the order of the changes.
/// The core never waits for the receiver: the channel has no bound. A
/// receiver that is never read therefore holds no core task.
pub fn observe_peer_notices() -> (PeerObserverHandle, std::sync::mpsc::Receiver<PeerNotice>) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut observers = peer_observers();
    for (_, notice) in &observers.route_lists {
        // The receiver is alive: this function holds it.
        let _ = sender.send(notice.clone());
    }
    let key = observers.next_key;
    observers.next_key += 1;
    observers.senders.push((key, sender));
    (PeerObserverHandle(key), receiver)
}

/// Give one peer change to every observer.
///
/// `instance` gives the instance identifier and the network name of the
/// instance. The call runs it only when an observer exists. It sends
/// under the lock of the list, so all observers get the notices in one
/// order. A send never blocks. A dropped receiver loses its sender.
pub(crate) fn publish_peer_notice(
    instance: impl FnOnce() -> ([u8; 16], String),
    kind: PeerNoticeKind,
) {
    let mut observers = peer_observers();
    if observers.senders.is_empty() {
        return;
    }
    let (instance_id, network_name) = instance();
    let notice = PeerNotice {
        instance_id,
        network_name,
        kind,
    };
    observers
        .senders
        .retain(|(_, sender)| sender.send(notice.clone()).is_ok());
}

/// The key of a new route service, for [`publish_route_list`].
pub(crate) fn route_list_key() -> u64 {
    let mut observers = peer_observers();
    let key = observers.next_key;
    observers.next_key += 1;
    key
}

/// Keep the new route list of one route service and give it to every
/// observer as one [`PeerNoticeKind::RoutesChanged`] notice.
///
/// The call keeps the notice also without an observer: a later observer
/// gets it first. It sends under the lock of the list, as
/// [`publish_peer_notice`] does.
pub(crate) fn publish_route_list(
    key: u64,
    instance_id: [u8; 16],
    network_name: String,
    routes: Vec<PeerRoute>,
) {
    let mut observers = peer_observers();
    let notice = PeerNotice {
        instance_id,
        network_name,
        kind: PeerNoticeKind::RoutesChanged(routes),
    };
    observers
        .senders
        .retain(|(_, sender)| sender.send(notice.clone()).is_ok());
    match observers
        .route_lists
        .iter_mut()
        .find(|(listed, _)| *listed == key)
    {
        Some((_, last)) => *last = notice,
        None => observers.route_lists.push((key, notice)),
    }
}

/// Drop the kept route list of a route service that ends.
pub(crate) fn forget_route_list(key: u64) {
    peer_observers()
        .route_lists
        .retain(|(listed, _)| *listed != key);
}
