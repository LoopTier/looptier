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

/// One peer change of one running instance, for a process-wide observer.
///
/// The instance sink of [`CoreEventSink`] belongs to the host that built
/// the instance. A host that reaches the instances only through a foreign
/// interface cannot install that sink. It observes these notices instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNotice {
    /// The network name of the instance that raised the change.
    pub network_name: String,
    /// The change itself.
    pub kind: PeerNoticeKind,
}

/// The kind of one [`PeerNotice`].
///
/// The first four kinds match the peer events of [`CoreEvent`]. A
/// connection notice carries no connection data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// after a rebuild of its route table that changed the list.
    RoutesChanged,
}

type PeerObserver = Arc<dyn Fn(&PeerNotice) + Send + Sync>;

/// The observers of every instance in this process, by their key.
static PEER_OBSERVERS: std::sync::Mutex<Vec<(u64, PeerObserver)>> =
    std::sync::Mutex::new(Vec::new());

/// The key of the next observer.
static NEXT_PEER_OBSERVER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn peer_observers() -> std::sync::MutexGuard<'static, Vec<(u64, PeerObserver)>> {
    PEER_OBSERVERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The registration of one peer observer.
///
/// The drop of the value removes the observer. A notice that runs at the
/// time of the drop can still reach the observer once.
#[derive(Debug)]
pub struct PeerObserverHandle(u64);

impl Drop for PeerObserverHandle {
    fn drop(&mut self) {
        peer_observers().retain(|(key, _)| *key != self.0);
    }
}

/// Give every later peer notice of every instance to `observer`.
///
/// The core calls the observer on the task that raised the change. The
/// observer must therefore return at once and must not block.
pub fn observe_peer_notices(
    observer: impl Fn(&PeerNotice) + Send + Sync + 'static,
) -> PeerObserverHandle {
    let key = NEXT_PEER_OBSERVER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    peer_observers().push((key, Arc::new(observer)));
    PeerObserverHandle(key)
}

/// Give one peer change to every observer.
///
/// The call builds the network name only when an observer exists. It
/// calls the observers outside the lock, so an observer can drop its
/// own registration.
pub(crate) fn publish_peer_notice(network_name: impl FnOnce() -> String, kind: PeerNoticeKind) {
    let observers: Vec<PeerObserver> = {
        let observers = peer_observers();
        if observers.is_empty() {
            return;
        }
        observers
            .iter()
            .map(|(_, observer)| Arc::clone(observer))
            .collect()
    };
    let notice = PeerNotice {
        network_name: network_name(),
        kind,
    };
    for observer in observers {
        observer(&notice);
    }
}
