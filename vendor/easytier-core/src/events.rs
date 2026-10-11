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

/// The observers of every instance in this process.
///
/// LoopTier patch: each observer is the sender of an unbounded channel.
/// A send never blocks, so no host code runs on a core task.
struct PeerObservers {
    /// The key of the next observer.
    next_key: u64,
    /// The sender of each observer, by its key.
    senders: Vec<(u64, std::sync::mpsc::Sender<PeerNotice>)>,
}

static PEER_OBSERVERS: std::sync::Mutex<PeerObservers> = std::sync::Mutex::new(PeerObservers {
    next_key: 0,
    senders: Vec::new(),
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
/// receiver gets the notices in the order of the changes. The core never
/// waits for the receiver: the channel has no bound. A receiver that is
/// never read therefore holds no core task.
pub fn observe_peer_notices() -> (PeerObserverHandle, std::sync::mpsc::Receiver<PeerNotice>) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut observers = peer_observers();
    let key = observers.next_key;
    observers.next_key += 1;
    observers.senders.push((key, sender));
    (PeerObserverHandle(key), receiver)
}

/// Give one peer change to every observer.
///
/// The call builds the network name only when an observer exists. It
/// sends under the lock of the list, so all observers get the notices in
/// one order. A send never blocks. A dropped receiver loses its sender.
pub(crate) fn publish_peer_notice(network_name: impl FnOnce() -> String, kind: PeerNoticeKind) {
    let mut observers = peer_observers();
    if observers.senders.is_empty() {
        return;
    }
    let notice = PeerNotice {
        network_name: network_name(),
        kind,
    };
    observers
        .senders
        .retain(|(_, sender)| sender.send(notice.clone()).is_ok());
}
