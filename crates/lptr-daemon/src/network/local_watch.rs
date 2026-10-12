//! The follower of the host interface events.
//!
//! `network local --watch` follows the state of the host interfaces. On
//! Linux the kernel reports every change of a link, an address, or a
//! route on a netlink socket. The follower keeps a model of the links,
//! the IPv4 addresses, and the IPv4 default routes. A netlink dump seeds
//! the model. Each kernel message changes the model, and the follower
//! derives one reading from the model after each message. Two messages
//! hide a kernel change: a link that goes administratively down loses
//! its IPv4 routes with no route message, and a replaced route has no
//! delete message. The follower takes a fresh dump at these two
//! messages. The registry
//! publishes each reading under its lock. A later read never stands in
//! for an earlier message, and the follower never reads the host at an
//! interval.
//!
//! On another platform the follower has no kernel source yet. The Local
//! profile state of the registry is then the source: every command that
//! reads the host gives its reading to the registry.
//!
//! The kernel drops messages when the socket buffer is full, and it
//! reports the loss (`ENOBUFS`). The follower then ends every open
//! `network local` watch with the lag end, because no reading can stand
//! in for the lost messages. Then it reads a fresh dump. A new watch
//! starts from a fresh snapshot.
//!
//! A test replaces the reader of the host. The follower then takes its
//! readings from the test instead of the kernel: each reading stands for
//! one kernel message. A test can also report a lost message.
//!
//! A follower that fails ends every open `network local` watch with the
//! lag end, and it forgets its reading. The next holder starts a fresh
//! follower.
//!
//! The follower runs while a watch holds it. The last holder that goes
//! away ends it.

use super::local_status::LocalProbe;
use crate::Daemon;
use crate::watch::Change;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// The reader of the host interfaces.
pub type ProbeFn = Arc<dyn Fn() -> LocalProbe + Send + Sync>;

/// The follower of the host interface events.
///
/// The drop of the last holder ends the task of the follower.
pub struct LocalWatch {
    /// The task that waits for the events, or `None` without a source.
    task: Option<tokio::task::JoinHandle<()>>,
    /// The sender of the test events, when a test reads the host.
    injected: Option<UnboundedSender<Injected>>,
    /// The last reading that the follower derived, or `None` without a
    /// source.
    reading: Arc<Mutex<Option<LocalProbe>>>,
    /// The follower failed. The task sets the mark under the source gate.
    failed: Arc<AtomicBool>,
}

impl std::fmt::Debug for LocalWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalWatch").finish_non_exhaustive()
    }
}

impl Drop for LocalWatch {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// The source of the readings of one follower.
enum Source {
    /// The kernel messages and the model that they change.
    #[cfg(target_os = "linux")]
    Kernel(kernel::Events, kernel::Model),
    /// The events of a test, one per stand-in message.
    Injected(UnboundedReceiver<Injected>),
}

/// One stand-in kernel event of a test.
enum Injected {
    /// The host state after one kernel message.
    Reading(LocalProbe),
    /// The kernel lost messages.
    Lost,
    /// The source fails.
    Failure,
}

impl LocalWatch {
    /// Start the follower of one Service and take its first reading.
    ///
    /// The caller runs inside a Tokio runtime and holds the source gate.
    /// `register` gets the follower before its first reading, so a test
    /// event during that reading reaches it. With a test reader the first
    /// reading comes from that reader. On Linux it comes from a netlink
    /// dump, taken after the socket joined the report groups. The
    /// follower then applies every message that waits before it derives
    /// the first reading. Without a source the follower holds no reading
    /// and runs no task. The task holds the Service only while it handles
    /// one event.
    pub(crate) async fn start(
        daemon: &Arc<Daemon>,
        register: impl FnOnce(&Arc<Self>),
    ) -> Arc<Self> {
        let reading = Arc::new(Mutex::new(None));
        let failed = Arc::new(AtomicBool::new(false));
        if daemon.local_reader_injected() {
            let (sender, receiver) = unbounded_channel();
            let watch = Arc::new(Self {
                task: Some(tokio::spawn(follow(
                    Arc::downgrade(daemon),
                    Source::Injected(receiver),
                    Arc::clone(&reading),
                    Arc::clone(&failed),
                ))),
                injected: Some(sender),
                reading: Arc::clone(&reading),
                failed,
            });
            register(&watch);
            let probe = daemon.local_probe();
            let first = tokio::task::spawn_blocking(move || probe()).await.ok();
            *reading.lock().unwrap_or_else(PoisonError::into_inner) = first;
            return watch;
        }
        let source = open_kernel(&reading).await;
        let watch = Arc::new(Self {
            task: source.map(|source| {
                tokio::spawn(follow(
                    Arc::downgrade(daemon),
                    source,
                    Arc::clone(&reading),
                    Arc::clone(&failed),
                ))
            }),
            injected: None,
            reading,
            failed,
        });
        register(&watch);
        watch
    }

    /// The last reading that the follower derived.
    ///
    /// `None` means the follower has no source. The caller then reads
    /// the host itself.
    pub(crate) fn reading(&self) -> Option<LocalProbe> {
        self.reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether the follower ended on an error or its task finished.
    ///
    /// A holder never gets such a follower: it starts a fresh one. The
    /// task sets the mark under the source gate, so a holder that takes
    /// the gate after the failure sees it.
    pub(crate) fn ended(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
            || self
                .task
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    /// Handle one interface event of a test.
    ///
    /// The reading stands for the state after one kernel message. The
    /// answer is false when the follower takes no test reading.
    pub fn inject(&self, reading: LocalProbe) -> bool {
        self.injected
            .as_ref()
            .is_some_and(|sender| sender.send(Injected::Reading(reading)).is_ok())
    }

    /// Handle one lost-message report of a test.
    ///
    /// The follower acts as at a full kernel socket buffer. The answer is
    /// false when the follower takes no test event.
    pub fn inject_lost(&self) -> bool {
        self.injected
            .as_ref()
            .is_some_and(|sender| sender.send(Injected::Lost).is_ok())
    }

    /// Make the source of a test fail.
    ///
    /// The follower acts as at a failed kernel socket or a failed dump.
    /// The answer is false when the follower takes no test event.
    pub fn inject_failure(&self) -> bool {
        self.injected
            .as_ref()
            .is_some_and(|sender| sender.send(Injected::Failure).is_ok())
    }
}

/// Read the host once through a netlink dump.
///
/// The answer is `None` when the dump fails. The call blocks.
#[cfg(target_os = "linux")]
pub(crate) fn read_host() -> Option<LocalProbe> {
    match kernel::dump(kernel::sysfs_wireless) {
        Ok(model) => Some(model.reading()),
        Err(error) => {
            tracing::debug!(%error, "no netlink dump of the host");
            None
        }
    }
}

/// Open the kernel source and derive the first reading.
///
/// The answer is `None` when the platform or the host gives no kernel
/// source.
#[cfg(target_os = "linux")]
async fn open_kernel(reading: &Arc<Mutex<Option<LocalProbe>>>) -> Option<Source> {
    let opened = tokio::task::spawn_blocking(|| -> std::io::Result<_> {
        let mut events = kernel::Events::open()?;
        let mut model = kernel::dump(kernel::sysfs_wireless)?;
        // The socket joined the groups before the dump. A message that
        // waits now changed the host before or during the dump.
        if events.drain(&mut model)? {
            model = kernel::dump(kernel::sysfs_wireless)?;
        }
        Ok((events, model))
    })
    .await;
    match opened {
        Ok(Ok((events, model))) => {
            *reading.lock().unwrap_or_else(PoisonError::into_inner) = Some(model.reading());
            Some(Source::Kernel(events, model))
        }
        Ok(Err(error)) => {
            tracing::debug!(%error, "no kernel interface events");
            None
        }
        Err(error) => {
            tracing::debug!(%error, "the open of the kernel interface events stopped");
            None
        }
    }
}

/// The platform has no kernel source yet.
#[cfg(not(target_os = "linux"))]
async fn open_kernel(_reading: &Arc<Mutex<Option<LocalProbe>>>) -> Option<Source> {
    None
}

/// Give each reading of the source to the registry, in order.
///
/// A lost message ends every open `network local` watch. The follower
/// then reads the host again and publishes that reading. The gate stays
/// held from the end of the watches through that publish. A new snapshot
/// thus shows the fresh reading.
///
/// A failed source ends the task. Under the source gate the task then
/// marks the follower as failed, forgets its reading, and publishes the
/// lag change once. Every open `network local` watch ends with the lag
/// end, and a one-shot read reads the host itself. The next holder
/// starts a fresh follower. The task logs the failure once.
async fn follow(
    daemon: Weak<Daemon>,
    mut source: Source,
    reading: Arc<Mutex<Option<LocalProbe>>>,
    failed: Arc<AtomicBool>,
) {
    let Err(error) = follow_source(&daemon, &mut source, &reading).await else {
        return;
    };
    tracing::warn!(%error, "the host interface events stopped");
    let daemon = daemon.upgrade();
    let _gate = match &daemon {
        Some(daemon) => Some(daemon.local_gate().lock().await),
        None => None,
    };
    failed.store(true, Ordering::SeqCst);
    *reading.lock().unwrap_or_else(PoisonError::into_inner) = None;
    if let Some(daemon) = &daemon {
        daemon.changes().publish(Change::LocalLagged);
    }
}

/// Follow the source until it ends or fails.
async fn follow_source(
    daemon: &Weak<Daemon>,
    source: &mut Source,
    reading: &Mutex<Option<LocalProbe>>,
) -> std::io::Result<()> {
    loop {
        let (readings, lost) = match source {
            #[cfg(target_os = "linux")]
            Source::Kernel(events, model) => {
                let batch = events.next(model).await?;
                (batch.readings, batch.lost)
            }
            Source::Injected(receiver) => match receiver.recv().await {
                Some(Injected::Reading(reading)) => (vec![reading], false),
                Some(Injected::Lost) => (Vec::new(), true),
                Some(Injected::Failure) => {
                    return Err(std::io::Error::other("the test source failed"));
                }
                None => return Ok(()),
            },
        };
        let Some(daemon) = daemon.upgrade() else {
            return Ok(());
        };
        // The gate keeps the readings of all readers of the host in the
        // order of their reads.
        let _gate = daemon.local_gate().lock().await;
        for next in readings {
            publish(&daemon, reading, next);
        }
        if !lost {
            continue;
        }
        daemon.changes().publish(Change::LocalLagged);
        let fresh = read_again(&daemon, source).await?;
        publish(&daemon, reading, fresh);
    }
}

/// Read the host again after lost messages.
///
/// The kernel source drops the messages that wait and takes a new dump.
/// A test source reads the test reader of the host.
async fn read_again(daemon: &Daemon, source: &mut Source) -> std::io::Result<LocalProbe> {
    match source {
        #[cfg(target_os = "linux")]
        Source::Kernel(events, model) => {
            events.reload(model).await?;
            Ok(model.reading())
        }
        Source::Injected(_) => {
            let probe = daemon.local_probe();
            tokio::task::spawn_blocking(move || probe())
                .await
                .map_err(std::io::Error::other)
        }
    }
}

/// Keep one reading of the follower and give it to the registry.
///
/// The caller holds the source gate. The registry publishes the reading
/// under its lock.
fn publish(daemon: &Daemon, slot: &Mutex<Option<LocalProbe>>, reading: LocalProbe) {
    if let Ok(mut registry) = daemon.network_registry().lock() {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(reading.clone());
        registry.refresh_local(&reading);
    }
}

/// The kernel source of the interface events on Linux.
///
/// The source is a netlink route socket. It joins the groups of the
/// links, the IPv4 addresses, and the IPv4 routes. The model holds what
/// the reading needs: each link, each IPv4 address, and each IPv4
/// default route.
#[cfg(target_os = "linux")]
mod kernel {
    use super::LocalProbe;
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use tokio::io::unix::AsyncFd;

    /// The groups of the kernel reports: links, IPv4 addresses, and IPv4
    /// routes.
    const GROUPS: u32 =
        (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;

    /// The size of the read buffer of one kernel datagram.
    const DATAGRAM_BYTES: usize = 64 * 1024;

    // The netlink message types and flags (linux/netlink.h,
    // linux/rtnetlink.h).
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_REPLACE: u16 = 0x100;
    const NLM_F_DUMP: u16 = 0x300;
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_GETADDR: u16 = 22;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const RTM_GETROUTE: u16 = 26;
    // The attributes and values of the three message bodies
    // (linux/if_link.h, linux/if_addr.h, linux/rtnetlink.h).
    const IFF_UP: u32 = 0x1;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_OPERSTATE: u16 = 16;
    const IF_OPER_UP: u8 = 6;
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const IFA_F_SECONDARY: u8 = 0x01;
    const RTA_OIF: u16 = 4;
    const RTA_GATEWAY: u16 = 5;
    const RTA_PRIORITY: u16 = 6;
    const RTA_PREFSRC: u16 = 7;
    const RTA_MULTIPATH: u16 = 9;
    /// The size of one `rtnexthop` before its attributes.
    const NEXTHOP_BYTES: usize = 8;
    const RTA_TABLE: u16 = 15;
    const RTN_UNICAST: u8 = 1;
    const RT_TABLE_MAIN: u32 = 254;
    const AF_INET: u8 = 2;
    /// The sizes of the message header and of the three bodies.
    const HEADER_BYTES: usize = 16;
    const LINK_BYTES: usize = 16;
    const ADDR_BYTES: usize = 8;
    const ROUTE_BYTES: usize = 12;

    /// Whether the named link is a wireless link.
    pub(super) type WirelessFn = fn(&str) -> bool;

    /// The wireless check of the host: the link has a `wireless` entry
    /// in sysfs. The model runs it once, when a link name appears.
    pub(super) fn sysfs_wireless(name: &str) -> bool {
        std::path::Path::new("/sys/class/net")
            .join(name)
            .join("wireless")
            .exists()
    }

    /// One link of the model.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Link {
        name: String,
        /// The operational state is up.
        up: bool,
        /// The administrative state is up (`IFF_UP`).
        admin_up: bool,
        wireless: bool,
    }

    /// The facts of one link message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct LinkFacts {
        name: String,
        /// The operational state is up.
        up: bool,
        /// The administrative state is up (`IFF_UP`).
        admin_up: bool,
    }

    /// One IPv4 address of the model.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Address {
        index: u32,
        address: Ipv4Addr,
        secondary: bool,
    }

    /// One IPv4 default route of the main table.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Route {
        priority: u32,
        /// The output link, or the link of the first nexthop of a
        /// multipath route.
        oif: Option<u32>,
        gateway: Option<Ipv4Addr>,
        prefsrc: Option<Ipv4Addr>,
        /// The route has more than one nexthop (`RTA_MULTIPATH`).
        multipath: bool,
    }

    /// One kernel message that the model reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Message {
        Link {
            index: u32,
            link: Option<LinkFacts>,
        },
        Address {
            added: bool,
            address: Address,
        },
        Route {
            added: bool,
            /// The new route replaced a route (`NLM_F_REPLACE`).
            replace: bool,
            route: Route,
        },
    }

    /// The links, the IPv4 addresses, and the IPv4 default routes.
    pub(super) struct Model {
        links: BTreeMap<u32, Link>,
        addresses: Vec<Address>,
        routes: Vec<Route>,
        wireless: WirelessFn,
    }

    impl Model {
        /// An empty model with the given wireless check.
        pub(super) fn new(wireless: WirelessFn) -> Self {
            Self {
                links: BTreeMap::new(),
                addresses: Vec::new(),
                routes: Vec::new(),
                wireless,
            }
        }

        /// Apply one message to the model.
        ///
        /// The answer is true when the message hides a kernel change, so
        /// the model needs a fresh dump. A link that goes administratively
        /// down loses its IPv4 routes, and the kernel sends no route
        /// message for them. A replaced route has no delete message.
        fn apply(&mut self, message: Message) -> bool {
            match message {
                Message::Link {
                    index,
                    link: Some(facts),
                } => {
                    let known = self.links.get(&index);
                    let went_down = known.is_some_and(|known| known.admin_up) && !facts.admin_up;
                    let wireless = match known {
                        Some(known) if known.name == facts.name => known.wireless,
                        _ => (self.wireless)(&facts.name),
                    };
                    self.links.insert(
                        index,
                        Link {
                            name: facts.name,
                            up: facts.up,
                            admin_up: facts.admin_up,
                            wireless,
                        },
                    );
                    went_down
                }
                Message::Link { index, link: None } => {
                    self.links.remove(&index);
                    self.addresses.retain(|address| address.index != index);
                    self.routes.retain(|route| route.oif != Some(index));
                    false
                }
                Message::Address { added, address } => {
                    self.addresses.retain(|known| {
                        known.index != address.index || known.address != address.address
                    });
                    if added {
                        self.addresses.push(address);
                    }
                    false
                }
                Message::Route {
                    added,
                    replace,
                    route,
                } => {
                    if let Some(at) = self.routes.iter().position(|known| {
                        known.priority == route.priority
                            && known.oif == route.oif
                            && known.gateway == route.gateway
                    }) {
                        self.routes.remove(at);
                    }
                    if added {
                        self.routes.push(route);
                    }
                    added && replace
                }
            }
        }

        /// Drop each single-path route whose link is administratively
        /// down.
        ///
        /// The kernel removes the IPv4 routes of such a link. A dump can
        /// start before that removal ends, so the dump drops them too. A
        /// multipath route stays: the kernel keeps it for its other
        /// nexthops.
        fn drop_routes_of_down_links(&mut self) {
            let links = &self.links;
            self.routes.retain(|route| {
                route.multipath
                    || route
                        .oif
                        .and_then(|index| links.get(&index))
                        .is_none_or(|link| link.admin_up)
            });
        }

        /// Apply every message of one datagram, in order.
        ///
        /// A message that hides a kernel change replaces the model with a
        /// fresh dump from `reload`. The answer holds the reading after
        /// each message that changed it.
        pub(super) async fn apply_datagram<R, F>(
            &mut self,
            bytes: &[u8],
            mut reload: R,
        ) -> std::io::Result<Vec<LocalProbe>>
        where
            R: FnMut(WirelessFn) -> F,
            F: std::future::Future<Output = std::io::Result<Model>>,
        {
            let mut readings = Vec::new();
            let mut last = self.reading();
            for message in parse(bytes) {
                if self.apply(message) {
                    *self = reload(self.wireless).await?;
                }
                let next = self.reading();
                if next != last {
                    readings.push(next.clone());
                    last = next;
                }
            }
            Ok(readings)
        }

        /// Derive the reading of the host from the model.
        ///
        /// The default route with the lowest priority names the primary
        /// link. The primary address is the preferred source of that
        /// route, or else the first primary address of the link. Without
        /// a route or an address the reading holds no address. The link
        /// gives the interface when it is up: a wireless link is Wi-Fi,
        /// any other link is Ethernet.
        pub(super) fn reading(&self) -> LocalProbe {
            let none = LocalProbe {
                primary_ip: None,
                interface: (None, None),
            };
            let Some((index, route)) = self
                .routes
                .iter()
                .filter_map(|route| route.oif.map(|index| (index, route)))
                .filter(|(index, _)| self.links.contains_key(index))
                .min_by_key(|(_, route)| route.priority)
            else {
                return none;
            };
            let on_link = || self.addresses.iter().filter(|known| known.index == index);
            let address = route.prefsrc.or_else(|| {
                on_link()
                    .find(|known| !known.secondary)
                    .or_else(|| on_link().next())
                    .map(|known| known.address)
            });
            let (Some(address), Some(link)) = (address, self.links.get(&index)) else {
                return none;
            };
            let interface = if link.up {
                let kind = if link.wireless { "Wi-Fi" } else { "Ethernet" };
                (Some(kind.to_string()), Some(link.name.clone()))
            } else {
                (None, None)
            };
            LocalProbe {
                primary_ip: Some(address.to_string()),
                interface,
            }
        }
    }

    /// Read a native-endian u16 at `at`.
    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    }

    /// Read a native-endian u32 at `at`.
    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }

    /// The attributes after a body, as (type, value) pairs.
    fn attributes(bytes: &[u8]) -> Vec<(u16, &[u8])> {
        let mut found = Vec::new();
        let mut at = 0;
        while let (Some(length), Some(kind)) = (u16_at(bytes, at), u16_at(bytes, at + 2)) {
            let length = usize::from(length);
            if length < 4 {
                break;
            }
            let Some(value) = bytes.get(at + 4..at + length) else {
                break;
            };
            // The type keeps two flag bits at the top.
            found.push((kind & 0x3fff, value));
            at += (length + 3) & !3;
        }
        found
    }

    /// The link and the gateway of the first nexthop of a multipath
    /// attribute.
    ///
    /// Each nexthop is an `rtnexthop` (length, flags, hops, link index)
    /// with its own attributes after it.
    fn first_nexthop(value: &[u8]) -> Option<(u32, Option<Ipv4Addr>)> {
        let length = usize::from(u16_at(value, 0)?);
        let index = u32_at(value, 4)?;
        let gateway = attributes(value.get(NEXTHOP_BYTES..length)?)
            .into_iter()
            .find(|(attribute, _)| *attribute == RTA_GATEWAY)
            .and_then(|(_, value)| ipv4(value));
        Some((index, gateway))
    }

    /// An IPv4 address from a four-byte attribute value.
    fn ipv4(value: &[u8]) -> Option<Ipv4Addr> {
        let octets: [u8; 4] = value.try_into().ok()?;
        Some(Ipv4Addr::from(octets))
    }

    /// The model messages of one datagram, in order.
    ///
    /// The parser skips a message that the model does not need. Such a
    /// message has another type or an IPv6 body. A route outside the
    /// main table and a route with a destination are skipped too.
    fn parse(bytes: &[u8]) -> Vec<Message> {
        let mut messages = Vec::new();
        let mut at = 0;
        while let (Some(length), Some(kind), Some(flags)) = (
            u32_at(bytes, at),
            u16_at(bytes, at + 4),
            u16_at(bytes, at + 6),
        ) {
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            if length < HEADER_BYTES {
                break;
            }
            let Some(body) = bytes.get(at + HEADER_BYTES..at + length) else {
                break;
            };
            messages.extend(parse_body(kind, flags, body));
            at += (length + 3) & !3;
        }
        messages
    }

    /// The model message of one message body, if the model needs it.
    ///
    /// `flags` are the flags of the message header.
    fn parse_body(kind: u16, flags: u16, body: &[u8]) -> Option<Message> {
        match kind {
            RTM_NEWLINK | RTM_DELLINK => {
                let index = u32_at(body, 4)?;
                if kind == RTM_DELLINK {
                    return Some(Message::Link { index, link: None });
                }
                let admin_up = u32_at(body, 8)? & IFF_UP != 0;
                let mut name = None;
                let mut up = false;
                for (attribute, value) in attributes(body.get(LINK_BYTES..)?) {
                    match attribute {
                        IFLA_IFNAME => {
                            let text = value.split(|byte| *byte == 0).next()?;
                            name = Some(String::from_utf8_lossy(text).into_owned());
                        }
                        IFLA_OPERSTATE => up = value.first() == Some(&IF_OPER_UP),
                        _ => {}
                    }
                }
                Some(Message::Link {
                    index,
                    link: Some(LinkFacts {
                        name: name?,
                        up,
                        admin_up,
                    }),
                })
            }
            RTM_NEWADDR | RTM_DELADDR => {
                if *body.first()? != AF_INET {
                    return None;
                }
                let secondary = body.get(2)? & IFA_F_SECONDARY != 0;
                let index = u32_at(body, 4)?;
                let mut local = None;
                let mut peer = None;
                for (attribute, value) in attributes(body.get(ADDR_BYTES..)?) {
                    match attribute {
                        IFA_LOCAL => local = ipv4(value),
                        IFA_ADDRESS => peer = ipv4(value),
                        _ => {}
                    }
                }
                Some(Message::Address {
                    added: kind == RTM_NEWADDR,
                    address: Address {
                        index,
                        address: local.or(peer)?,
                        secondary,
                    },
                })
            }
            RTM_NEWROUTE | RTM_DELROUTE => {
                let (family, dst_len) = (*body.first()?, *body.get(1)?);
                if family != AF_INET || dst_len != 0 || *body.get(7)? != RTN_UNICAST {
                    return None;
                }
                let mut table = u32::from(*body.get(4)?);
                let mut route = Route {
                    priority: 0,
                    oif: None,
                    gateway: None,
                    prefsrc: None,
                    multipath: false,
                };
                let mut first = None;
                for (attribute, value) in attributes(body.get(ROUTE_BYTES..)?) {
                    match attribute {
                        RTA_TABLE => table = u32_at(value, 0)?,
                        RTA_OIF => route.oif = u32_at(value, 0),
                        RTA_PRIORITY => route.priority = u32_at(value, 0)?,
                        RTA_GATEWAY => route.gateway = ipv4(value),
                        RTA_PREFSRC => route.prefsrc = ipv4(value),
                        RTA_MULTIPATH => first = first_nexthop(value),
                        _ => {}
                    }
                }
                // A multipath route has no output link of its own. The
                // model takes the first nexthop.
                if let (None, Some((index, gateway))) = (route.oif, first) {
                    route.oif = Some(index);
                    route.gateway = route.gateway.or(gateway);
                    route.multipath = true;
                }
                (table == RT_TABLE_MAIN).then_some(Message::Route {
                    added: kind == RTM_NEWROUTE,
                    replace: flags & NLM_F_REPLACE != 0,
                    route,
                })
            }
            _ => None,
        }
    }

    /// Read the links, the IPv4 addresses, and the IPv4 routes of the
    /// host into a new model.
    ///
    /// The call blocks: it sends three dump requests on its own socket
    /// and reads each reply to its end.
    pub(super) fn dump(wireless: WirelessFn) -> std::io::Result<Model> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        let mut model = Model::new(wireless);
        let requests: [(u16, &[u8]); 3] = [
            (RTM_GETLINK, &[0; LINK_BYTES]),
            (RTM_GETADDR, &[AF_INET, 0, 0, 0, 0, 0, 0, 0]),
            (RTM_GETROUTE, &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ];
        let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
        for (sequence, (kind, body)) in (1u32..).zip(requests) {
            let length = u32::try_from(HEADER_BYTES + body.len()).unwrap_or(u32::MAX);
            let mut request = Vec::with_capacity(HEADER_BYTES + body.len());
            request.extend_from_slice(&length.to_ne_bytes());
            request.extend_from_slice(&kind.to_ne_bytes());
            request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            request.extend_from_slice(&sequence.to_ne_bytes());
            request.extend_from_slice(&0u32.to_ne_bytes());
            request.extend_from_slice(body);
            socket.send(&request, 0)?;
            'reply: loop {
                buffer.clear();
                socket.recv(&mut buffer, 0)?;
                let mut at = 0;
                while let (Some(length), Some(kind)) =
                    (u32_at(&buffer, at), u16_at(&buffer, at + 4))
                {
                    match kind {
                        NLMSG_DONE => break 'reply,
                        NLMSG_ERROR => {
                            return Err(std::io::Error::other("the kernel refused a dump"));
                        }
                        _ => {}
                    }
                    let length = usize::try_from(length).unwrap_or(0);
                    if length < HEADER_BYTES {
                        break;
                    }
                    let Some(message) = buffer.get(at..at + length) else {
                        break;
                    };
                    for parsed in parse(message) {
                        model.apply(parsed);
                    }
                    at += (length + 3) & !3;
                }
            }
        }
        model.drop_routes_of_down_links();
        Ok(model)
    }

    /// Read a new dump on a blocking thread.
    async fn fresh_dump(wireless: WirelessFn) -> std::io::Result<Model> {
        tokio::task::spawn_blocking(move || dump(wireless))
            .await
            .map_err(std::io::Error::other)?
    }

    /// The netlink socket of the interface reports.
    pub(super) struct Events(AsyncFd<Socket>);

    /// The result of one wait for kernel messages.
    #[derive(Debug, Default)]
    pub(super) struct Batch {
        /// One reading after each message that changed the reading, in
        /// the order of the messages.
        pub(super) readings: Vec<LocalProbe>,
        /// The kernel lost messages after these readings. The caller
        /// ends the watches and calls [`Events::reload`].
        pub(super) lost: bool,
    }

    impl Events {
        /// Open the socket and join the report groups.
        pub(super) fn open() -> std::io::Result<Self> {
            let mut socket = Socket::new(NETLINK_ROUTE)?;
            socket.bind(&SocketAddr::new(0, GROUPS))?;
            socket.set_non_blocking(true)?;
            Ok(Self(AsyncFd::new(socket)?))
        }

        /// Apply every message that waits now, without a wait.
        ///
        /// The answer is true when the socket lost messages or a message
        /// hides a kernel change. The caller then needs a new dump.
        pub(super) fn drain(&mut self, model: &mut Model) -> std::io::Result<bool> {
            let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
            loop {
                buffer.clear();
                match self.0.get_ref().recv(&mut buffer, 0) {
                    Ok(_) => {
                        for message in parse(&buffer) {
                            if model.apply(message) {
                                return Ok(true);
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        return Ok(false);
                    }
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        return Ok(true);
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        /// Wait for kernel messages and apply each one to the model.
        ///
        /// The answer holds one reading after each message that changed
        /// the reading, in the order of the messages. A full socket
        /// buffer lost messages: the answer then ends at the loss and
        /// marks it. No dump stands in for the lost messages.
        pub(super) async fn next(&mut self, model: &mut Model) -> std::io::Result<Batch> {
            let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
            loop {
                let mut guard = self.0.readable().await?;
                let mut batch = Batch::default();
                loop {
                    buffer.clear();
                    match guard.get_inner().recv(&mut buffer, 0) {
                        Ok(_) => batch
                            .readings
                            .extend(model.apply_datagram(&buffer, fresh_dump).await?),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                            batch.lost = true;
                            return Ok(batch);
                        }
                        Err(error) => return Err(error),
                    }
                }
                if !batch.readings.is_empty() {
                    return Ok(batch);
                }
            }
        }

        /// Drop the messages that wait and read a new dump into the model.
        ///
        /// The messages that wait came before the dump, so the dump holds
        /// their changes. A message after the dump still reaches the
        /// model.
        pub(super) async fn reload(&mut self, model: &mut Model) -> std::io::Result<()> {
            let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
            loop {
                buffer.clear();
                match self.0.get_ref().recv(&mut buffer, 0) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {}
                    Err(error) => return Err(error),
                }
            }
            *model = fresh_dump(model.wireless).await?;
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::{Duration, Instant};

        /// The test wireless check: a link named `wlan…` is wireless.
        fn by_name(name: &str) -> bool {
            name.starts_with("wlan")
        }

        /// The reload of a case that takes no dump.
        async fn no_dump(_: WirelessFn) -> std::io::Result<Model> {
            Err(std::io::Error::other("the case takes no dump"))
        }

        /// One netlink message with header flags, a body, and its
        /// attributes.
        fn message_with(
            kind: u16,
            flags: u16,
            body: &[u8],
            attributes: &[(u16, &[u8])],
        ) -> Vec<u8> {
            let mut payload = body.to_vec();
            for (attribute, value) in attributes {
                let length = u16::try_from(4 + value.len()).expect("a short attribute");
                payload.extend_from_slice(&length.to_ne_bytes());
                payload.extend_from_slice(&attribute.to_ne_bytes());
                payload.extend_from_slice(value);
                while !payload.len().is_multiple_of(4) {
                    payload.push(0);
                }
            }
            let length = u32::try_from(HEADER_BYTES + payload.len()).expect("a short message");
            let mut bytes = length.to_ne_bytes().to_vec();
            bytes.extend_from_slice(&kind.to_ne_bytes());
            bytes.extend_from_slice(&flags.to_ne_bytes());
            bytes.extend_from_slice(&[0; 8]);
            bytes.extend_from_slice(&payload);
            bytes
        }

        /// One netlink message with a body and its attributes.
        fn message(kind: u16, body: &[u8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
            message_with(kind, 0, body, attributes)
        }

        /// A link message with its administrative and operational state.
        fn link_state(kind: u16, index: u32, name: &str, admin_up: bool, up: bool) -> Vec<u8> {
            let mut body = vec![0u8; LINK_BYTES];
            body[4..8].copy_from_slice(&index.to_ne_bytes());
            if admin_up {
                body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
            }
            let mut name = name.as_bytes().to_vec();
            name.push(0);
            let state = [if up { IF_OPER_UP } else { 2 }];
            message(
                kind,
                &body,
                &[(IFLA_IFNAME, &name), (IFLA_OPERSTATE, &state)],
            )
        }

        /// A link message. An up link is up in both states.
        fn link(kind: u16, index: u32, name: &str, up: bool) -> Vec<u8> {
            link_state(kind, index, name, up, up)
        }

        /// An IPv4 address message.
        fn address(kind: u16, index: u32, octets: [u8; 4], secondary: bool) -> Vec<u8> {
            let mut body = vec![AF_INET, 24, 0, 0];
            if secondary {
                body[2] = IFA_F_SECONDARY;
            }
            body.extend_from_slice(&index.to_ne_bytes());
            message(kind, &body, &[(IFA_LOCAL, &octets), (IFA_ADDRESS, &octets)])
        }

        /// An IPv4 default route message of the main table with header
        /// flags.
        fn route_with(kind: u16, flags: u16, oif: u32, priority: u32) -> Vec<u8> {
            let body = [AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST, 0, 0, 0, 0];
            message_with(
                kind,
                flags,
                &body,
                &[
                    (RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes()),
                    (RTA_OIF, &oif.to_ne_bytes()),
                    (RTA_PRIORITY, &priority.to_ne_bytes()),
                    (RTA_GATEWAY, &[192, 0, 2, 1]),
                ],
            )
        }

        /// An IPv4 default route message of the main table.
        fn route(kind: u16, oif: u32, priority: u32) -> Vec<u8> {
            route_with(kind, 0, oif, priority)
        }

        /// A reading with an address and an interface.
        fn reading(ip: &str, kind: &str, name: &str) -> LocalProbe {
            LocalProbe {
                primary_ip: Some(ip.to_string()),
                interface: (Some(kind.to_string()), Some(name.to_string())),
            }
        }

        /// A reading with no address.
        fn nothing() -> LocalProbe {
            LocalProbe {
                primary_ip: None,
                interface: (None, None),
            }
        }

        /// A model that holds the messages of one datagram.
        fn model_of(datagram: &[u8]) -> Model {
            let mut model = Model::new(by_name);
            for message in parse(datagram) {
                model.apply(message);
            }
            model
        }

        /// The links eth9 (index 2) and eth8 (index 4), each with an
        /// address. The default route of eth9 has the lower priority.
        fn two_links() -> Vec<u8> {
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(link(RTM_NEWLINK, 4, "eth8", true));
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            datagram.extend(address(RTM_NEWADDR, 4, [198, 51, 100, 7], false));
            datagram.extend(route(RTM_NEWROUTE, 2, 100));
            datagram.extend(route(RTM_NEWROUTE, 4, 600));
            datagram
        }

        /// A reload that answers one prepared model and counts its calls.
        fn reload_to(
            prepared: Model,
            calls: &std::cell::Cell<usize>,
        ) -> impl FnMut(WirelessFn) -> std::future::Ready<std::io::Result<Model>> + '_ {
            let mut prepared = Some(prepared);
            move |_| {
                calls.set(calls.get() + 1);
                std::future::ready(
                    prepared
                        .take()
                        .ok_or_else(|| std::io::Error::other("a second dump")),
                )
            }
        }

        /// Each message of one datagram gives its own reading. A burst
        /// with an add and then a remove of the default route keeps both
        /// readings. A message that leaves the reading as it was gives
        /// none.
        ///
        /// Falsification: let `apply_datagram` derive one reading after
        /// the last message. The burst then gives one reading and goes
        /// RED.
        #[tokio::test]
        async fn each_message_gives_its_own_reading() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            datagram.extend(route(RTM_NEWROUTE, 2, 100));
            datagram.extend(route(RTM_DELROUTE, 2, 100));
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 11], true));
            assert_eq!(
                model
                    .apply_datagram(&datagram, no_dump)
                    .await
                    .expect("no dump"),
                [reading("192.0.2.10", "Ethernet", "eth9"), nothing()],
                "the add and the remove each give a reading"
            );
        }

        /// The default route with the lowest priority names the link. A
        /// wireless link is Wi-Fi. A link that loses its carrier keeps its
        /// address and loses its interface. A removed link takes its
        /// routes and addresses.
        #[tokio::test]
        async fn the_best_default_route_names_the_link() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(link(RTM_NEWLINK, 3, "wlan9", true));
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            datagram.extend(address(RTM_NEWADDR, 3, [198, 51, 100, 20], false));
            datagram.extend(route(RTM_NEWROUTE, 2, 600));
            datagram.extend(route(RTM_NEWROUTE, 3, 100));
            datagram.extend(link_state(RTM_NEWLINK, 3, "wlan9", true, false));
            datagram.extend(link(RTM_DELLINK, 3, "wlan9", false));
            assert_eq!(
                model
                    .apply_datagram(&datagram, no_dump)
                    .await
                    .expect("no dump"),
                [
                    reading("192.0.2.10", "Ethernet", "eth9"),
                    reading("198.51.100.20", "Wi-Fi", "wlan9"),
                    LocalProbe {
                        primary_ip: Some("198.51.100.20".to_string()),
                        interface: (None, None),
                    },
                    reading("192.0.2.10", "Ethernet", "eth9"),
                ]
            );
        }

        /// A link that goes administratively down loses its routes in the
        /// kernel with no route message. Its link message takes a fresh
        /// dump, and the reading comes from that dump. A carrier loss and
        /// a link that stays down take none. Each other message keeps its
        /// own reading in the same datagram.
        ///
        /// Falsification: let `Model::apply` answer false for a link
        /// message. The model keeps the route of the down link, and the
        /// case goes RED.
        #[tokio::test]
        async fn a_link_that_goes_down_takes_a_fresh_dump() {
            let mut model = model_of(&two_links());
            assert_eq!(model.reading(), reading("192.0.2.10", "Ethernet", "eth9"));

            // The kernel state after the admin down: eth9 is down and
            // holds no route.
            let mut after = link_state(RTM_NEWLINK, 2, "eth9", false, false);
            after.extend(link(RTM_NEWLINK, 4, "eth8", true));
            after.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            after.extend(address(RTM_NEWADDR, 4, [198, 51, 100, 7], false));
            after.extend(route(RTM_NEWROUTE, 4, 600));
            let calls = std::cell::Cell::new(0);

            let mut datagram = link_state(RTM_NEWLINK, 2, "eth9", true, false);
            datagram.extend(link_state(RTM_NEWLINK, 2, "eth9", false, false));
            datagram.extend(link_state(RTM_NEWLINK, 2, "eth9", false, false));
            datagram.extend(address(RTM_NEWADDR, 4, [198, 51, 100, 8], false));
            datagram.extend(address(RTM_DELADDR, 4, [198, 51, 100, 7], false));
            assert_eq!(
                model
                    .apply_datagram(&datagram, reload_to(model_of(&after), &calls))
                    .await
                    .expect("one dump"),
                [
                    LocalProbe {
                        primary_ip: Some("192.0.2.10".to_string()),
                        interface: (None, None),
                    },
                    reading("198.51.100.7", "Ethernet", "eth8"),
                    reading("198.51.100.8", "Ethernet", "eth8"),
                ],
                "the carrier loss, the dump after the admin down, and the address change"
            );
            assert_eq!(calls.get(), 1, "one dump: at the admin down alone");
        }

        /// A route replace sends the new route with `NLM_F_REPLACE` and no
        /// delete of the old route. The message takes a fresh dump, and
        /// the reading comes from that dump. A plain route add takes none.
        ///
        /// Falsification: let `Model::apply` ignore the replace flag. The
        /// model keeps the old route first, and the case goes RED.
        #[tokio::test]
        async fn a_replaced_route_takes_a_fresh_dump() {
            let mut model = model_of(&two_links());
            let calls = std::cell::Cell::new(0);
            // A plain add of a worse route changes nothing.
            let plain = route(RTM_NEWROUTE, 4, 900);
            assert!(
                model
                    .apply_datagram(&plain, no_dump)
                    .await
                    .expect("no dump")
                    .is_empty()
            );

            // The kernel state after the replace: the priority 100 route
            // goes through eth8.
            let mut after = two_links();
            after.extend(route(RTM_DELROUTE, 2, 100));
            after.extend(route(RTM_NEWROUTE, 4, 100));
            let replace = route_with(RTM_NEWROUTE, NLM_F_REPLACE, 4, 100);
            assert_eq!(
                model
                    .apply_datagram(&replace, reload_to(model_of(&after), &calls))
                    .await
                    .expect("one dump"),
                [reading("198.51.100.7", "Ethernet", "eth8")],
                "the replace moves the default route to eth8"
            );
            assert_eq!(calls.get(), 1, "one dump at the replace");
        }

        /// A multipath default route has no output-link attribute. The
        /// model reads the first nexthop: the reading names its link. The
        /// delete of the same route removes it. A dump keeps a multipath
        /// route whose first link is down, as the kernel keeps it.
        ///
        /// Falsification: skip the multipath attribute in `parse_body`.
        /// The route then names no link, and the case goes RED.
        #[tokio::test]
        async fn a_multipath_default_route_names_its_first_nexthop() {
            let multipath = |kind: u16| {
                let mut nexthops = Vec::new();
                for (index, gateway) in [(4u32, [198, 51, 100, 1]), (2, [192, 0, 2, 1])] {
                    nexthops.extend_from_slice(&16u16.to_ne_bytes());
                    nexthops.extend_from_slice(&[0, 0]);
                    nexthops.extend_from_slice(&index.to_ne_bytes());
                    nexthops.extend_from_slice(&8u16.to_ne_bytes());
                    nexthops.extend_from_slice(&RTA_GATEWAY.to_ne_bytes());
                    nexthops.extend_from_slice(&gateway);
                }
                let body = [AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST, 0, 0, 0, 0];
                message(
                    kind,
                    &body,
                    &[
                        (RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes()),
                        (RTA_PRIORITY, &50u32.to_ne_bytes()),
                        (RTA_MULTIPATH, &nexthops),
                    ],
                )
            };
            let mut model = model_of(&two_links());
            let mut datagram = multipath(RTM_NEWROUTE);
            datagram.extend(multipath(RTM_DELROUTE));
            assert_eq!(
                model
                    .apply_datagram(&datagram, no_dump)
                    .await
                    .expect("no dump"),
                [
                    reading("198.51.100.7", "Ethernet", "eth8"),
                    reading("192.0.2.10", "Ethernet", "eth9"),
                ],
                "the add names the first nexthop; the delete removes the route"
            );

            let mut down = multipath(RTM_NEWROUTE);
            down.extend(link_state(RTM_NEWLINK, 4, "eth8", false, false));
            let mut model = model_of(&down);
            model.drop_routes_of_down_links();
            assert_eq!(
                model.routes.len(),
                1,
                "a dump keeps the multipath route of a down first link"
            );
        }

        /// A dump drops the routes of a link that is administratively
        /// down. The kernel removes them, but a dump can start before the
        /// removal ends.
        #[test]
        fn a_dump_drops_the_routes_of_a_down_link() {
            let mut datagram = two_links();
            datagram.extend(link_state(RTM_NEWLINK, 2, "eth9", false, false));
            let mut model = model_of(&datagram);
            model.drop_routes_of_down_links();
            assert_eq!(model.reading(), reading("198.51.100.7", "Ethernet", "eth8"));
        }

        /// A message of another kind or family, a cut message, and a
        /// route outside the main table change nothing.
        #[tokio::test]
        async fn foreign_and_cut_messages_change_nothing() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            let mut changes = Vec::new();
            changes.extend(
                model
                    .apply_datagram(&datagram, no_dump)
                    .await
                    .expect("no dump"),
            );
            let mut other_table = route(RTM_NEWROUTE, 2, 100);
            other_table[HEADER_BYTES + 4] = 52;
            other_table[HEADER_BYTES + ROUTE_BYTES + 4..HEADER_BYTES + ROUTE_BYTES + 8]
                .copy_from_slice(&52u32.to_ne_bytes());
            changes.extend(
                model
                    .apply_datagram(&other_table, no_dump)
                    .await
                    .expect("no dump"),
            );
            let mut ipv6 = address(RTM_NEWADDR, 2, [192, 0, 2, 12], false);
            ipv6[HEADER_BYTES] = 10;
            changes.extend(model.apply_datagram(&ipv6, no_dump).await.expect("no dump"));
            let whole = route(RTM_NEWROUTE, 2, 100);
            changes.extend(
                model
                    .apply_datagram(&whole[..whole.len() - 3], no_dump)
                    .await
                    .expect("no dump"),
            );
            assert!(changes.is_empty(), "no reading: {changes:?}");
            assert_eq!(model.reading(), nothing());
        }

        /// The dump of the host gives a model. When the host has a default
        /// route, the reading names a link of the host.
        #[test]
        fn the_dump_reads_the_host() {
            let model = dump(sysfs_wireless).expect("the dump of the host");
            let reading = model.reading();
            if let (Some(_), Some(name)) = (&reading.primary_ip, &reading.interface.1) {
                assert!(
                    std::path::Path::new("/sys/class/net").join(name).exists(),
                    "the link {name} is a link of the host"
                );
            }
        }

        /// The marker of the test run inside a namespace.
        const IN_NAMESPACE: &str = "LPTR_TEST_IN_NETNS";

        /// Run `body` inside a new user and network namespace.
        ///
        /// The test binary runs the named test again under `unshare`. The
        /// inner run finds the marker and runs the body. The outer run
        /// passes when the inner run passes its one test. The namespace
        /// needs no privilege and keeps the host links apart.
        fn in_namespace(test: &str, body: impl FnOnce()) {
            if std::env::var_os(IN_NAMESPACE).is_some() {
                body();
                return;
            }
            let path = module_path!();
            let name = format!(
                "{}::{test}",
                path.split_once("::").map_or(path, |(_, rest)| rest)
            );
            let binary = std::env::current_exe().expect("the path of the test binary");
            let output = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--"])
                .arg(binary)
                .args([name.as_str(), "--exact", "--nocapture"])
                .env(IN_NAMESPACE, "1")
                .output()
                .expect("unshare starts");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            println!("{stdout}\n{stderr}");
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "the run inside the namespace passes its one test\n{stdout}\n{stderr}"
            );
        }

        /// Run `ip` with the arguments and answer its standard output.
        fn ip_out(args: &[&str]) -> String {
            let output = std::process::Command::new("ip")
                .args(args)
                .output()
                .expect("the ip tool runs");
            String::from_utf8_lossy(&output.stdout).into_owned()
        }

        /// Run `ip` with the arguments and require success.
        fn ip(args: &str) {
            let output = std::process::Command::new("ip")
                .args(args.split_whitespace())
                .output()
                .expect("the ip tool runs");
            assert!(
                output.status.success(),
                "ip {args}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        /// Whether the kernel shows the link as operationally up.
        fn oper_up(name: &str) -> bool {
            ip_out(&["-br", "link", "show", "dev", name])
                .split_whitespace()
                .nth(1)
                == Some("UP")
        }

        /// Wait until the kernel shows the link as operationally up.
        fn wait_oper_up(name: &str) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !oper_up(name) {
                assert!(Instant::now() < deadline, "{name} comes up");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// The reading of the kernel routes: the link and the source
        /// address of the route to a far address.
        fn kernel_reading() -> LocalProbe {
            let route = ip_out(&["-4", "route", "get", "203.0.113.9"]);
            let word = |key: &str| {
                route
                    .split_whitespace()
                    .skip_while(|word| *word != key)
                    .nth(1)
                    .map(str::to_string)
            };
            let (Some(dev), Some(src)) = (word("dev"), word("src")) else {
                return nothing();
            };
            let interface = if oper_up(&dev) {
                (Some("Ethernet".to_string()), Some(dev))
            } else {
                (None, None)
            };
            LocalProbe {
                primary_ip: Some(src),
                interface,
            }
        }

        /// The batches of the kernel loop, read by a task.
        type Batches = tokio::sync::mpsc::UnboundedReceiver<std::io::Result<Batch>>;

        /// Take the batches until no batch comes for a moment. `current`
        /// ends at the last reading.
        async fn quiet(batches: &mut Batches, current: &mut LocalProbe, step: &str) {
            while let Ok(batch) =
                tokio::time::timeout(Duration::from_millis(300), batches.recv()).await
            {
                let batch = batch
                    .expect("the kernel loop runs")
                    .expect("the kernel loop reads");
                assert!(!batch.lost, "{step}: no lost message");
                if let Some(last) = batch.readings.last() {
                    current.clone_from(last);
                }
            }
        }

        /// Take the batches until the watch reading, a one-shot read, and
        /// the kernel agree.
        ///
        /// The loop waits until no batch comes for a moment. It then
        /// compares the last reading with a one-shot read and with the
        /// kernel routes.
        async fn settle(batches: &mut Batches, current: &mut LocalProbe, step: &str) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                quiet(batches, current, step).await;
                let kernel = kernel_reading();
                let one_shot = super::super::read_host();
                if *current == kernel && one_shot.as_ref() == Some(&kernel) {
                    println!("{step}: the watch, the one-shot, and the kernel show {kernel:?}");
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "{step}: the watch {current:?} and the one-shot {one_shot:?} match the kernel {kernel:?}"
                );
            }
        }

        /// The kernel loop follows a real kernel in a network namespace.
        ///
        /// Two veth links carry a default route each. The case checks the
        /// watch reading and a one-shot read against the kernel routes
        /// after each step. A burst of two route messages gives two
        /// readings. An admin down of the default-route link moves the
        /// reading to the other link. The admin up keeps it there. A
        /// route replace moves the default route. A multipath route names
        /// its first nexthop. A full socket buffer
        /// reports the loss, and the reload reads the kernel state.
        ///
        /// Falsification: let `Events::next` keep only the last reading of
        /// a batch. The burst then gives one reading and goes RED.
        #[test]
        fn the_kernel_loop_follows_the_kernel_in_a_namespace() {
            in_namespace("the_kernel_loop_follows_the_kernel_in_a_namespace", || {
                ip("link set lo up");
                ip("link add ltv0 type veth peer name ltv1");
                ip("link add ltv2 type veth peer name ltv3");
                for name in ["ltv1", "ltv0", "ltv3", "ltv2"] {
                    ip(&format!("link set {name} up"));
                }
                ip("addr add 192.0.2.5/24 dev ltv0");
                ip("addr add 198.51.100.7/24 dev ltv2");
                wait_oper_up("ltv0");
                wait_oper_up("ltv2");
                ip("route add default via 192.0.2.1 dev ltv0 metric 100");
                ip("route add default via 198.51.100.1 dev ltv2 metric 200");
                let on_ltv0 = reading("192.0.2.5", "Ethernet", "ltv0");
                let on_ltv2 = reading("198.51.100.7", "Ethernet", "ltv2");
                assert_eq!(kernel_reading(), on_ltv0, "the kernel routes through ltv0");

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime");
                runtime.block_on(async {
                    let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
                    let Some(super::super::Source::Kernel(mut events, mut model)) =
                        super::super::open_kernel(&slot).await
                    else {
                        panic!("the kernel source opens");
                    };
                    let mut current = model.reading();
                    assert_eq!(current, on_ltv0, "the start reading");
                    let (sender, mut batches) = tokio::sync::mpsc::unbounded_channel();
                    let reader = tokio::spawn(async move {
                        loop {
                            let batch = events.next(&mut model).await;
                            let failed = batch.is_err();
                            if sender.send(batch).is_err() || failed {
                                return;
                            }
                        }
                    });

                    // The runtime has one thread. The reader runs only at
                    // the next wait, so both messages wait in the socket.
                    ip("route del default via 192.0.2.1 dev ltv0 metric 100");
                    ip("route add default via 192.0.2.1 dev ltv0 metric 100");
                    let burst = tokio::time::timeout(Duration::from_secs(5), batches.recv())
                        .await
                        .expect("a batch")
                        .expect("the kernel loop runs")
                        .expect("the kernel loop reads");
                    assert_eq!(
                        burst.readings,
                        [on_ltv2.clone(), on_ltv0.clone()],
                        "each message of the burst gives its reading"
                    );
                    current.clone_from(&on_ltv0);
                    settle(&mut batches, &mut current, "the burst").await;

                    ip("link set ltv0 down");
                    settle(&mut batches, &mut current, "the admin down").await;
                    assert_eq!(current, on_ltv2, "the admin down moves the route to ltv2");

                    ip("link set ltv0 up");
                    wait_oper_up("ltv0");
                    settle(&mut batches, &mut current, "the admin up").await;
                    assert_eq!(current, on_ltv2, "no default route returns on ltv0");

                    ip("route add default via 192.0.2.1 dev ltv0 metric 100");
                    settle(&mut batches, &mut current, "the new route").await;
                    assert_eq!(current, on_ltv0, "the new route goes through ltv0");

                    ip("route replace default via 198.51.100.1 dev ltv2 metric 100");
                    settle(&mut batches, &mut current, "the replace").await;
                    assert_eq!(current, on_ltv2, "the replace moves the route to ltv2");

                    // The kernel picks a nexthop of a multipath route per
                    // flow. The watch and the one-shot read both name the
                    // first nexthop.
                    ip(
                        "route add default metric 50 nexthop via 192.0.2.1 dev ltv0 \
                        nexthop via 198.51.100.1 dev ltv2",
                    );
                    quiet(&mut batches, &mut current, "the multipath route").await;
                    assert_eq!(
                        current, on_ltv0,
                        "the multipath route names its first nexthop"
                    );
                    assert_eq!(
                        super::super::read_host(),
                        Some(on_ltv0.clone()),
                        "the one-shot names the first nexthop"
                    );
                    ip("route del default metric 50");
                    settle(&mut batches, &mut current, "the multipath delete").await;
                    assert_eq!(current, on_ltv2, "the delete removes the multipath route");
                    reader.abort();

                    // A socket with a small buffer loses messages in a
                    // burst. The loop reports the loss, and the reload
                    // reads the kernel state.
                    let mut events = Events::open().expect("a second socket");
                    events.0.get_ref().set_rx_buf_sz(1).expect("a small buffer");
                    let mut model = dump(sysfs_wireless).expect("a dump");
                    for round in 0..100 {
                        ip(&format!("route add 203.0.113.0/24 dev ltv2 metric {round}"));
                        ip(&format!("route del 203.0.113.0/24 dev ltv2 metric {round}"));
                    }
                    ip("route del default via 198.51.100.1 dev ltv2 metric 100");
                    let mut lost = false;
                    while !lost {
                        let batch =
                            tokio::time::timeout(Duration::from_secs(5), events.next(&mut model))
                                .await
                                .expect("a batch")
                                .expect("the kernel loop reads");
                        lost = batch.lost;
                    }
                    events.reload(&mut model).await.expect("the reload");
                    assert_eq!(
                        model.reading(),
                        kernel_reading(),
                        "the reload reads the kernel"
                    );
                });
            });
        }
    }
}
