//! The follower of the host interface events.
//!
//! `network local --watch` follows the state of the host interfaces. On
//! Linux the kernel reports every change of a link, an address, or a
//! route on a netlink socket. The follower keeps a model of the links,
//! the IPv4 addresses, and the IPv4 default routes. A netlink dump seeds
//! the model. Each kernel message changes the model, and the follower
//! derives one reading from the model after each message. The registry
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
//! The follower runs while a watch holds it. The last holder that goes
//! away ends it.

use super::local_status::LocalProbe;
use crate::Daemon;
use crate::watch::Change;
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
        if daemon.local_reader_injected() {
            let (sender, receiver) = unbounded_channel();
            let watch = Arc::new(Self {
                task: Some(tokio::spawn(follow(
                    Arc::downgrade(daemon),
                    Source::Injected(receiver),
                    Arc::clone(&reading),
                ))),
                injected: Some(sender),
                reading: Arc::clone(&reading),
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
                tokio::spawn(follow(Arc::downgrade(daemon), source, Arc::clone(&reading)))
            }),
            injected: None,
            reading,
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
/// thus shows the fresh reading. A failed kernel source ends the
/// task. The task logs the failure once.
async fn follow(daemon: Weak<Daemon>, mut source: Source, reading: Arc<Mutex<Option<LocalProbe>>>) {
    loop {
        let (readings, lost) = match &mut source {
            #[cfg(target_os = "linux")]
            Source::Kernel(events, model) => match events.next(model).await {
                Ok(batch) => (batch.readings, batch.lost),
                Err(error) => {
                    tracing::warn!(%error, "the kernel interface events stopped");
                    return;
                }
            },
            Source::Injected(receiver) => match receiver.recv().await {
                Some(Injected::Reading(reading)) => (vec![reading], false),
                Some(Injected::Lost) => (Vec::new(), true),
                None => return,
            },
        };
        let Some(daemon) = daemon.upgrade() else {
            return;
        };
        // The gate keeps the readings of all readers of the host in the
        // order of their reads.
        let _gate = daemon.local_gate().lock().await;
        for next in readings {
            publish(&daemon, &reading, next);
        }
        if !lost {
            continue;
        }
        daemon.changes().publish(Change::LocalLagged);
        match read_again(&daemon, &mut source).await {
            Ok(fresh) => publish(&daemon, &reading, fresh),
            Err(error) => {
                tracing::warn!(%error, "no fresh reading after lost kernel messages");
                return;
            }
        }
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
        up: bool,
        wireless: bool,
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
        oif: Option<u32>,
        gateway: Option<Ipv4Addr>,
        prefsrc: Option<Ipv4Addr>,
    }

    /// One kernel message that the model reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Message {
        Link {
            index: u32,
            link: Option<(String, bool)>,
        },
        Address {
            added: bool,
            address: Address,
        },
        Route {
            added: bool,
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
        fn apply(&mut self, message: Message) {
            match message {
                Message::Link {
                    index,
                    link: Some((name, up)),
                } => {
                    let wireless = match self.links.get(&index) {
                        Some(known) if known.name == name => known.wireless,
                        _ => (self.wireless)(&name),
                    };
                    self.links.insert(index, Link { name, up, wireless });
                }
                Message::Link { index, link: None } => {
                    self.links.remove(&index);
                    self.addresses.retain(|address| address.index != index);
                    self.routes.retain(|route| route.oif != Some(index));
                }
                Message::Address { added, address } => {
                    self.addresses.retain(|known| {
                        known.index != address.index || known.address != address.address
                    });
                    if added {
                        self.addresses.push(address);
                    }
                }
                Message::Route { added, route } => {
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
                }
            }
        }

        /// Apply every message of one datagram, in order. The answer
        /// holds the reading after each message that changed it.
        pub(super) fn apply_datagram(&mut self, bytes: &[u8]) -> Vec<LocalProbe> {
            let mut readings = Vec::new();
            let mut last = self.reading();
            for message in parse(bytes) {
                self.apply(message);
                let next = self.reading();
                if next != last {
                    readings.push(next.clone());
                    last = next;
                }
            }
            readings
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
        while let (Some(length), Some(kind)) = (u32_at(bytes, at), u16_at(bytes, at + 4)) {
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            if length < HEADER_BYTES {
                break;
            }
            let Some(body) = bytes.get(at + HEADER_BYTES..at + length) else {
                break;
            };
            messages.extend(parse_body(kind, body));
            at += (length + 3) & !3;
        }
        messages
    }

    /// The model message of one message body, if the model needs it.
    fn parse_body(kind: u16, body: &[u8]) -> Option<Message> {
        match kind {
            RTM_NEWLINK | RTM_DELLINK => {
                let index = u32_at(body, 4)?;
                if kind == RTM_DELLINK {
                    return Some(Message::Link { index, link: None });
                }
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
                    link: Some((name?, up)),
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
                };
                for (attribute, value) in attributes(body.get(ROUTE_BYTES..)?) {
                    match attribute {
                        RTA_TABLE => table = u32_at(value, 0)?,
                        RTA_OIF => route.oif = u32_at(value, 0),
                        RTA_PRIORITY => route.priority = u32_at(value, 0)?,
                        RTA_GATEWAY => route.gateway = ipv4(value),
                        RTA_PREFSRC => route.prefsrc = ipv4(value),
                        _ => {}
                    }
                }
                (table == RT_TABLE_MAIN).then_some(Message::Route {
                    added: kind == RTM_NEWROUTE,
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
        Ok(model)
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
        /// The answer is true when the socket lost messages: the caller
        /// then needs a new dump.
        pub(super) fn drain(&mut self, model: &mut Model) -> std::io::Result<bool> {
            let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
            loop {
                buffer.clear();
                match self.0.get_ref().recv(&mut buffer, 0) {
                    Ok(_) => {
                        model.apply_datagram(&buffer);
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
                        Ok(_) => batch.readings.extend(model.apply_datagram(&buffer)),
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
            let wireless = model.wireless;
            *model = tokio::task::spawn_blocking(move || dump(wireless))
                .await
                .map_err(std::io::Error::other)??;
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The test wireless check: a link named `wlan…` is wireless.
        fn by_name(name: &str) -> bool {
            name.starts_with("wlan")
        }

        /// One netlink message with a body and its attributes.
        fn message(kind: u16, body: &[u8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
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
            bytes.extend_from_slice(&[0; 10]);
            bytes.extend_from_slice(&payload);
            bytes
        }

        /// A link message.
        fn link(kind: u16, index: u32, name: &str, up: bool) -> Vec<u8> {
            let mut body = vec![0u8; LINK_BYTES];
            body[4..8].copy_from_slice(&index.to_ne_bytes());
            let mut name = name.as_bytes().to_vec();
            name.push(0);
            let state = [if up { IF_OPER_UP } else { 2 }];
            message(
                kind,
                &body,
                &[(IFLA_IFNAME, &name), (IFLA_OPERSTATE, &state)],
            )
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

        /// An IPv4 default route message of the main table.
        fn route(kind: u16, oif: u32, priority: u32) -> Vec<u8> {
            let body = [AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST, 0, 0, 0, 0];
            message(
                kind,
                &body,
                &[
                    (RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes()),
                    (RTA_OIF, &oif.to_ne_bytes()),
                    (RTA_PRIORITY, &priority.to_ne_bytes()),
                    (RTA_GATEWAY, &[192, 0, 2, 1]),
                ],
            )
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

        /// Each message of one datagram gives its own reading. A burst
        /// with an add and then a remove of the default route keeps both
        /// readings. A message that leaves the reading as it was gives
        /// none.
        ///
        /// Falsification: let `apply_datagram` derive one reading after
        /// the last message. The burst then gives one reading and goes
        /// RED.
        #[test]
        fn each_message_gives_its_own_reading() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            datagram.extend(route(RTM_NEWROUTE, 2, 100));
            datagram.extend(route(RTM_DELROUTE, 2, 100));
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 11], true));
            assert_eq!(
                model.apply_datagram(&datagram),
                [reading("192.0.2.10", "Ethernet", "eth9"), nothing()],
                "the add and the remove each give a reading"
            );
        }

        /// The default route with the lowest priority names the link. A
        /// wireless link is Wi-Fi. A link that goes down keeps its
        /// address and loses its interface. A removed link takes its
        /// routes and addresses.
        #[test]
        fn the_best_default_route_names_the_link() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(link(RTM_NEWLINK, 3, "wlan9", true));
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            datagram.extend(address(RTM_NEWADDR, 3, [198, 51, 100, 20], false));
            datagram.extend(route(RTM_NEWROUTE, 2, 600));
            datagram.extend(route(RTM_NEWROUTE, 3, 100));
            datagram.extend(link(RTM_NEWLINK, 3, "wlan9", false));
            datagram.extend(link(RTM_DELLINK, 3, "wlan9", false));
            assert_eq!(
                model.apply_datagram(&datagram),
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

        /// A message of another kind or family, a cut message, and a
        /// route outside the main table change nothing.
        #[test]
        fn foreign_and_cut_messages_change_nothing() {
            let mut model = Model::new(by_name);
            let mut datagram = link(RTM_NEWLINK, 2, "eth9", true);
            datagram.extend(address(RTM_NEWADDR, 2, [192, 0, 2, 10], false));
            assert!(model.apply_datagram(&datagram).is_empty());
            let mut other_table = route(RTM_NEWROUTE, 2, 100);
            other_table[HEADER_BYTES + 4] = 52;
            other_table[HEADER_BYTES + ROUTE_BYTES + 4..HEADER_BYTES + ROUTE_BYTES + 8]
                .copy_from_slice(&52u32.to_ne_bytes());
            assert!(model.apply_datagram(&other_table).is_empty());
            let mut ipv6 = address(RTM_NEWADDR, 2, [192, 0, 2, 12], false);
            ipv6[HEADER_BYTES] = 10;
            assert!(model.apply_datagram(&ipv6).is_empty());
            let whole = route(RTM_NEWROUTE, 2, 100);
            assert!(model.apply_datagram(&whole[..whole.len() - 3]).is_empty());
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
    }
}
