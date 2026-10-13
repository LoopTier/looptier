//! The follower of the host interface events.
//!
//! `network local --watch` follows the state of the host interfaces. On
//! Linux the kernel reports each change of a link, an IPv4 address, an
//! IPv4 route, or a nexthop object on a netlink socket. The follower
//! takes each message as a notice only. At each notice it reads the host
//! again with one netlink dump of the links, the addresses, and the
//! routes. A one-shot read uses the same dump. Some kernel changes come
//! with no message of their own: an example is the routes of a link that
//! goes down. A fresh dump holds such a change, so the follower keeps no
//! state that can drift from the kernel. It never reads the host at an
//! interval.
//!
//! The follower takes every message that waits before it reads. A fast
//! burst of changes can therefore give one reading for several states.
//! After the last notice of a burst, the reading matches the host. A
//! reading equal to the last one gives no change.
//!
//! The kernel drops messages when the socket buffer is full, and it
//! reports the loss (`ENOBUFS`). The loss is one more notice: the
//! follower reads the host again, and the watches stay open.
//!
//! The kernel sends some notices before it ends the change. At the last
//! IPv4 address of a link, the kernel sends the address delete first. It
//! then removes the routes of the link and sends no route message. The
//! delete of a nexthop object works the same way. The dump therefore asks
//! for the links first. The link dump takes the routing lock of the kernel
//! (RTNL). Both deletes hold that lock from the notice through the route
//! removal. The link dump thus waits until the removal ends. The address
//! dump and the route dump after it then see the new table.
//!
//! A batch with an address delete or a nexthop delete also gets one
//! settle read right after the first read. A lost batch gets it too,
//! because it can hide a delete. The settle read covers a kernel that
//! dumps the links without the lock. It is an event read: no timer starts
//! it. A settle reading equal to the first reading gives no change.
//!
//! The kernel source at v6.12 shows the order. The files are under
//! <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/?h=v6.12>.
//!
//! - `net/core/rtnetlink.c:6775-6776`: the link dump registers without
//!   `RTNL_FLAG_DUMP_UNLOCKED`. `rtnl_dumpit` at `:6520-6535` then takes
//!   the lock.
//! - `net/core/rtnetlink.c:6672-6675`: a request without
//!   `RTNL_FLAG_DOIT_UNLOCKED` runs under the lock.
//! - `net/ipv4/devinet.c:2814-2816`: the address delete registers with no
//!   unlock flag. The address dump runs without the lock.
//! - `net/ipv4/devinet.c:461-462`: the delete sends `RTM_DELADDR`. It then
//!   calls the address notifier chain.
//! - `net/ipv4/fib_frontend.c:1447-1455` and `:1422-1426`: at the last
//!   address the notifier removes the routes of the link.
//! - `net/ipv4/fib_frontend.c:1662-1663`: the route dump runs without the
//!   lock.
//! - `net/ipv4/nexthop.c:4052`, `:2146-2158`, and `:2106-2117`: the
//!   nexthop delete runs under the lock. It sends `RTM_DELNEXTHOP`, and
//!   then it removes the routes of the nexthop.
//!
//! A follower that fails ends every open `network local` watch with the
//! lag end, and it forgets its reading. On Linux a failed open of the
//! kernel source fails the follower too. A watch that gets such a follower
//! ends with the lag end. The next holder starts a fresh follower.
//!
//! On another platform the follower has no kernel source yet. The Local
//! profile state of the registry is then the source: every command that
//! reads the host gives its reading to the registry.
//!
//! A one-shot command reads the host with the same read under the source
//! gate, also while a follower runs. The follower then keeps that reading
//! and publishes it when it changed.
//!
//! A test replaces the reader of the host. The follower then takes its
//! readings from the test instead of the kernel: each reading stands for
//! the fresh read at one notice. A test can also make the follower fail.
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

/// The fresh read of the host at one kernel notice.
#[cfg(target_os = "linux")]
type ReadFn = Box<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<LocalProbe>> + Send>,
        > + Send
        + Sync,
>;

/// The source of the notices of one follower.
enum Source {
    /// The kernel messages, and the read of the host at each notice. The
    /// Service reads with `kernel::read_fresh`. A test can count the
    /// reads.
    #[cfg(target_os = "linux")]
    Kernel {
        /// The socket of the kernel reports.
        events: kernel::Events,
        /// The fresh read of the host.
        read: ReadFn,
    },
    /// The events of a test, one per stand-in notice.
    Injected(UnboundedReceiver<Injected>),
}

/// One stand-in kernel event of a test.
enum Injected {
    /// The fresh read of the host at one notice.
    Reading(LocalProbe),
    /// The source fails.
    Failure,
}

/// One notice of the source.
enum Notice {
    /// The kernel changed the host. The follower reads the host again.
    /// With `settle`, it reads the host once more after that read.
    #[cfg(target_os = "linux")]
    Read {
        /// The batch held a delete or a loss.
        settle: bool,
    },
    /// A test gives the fresh read of the host.
    Reading(LocalProbe),
}

impl LocalWatch {
    /// Start the follower of one Service and take its first reading.
    ///
    /// The caller runs inside a Tokio runtime and holds the source gate.
    /// On Linux a failed open of the kernel source gives a follower that
    /// ended at its start.
    /// `register` gets the follower before its first reading, so a test
    /// event during that reading reaches it. With a test reader the first
    /// reading comes from that reader. On Linux the socket joins the
    /// report groups first, and the first reading comes from a netlink
    /// dump after that. A change during the dump thus gives a notice.
    /// Without a source the follower holds no reading and runs no task.
    /// The task holds the Service only while it handles one notice.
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
        let source = open_kernel(daemon, &reading).await;
        // Linux always has the kernel source, so no source there means a
        // failed open. The follower then counts as failed. A watch that
        // gets it ends with the lag end. The next holder starts afresh.
        if cfg!(target_os = "linux") && source.is_none() {
            failed.store(true, Ordering::SeqCst);
        }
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

    /// Take the reading of a one-shot read of the host.
    ///
    /// The caller holds the source gate and read the host with the shared
    /// read. The follower keeps the reading as its last one. It publishes
    /// the reading when it changed. The answer is false when the follower
    /// has no source or ended.
    pub(crate) fn take_reading(&self, daemon: &Daemon, reading: &LocalProbe) -> bool {
        if self.ended() || self.reading().is_none() {
            return false;
        }
        publish(daemon, &self.reading, reading.clone());
        true
    }

    /// Whether the follower ended on an error or its task finished.
    ///
    /// A holder never gets such a follower: it starts a fresh one. The
    /// task sets the mark under the source gate. A holder that takes the
    /// gate after the failure thus sees it.
    pub(crate) fn ended(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
            || self
                .task
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    /// Handle one interface event of a test.
    ///
    /// The reading stands for the fresh read of the host at one notice.
    /// The answer is false when the follower takes no test reading.
    pub fn inject(&self, reading: LocalProbe) -> bool {
        self.injected
            .as_ref()
            .is_some_and(|sender| sender.send(Injected::Reading(reading)).is_ok())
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
/// The follower reads the host with the same dump at each notice. The
/// answer is `None` when the dump fails. The call blocks.
#[cfg(target_os = "linux")]
pub(crate) fn read_host() -> Option<LocalProbe> {
    match kernel::read() {
        Ok(reading) => Some(reading),
        Err(error) => {
            tracing::debug!(%error, "no netlink dump of the host");
            None
        }
    }
}

/// Open the kernel source and take the first reading.
///
/// The answer is `None` when the open or the first read fails. A test
/// can arm one such failure.
#[cfg(target_os = "linux")]
async fn open_kernel(daemon: &Daemon, reading: &Arc<Mutex<Option<LocalProbe>>>) -> Option<Source> {
    let armed = daemon.take_local_open_failure();
    let opened = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        if armed {
            return Err(std::io::Error::other("a test failure of the open"));
        }
        // The socket joins the groups before the read. A change during
        // the read thus gives a notice and a later read.
        let events = kernel::Events::open()?;
        let first = kernel::read()?;
        Ok((events, first))
    })
    .await;
    match opened {
        Ok(Ok((events, first))) => {
            *reading.lock().unwrap_or_else(PoisonError::into_inner) = Some(first);
            Some(Source::Kernel {
                events,
                read: Box::new(|| Box::pin(kernel::read_fresh())),
            })
        }
        Ok(Err(error)) => {
            lptr_log::emit!(lptr_log::catalog::KERNEL_EVENTS_UNAVAILABLE, error = error);
            None
        }
        Err(error) => {
            lptr_log::emit!(lptr_log::catalog::KERNEL_EVENTS_OPEN_STOPPED, error = error);
            None
        }
    }
}

/// The platform has no kernel source yet.
#[cfg(not(target_os = "linux"))]
async fn open_kernel(
    _daemon: &Daemon,
    _reading: &Arc<Mutex<Option<LocalProbe>>>,
) -> Option<Source> {
    None
}

/// Give the reading of each notice to the registry, in order.
///
/// A failed source ends the task. The task then takes the source gate.
/// It marks the follower as failed, forgets its reading, and publishes
/// the lag change once. Every open `network local` watch ends with the lag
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
    lptr_log::emit!(
        lptr_log::catalog::HOST_INTERFACE_EVENTS_STOPPED,
        error = error
    );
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
///
/// At each notice the task takes the source gate, reads the host, and
/// publishes the reading. The gate keeps the readings of all readers of
/// the host in the order of their reads.
async fn follow_source(
    daemon: &Weak<Daemon>,
    source: &mut Source,
    reading: &Mutex<Option<LocalProbe>>,
) -> std::io::Result<()> {
    loop {
        let notice = match source {
            #[cfg(target_os = "linux")]
            Source::Kernel { events, .. } => {
                let batch = events.next().await?;
                if batch.lost {
                    tracing::debug!("the kernel lost interface messages; the host is read again");
                }
                Notice::Read {
                    settle: batch.settles(),
                }
            }
            Source::Injected(receiver) => match receiver.recv().await {
                Some(Injected::Reading(reading)) => Notice::Reading(reading),
                Some(Injected::Failure) => {
                    return Err(std::io::Error::other("the test source failed"));
                }
                None => return Ok(()),
            },
        };
        let Some(daemon) = daemon.upgrade() else {
            return Ok(());
        };
        let _gate = daemon.local_gate().lock().await;
        // Each arm publishes. Off Linux the match has one arm, and a
        // match that only gives back its binding fails clippy there.
        match notice {
            #[cfg(target_os = "linux")]
            Notice::Read { settle } => {
                // Only the kernel source gives this notice.
                if let Source::Kernel { read, .. } = &*source {
                    read_at_notice(&daemon, reading, settle, read).await?;
                }
            }
            Notice::Reading(next) => publish(&daemon, reading, next),
        }
    }
}

/// Read the host at one kernel notice and publish the reading.
///
/// The caller holds the source gate. `read` is the fresh read of the
/// host. With `settle`, the call reads the host once more right after the
/// first read, with the same read. `publish` drops a reading equal to the
/// last one. The settle read thus gives a change only when the host
/// changed. A failed read ends the follower.
#[cfg(target_os = "linux")]
async fn read_at_notice<F, R>(
    daemon: &Daemon,
    slot: &Mutex<Option<LocalProbe>>,
    settle: bool,
    read: F,
) -> std::io::Result<()>
where
    F: Fn() -> R,
    R: std::future::Future<Output = std::io::Result<LocalProbe>>,
{
    publish(daemon, slot, read().await?);
    if settle {
        publish(daemon, slot, read().await?);
    }
    Ok(())
}

/// Keep one reading of the follower and give it to the registry.
///
/// The caller holds the source gate. A reading equal to the last one
/// gives nothing. The registry publishes a new reading under its lock.
fn publish(daemon: &Daemon, slot: &Mutex<Option<LocalProbe>>, reading: LocalProbe) {
    if let Ok(mut registry) = daemon.network_registry().lock() {
        let mut last = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if last.as_ref() == Some(&reading) {
            return;
        }
        *last = Some(reading.clone());
        registry.refresh_local(&reading);
    }
}

/// The kernel source of the interface events on Linux.
///
/// The source is a netlink route socket. It joins the groups of the
/// links, the IPv4 addresses, the IPv4 routes, and the nexthop objects.
/// A message of these groups is a notice. A dump on a socket of its own
/// reads the tables that the reading needs. These are each link, each
/// IPv4 address, and each IPv4 default route of the main table.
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
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_GETADDR: u16 = 22;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;
    const RTM_DELNEXTHOP: u16 = 105;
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
    const RTA_PRIORITY: u16 = 6;
    const RTA_PREFSRC: u16 = 7;
    const RTA_MULTIPATH: u16 = 9;
    /// The size of one `rtnexthop` before its attributes.
    const NEXTHOP_BYTES: usize = 8;
    /// The kernel skips the nexthop (`RTNH_F_DEAD`). A link without a
    /// carrier gives its nexthop this mark only when
    /// `ignore_routes_with_linkdown` makes the kernel skip it. Else the
    /// kernel still uses the nexthop. See `net/ipv4/fib_semantics.c:1636-1652`
    /// at v6.12.
    const RTNH_F_DEAD: u8 = 0x01;
    const RTA_TABLE: u16 = 15;
    const RTN_UNICAST: u8 = 1;
    const RT_TABLE_MAIN: u32 = 254;
    const AF_INET: u8 = 2;
    /// The sizes of the message header and of the three bodies.
    const HEADER_BYTES: usize = 16;
    const LINK_BYTES: usize = 16;
    const ADDR_BYTES: usize = 8;
    const ROUTE_BYTES: usize = 12;

    /// The dump requests in their order: the kind and the body of each.
    ///
    /// The link dump goes first. It waits for the routing lock. The
    /// address dump and the route dump then see a route removal that a
    /// delete started under that lock. The module doc names the kernel
    /// lines.
    const DUMP_REQUESTS: [(u16, &[u8]); 3] = [
        (RTM_GETLINK, &[0; LINK_BYTES]),
        (RTM_GETADDR, &[AF_INET, 0, 0, 0, 0, 0, 0, 0]),
        (RTM_GETROUTE, &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ];

    /// What one drained batch of kernel messages held.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Batch {
        /// The kernel lost messages (`ENOBUFS`).
        pub(super) lost: bool,
        /// A message deleted an IPv4 address or a nexthop object.
        pub(super) deletes: bool,
    }

    impl Batch {
        /// Whether the follower reads the host once more after its first
        /// read. A loss can hide a delete, so a loss settles too.
        pub(super) fn settles(self) -> bool {
            self.deletes || self.lost
        }
    }

    /// Whether a datagram holds an address delete or a nexthop delete.
    fn holds_delete(bytes: &[u8]) -> bool {
        let mut at = 0;
        while let (Some(length), Some(kind)) = (u32_at(bytes, at), u16_at(bytes, at + 4)) {
            if kind == RTM_DELADDR || kind == RTM_DELNEXTHOP {
                return true;
            }
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            if length < HEADER_BYTES {
                break;
            }
            at += (length + 3) & !3;
        }
        false
    }

    /// Whether the named link is a wireless link.
    pub(super) type WirelessFn = fn(&str) -> bool;

    /// The wireless check of the host: the link has a `wireless` entry
    /// in sysfs. A dump runs it once per link.
    pub(super) fn sysfs_wireless(name: &str) -> bool {
        std::path::Path::new("/sys/class/net")
            .join(name)
            .join("wireless")
            .exists()
    }

    /// One link of a dump.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Link {
        name: String,
        /// The operational state is up.
        up: bool,
        /// The administrative state is up (`IFF_UP`).
        admin_up: bool,
    }

    /// One IPv4 address of a dump.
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
        /// The output link, or the link of the chosen nexthop of a
        /// multipath route.
        oif: Option<u32>,
        prefsrc: Option<Ipv4Addr>,
        /// The route has more than one nexthop (`RTA_MULTIPATH`).
        multipath: bool,
    }

    /// One dump entry that the reading needs.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Entry {
        Link { index: u32, link: Link },
        Address(Address),
        Route(Route),
    }

    /// The links, the IPv4 addresses, and the IPv4 default routes of
    /// one dump.
    pub(super) struct Tables {
        links: BTreeMap<u32, Link>,
        addresses: Vec<Address>,
        routes: Vec<Route>,
        /// The wireless state of each link name.
        wireless: BTreeMap<String, bool>,
    }

    impl Tables {
        /// The tables of the dump entries, in order.
        fn of(entries: impl IntoIterator<Item = Entry>, wireless: WirelessFn) -> Self {
            let mut tables = Self {
                links: BTreeMap::new(),
                addresses: Vec::new(),
                routes: Vec::new(),
                wireless: BTreeMap::new(),
            };
            for entry in entries {
                match entry {
                    Entry::Link { index, link } => {
                        tables
                            .wireless
                            .entry(link.name.clone())
                            .or_insert_with(|| wireless(&link.name));
                        tables.links.insert(index, link);
                    }
                    Entry::Address(address) => tables.addresses.push(address),
                    Entry::Route(route) => tables.routes.push(route),
                }
            }
            tables.drop_routes_of_down_links();
            tables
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

        /// Derive the reading of the host from the tables.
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
                let wireless = self.wireless.get(&link.name).copied().unwrap_or(false);
                let kind = if wireless { "Wi-Fi" } else { "Ethernet" };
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

    /// The link of the chosen nexthop of a multipath attribute.
    ///
    /// Each nexthop is an `rtnexthop` (length, flags, hops, link index)
    /// with its own attributes after it. The choice is the first nexthop
    /// without the dead mark. A nexthop whose link has no carrier stays a
    /// choice without the dead mark. The kernel still uses it. When
    /// every nexthop is dead, there is no choice. The route then keeps no
    /// link, and the reading skips it, as the kernel lookup does. The
    /// route flags do not show this case: a carrier loss marks each
    /// nexthop dead, but not the route.
    fn multipath_link(value: &[u8]) -> Option<u32> {
        let mut at = 0;
        while let (Some(length), Some(flags), Some(index)) =
            (u16_at(value, at), value.get(at + 2), u32_at(value, at + 4))
        {
            let length = usize::from(length);
            if length < NEXTHOP_BYTES {
                break;
            }
            if flags & RTNH_F_DEAD == 0 {
                return Some(index);
            }
            at += (length + 3) & !3;
        }
        None
    }

    /// An IPv4 address from a four-byte attribute value.
    fn ipv4(value: &[u8]) -> Option<Ipv4Addr> {
        let octets: [u8; 4] = value.try_into().ok()?;
        Some(Ipv4Addr::from(octets))
    }

    /// The dump entries of one datagram, in order.
    ///
    /// The parser skips a message that the reading does not need. Such a
    /// message has another type or an IPv6 body. A route outside the
    /// main table and a route with a destination are skipped too. So is a
    /// single-path route with the dead mark in its flags: the kernel
    /// skips it.
    fn parse(bytes: &[u8]) -> Vec<Entry> {
        let mut entries = Vec::new();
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
            entries.extend(parse_body(kind, body));
            at += (length + 3) & !3;
        }
        entries
    }

    /// The dump entry of one message body, if the reading needs it.
    fn parse_body(kind: u16, body: &[u8]) -> Option<Entry> {
        match kind {
            RTM_NEWLINK => {
                let index = u32_at(body, 4)?;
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
                Some(Entry::Link {
                    index,
                    link: Link {
                        name: name?,
                        up,
                        admin_up,
                    },
                })
            }
            RTM_NEWADDR => {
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
                Some(Entry::Address(Address {
                    index,
                    address: local.or(peer)?,
                    secondary,
                }))
            }
            RTM_NEWROUTE => {
                let (family, dst_len) = (*body.first()?, *body.get(1)?);
                if family != AF_INET || dst_len != 0 || *body.get(7)? != RTN_UNICAST {
                    return None;
                }
                let mut table = u32::from(*body.get(4)?);
                // The route flags (`rtm_flags`) follow the type byte.
                let dead = u32_at(body, 8)? & u32::from(RTNH_F_DEAD) != 0;
                let mut route = Route {
                    priority: 0,
                    oif: None,
                    prefsrc: None,
                    multipath: false,
                };
                let mut chosen = None;
                for (attribute, value) in attributes(body.get(ROUTE_BYTES..)?) {
                    match attribute {
                        RTA_TABLE => table = u32_at(value, 0)?,
                        RTA_OIF => route.oif = u32_at(value, 0),
                        RTA_PRIORITY => route.priority = u32_at(value, 0)?,
                        RTA_PREFSRC => route.prefsrc = ipv4(value),
                        RTA_MULTIPATH => chosen = multipath_link(value),
                        _ => {}
                    }
                }
                // A multipath route has no output link of its own. The
                // reading takes its chosen nexthop.
                if let (None, Some(index)) = (route.oif, chosen) {
                    route.oif = Some(index);
                    route.multipath = true;
                }
                if dead && !route.multipath {
                    return None;
                }
                (table == RT_TABLE_MAIN).then_some(Entry::Route(route))
            }
            _ => None,
        }
    }

    /// Read the links, the IPv4 addresses, and the IPv4 routes of the
    /// host.
    ///
    /// The call blocks: it sends the requests of `DUMP_REQUESTS` on its
    /// own socket and reads each reply to its end. The order is an
    /// invariant: the link dump goes first. It waits for the routing lock,
    /// so a route removal under that lock ends before the address and
    /// route dumps. The module doc names the kernel lines.
    pub(super) fn dump(wireless: WirelessFn) -> std::io::Result<Tables> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        let mut entries = Vec::new();
        let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
        for (sequence, (kind, body)) in (1u32..).zip(DUMP_REQUESTS) {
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
                    entries.extend(parse(message));
                    at += (length + 3) & !3;
                }
            }
        }
        Ok(Tables::of(entries, wireless))
    }

    /// Read the host once: one dump and the reading of its tables.
    ///
    /// The one-shot read and each notice of the follower use this read.
    /// The call blocks.
    pub(super) fn read() -> std::io::Result<LocalProbe> {
        Ok(dump(sysfs_wireless)?.reading())
    }

    /// Read the host once on a blocking thread.
    pub(super) async fn read_fresh() -> std::io::Result<LocalProbe> {
        tokio::task::spawn_blocking(read)
            .await
            .map_err(std::io::Error::other)?
    }

    /// The netlink socket of the interface reports.
    pub(super) struct Events(AsyncFd<Socket>);

    impl Events {
        /// Open the socket and join the report groups.
        ///
        /// A kernel without nexthop objects has no nexthop group. The
        /// socket then follows the other groups.
        pub(super) fn open() -> std::io::Result<Self> {
            let mut socket = Socket::new(NETLINK_ROUTE)?;
            socket.bind(&SocketAddr::new(0, GROUPS))?;
            if let Err(error) = socket.add_membership(libc::RTNLGRP_NEXTHOP) {
                tracing::debug!(%error, "no nexthop reports");
            }
            socket.set_non_blocking(true)?;
            Ok(Self(AsyncFd::new(socket)?))
        }

        /// Wait for a notice of the kernel.
        ///
        /// The call returns after it took every message that waits. The
        /// answer tells whether the kernel lost messages (`ENOBUFS`) and
        /// whether a message deleted an address or a nexthop object. The
        /// caller reads the host again in every case.
        pub(super) async fn next(&mut self) -> std::io::Result<Batch> {
            let mut buffer = Vec::with_capacity(DATAGRAM_BYTES);
            loop {
                let mut guard = self.0.readable().await?;
                let mut notice: Option<Batch> = None;
                loop {
                    buffer.clear();
                    match guard.get_inner().recv(&mut buffer, 0) {
                        Ok(_) => {
                            notice.get_or_insert_default().deletes |= holds_delete(&buffer);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                            notice.get_or_insert_default().lost = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if let Some(batch) = notice {
                    return Ok(batch);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        /// The gateway attribute of a route (linux/rtnetlink.h).
        const RTA_GATEWAY: u16 = 5;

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

        /// A link entry with its administrative and operational state.
        fn link_state(index: u32, name: &str, admin_up: bool, up: bool) -> Vec<u8> {
            let mut body = vec![0u8; LINK_BYTES];
            body[4..8].copy_from_slice(&index.to_ne_bytes());
            if admin_up {
                body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
            }
            let mut name = name.as_bytes().to_vec();
            name.push(0);
            let state = [if up { IF_OPER_UP } else { 2 }];
            message(
                RTM_NEWLINK,
                &body,
                &[(IFLA_IFNAME, &name), (IFLA_OPERSTATE, &state)],
            )
        }

        /// A link entry. An up link is up in both states.
        fn link(index: u32, name: &str) -> Vec<u8> {
            link_state(index, name, true, true)
        }

        /// An IPv4 address entry.
        fn address(index: u32, octets: [u8; 4], secondary: bool) -> Vec<u8> {
            let mut body = vec![AF_INET, 24, 0, 0];
            if secondary {
                body[2] = IFA_F_SECONDARY;
            }
            body.extend_from_slice(&index.to_ne_bytes());
            message(
                RTM_NEWADDR,
                &body,
                &[(IFA_LOCAL, &octets), (IFA_ADDRESS, &octets)],
            )
        }

        /// An IPv4 default route entry of the main table.
        fn route(oif: u32, priority: u32) -> Vec<u8> {
            route_flags(oif, priority, 0)
        }

        /// An IPv4 default route entry of the main table with route
        /// flags (`rtm_flags`).
        fn route_flags(oif: u32, priority: u32, flags: u32) -> Vec<u8> {
            let mut body = vec![AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST];
            body.extend_from_slice(&flags.to_ne_bytes());
            message(
                RTM_NEWROUTE,
                &body,
                &[
                    (RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes()),
                    (RTA_OIF, &oif.to_ne_bytes()),
                    (RTA_PRIORITY, &priority.to_ne_bytes()),
                    (RTA_GATEWAY, &[192, 0, 2, 1]),
                ],
            )
        }

        /// A multipath default route entry with the given nexthops: the
        /// link index and the `rtnexthop` flags of each.
        fn multipath(nexthops: &[(u32, u8)]) -> Vec<u8> {
            let mut value = Vec::new();
            for (index, flags) in nexthops {
                value.extend_from_slice(&16u16.to_ne_bytes());
                value.extend_from_slice(&[*flags, 0]);
                value.extend_from_slice(&index.to_ne_bytes());
                value.extend_from_slice(&8u16.to_ne_bytes());
                value.extend_from_slice(&RTA_GATEWAY.to_ne_bytes());
                value.extend_from_slice(&[198, 51, 100, 1]);
            }
            let body = [AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST, 0, 0, 0, 0];
            message(
                RTM_NEWROUTE,
                &body,
                &[
                    (RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes()),
                    (RTA_PRIORITY, &50u32.to_ne_bytes()),
                    (RTA_MULTIPATH, &value),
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

        /// The reading of the tables of one dump reply.
        fn reading_of(reply: &[u8]) -> LocalProbe {
            Tables::of(parse(reply), by_name).reading()
        }

        /// The links eth9 (index 2) and eth8 (index 4), each with an
        /// address.
        fn two_links() -> Vec<u8> {
            let mut reply = link(2, "eth9");
            reply.extend(link(4, "eth8"));
            reply.extend(address(2, [192, 0, 2, 10], false));
            reply.extend(address(4, [198, 51, 100, 7], false));
            reply
        }

        /// The default route with the lowest priority names the link. The
        /// first primary address of the link is the address. A wireless
        /// link is Wi-Fi. A link without a carrier keeps its address and
        /// gives no interface. A route of a missing link names nothing.
        #[test]
        fn the_best_default_route_names_the_link() {
            let mut reply = link(2, "eth9");
            reply.extend(link(3, "wlan9"));
            reply.extend(address(2, [192, 0, 2, 11], true));
            reply.extend(address(2, [192, 0, 2, 10], false));
            reply.extend(address(3, [198, 51, 100, 20], false));
            reply.extend(route(2, 100));
            assert_eq!(
                reading_of(&reply),
                reading("192.0.2.10", "Ethernet", "eth9"),
                "the first primary address of the route link"
            );
            let mut wifi = reply.clone();
            wifi.extend(route(3, 50));
            assert_eq!(
                reading_of(&wifi),
                reading("198.51.100.20", "Wi-Fi", "wlan9")
            );
            let mut carrier = wifi.clone();
            carrier.extend(link_state(3, "wlan9", true, false));
            assert_eq!(
                reading_of(&carrier),
                LocalProbe {
                    primary_ip: Some("198.51.100.20".to_string()),
                    interface: (None, None),
                },
                "a link without a carrier gives no interface"
            );
            let mut missing = two_links();
            missing.extend(route(7, 10));
            assert_eq!(reading_of(&missing), nothing(), "no link of the route");
            assert_eq!(reading_of(&two_links()), nothing(), "no default route");
        }

        /// A multipath default route has no output-link attribute. The
        /// reading names its first nexthop without the dead mark. A
        /// nexthop whose link has no carrier and no dead mark stays the
        /// choice, as the kernel still uses it. With every nexthop dead
        /// the route has no link, and the reading skips it. A fallback
        /// route then gives the reading. A dump keeps a multipath route
        /// whose first link is down, as the kernel keeps it.
        ///
        /// Falsification: let `multipath_link` ignore the nexthop flags.
        /// The dead first nexthop then names eth8, and the case goes RED.
        /// Let it skip a nexthop without a carrier too. The link-down
        /// first nexthop then names eth9, and the case goes RED. Let it
        /// give the first nexthop when every nexthop is dead. The
        /// all-dead route then names eth8, and the case goes RED.
        #[test]
        fn a_multipath_default_route_names_its_first_live_nexthop() {
            let with = |nexthops: &[(u32, u8)]| {
                let mut reply = two_links();
                reply.extend(multipath(nexthops));
                reading_of(&reply)
            };
            let eth8 = reading("198.51.100.7", "Ethernet", "eth8");
            let eth9 = reading("192.0.2.10", "Ethernet", "eth9");
            assert_eq!(with(&[(4, 0), (2, 0)]), eth8, "the first nexthop");
            assert_eq!(with(&[(4, 0x01), (2, 0)]), eth9, "a dead first nexthop");
            assert_eq!(
                with(&[(4, 0x10), (2, 0)]),
                eth8,
                "no carrier on the first, and no dead mark"
            );
            assert_eq!(
                with(&[(4, 0x11), (2, 0)]),
                eth9,
                "no carrier and the dead mark"
            );
            assert_eq!(with(&[(4, 0x11), (2, 0x11)]), nothing(), "no live nexthop");
            let mut fallback = two_links();
            fallback.extend(multipath(&[(4, 0x11), (2, 0x11)]));
            fallback.extend(route(2, 100));
            assert_eq!(
                reading_of(&fallback),
                eth9,
                "a fallback route after a route with no live nexthop"
            );

            let mut down = multipath(&[(4, 0x11), (2, 0)]);
            down.extend(link_state(4, "eth8", false, false));
            let tables = Tables::of(parse(&down), by_name);
            assert_eq!(
                tables.routes.len(),
                1,
                "a dump keeps the multipath route of a down first link"
            );
        }

        /// A dump drops a single-path route with the dead mark in its
        /// flags. A route whose link has no carrier and no dead mark stays,
        /// as the kernel still uses it.
        ///
        /// Falsification: let the parse ignore the route flags. The dead
        /// route then names eth9, and the case goes RED.
        #[test]
        fn a_dump_drops_a_single_path_route_with_the_dead_mark() {
            let mut reply = two_links();
            reply.extend(route_flags(2, 50, 0x11));
            reply.extend(route(4, 100));
            assert_eq!(
                reading_of(&reply),
                reading("198.51.100.7", "Ethernet", "eth8"),
                "the dead route goes"
            );
            let mut linkdown = two_links();
            linkdown.extend(route_flags(2, 50, 0x10));
            linkdown.extend(route(4, 100));
            assert_eq!(
                reading_of(&linkdown),
                reading("192.0.2.10", "Ethernet", "eth9"),
                "a route without a carrier and without the dead mark stays"
            );
        }

        /// A dump drops the routes of a link that is administratively
        /// down. The kernel removes them, but a dump can start before the
        /// removal ends.
        #[test]
        fn a_dump_drops_the_routes_of_a_down_link() {
            let mut reply = two_links();
            reply.extend(route(2, 100));
            reply.extend(route(4, 600));
            reply.extend(link_state(2, "eth9", false, false));
            assert_eq!(
                reading_of(&reply),
                reading("198.51.100.7", "Ethernet", "eth8")
            );
        }

        /// An entry of another kind or family, a cut entry, and a route
        /// outside the main table give nothing.
        #[test]
        fn foreign_and_cut_entries_give_nothing() {
            let mut reply = link(2, "eth9");
            reply.extend(address(2, [192, 0, 2, 10], false));
            let mut other_table = route(2, 100);
            other_table[HEADER_BYTES + 4] = 52;
            other_table[HEADER_BYTES + ROUTE_BYTES + 4..HEADER_BYTES + ROUTE_BYTES + 8]
                .copy_from_slice(&52u32.to_ne_bytes());
            reply.extend(other_table);
            let mut deleted = route(2, 100);
            deleted[4] = 25;
            reply.extend(deleted);
            let whole = route(2, 100);
            reply.extend(&whole[..whole.len() - 3]);
            assert_eq!(reading_of(&reply), nothing());
        }

        /// The dump asks for the links first. The link dump waits for the
        /// routing lock. The address and route dumps then see a route
        /// removal under that lock.
        ///
        /// Falsification: put the route request first in `DUMP_REQUESTS`.
        /// The case goes RED.
        #[test]
        fn the_dump_asks_for_the_links_first() {
            let kinds: Vec<u16> = DUMP_REQUESTS.iter().map(|(kind, _)| *kind).collect();
            assert_eq!(
                kinds.first(),
                Some(&RTM_GETLINK),
                "the link dump goes first"
            );
            assert_eq!(
                kinds,
                [RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE],
                "the order of the dumps"
            );
        }

        /// A datagram with an address delete or a nexthop delete makes the
        /// batch settle. Another message does not. A loss settles too.
        #[test]
        fn a_delete_or_a_loss_settles_the_batch() {
            let deleted = |kind: u16| {
                let mut datagram = link(2, "eth9");
                datagram.extend(message(kind, &[AF_INET, 24, 0, 0, 2, 0, 0, 0], &[]));
                holds_delete(&datagram)
            };
            assert!(deleted(RTM_DELADDR), "an address delete");
            assert!(deleted(RTM_DELNEXTHOP), "a nexthop delete");
            assert!(!deleted(RTM_NEWADDR), "a new address");
            assert!(!holds_delete(&route(2, 100)), "a route");
            assert!(!Batch::default().settles(), "a plain batch");
            assert!(
                Batch {
                    lost: true,
                    deletes: false
                }
                .settles(),
                "a loss"
            );
            assert!(
                Batch {
                    lost: false,
                    deletes: true
                }
                .settles(),
                "a delete"
            );
        }

        /// A batch that settles reads the host twice. The first read can
        /// come before the kernel removes the routes, and the settle read
        /// after it. The watch then ends at the settle reading. A settle
        /// reading equal to the first gives no change. A plain batch reads
        /// once.
        ///
        /// Falsification: drop the settle read in `read_at_notice`. The
        /// post-removal reading never comes, and the case goes RED.
        #[tokio::test]
        async fn a_delete_batch_takes_one_settle_read() {
            let data = tempfile::TempDir::new().expect("a data directory");
            let daemon =
                crate::Daemon::start(data.path().to_path_buf()).expect("the Service starts");
            let mut changes = daemon.changes().subscribe(&[crate::watch::Source::Network]);
            let before = reading("192.0.2.5", "Ethernet", "eth9");
            let pre_flush = LocalProbe {
                primary_ip: Some("192.0.2.5".to_string()),
                interface: (None, None),
            };
            let post_flush = reading("198.51.100.7", "Ethernet", "eth8");
            let slot = Mutex::new(Some(before));
            let script = Mutex::new(std::collections::VecDeque::from([
                pre_flush.clone(),
                post_flush.clone(),
                post_flush.clone(),
                post_flush.clone(),
                post_flush.clone(),
            ]));
            let reads = std::sync::atomic::AtomicUsize::new(0);
            let read = || {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let next = script
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pop_front();
                async move { next.ok_or_else(|| std::io::Error::other("no scripted read")) }
            };
            let count = || reads.load(std::sync::atomic::Ordering::SeqCst);

            super::super::read_at_notice(&daemon, &slot, true, read)
                .await
                .expect("the delete batch");
            assert_eq!(count(), 2, "a delete batch reads twice");
            let mut seen = Vec::new();
            while let Ok(Ok(event)) =
                tokio::time::timeout(Duration::from_millis(200), changes.next()).await
            {
                if let crate::watch::Change::LocalInterface(probe) = event.change {
                    seen.push(probe);
                }
            }
            assert_eq!(
                seen,
                [pre_flush.clone(), post_flush.clone()],
                "the first reading and then the settle reading"
            );
            assert_eq!(
                slot.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
                Some(post_flush.clone()),
                "the follower keeps the settle reading"
            );

            super::super::read_at_notice(&daemon, &slot, true, read)
                .await
                .expect("a delete batch with no change");
            super::super::read_at_notice(&daemon, &slot, false, read)
                .await
                .expect("a plain batch");
            assert_eq!(count(), 5, "two reads, then one read");
            assert!(
                tokio::time::timeout(Duration::from_millis(200), changes.next())
                    .await
                    .is_err(),
                "equal readings give no change"
            );
        }

        /// The dump of the host gives a reading. When the host has a
        /// default route, the reading names a link of the host.
        #[test]
        fn the_dump_reads_the_host() {
            let reading = read().expect("the dump of the host");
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

        /// Wait until the kernel no longer shows the link as
        /// operationally up.
        fn wait_oper_down(name: &str) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while oper_up(name) {
                assert!(Instant::now() < deadline, "{name} loses its carrier");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// The reading of the kernel routes: the link and the source
        /// address of the route to a far address (`ip route get`).
        fn kernel_reading() -> LocalProbe {
            kernel_reading_to("203.0.113.9")
        }

        /// The kernel readings of the routes to 64 far addresses. The
        /// kernel picks a nexthop of a multipath route per flow.
        fn kernel_flows() -> Vec<LocalProbe> {
            (1..=64)
                .map(|last| kernel_reading_to(&format!("203.0.113.{last}")))
                .collect()
        }

        /// The reading of the kernel route to one address.
        fn kernel_reading_to(destination: &str) -> LocalProbe {
            let route = ip_out(&["-4", "route", "get", destination]);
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

        /// A watch on the change hub of a Service.
        struct Watch {
            changes: crate::watch::Subscription,
            /// The reading slot of the follower.
            slot: Arc<Mutex<Option<LocalProbe>>>,
            /// The reading that the watch shows now.
            current: LocalProbe,
            /// Each reading that the watch got, in order.
            seen: Vec<LocalProbe>,
        }

        impl Watch {
            /// Take the changes until none comes for a moment. A lag
            /// change fails the case: no step ends the watch.
            async fn quiet(&mut self, step: &str) {
                while let Ok(event) =
                    tokio::time::timeout(Duration::from_millis(300), self.changes.next()).await
                {
                    let event = event.expect("the hub runs");
                    match event.change {
                        crate::watch::Change::LocalInterface(probe) => {
                            self.seen.push(probe.clone());
                            self.current = probe;
                        }
                        crate::watch::Change::LocalLagged => {
                            panic!("{step}: no step ends the watch")
                        }
                        _ => {}
                    }
                }
            }

            /// The reading of the follower, the watch reading, and a
            /// one-shot read. The one-shot read is the reader of the host
            /// that a Service without a follower uses.
            fn readings(&self) -> (Option<LocalProbe>, LocalProbe, Option<LocalProbe>) {
                let followed = self
                    .slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let one_shot = crate::network::local_status::probe_local();
                (followed, self.current.clone(), Some(one_shot))
            }

            /// Take the changes until three readings show `expected` under
            /// a multipath route. These are the watch reading, the reading
            /// of the follower, and a one-shot read. The kernel must use
            /// that nexthop for some flows. With `only`, it must use it for
            /// every flow.
            async fn settle_multipath(&mut self, step: &str, expected: &LocalProbe, only: bool) {
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    self.quiet(step).await;
                    let flows = kernel_flows();
                    let used = if only {
                        flows.iter().all(|flow| flow == expected)
                    } else {
                        flows.contains(expected)
                    };
                    let (followed, current, one_shot) = self.readings();
                    if used
                        && current == *expected
                        && followed.as_ref() == Some(expected)
                        && one_shot.as_ref() == Some(expected)
                    {
                        println!(
                            "{step}: the watch, the one-shot, and the kernel flows show {expected:?}"
                        );
                        return;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{step}: the watch {current:?}, the follower {followed:?}, and the \
                         one-shot {one_shot:?} show {expected:?}; the kernel uses it \
                         (every flow: {only}): {used}; flows {flows:?}"
                    );
                }
            }

            /// Take the changes until the watch reading, the reading of
            /// the follower, and a one-shot read all match the kernel.
            /// The answer is that reading.
            async fn settle(&mut self, step: &str) -> LocalProbe {
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    self.quiet(step).await;
                    let kernel = kernel_reading();
                    let (followed, current, one_shot) = self.readings();
                    if current == kernel
                        && followed.as_ref() == Some(&kernel)
                        && one_shot.as_ref() == Some(&kernel)
                    {
                        println!("{step}: the watch, the one-shot, and the kernel show {kernel:?}");
                        return kernel;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{step}: the watch {current:?}, the follower {followed:?}, and the \
                         one-shot {one_shot:?} match the kernel {kernel:?}"
                    );
                }
            }
        }

        /// The follower reads the real kernel at each notice in a network
        /// namespace.
        ///
        /// Two veth links carry a default route each. After each step the
        /// case compares the watch reading, the reading of the follower,
        /// and a one-shot read with `ip route get`. The first step is a
        /// burst of a route delete and add. The default-route link then goes
        /// admin down and up. A route replace and a multipath route with a
        /// dead first nexthop come next. Then the address of the
        /// default-route link goes, and a nexthop object goes. The
        /// carrier-loss steps L1 to L4 follow. The last step fills the
        /// socket buffer. The overflow ends no watch, and a later change still
        /// reaches the follower.
        ///
        /// Falsification: let `follow_source` keep the last reading at a
        /// kernel notice. The admin down then gives no reading, and the
        /// case goes RED. Let `read_host` answer `None`, so the one-shot
        /// read takes the generic probe. The one-shot then names another
        /// link, and the case goes RED. Let `multipath_link` skip a
        /// nexthop without a carrier, and L1 goes RED. Let the parse
        /// ignore the route flags, and L3 goes RED.
        #[test]
        fn the_follower_reads_the_kernel_at_each_notice_in_a_namespace() {
            in_namespace(
                "the_follower_reads_the_kernel_at_each_notice_in_a_namespace",
                || {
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
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime");
                    runtime.block_on(follow_the_namespace());
                },
            );
        }

        /// The steps of the namespace case. The runtime has one thread,
        /// so the follower runs only at a wait of the case. The messages
        /// of each step thus wait in the socket until the case waits.
        async fn follow_the_namespace() {
            let on_ltv0 = reading("192.0.2.5", "Ethernet", "ltv0");
            let on_ltv2 = reading("198.51.100.7", "Ethernet", "ltv2");
            assert_eq!(kernel_reading(), on_ltv0, "the kernel routes through ltv0");
            let data = tempfile::TempDir::new().expect("a data directory");
            let daemon = Arc::new(
                crate::Daemon::start(data.path().to_path_buf()).expect("the Service starts"),
            );
            let changes = daemon.changes().subscribe(&[crate::watch::Source::Network]);
            let follower = {
                let _gate = daemon.local_gate().lock().await;
                daemon.follow_local_interfaces().await
            };
            let mut watch = Watch {
                changes,
                slot: Arc::clone(&follower.reading),
                current: follower.reading().expect("the start reading"),
                seen: Vec::new(),
            };
            assert_eq!(watch.current, on_ltv0, "the start reading");

            // A burst can fold its states. Each reading is a state that
            // the kernel held, and the last one matches the kernel.
            ip("route del default via 192.0.2.1 dev ltv0 metric 100");
            ip("route add default via 192.0.2.1 dev ltv0 metric 100");
            assert_eq!(watch.settle("the burst").await, on_ltv0);
            assert!(
                watch
                    .seen
                    .iter()
                    .all(|seen| *seen == on_ltv0 || *seen == on_ltv2),
                "each reading of the burst is a kernel state: {:?}",
                watch.seen
            );

            ip("link set ltv0 down");
            assert_eq!(watch.settle("the admin down").await, on_ltv2);
            ip("link set ltv0 up");
            wait_oper_up("ltv0");
            assert_eq!(watch.settle("the admin up").await, on_ltv2);

            ip("route add default via 192.0.2.1 dev ltv0 metric 100");
            assert_eq!(watch.settle("the new route").await, on_ltv0);
            ip("route replace default via 198.51.100.1 dev ltv2 metric 100");
            assert_eq!(watch.settle("the replace").await, on_ltv2);

            // The kernel picks a nexthop of a multipath route per flow,
            // so `ip route get` names one of the two links. The watch and
            // the one-shot name the first live nexthop.
            ip(
                "route add default metric 50 nexthop via 192.0.2.1 dev ltv0 \
                nexthop via 198.51.100.1 dev ltv2",
            );
            watch.quiet("the multipath route").await;
            let kernel = kernel_reading();
            assert!(
                kernel == on_ltv0 || kernel == on_ltv2,
                "the kernel uses a nexthop: {kernel:?}"
            );
            let (followed, current, one_shot) = watch.readings();
            assert_eq!(
                (followed.as_ref(), &current, one_shot.as_ref()),
                (Some(&on_ltv0), &on_ltv0, Some(&on_ltv0)),
                "the multipath route names its first nexthop"
            );
            ip("link set ltv0 down");
            assert_eq!(
                watch.settle("the dead first nexthop").await,
                on_ltv2,
                "the kernel and the reading skip the dead nexthop"
            );
            ip("link set ltv0 up");
            wait_oper_up("ltv0");
            watch.quiet("the live first nexthop").await;
            assert_eq!(watch.current, on_ltv0, "the first nexthop is live again");
            ip("route del default metric 50");
            assert_eq!(watch.settle("the multipath delete").await, on_ltv2);

            // The kernel removes every route of a link that loses its last
            // IPv4 address, with no route message.
            ip("route add default via 192.0.2.1 dev ltv0 metric 300");
            assert_eq!(watch.settle("the fallback route").await, on_ltv2);
            ip("addr flush dev ltv2");
            assert_eq!(watch.settle("the address flush").await, on_ltv0);
            ip("addr add 198.51.100.7/24 dev ltv2");
            assert_eq!(
                watch.settle("the address back").await,
                on_ltv0,
                "the flushed routes stay away"
            );

            // The kernel removes the routes of a deleted nexthop object.
            ip("nexthop add id 10 via 198.51.100.1 dev ltv2");
            ip("route add default nhid 10 metric 20");
            assert_eq!(watch.settle("the nexthop route").await, on_ltv2);
            ip("nexthop del id 10");
            assert_eq!(watch.settle("the nexthop delete").await, on_ltv0);

            link_down_steps(&mut watch, &on_ltv0, &on_ltv2).await;
            drop(follower);

            overflow(&daemon, &mut watch, &on_ltv0, &on_ltv2).await;
            settle_wiring(&daemon).await;
        }

        /// The sysctl that makes the kernel skip a nexthop whose link has
        /// no carrier.
        const IGNORE_LINKDOWN: &str = "/proc/sys/net/ipv4/conf/all/ignore_routes_with_linkdown";

        /// Set the link-down sysctl of the namespace. The answer is false
        /// when the namespace refuses the write.
        fn set_ignore_linkdown(value: &str) -> bool {
            match std::fs::write(IGNORE_LINKDOWN, value) {
                Ok(()) => true,
                Err(error) => {
                    println!("the link-down sysctl cannot change: {error}");
                    false
                }
            }
        }

        /// The carrier-loss steps L1 to L4. A carrier loss on `ltv0` comes
        /// from its peer `ltv1` going down. Each step compares the watch,
        /// the follower, and a one-shot read with `ip route get`.
        ///
        /// - L1: a multipath route, the default sysctl. The kernel still
        ///   uses the link-down first nexthop, and the reading names it.
        /// - L2: the sysctl set, a carrier bounce. The kernel marks the
        ///   nexthop dead, and every flow and the reading take `ltv2`.
        /// - L3: single-path routes, the sysctl set. The kernel marks the
        ///   `ltv0` route dead and routes through `ltv2`.
        /// - L4: single-path routes, the default sysctl. The kernel routes
        ///   through the link-down `ltv0`, and the reading names it.
        ///
        /// - L5: the multipath route of L2, the sysctl set, and a carrier
        ///   loss on both nexthops (`no_live_nexthop`).
        ///
        /// L2, L3, and L5 run only when the namespace takes the sysctl
        /// write. The case prints the steps that ran.
        async fn link_down_steps(watch: &mut Watch, on_ltv0: &LocalProbe, on_ltv2: &LocalProbe) {
            let down_ltv0 = LocalProbe {
                primary_ip: Some("192.0.2.5".to_string()),
                interface: (None, None),
            };
            let start = std::fs::read_to_string(IGNORE_LINKDOWN).expect("the link-down sysctl");
            assert_eq!(start.trim(), "0", "the default link-down sysctl");
            let mut ran = Vec::new();
            ip(
                "route add default metric 50 nexthop via 192.0.2.1 dev ltv0 \
                nexthop via 198.51.100.1 dev ltv2",
            );
            watch
                .settle_multipath("the multipath route before L1", on_ltv0, false)
                .await;

            ip("link set ltv1 down");
            wait_oper_down("ltv0");
            watch
                .settle_multipath("L1: a link-down first nexthop", &down_ltv0, false)
                .await;
            ran.push("L1");

            let changed = set_ignore_linkdown("1");
            if changed {
                ip("link set ltv1 up");
                wait_oper_up("ltv0");
                watch
                    .settle_multipath("L2: the carrier back", on_ltv0, false)
                    .await;
                ip("link set ltv1 down");
                wait_oper_down("ltv0");
                watch
                    .settle_multipath("L2: a dead link-down nexthop", on_ltv2, true)
                    .await;
                ran.push("L2");
                no_live_nexthop(watch, on_ltv2).await;
                ran.push("L5");
            }

            ip("link set ltv1 up");
            wait_oper_up("ltv0");
            ip("route del default metric 50");
            ip("route add default via 192.0.2.1 dev ltv0 metric 50");
            ip("route add default via 198.51.100.1 dev ltv2 metric 100");
            assert_eq!(watch.settle("the single-path routes").await, *on_ltv0);
            if changed {
                ip("link set ltv1 down");
                wait_oper_down("ltv0");
                assert_eq!(
                    watch.settle("L3: a dead link-down route").await,
                    *on_ltv2,
                    "the kernel and the reading skip the dead route"
                );
                ran.push("L3");
                assert!(set_ignore_linkdown("0"), "the sysctl goes back");
                ip("link set ltv1 up");
                wait_oper_up("ltv0");
                assert_eq!(watch.settle("L4: the carrier back").await, *on_ltv0);
            }
            ip("link set ltv1 down");
            wait_oper_down("ltv0");
            assert_eq!(
                watch.settle("L4: a link-down route").await,
                down_ltv0,
                "the kernel and the reading keep the link-down route"
            );
            ran.push("L4");
            println!("the link-down steps that ran: {}", ran.join(" "));

            ip("link set ltv1 up");
            wait_oper_up("ltv0");
            ip("route del default via 192.0.2.1 dev ltv0 metric 50");
            ip("route del default via 198.51.100.1 dev ltv2 metric 100");
            assert_eq!(watch.settle("after the link-down steps").await, *on_ltv0);
        }

        /// The step L5: the sysctl set and a multipath route whose two
        /// nexthops lose their carrier. Each nexthop is then dead, but the
        /// route flags show no dead mark.
        ///
        /// With no other usable route the kernel finds no route, and the
        /// reading holds no address. A fallback route through a third link
        /// then carries every flow, and the reading names that link. The
        /// step ends with the carrier of `ltv2` back and the third link
        /// gone.
        ///
        /// Falsification: let `multipath_link` give the first nexthop when
        /// every nexthop is dead. The reading then names the address of
        /// `ltv0` with no interface, and the step goes RED.
        async fn no_live_nexthop(watch: &mut Watch, on_ltv2: &LocalProbe) {
            ip("link add ltv4 type veth peer name ltv5");
            ip("link set ltv5 up");
            ip("link set ltv4 up");
            ip("addr add 100.64.0.5/24 dev ltv4");
            wait_oper_up("ltv4");
            ip("link set ltv3 down");
            wait_oper_down("ltv2");
            assert_eq!(
                watch.settle("L5: no live nexthop").await,
                nothing(),
                "the kernel and the reading find no route"
            );
            ip("route add default via 100.64.0.1 dev ltv4 metric 400");
            let on_ltv4 = reading("100.64.0.5", "Ethernet", "ltv4");
            assert!(
                kernel_flows().iter().all(|flow| *flow == on_ltv4),
                "the kernel sends every flow through the fallback route"
            );
            assert_eq!(
                watch.settle("L5: a fallback route").await,
                on_ltv4,
                "the reading skips the route with no live nexthop"
            );
            ip("link set ltv3 up");
            wait_oper_up("ltv2");
            ip("link del ltv4");
            watch
                .settle_multipath("L5: the carrier of ltv2 back", on_ltv2, true)
                .await;
        }

        /// The step of the settle read: a follower on the kernel source with
        /// a read that counts. A drained batch with an address delete or a
        /// nexthop delete reads the host twice. A batch with no delete
        /// reads it once.
        ///
        /// The runtime has one thread, and `ip` blocks it. The kernel
        /// queues every message of one `ip` call before the follower runs.
        /// One call thus gives one drained batch.
        ///
        /// Falsification: let the follower drop `settles` of the batch.
        /// The delete then reads once, and the step goes RED.
        async fn settle_wiring(daemon: &Arc<crate::Daemon>) {
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = Arc::clone(&reads);
            let read: super::super::ReadFn = Box::new(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(read_fresh())
            });
            let slot = Arc::new(Mutex::new(Some(read_fresh().await.expect("a read"))));
            let task = tokio::spawn(super::super::follow(
                Arc::downgrade(daemon),
                super::super::Source::Kernel {
                    events: Events::open().expect("the socket of the follower"),
                    read,
                },
                slot,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ));
            let steps = [
                ("addr add 203.0.113.5/24 dev ltv2", 1, "an address add"),
                ("addr del 203.0.113.5/24 dev ltv2", 2, "an address delete"),
                (
                    "nexthop add id 11 via 198.51.100.1 dev ltv2",
                    1,
                    "a nexthop add",
                ),
                ("nexthop del id 11", 2, "a nexthop delete"),
            ];
            let mut before = 0;
            for (command, expected, step) in steps {
                ip(command);
                let after = quiet_reads(&reads, before).await;
                assert_eq!(after - before, expected, "{step}: the reads of one batch");
                println!("{step}: {expected} reads");
                before = after;
            }
            task.abort();
        }

        /// The count of reads after the follower took every batch. The
        /// count is at least one more than `before`.
        async fn quiet_reads(reads: &std::sync::atomic::AtomicUsize, before: usize) -> usize {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut last = reads.load(std::sync::atomic::Ordering::SeqCst);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let now = reads.load(std::sync::atomic::Ordering::SeqCst);
                if now == last && now > before {
                    return now;
                }
                assert!(Instant::now() < deadline, "the reads of the follower end");
                last = now;
            }
        }

        /// A full socket buffer of the follower. The kernel loses
        /// messages. The follower reads the host again and ends no watch.
        /// The step checks the final reading first. A witness socket of the
        /// same size then shows the loss, inside a bound.
        ///
        /// The kernel always queues a message to an empty socket. A loss
        /// thus comes with at least one queued message. That message also
        /// gives a read (`net/netlink/af_netlink.c:1386-1395` and
        /// `:350-370` at v6.12). The final reading alone therefore cannot
        /// show a dropped loss mark. The witness shows it.
        ///
        /// Falsification: let `Events::next` drop the `ENOBUFS` error and
        /// read on. The witness reports no loss, and the step goes RED. Let
        /// it take the error as the end of the batch. The follower then
        /// waits with messages in its queue, and the final reading goes
        /// RED.
        async fn overflow(
            daemon: &Arc<crate::Daemon>,
            watch: &mut Watch,
            on_ltv0: &LocalProbe,
            on_ltv2: &LocalProbe,
        ) {
            ip("route add default via 198.51.100.1 dev ltv2 metric 100");
            let events = Events::open().expect("the socket of the follower");
            let mut witness = Events::open().expect("a witness socket");
            for socket in [&events, &witness] {
                socket.0.get_ref().set_rx_buf_sz(1).expect("a small buffer");
            }
            let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            // The new follower starts from a fresh read, as a snapshot does.
            let start = read().expect("a read");
            watch.current.clone_from(&start);
            *watch
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(start);
            let task = tokio::spawn(super::super::follow(
                Arc::downgrade(daemon),
                super::super::Source::Kernel {
                    events,
                    read: Box::new(|| Box::pin(read_fresh())),
                },
                Arc::clone(&watch.slot),
                Arc::clone(&failed),
            ));
            assert_eq!(
                watch.settle("the follower with a small buffer").await,
                *on_ltv2
            );

            for round in 0..100 {
                ip(&format!("route add 203.0.113.0/24 dev ltv2 metric {round}"));
                ip(&format!("route del 203.0.113.0/24 dev ltv2 metric {round}"));
            }
            ip("route del default via 198.51.100.1 dev ltv2 metric 100");
            assert_eq!(watch.settle("the overflow").await, *on_ltv0);
            let lost = tokio::time::timeout(Duration::from_secs(10), witness.next())
                .await
                .expect("the witness takes its batch inside the bound")
                .expect("the witness reads")
                .lost;
            assert!(lost, "the kernel lost messages");
            assert!(
                !failed.load(std::sync::atomic::Ordering::SeqCst) && !task.is_finished(),
                "the overflow ends no follower"
            );
            ip("route add default via 198.51.100.1 dev ltv2 metric 100");
            assert_eq!(
                watch.settle("a change after the overflow").await,
                *on_ltv2,
                "a later change reaches the follower"
            );
            task.abort();
        }
    }
}
