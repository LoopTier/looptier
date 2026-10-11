//! The follower of the host interface events.
//!
//! `network local --watch` follows the state of the host interfaces. On
//! Linux the kernel reports every change of a link, an address, or a
//! route on a netlink socket. The follower waits for such a report, reads
//! the host state once, and gives the reading to the network registry.
//! The registry publishes the reading under its lock. The follower never
//! reads the host at an interval.
//!
//! On another platform the follower has no kernel source yet. The Local
//! profile state of the registry is then the source: every command that
//! reads the host gives its reading to the registry.
//!
//! The follower runs while a watch holds it. The last holder that goes
//! away ends it.

use super::local_status::LocalProbe;
use crate::Daemon;
use std::sync::{Arc, Weak};
use tokio::sync::Notify;

/// The reader of the host interfaces.
pub type ProbeFn = Arc<dyn Fn() -> LocalProbe + Send + Sync>;

/// The follower of the host interface events.
///
/// The drop of the last holder ends the task of the follower.
pub struct LocalWatch {
    /// The task that waits for the events.
    task: tokio::task::JoinHandle<()>,
    /// A wake-up of the task outside the kernel source.
    nudge: Arc<Notify>,
}

impl std::fmt::Debug for LocalWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalWatch").finish_non_exhaustive()
    }
}

impl Drop for LocalWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LocalWatch {
    /// Start the follower of one Service.
    ///
    /// The caller runs inside a Tokio runtime. The task holds the Service
    /// only while it handles one event.
    pub(crate) fn start(daemon: Weak<Daemon>) -> Arc<Self> {
        let nudge = Arc::new(Notify::new());
        let task = tokio::spawn(follow(daemon, Arc::clone(&nudge)));
        Arc::new(Self { task, nudge })
    }

    /// Handle one interface event that came from outside the kernel.
    ///
    /// A test calls this to stand for a kernel report. The follower then
    /// reads the host state once, as at a kernel report.
    pub fn nudge(&self) {
        self.nudge.notify_one();
    }
}

/// Wait for each interface event and give one reading to the registry.
///
/// A failed kernel source leaves the nudge as the only wake-up. The
/// task then logs the failure once.
async fn follow(daemon: Weak<Daemon>, nudge: Arc<Notify>) {
    let mut kernel = match kernel::Events::open() {
        Ok(events) => Some(events),
        Err(error) => {
            tracing::debug!(%error, "no kernel interface events");
            None
        }
    };
    loop {
        match kernel.as_mut() {
            Some(events) => {
                let failed = tokio::select! {
                    () = nudge.notified() => None,
                    result = events.next() => result.err(),
                };
                if let Some(error) = failed {
                    tracing::warn!(%error, "the kernel interface events stopped");
                    kernel = None;
                    continue;
                }
            }
            None => nudge.notified().await,
        }
        let Some(daemon) = daemon.upgrade() else {
            return;
        };
        let probe = daemon.local_probe();
        let Ok(reading) = tokio::task::spawn_blocking(move || probe()).await else {
            continue;
        };
        // The registry publishes the reading under its lock.
        if let Ok(mut registry) = daemon.network_registry().lock() {
            registry.refresh_local(&reading);
        }
    }
}

/// The kernel source of the interface events on Linux.
///
/// The source is a netlink route socket. It joins the groups of the
/// links, the addresses, and the routes.
#[cfg(target_os = "linux")]
mod kernel {
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    use tokio::io::unix::AsyncFd;

    /// The groups of the kernel reports: links, addresses, and routes.
    const GROUPS: libc::c_int = libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE;

    /// The size of the read buffer of one kernel message.
    const MESSAGE_BYTES: usize = 16 * 1024;

    /// The netlink socket of the interface reports.
    pub(super) struct Events(AsyncFd<Socket>);

    impl Events {
        /// Open the socket and join the report groups.
        pub(super) fn open() -> std::io::Result<Self> {
            let mut socket = Socket::new(NETLINK_ROUTE)?;
            socket.bind(&SocketAddr::new(0, GROUPS as u32))?;
            socket.set_non_blocking(true)?;
            Ok(Self(AsyncFd::new(socket)?))
        }

        /// Wait for one batch of kernel reports and read all of them.
        ///
        /// The content of a report does not matter: every report means
        /// that the host state can have changed. A full socket buffer
        /// lost reports, so it counts as a report too.
        pub(super) async fn next(&mut self) -> std::io::Result<()> {
            let mut buffer = Vec::with_capacity(MESSAGE_BYTES);
            loop {
                let mut guard = self.0.readable().await?;
                let mut reported = false;
                loop {
                    buffer.clear();
                    match guard.get_inner().recv(&mut buffer, 0) {
                        Ok(_) => reported = true,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                            reported = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if reported {
                    return Ok(());
                }
            }
        }
    }
}

/// The kernel source on a platform without interface events yet.
///
/// The open fails, so the follower runs on the nudge alone.
#[cfg(not(target_os = "linux"))]
mod kernel {
    /// No kernel source.
    pub(super) struct Events;

    impl Events {
        /// The platform has no kernel source yet.
        pub(super) fn open() -> std::io::Result<Self> {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        }

        /// Never ends: the platform reports no event.
        pub(super) async fn next(&mut self) -> std::io::Result<()> {
            std::future::pending().await
        }
    }
}
