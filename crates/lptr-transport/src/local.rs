//! Local transport: TCP listener and connector on the LAN.
//!
//! The listener binds the configured port (default 47100). When the port is
//! taken, it falls back to an ephemeral port. The advertised port is always the
//! port actually bound.
//!
//! The connector tries every resolved address in order, with a per-address
//! timeout. Routable addresses come before link-local. A vanished peer
//! produces a clear error in bounded time.
//!
//! The listener enforces a cap on pre-handshake connections and drops idle
//! ones after a timeout.

use crate::{
    CONNECT_TIMEOUT_SECS, Connection, DiscoveredPoint, PRE_HANDSHAKE_CAP, PRE_HANDSHAKE_IDLE_SECS,
    Transport, TransportError,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};

/// The Local transport: TCP on the LAN.
pub struct LocalTransport;

impl Transport for LocalTransport {
    async fn connect(&self, peer: &DiscoveredPoint) -> Result<Box<dyn Connection>, TransportError> {
        connect_to_peer(peer).await
    }
}

/// Connect to a discovered peer.
///
/// Tries every address in order with a per-address timeout. Returns the first
/// successful connection or an error when all addresses fail.
async fn connect_to_peer(peer: &DiscoveredPoint) -> Result<Box<dyn Connection>, TransportError> {
    let addrs = order_addresses(&peer.addrs);

    if addrs.is_empty() {
        return Err(TransportError::AllAddressesUnreachable);
    }

    for addr in &addrs {
        let sock_addr = SocketAddr::new(*addr, peer.port);
        let connect_timeout = Duration::from_secs(CONNECT_TIMEOUT_SECS);

        match timeout(connect_timeout, TcpStream::connect(sock_addr)).await {
            Ok(Ok(stream)) => {
                // Disable Nagle for low-latency framing.
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            Ok(Err(_)) | Err(_) => {
                // This address failed or timed out. Try the next one.
                continue;
            }
        }
    }

    Err(TransportError::AllAddressesUnreachable)
}

/// Order addresses: routable first, link-local second, loopback last.
/// Within each group, preserve the original order from the resolver.
///
/// A LAN peer must never render as 127.0.0.1. When the address set contains
/// routable or link-local addresses, the loopback addresses sort last. The
/// caller still tries every address, so loopback is reachable for same-host
/// connections.
pub fn order_addresses(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let mut routable = Vec::new();
    let mut link_local = Vec::new();
    let mut loopback = Vec::new();

    for addr in addrs {
        if is_loopback(addr) {
            loopback.push(*addr);
        } else if is_link_local(addr) {
            link_local.push(*addr);
        } else {
            routable.push(*addr);
        }
    }

    routable.extend(link_local);
    routable.extend(loopback);
    routable
}

/// Return true when the address is loopback (127.0.0.0/8 or ::1).
fn is_loopback(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Return true when the address is link-local (169.254.0.0/16 or fe80::/10).
fn is_link_local(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            // fe80::/10
            let segments = v6.segments();
            (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The local TCP listener with port fallback and pre-handshake connection cap.
///
/// Binds both IPv4 (`0.0.0.0`) and IPv6 (`[::]` with `IPV6_V6ONLY=true`) so
/// that peers reachable only over IPv6 can connect. Both sockets share the
/// same port number and the same pre-handshake semaphore.
pub struct LocalListener {
    listener_v4: TcpListener,
    listener_v6: Option<TcpListener>,
    port: u16,
    pre_handshake: Arc<tokio::sync::Semaphore>,
}

/// Return true when no live listener holds the port on IPv4 wildcard.
///
/// Creates a TCP socket with `SO_REUSEADDR`, binds, and calls `listen()`.
/// `SO_REUSEADDR` lets the bind succeed when TIME_WAIT remnants exist on the
/// port (common after dropping pre-handshake connections). `listen()` then
/// fails when another socket is actively listening, which is the condition
/// the caller must detect. On both Linux and macOS the kernel refuses a
/// second `listen()` on an address already held by a listener.
fn port_is_available(port: u16) -> bool {
    let socket = match socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    ) {
        Ok(s) => s,
        Err(_) => return false,
    };

    // SO_REUSEADDR allows the bind to succeed even when TIME_WAIT entries
    // exist on this port. Without it, a service restart after dropping
    // pre-handshake connections would fall back to an ephemeral port.
    if socket.set_reuse_address(true).is_err() {
        return false;
    }

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    if socket.bind(&addr.into()).is_err() {
        return false;
    }

    // listen() fails when a live listener already holds this address. A
    // TIME_WAIT remnant does not block listen(). Drop the probe socket
    // before the caller binds the real listener.
    socket.listen(1).is_ok()
}

/// Bind a `TcpListener` via `socket2` with `IPV6_V6ONLY=true` on the given
/// port, then convert to a tokio `TcpListener`.
fn bind_v6_only(port: u16) -> Result<TcpListener, std::io::Error> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    TcpListener::from_std(std::net::TcpListener::from(socket))
}

impl LocalListener {
    /// Bind the listener on the given port. When the port is taken, fall back
    /// to an ephemeral port (port 0).
    ///
    /// Always binds IPv4 first. Then attempts an IPv6 bind on the same port
    /// with `IPV6_V6ONLY=true`. A failed IPv6 bind is not fatal (the host may
    /// lack IPv6 support).
    pub async fn bind(port: u16) -> Result<Self, TransportError> {
        // Probe whether a live listener holds the preferred port. The probe
        // binds with SO_REUSEADDR (so TIME_WAIT remnants do not block it)
        // and calls listen(). A live listener causes listen() to fail.
        let available = port == 0 || port_is_available(port);

        let listener_v4 = if available {
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => l,
                Err(_) if port != 0 => {
                    // Port taken (race between probe and bind): fall back.
                    TcpListener::bind(("0.0.0.0", 0u16))
                        .await
                        .map_err(|e| TransportError::BindFailed { port: 0, source: e })?
                }
                Err(e) => return Err(TransportError::BindFailed { port, source: e }),
            }
        } else {
            // Port is taken: fall back to ephemeral.
            TcpListener::bind(("0.0.0.0", 0u16))
                .await
                .map_err(|e| TransportError::BindFailed { port: 0, source: e })?
        };

        let actual_port = listener_v4
            .local_addr()
            .map_err(|e| TransportError::Io {
                context: "read bound address".to_string(),
                source: e,
            })?
            .port();

        // Attempt IPv6 bind on the same port. Non-fatal when IPv6 is absent.
        let listener_v6 = bind_v6_only(actual_port).ok();

        Ok(Self {
            listener_v4,
            listener_v6,
            port: actual_port,
            pre_handshake: Arc::new(tokio::sync::Semaphore::new(PRE_HANDSHAKE_CAP)),
        })
    }

    /// Return the port the listener is actually bound to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Accept one connection with pre-handshake cap enforcement.
    ///
    /// Uses a semaphore so the cap cannot be exceeded by concurrent accepts.
    /// When the pre-handshake cap is reached, incoming connections are accepted
    /// at the TCP level and dropped immediately.
    pub async fn accept(
        &self,
    ) -> Result<(TcpStream, SocketAddr, PreHandshakeGuard), TransportError> {
        loop {
            let (stream, addr) = self.accept_raw().await?;

            // Acquire a semaphore permit. When the cap is reached, drop the
            // connection immediately instead of blocking.
            let permit = match self.pre_handshake.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    // Cap reached: drop the connection silently.
                    drop(stream);
                    continue;
                }
            };

            let guard = PreHandshakeGuard { _permit: permit };

            // Set nodelay for low-latency framing.
            let _ = stream.set_nodelay(true);

            return Ok((stream, addr, guard));
        }
    }

    /// Accept from whichever listener (v4 or v6) has a connection ready first.
    async fn accept_raw(&self) -> Result<(TcpStream, SocketAddr), TransportError> {
        let map_err = |e: std::io::Error| TransportError::Io {
            context: "accept connection".to_string(),
            source: e,
        };

        match &self.listener_v6 {
            Some(v6) => {
                tokio::select! {
                    result = self.listener_v4.accept() => result.map_err(map_err),
                    result = v6.accept() => result.map_err(map_err),
                }
            }
            None => self.listener_v4.accept().await.map_err(map_err),
        }
    }

    /// Return the current number of pre-handshake connections.
    pub fn pre_handshake_count(&self) -> usize {
        PRE_HANDSHAKE_CAP - self.pre_handshake.available_permits()
    }
}

/// A guard that frees one pre-handshake slot when dropped.
///
/// The guard owns a semaphore permit. The caller holds this guard until the
/// connection completes the handshake (or the idle timeout fires). Dropping
/// the guard frees the slot immediately.
pub struct PreHandshakeGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// Spawn a task that closes a pre-handshake connection after the idle timeout.
///
/// The guard owns the `TcpStream` indirectly through the caller. When the
/// idle timeout fires, the guard and stream are dropped, which closes the
/// socket and frees the slot. The caller passes ownership of both.
pub fn spawn_idle_drop(stream: TcpStream, guard: PreHandshakeGuard) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(PRE_HANDSHAKE_IDLE_SECS)).await;
        drop(stream);
        drop(guard);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;

    /// Routable addresses come first, link-local second, loopback last.
    #[test]
    fn address_ordering() {
        let addrs: Vec<IpAddr> = vec![
            "fe80::1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            "fe80::2".parse().unwrap(),
            "::1".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
        ];
        let ordered = order_addresses(&addrs);
        assert_eq!(ordered[0], "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(ordered[1], "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!(ordered[2], "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(ordered[3], "fe80::2".parse::<IpAddr>().unwrap());
        assert_eq!(ordered[4], "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(ordered[5], "::1".parse::<IpAddr>().unwrap());
    }

    /// Link-local detection works for both IPv4 and IPv6.
    #[test]
    fn link_local_detection() {
        assert!(is_link_local(&"169.254.1.1".parse().unwrap()));
        assert!(is_link_local(&"fe80::1".parse().unwrap()));
        assert!(!is_link_local(&"192.168.1.1".parse().unwrap()));
        assert!(!is_link_local(&"2001:db8::1".parse().unwrap()));
        assert!(!is_link_local(&"::1".parse().unwrap()));
    }

    /// Loopback detection works for both IPv4 and IPv6.
    #[test]
    fn loopback_detection() {
        assert!(is_loopback(&"127.0.0.1".parse().unwrap()));
        assert!(is_loopback(&"127.255.255.255".parse().unwrap()));
        assert!(is_loopback(&"::1".parse().unwrap()));
        assert!(!is_loopback(&"192.168.1.1".parse().unwrap()));
        assert!(!is_loopback(&"fe80::1".parse().unwrap()));
        assert!(!is_loopback(&"2001:db8::1".parse().unwrap()));
    }

    /// The listener binds successfully and reports the correct port.
    #[tokio::test]
    async fn listener_binds_ephemeral() {
        let listener = LocalListener::bind(0).await.expect("bind must succeed");
        assert_ne!(listener.port(), 0, "bound port must not be 0");
    }

    /// Port fallback: when the default port is taken, the listener binds an
    /// ephemeral port.
    #[tokio::test]
    async fn port_fallback_when_taken() {
        // Bind the wildcard address first. Using 0.0.0.0 instead of 127.0.0.1
        // so the blocker covers the same address the listener uses.
        let blocker =
            std::net::TcpListener::bind(("0.0.0.0", 0)).expect("blocker bind must succeed");
        let taken_port = blocker.local_addr().unwrap().port();

        // The listener should fall back to an ephemeral port.
        let listener = LocalListener::bind(taken_port)
            .await
            .expect("fallback bind must succeed");
        assert_ne!(listener.port(), taken_port, "must not bind the taken port");
    }

    /// Port fallback: when a live listener holds the port, the service
    /// binds an ephemeral port instead. This is the primary purpose of the
    /// probe and must work on every platform.
    #[tokio::test]
    async fn port_fallback_when_listener_present() {
        // Bind AND listen on the wildcard address so the blocker is a real
        // listener, not just a bound socket. The probe detects live
        // listeners through listen(), so the blocker must call listen().
        let blocker = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("blocker socket");
        blocker
            .set_reuse_address(true)
            .expect("blocker set_reuse_address");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        blocker.bind(&addr.into()).expect("blocker bind");
        blocker.listen(128).expect("blocker listen");
        let taken_port = blocker
            .local_addr()
            .expect("blocker local_addr")
            .as_socket()
            .expect("blocker as_socket")
            .port();

        let listener = LocalListener::bind(taken_port)
            .await
            .expect("fallback bind must succeed");
        assert_ne!(
            listener.port(),
            taken_port,
            "the listener must fall back when a live listener holds the port"
        );
    }

    /// Connect to a vanished peer fails in bounded time.
    #[tokio::test]
    async fn vanished_peer_bounded_error() {
        // Start a listener, get its address, then drop it.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind must succeed");
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let peer = DiscoveredPoint {
            device_id: DeviceId::from_public_key(&[0u8; 32]),
            addrs: vec![addr.ip()],
            port: addr.port(),
            target_capable: true,
            seen_at: std::time::Instant::now(),
        };

        let start = std::time::Instant::now();
        let result = connect_to_peer(&peer).await;
        let elapsed = start.elapsed();

        assert!(result.is_err(), "connect must fail for a vanished peer");
        assert!(
            elapsed < Duration::from_secs(10),
            "connect must fail within 10 seconds, took {:?}",
            elapsed
        );
    }

    /// IPv4-only connect succeeds.
    #[tokio::test]
    async fn connects_v4() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind must succeed");
        let addr = listener.local_addr().unwrap();

        let peer = DiscoveredPoint {
            device_id: DeviceId::from_public_key(&[1u8; 32]),
            addrs: vec![addr.ip()],
            port: addr.port(),
            target_capable: true,
            seen_at: std::time::Instant::now(),
        };

        let result = connect_to_peer(&peer).await;
        assert!(result.is_ok(), "IPv4 connect must succeed");
    }

    /// The listener binds a port that has a TIME_WAIT entry from a prior
    /// connection. This is a regression test: SO_REUSEADDR in the bind path
    /// must let the listener reclaim the port.
    #[tokio::test]
    async fn bind_succeeds_despite_time_wait() {
        // 1. Bind a std listener on an ephemeral port.
        let std_listener =
            std::net::TcpListener::bind("0.0.0.0:0").expect("std listener bind must succeed");
        let port = std_listener.local_addr().unwrap().port();

        // 2. Connect a client and accept the connection.
        let client =
            std::net::TcpStream::connect(("127.0.0.1", port)).expect("client connect must succeed");
        let (accepted, _) = std_listener.accept().expect("accept must succeed");

        // 3. Drop the ACCEPTED stream first so the listener side enters
        //    TIME_WAIT on that port.
        drop(accepted);
        drop(client);
        drop(std_listener);

        // 4. Assert that LocalListener::bind can reclaim the port.
        let listener = LocalListener::bind(port)
            .await
            .expect("bind must succeed despite TIME_WAIT");
        assert_eq!(
            listener.port(),
            port,
            "the listener must bind the same port that has a TIME_WAIT entry"
        );
    }

    /// IPv6-only connect succeeds (loopback).
    #[tokio::test]
    async fn connects_v6() {
        let listener = match TcpListener::bind("[::1]:0").await {
            Ok(l) => l,
            Err(_) => {
                // IPv6 may not be available on this host; skip.
                return;
            }
        };
        let addr = listener.local_addr().unwrap();

        let peer = DiscoveredPoint {
            device_id: DeviceId::from_public_key(&[2u8; 32]),
            addrs: vec![addr.ip()],
            port: addr.port(),
            target_capable: true,
            seen_at: std::time::Instant::now(),
        };

        let result = connect_to_peer(&peer).await;
        assert!(result.is_ok(), "IPv6 connect must succeed");
    }
}
