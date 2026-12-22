//! Transport trait, discovery abstraction, and Local (TCP + DNS-SD) backend.
//!
//! This crate owns the network-level types: the `Transport` trait for
//! connecting to peers, the `DiscoverySource` trait for finding them, and the
//! Local implementation (TCP listener/connector plus DNS-SD advertisement and
//! browse through the system daemon).
//!
//! # The test features
//!
//! Three cargo features of this crate serve tests alone:
//! `tsnet-test-hooks`, `close-test-hooks`, and `easytier-test-hooks`.
//! Each one adds a knob or an observer to a build. The crate turns
//! `tsnet-test-hooks` on for its own tests through a dev dependency on
//! itself. The `lptr` crate turns `close-test-hooks` and
//! `easytier-test-hooks` on for its own tests through a dev dependency.
//!
//! A shipped build must leave the three features off. Cargo offers no
//! way to keep a feature out of `--all-features`. A workspace build
//! with that flag turns them on. Build a release artifact with the default
//! features. The review gate of this crate reads the built binary. It
//! asserts that the binary holds no knob name. The README of the
//! repository holds the same rule for a build.

pub mod advert;
pub mod dnssd;
pub mod local;
pub mod stack;

#[cfg(feature = "net-tailscale")]
mod log_lines;
#[cfg(feature = "net-tailcat")]
pub mod tailcat;
#[cfg(feature = "net-tailscale")]
pub mod tailscale;

#[cfg(feature = "net-easytier")]
pub mod easytier;

pub mod overlay;
pub mod signal_stack;

use lptr_identity::DeviceId;
use std::net::IpAddr;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};

// ---- Protocol constants (from the protocol registry) ----------------------

/// The DNS-SD service type for LoopTier local discovery.
pub const SERVICE_TYPE: &str = "_looptier._tcp";

/// The default listen port for the Local transport.
pub const DEFAULT_PORT: u16 = 47100;

// ---- Implementation constants (not user-configurable) ---------------------

/// Maximum entries in the discovery cache.
pub const CACHE_CAP: usize = 256;

/// Maximum pre-handshake TCP connections on the listener.
pub const PRE_HANDSHAKE_CAP: usize = 64;

/// Idle timeout for a pre-handshake connection (seconds).
pub const PRE_HANDSHAKE_IDLE_SECS: u64 = 15;

/// Per-address connect timeout (seconds).
pub const CONNECT_TIMEOUT_SECS: u64 = 3;

/// Deadline for one Tailscale overlay dial (seconds).
///
/// A tailnet dial can cross a DERP relay, so it needs much more time
/// than the LAN connect timeout. The Tailscale stack passes this value
/// into the Go dial context, so the FFI call returns at the deadline
/// instead of waiting for a peer that never answers.
///
/// The value comes from a measurement. The first dial between two nodes
/// of the headscale fixture took 10.2 to 10.4 seconds in three runs, so
/// a healthy cold dial costs about ten seconds. The deadline is three
/// times that cost. It also matches the connect deadline that the
/// EasyTier stack passes to its own dial.
///
/// A caller that awaits one overlay dial of any stack kind applies the
/// same deadline from the outside. The value is the upper bound of one
/// overlay dial attempt.
pub const TAILSCALE_DIAL_TIMEOUT_SECS: u64 = 30;

/// Browse window for `point discover` (seconds).
pub const BROWSE_WINDOW_SECS: u64 = 3;

/// Base retry interval for DNS-SD registration after a backend failure (seconds).
pub const REGISTRATION_RETRY_BASE_SECS: u64 = 30;

// ---- Core types -----------------------------------------------------------

/// A discovered peer on the network.
///
/// This struct is an unauthenticated hint. Only a completed handshake
/// proves the identity of the remote peer. A spoofed advertisement can produce
/// a `DiscoveredPoint`; the caller must not treat it as trusted.
#[derive(Debug, Clone)]
pub struct DiscoveredPoint {
    /// The full Device ID from the TXT record.
    pub device_id: DeviceId,
    /// The resolved network addresses (routable addresses before link-local).
    pub addrs: Vec<IpAddr>,
    /// The service port.
    pub port: u16,
    /// Whether this Point advertises that it can be controlled (`tgt=1`).
    pub target_capable: bool,
    /// When this Point was last seen in a browse result.
    pub seen_at: Instant,
}

/// Events from a discovery backend.
#[derive(Debug)]
pub enum DiscoveryEvent {
    /// A peer appeared or updated its advertisement.
    Found(DiscoveredPoint),
    /// A peer disappeared (identified by Device ID).
    Lost(DeviceId),
    /// The discovery backend hit an error. The backend stays alive and retries.
    BackendError(TransportError),
}

// ---- Traits ---------------------------------------------------------------

/// A discovery source that produces events when peers appear or vanish.
///
/// Desktop implementations wrap the system DNS-SD daemon. Mobile app layers
/// inject results through the FFI boundary.
pub trait DiscoverySource: Send + Sync {
    /// Start browsing and return a receiver for discovery events.
    ///
    /// The implementation runs its event loop on a background thread. The
    /// caller reads events from the returned receiver.
    fn start_browse(
        &self,
        own_id: DeviceId,
    ) -> Result<std::sync::mpsc::Receiver<DiscoveryEvent>, TransportError>;
}

/// A bidirectional byte stream to a remote peer.
///
/// Any type that supports async read, async write, can be sent across threads,
/// and is safe to use with select/poll qualifies.
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}

/// Blanket implementation: every type that satisfies the bounds is a Connection.
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

/// The transport trait for connecting to remote peers.
///
/// Each transport backend (Local, Tailscale, EasyTier, Relay) implements this
/// trait. The first implementation is `LocalTransport`.
pub trait Transport: Send + Sync {
    /// Connect to a discovered peer and return a byte stream.
    fn connect(
        &self,
        peer: &DiscoveredPoint,
    ) -> impl std::future::Future<Output = Result<Box<dyn Connection>, TransportError>> + Send;
}

// ---- Errors ---------------------------------------------------------------

/// Errors from transport and discovery operations.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The system DNS-SD daemon is not available.
    #[error("the DNS-SD daemon is not available: {detail}")]
    DaemonUnavailable {
        /// A description of the failure.
        detail: String,
    },

    /// DNS-SD registration failed.
    #[error("DNS-SD registration failed: {detail}")]
    RegistrationFailed {
        /// A description of the failure.
        detail: String,
    },

    /// DNS-SD browse failed.
    #[error("DNS-SD browse failed: {detail}")]
    BrowseFailed {
        /// A description of the failure.
        detail: String,
    },

    /// All resolved addresses for a peer were unreachable.
    #[error("all addresses for the peer are unreachable")]
    AllAddressesUnreachable,

    /// The TCP listener failed to bind.
    #[error("bind failed on port {port}: {source}")]
    BindFailed {
        /// The port that was tried.
        port: u16,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// A general I/O error.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// The requested network name is not supported.
    #[error("unknown network \"{name}\"; only \"local\" is available")]
    UnknownNetwork {
        /// The unsupported network name.
        name: String,
    },

    /// The caller gave the join up before it finished.
    ///
    /// The node of such a join is closed or closing. The join reports
    /// no failure of the node: the caller ended the wait, and the
    /// caller already holds its own reason.
    #[error("{context}: the caller gave the join up")]
    JoinAbandoned {
        /// What the operation tried to do.
        context: String,
    },
}
