//! IPC message types between the `lptr` client and the daemon.
//!
//! This is a walking skeleton. The `get-self` and `discover` requests exist.
//! The full IPC contract (framing, error envelope, Unix socket transport)
//! comes with a later feature.

use serde::{Deserialize, Serialize};

/// A request from the client to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Request the local device identity.
    GetSelf,
    /// Discover peers on a named network (e.g. "local").
    Discover {
        /// The network to browse. Only "local" is supported.
        network: String,
    },
    /// Send ping probes to a peer inside the secure channel.
    Ping {
        /// A prefix or full Device ID of the target Point.
        point: String,
    },
    /// List the known connection paths for a peer.
    Paths {
        /// A prefix or full Device ID of the target Point.
        point: String,
    },
}

/// A reply from the daemon to the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcReply {
    /// The local device identity.
    SelfInfo(SelfInfo),

    /// Discovered peers on a network.
    DiscoverResult(DiscoverResult),

    /// A transport or discovery error, structured for i18n rendering.
    TransportError(TransportErrorInfo),

    /// The combined ping result: all probes and the summary.
    PingResult(PingResultReply),

    /// The connection paths for a peer.
    PathsResult(PathsResult),

    /// A structured error from the daemon, routed through the catalog.
    IpcError(IpcErrorKind),

    /// An error from the daemon (legacy, unstructured).
    Error(String),
}

/// Structured error kinds carried through the IPC layer.
///
/// The CLI renders each variant through the message catalog. No user-facing
/// text is produced by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcErrorKind {
    /// The target Point is not paired.
    NotPaired,
    /// The point prefix argument is empty.
    PrefixEmpty,
    /// The point prefix argument is too long.
    PrefixTooLong {
        /// The actual length in characters.
        len: usize,
        /// The maximum allowed length.
        max: usize,
    },
    /// The point prefix argument is too short.
    PrefixTooShort {
        /// The actual length in characters.
        len: usize,
        /// The minimum required length.
        min: usize,
    },
    /// The point prefix argument contains characters outside the base32
    /// alphabet.
    PrefixNotBase32,
}

/// A structured transport error passed through the IPC reply.
///
/// This carries the variant kind and a detail string so the CLI can render
/// the error through the message catalog instead of passing a pre-formatted
/// string. The full IPC error envelope (stable codes, message keys) comes
/// with a later feature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportErrorInfo {
    /// The error variant kind.
    pub kind: TransportErrorKind,
    /// A human-readable detail string.
    pub detail: String,
    /// The port number, when the error is port-specific (e.g. `BindFailed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// The transport error variant kind.
///
/// Mirrors the variant names in `lptr_transport::TransportError` without
/// pulling in the transport crate as a dependency. The CLI uses this enum
/// to route to the correct catalog entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportErrorKind {
    /// The DNS-SD daemon is not available.
    DaemonUnavailable,
    /// DNS-SD registration failed.
    RegistrationFailed,
    /// DNS-SD browse failed.
    BrowseFailed,
    /// All resolved addresses were unreachable.
    AllAddressesUnreachable,
    /// TCP bind failed.
    BindFailed,
    /// A general I/O error.
    Io,
    /// Unknown network name.
    UnknownNetwork,
}

/// The result of a `Discover` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverResult {
    /// The discovered peers.
    pub points: Vec<DiscoveredPointInfo>,
}

/// One discovered peer, as returned by the Discover IPC reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPointInfo {
    /// The full 52-character Device ID.
    pub device_id: String,
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The resolved network addresses.
    pub addrs: Vec<String>,
    /// The service port.
    pub port: u16,
    /// Whether this Point can be controlled.
    pub target_capable: bool,
}

/// The combined ping result: all probes and the summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResultReply {
    /// One entry per probe, in send order.
    pub probes: Vec<PingProbeResult>,
    /// The summary after all probes complete.
    pub summary: PingSummary,
}

/// One ping probe result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingProbeResult {
    /// The probe sequence number (1-based).
    pub seq: u32,
    /// The round-trip time in microseconds, or `None` on timeout/error.
    pub rtt_us: Option<u64>,
    /// A typed error when the probe failed. The CLI renders each variant
    /// through the message catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PingProbeError>,
}

/// Typed errors for a single ping probe.
///
/// The CLI renders each variant through the message catalog. No user-facing
/// text is produced by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PingProbeError {
    /// The probe timed out without a reply.
    Timeout,
    /// The connection to the peer failed.
    ConnectionFailed,
}

/// Summary after all ping probes complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingSummary {
    /// Number of probes sent.
    pub sent: u32,
    /// Number of probes that received a reply.
    pub received: u32,
    /// Minimum round-trip time in microseconds.
    pub min_us: Option<u64>,
    /// Average round-trip time in microseconds.
    pub avg_us: Option<u64>,
    /// Maximum round-trip time in microseconds.
    pub max_us: Option<u64>,
}

/// The result of a `Paths` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathsResult {
    /// The known connection paths for the peer.
    pub paths: Vec<PathInfo>,
}

/// One connection path to a peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathInfo {
    /// The network name (e.g. "local").
    pub network: String,
    /// The resolved address.
    pub address: String,
    /// The port.
    pub port: u16,
    /// The last measured latency in microseconds, if known.
    pub latency_us: Option<u64>,
    /// Whether this is the currently active path.
    pub active: bool,
}

/// The fields returned by `point self`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfInfo {
    /// The full 52-character Device ID.
    pub device_id: String,

    /// The display name.
    pub display_name: String,

    /// The public key as a lowercase base32 string (no padding).
    pub public_key: String,

    /// Whether this device can control others.
    pub can_control: bool,

    /// Whether this device can be controlled by others.
    pub can_be_controlled: bool,

    /// The capability list. Empty until capabilities are implemented.
    pub capabilities: Vec<String>,
}
