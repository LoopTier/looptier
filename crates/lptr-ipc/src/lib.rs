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
    /// Start a pairing request to a target Point.
    PairRequest {
        /// A prefix or full Device ID of the target Point.
        point: String,
    },
    /// Query the status of a pairing request.
    PairStatus {
        /// The request ID (8 hex characters), or empty for the current.
        id: Option<String>,
    },
    /// Cancel a pending pairing request.
    PairCancel {
        /// The request ID (8 hex characters).
        id: String,
    },
    /// List inbound pairing requests awaiting a decision.
    AccessRequests,
    /// Allow an inbound pairing request and start verification.
    AccessAllow {
        /// The request ID (8 hex characters).
        id: String,
    },
    /// Deny an inbound pairing request.
    AccessDeny {
        /// The request ID (8 hex characters).
        id: String,
    },
    /// Submit the verification pick (0-based card index: 0, 1, or 2).
    AccessPick {
        /// The request ID (8 hex characters).
        id: String,
        /// The chosen card index (0-based).
        pick: usize,
    },
    /// List all paired Points.
    PointList,
    /// Remove a paired Point.
    PointRemove {
        /// A prefix or full Device ID of the Point to remove.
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

    /// A pairing request was created.
    PairRequestCreated(PairRequestInfo),

    /// The status of a pairing request.
    PairStatusResult(PairStatusInfo),

    /// The request was cancelled, denied, or expired.
    PairEnded(PairEndedInfo),

    /// The list of inbound pairing requests.
    AccessRequestsList(AccessRequestsList),

    /// The verification cards for `access allow`.
    AccessAllowResult(AccessAllowResult),

    /// The verification result after the pick.
    AccessPickResult(AccessPickResult),

    /// The list of paired Points.
    PointListResult(PointListResult),

    /// A point was removed.
    PointRemoved,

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
    /// A pairing request is already pending.
    AlreadyPending,
    /// The target Point is already paired.
    AlreadyPaired,
    /// A cooldown is active after failed verifications.
    CooldownActive {
        /// Seconds remaining in the cooldown.
        remaining_secs: u64,
    },
    /// The pairing request ID was not found.
    RequestNotFound {
        /// The request ID that was looked up.
        id: String,
    },
    /// The request is in the wrong state for the operation.
    WrongState {
        /// The request ID.
        id: String,
        /// The current state label.
        state: String,
        /// The expected state label.
        expected: String,
    },
    /// The verification pick was wrong.
    WrongPick,
    /// The verification window expired.
    VerificationTimeout,
    /// The peer binding check failed.
    PeerBindingMismatch,
    /// The peer rejected the IK handshake (not paired on their end).
    PeerRejectedIk,
    /// No target found in the discovery result.
    TargetNotFound {
        /// The prefix that was searched.
        prefix: String,
    },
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

// ---------------------------------------------------------------------------
// Pairing IPC types
// ---------------------------------------------------------------------------

/// Information about a created pairing request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequestInfo {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The target's short Point ID.
    pub target_short_id: String,
    /// Seconds until the pending window expires.
    pub remaining_secs: u64,
}

/// The status of a pairing request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairStatusInfo {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The peer's short Point ID.
    pub peer_short_id: String,
    /// The peer's claimed display name.
    pub peer_name: String,
    /// The current state label.
    pub state: String,
    /// Seconds remaining in the current window.
    pub remaining_secs: u64,
    /// The direction ("outbound" or "inbound").
    pub direction: String,
}

/// Information about an ended pairing request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairEndedInfo {
    /// The request ID.
    pub id: String,
    /// The final state label.
    pub state: String,
}

/// The list of inbound pairing requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequestsList {
    /// The pending inbound requests.
    pub requests: Vec<AccessRequestInfo>,
}

/// One inbound pairing request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequestInfo {
    /// The request ID (8 hex characters).
    pub id: String,
    /// The peer's short Point ID.
    pub peer_short_id: String,
    /// The peer's claimed display name.
    pub peer_name: String,
    /// Seconds remaining in the pending window.
    pub remaining_secs: u64,
}

/// The verification cards from `access allow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessAllowResult {
    /// The request ID.
    pub id: String,
    /// The three verification cards. Each card is three indices into
    /// the SAS emoji table. The cards are in shuffled order. No true-card
    /// marker is present.
    pub cards: Vec<Vec<u8>>,
    /// Seconds remaining in the verification window.
    pub remaining_secs: u64,
}

/// The result of a verification pick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPickResult {
    /// Whether the pick was correct.
    pub correct: bool,
    /// The request ID.
    pub id: String,
}

/// The list of paired Points.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointListResult {
    /// The paired Points.
    pub points: Vec<PairedPointInfo>,
}

/// One paired Point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedPointInfo {
    /// The short (12-character) Device ID.
    pub short_id: String,
    /// The display name.
    pub name: String,
    /// Whether the Point is currently online.
    pub online: bool,
    /// The network name ("local"), or empty if offline.
    pub network: String,
    /// The last-seen time as a human-readable string.
    pub last_seen: String,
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
