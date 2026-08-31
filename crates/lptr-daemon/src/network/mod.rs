//! Network registry, detection adapters, and overlay support.
//!
//! The registry holds one profile per known network: the built-in Local
//! profile, detected runtime profiles (Tailscale, EasyTier), and file
//! entries from `networks.json`. Detection runs at service start and on
//! each `network` or dial request. It never scans, probes, or starts a
//! daemon.

pub mod easytier;
pub mod hints;
pub mod local_status;
pub mod registry;
pub mod tailscale;

use serde::{Deserialize, Serialize};

/// The type of a network profile.
///
/// The schema accepts unknown types so the registry can preserve entries
/// from future versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkType {
    /// The local network (LAN).
    Local,
    /// A Tailscale tailnet.
    Tailscale,
    /// An EasyTier virtual network.
    Easytier,
    /// An unknown type from a newer version. The string holds the raw
    /// type name.
    #[serde(untagged)]
    Unknown(String),
}

impl std::fmt::Display for NetworkType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local => write!(f, "local"),
            Self::Tailscale => write!(f, "tailscale"),
            Self::Easytier => write!(f, "easytier"),
            Self::Unknown(s) => write!(f, "{s}"),
        }
    }
}

/// The origin of a network profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileOrigin {
    /// Built in to the service (the Local profile).
    Builtin,
    /// Detected at runtime from a running daemon.
    Detected,
    /// Read from the `networks.json` file.
    Configured,
}

impl std::fmt::Display for ProfileOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Builtin => write!(f, "builtin"),
            Self::Detected => write!(f, "detected"),
            Self::Configured => write!(f, "configured"),
        }
    }
}

/// The runtime state of a network profile.
///
/// Each network type has its own set of valid state words. The CLI
/// renders the state as a plain word, never only a color or symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkState {
    // -- Tailscale states (mapped from BackendState) --
    /// The daemon is running and connected.
    Running,
    /// The daemon needs a login.
    NeedsLogin,
    /// The daemon is starting up.
    Starting,
    /// The daemon is stopped.
    Stopped,
    /// A socket file exists but no daemon is behind it.
    StaleSocket,

    // -- EasyTier states --
    /// The RPC portal is unreachable (refused or timed out).
    Unreachable,

    // -- Local states --
    /// Wi-Fi path is active.
    Wifi,
    /// Ethernet path is active.
    Ethernet,
    /// A network is active but no Point was discovered nearby.
    NoPointNearby,
    /// The local-network permission is off (macOS).
    PermissionOff,
    /// No usable network interface.
    NoInterface,

    /// The profile type is not known to this build.
    Unsupported,
}

impl std::fmt::Display for NetworkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let word = match self {
            Self::Running => "running",
            Self::NeedsLogin => "needs-login",
            Self::Starting => "starting",
            Self::Stopped => "stopped",
            Self::StaleSocket => "stale-socket",
            Self::Unreachable => "unreachable",
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
            Self::NoPointNearby => "no-point-nearby",
            Self::PermissionOff => "permission-off",
            Self::NoInterface => "no-interface",
            Self::Unsupported => "unsupported",
        };
        write!(f, "{word}")
    }
}

/// A network profile in the registry.
#[derive(Debug, Clone)]
pub struct NetworkProfile {
    /// The stable profile identifier (e.g. "local", "tailscale", "easytier").
    pub id: String,
    /// The type of network.
    pub network_type: NetworkType,
    /// A display name for the profile.
    pub display_name: String,
    /// The origin of this profile entry.
    pub origin: ProfileOrigin,
    /// The current runtime state.
    pub state: NetworkState,
    /// The own address on this network, if available.
    pub self_addr: Option<String>,
}

/// A peer entry from a network overlay.
///
/// Network peers are control-plane hints. They carry no Device ID and
/// must not appear as Points (e2ee.md section 7).
#[derive(Debug, Clone)]
pub struct PeerEntry {
    /// The peer's hostname or display name.
    pub name: String,
    /// The overlay address of the peer.
    pub addr: String,
    /// A presence hint word (e.g. "online", "idle", "offline").
    pub presence: String,
}

/// Detail view for a Tailscale profile.
#[derive(Debug, Clone, Default)]
pub struct TailscaleDetail {
    /// The Tailscale IP addresses assigned to this node.
    pub ips: Vec<String>,
    /// The tailnet name (MagicDNS suffix).
    pub tailnet_name: String,
    /// The authentication state (the BackendState string).
    pub auth_state: String,
    /// The endpoint variant that was used for detection.
    pub endpoint_variant: String,
}

/// Detail view for an EasyTier profile.
#[derive(Debug, Clone, Default)]
pub struct EasytierDetail {
    /// The virtual IPv4 address.
    pub virtual_ipv4: String,
    /// The hostname of this node.
    pub hostname: String,
    /// The network name.
    pub network_name: String,
    /// The node version.
    pub node_version: String,
}

/// The detail of a network show result.
#[derive(Debug, Clone)]
pub enum NetworkDetail {
    /// The Local network view.
    Local(local_status::LocalView),
    /// The Tailscale detail.
    Tailscale(TailscaleDetail),
    /// The EasyTier detail.
    Easytier(EasytierDetail),
}

/// A network adapter detects a running network daemon and mirrors its
/// state as a read-only profile.
///
/// Each adapter type (Tailscale, EasyTier) implements this trait. The
/// registry calls the adapter during a refresh cycle. The trait is
/// dyn-compatible so the registry can hold heterogeneous adapters.
pub trait NetworkAdapter: Send + Sync {
    /// Detect whether the network daemon is running.
    ///
    /// Returns `Some(profile)` when the daemon is detected, `None` when
    /// it is absent. A stale socket or an unreachable portal returns a
    /// profile with the matching state word.
    fn detect(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<NetworkProfile>> + Send + '_>>;

    /// Return the detail view for `network show`.
    fn detail(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<NetworkDetail>> + Send + '_>>;

    /// Return the overlay peers for `network peers`.
    fn peers(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<PeerEntry>> + Send + '_>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_type_display() {
        assert_eq!(NetworkType::Local.to_string(), "local");
        assert_eq!(NetworkType::Tailscale.to_string(), "tailscale");
        assert_eq!(NetworkType::Easytier.to_string(), "easytier");
        assert_eq!(
            NetworkType::Unknown("frobnet".to_string()).to_string(),
            "frobnet"
        );
    }

    #[test]
    fn network_state_display() {
        assert_eq!(NetworkState::Running.to_string(), "running");
        assert_eq!(NetworkState::NeedsLogin.to_string(), "needs-login");
        assert_eq!(NetworkState::StaleSocket.to_string(), "stale-socket");
        assert_eq!(NetworkState::Unsupported.to_string(), "unsupported");
    }

    #[test]
    fn profile_origin_display() {
        assert_eq!(ProfileOrigin::Builtin.to_string(), "builtin");
        assert_eq!(ProfileOrigin::Detected.to_string(), "detected");
        assert_eq!(ProfileOrigin::Configured.to_string(), "configured");
    }

    #[test]
    fn network_type_serde_roundtrip() {
        let known = NetworkType::Tailscale;
        let json = serde_json::to_string(&known).unwrap();
        let back: NetworkType = serde_json::from_str(&json).unwrap();
        assert_eq!(back, NetworkType::Tailscale);

        let unknown_json = "\"frobnet\"";
        let back: NetworkType = serde_json::from_str(unknown_json).unwrap();
        assert_eq!(back, NetworkType::Unknown("frobnet".to_string()));
    }
}
