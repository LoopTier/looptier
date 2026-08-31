//! Network registry, local status, and hint store.
//!
//! The registry holds one profile per known network: the built-in Local
//! profile and configured profiles from `networks.json`. Each configured
//! profile owns an embedded network stack instance.

pub mod hints;
pub mod local_status;
pub mod registry;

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
    /// Added by the user through `network add`.
    Configured,
}

impl std::fmt::Display for ProfileOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Builtin => write!(f, "builtin"),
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
    // -- Tailscale embedded states --
    /// The node is connected to the control server and has peers.
    Joined,
    /// The node is connecting to the control server.
    Joining,
    /// The node awaits admin approval on the control server.
    WaitingForApproval,
    /// The node needs an auth key (first start or expired key).
    NeedsAuth,

    // -- EasyTier embedded states --
    /// The instance is connecting to its peer(s).
    Connecting,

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

    // -- Shared --
    /// The stack hit an error during start or operation.
    Error,
    /// The profile type is not known to this build.
    Unsupported,
}

impl std::fmt::Display for NetworkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let word = match self {
            Self::Joined => "joined",
            Self::Joining => "joining",
            Self::WaitingForApproval => "waiting-for-approval",
            Self::NeedsAuth => "needs-auth",
            Self::Connecting => "connecting",
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
            Self::NoPointNearby => "no-point-nearby",
            Self::PermissionOff => "permission-off",
            Self::NoInterface => "no-interface",
            Self::Error => "error",
            Self::Unsupported => "unsupported",
        };
        write!(f, "{word}")
    }
}

/// A network profile in the registry.
#[derive(Debug, Clone)]
pub struct NetworkProfile {
    /// The stable profile identifier. Generated at `network add` time.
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
    /// The authentication state word.
    pub auth_state: String,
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
    /// The stack version.
    pub stack_version: String,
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
        assert_eq!(NetworkState::Joined.to_string(), "joined");
        assert_eq!(NetworkState::Joining.to_string(), "joining");
        assert_eq!(
            NetworkState::WaitingForApproval.to_string(),
            "waiting-for-approval"
        );
        assert_eq!(NetworkState::NeedsAuth.to_string(), "needs-auth");
        assert_eq!(NetworkState::Connecting.to_string(), "connecting");
        assert_eq!(NetworkState::Error.to_string(), "error");
        assert_eq!(NetworkState::Unsupported.to_string(), "unsupported");
    }

    #[test]
    fn profile_origin_display() {
        assert_eq!(ProfileOrigin::Builtin.to_string(), "builtin");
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
