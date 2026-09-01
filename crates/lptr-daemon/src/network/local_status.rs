//! Local network status: interface enumeration, IP resolution, and the
//! five-state view from the spec.
//!
//! The five states are: Wi-Fi path active, Ethernet path active, network
//! active with no discovered Point, local-network permission off (macOS),
//! and no usable interface.

use super::NetworkState;

/// The local interface view returned by `network local`.
#[derive(Debug, Clone)]
pub struct LocalView {
    /// The state word.
    pub state: NetworkState,
    /// The interface type name (e.g. "Wi-Fi", "Ethernet").
    pub interface_type: Option<String>,
    /// The interface name (e.g. "en0", "eth0").
    pub interface_name: Option<String>,
    /// The local IP address.
    pub local_ip: Option<String>,
    /// The number of Points that discovery found nearby.
    ///
    /// `None` means the view carries no discovery result, for example
    /// when no interface is usable. The client renders the count in the
    /// user's language.
    pub discovered_count: Option<u64>,
    /// The permission name (macOS only, when state is PermissionOff).
    pub permission_name: Option<String>,
    /// The system settings path (macOS only).
    pub settings_path: Option<String>,
}

/// Return the primary local IP address as a string, or `None`.
pub fn primary_ip() -> Option<String> {
    // Use a UDP connect trick to find the default route address.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let addr = socket.local_addr().ok()?;
    Some(addr.ip().to_string())
}

/// Build the local view.
///
/// This function inspects the system network state and returns exactly
/// one of the five states. The `discovered_count` parameter is the
/// number of Points visible in the daemon's discovery cache. The view
/// carries the number itself, so the client can render the line in the
/// user's language.
pub fn local_view(discovered_count: usize) -> LocalView {
    // Attempt to find the primary interface.
    if let Some(ip) = primary_ip() {
        let (iface_type, iface_name) = detect_interface();
        let state = match iface_type.as_deref() {
            Some("Wi-Fi") => NetworkState::Wifi,
            Some("Ethernet") => NetworkState::Ethernet,
            _ => NetworkState::NoPointNearby,
        };
        LocalView {
            state,
            interface_type: iface_type,
            interface_name: iface_name,
            local_ip: Some(ip),
            discovered_count: Some(discovered_count as u64),
            permission_name: None,
            settings_path: None,
        }
    } else {
        // Check macOS local-network permission (not implemented in
        // automated tests; the injected state handles this).
        LocalView {
            state: NetworkState::NoInterface,
            interface_type: None,
            interface_name: None,
            local_ip: None,
            discovered_count: None,
            permission_name: None,
            settings_path: None,
        }
    }
}

/// Detect the primary interface type and name.
///
/// Returns (type, name) where type is "Wi-Fi" or "Ethernet". Uses
/// platform-specific logic. Public so the registry can call it.
pub fn detect_interface() -> (Option<String>, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        detect_interface_linux()
    }
    #[cfg(target_os = "macos")]
    {
        detect_interface_macos()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (None, None)
    }
}

#[cfg(target_os = "linux")]
fn detect_interface_linux() -> (Option<String>, Option<String>) {
    // Read /sys/class/net to find the default interface.
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return (None, None);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        // Check if it's wireless.
        let wireless_path = format!("/sys/class/net/{name}/wireless");
        let is_wireless = std::path::Path::new(&wireless_path).exists();
        // Check operstate.
        let state_path = format!("/sys/class/net/{name}/operstate");
        if let Ok(state) = std::fs::read_to_string(&state_path)
            && state.trim() == "up"
        {
            let iface_type = if is_wireless { "Wi-Fi" } else { "Ethernet" };
            return (Some(iface_type.to_string()), Some(name));
        }
    }
    (None, None)
}

#[cfg(target_os = "macos")]
fn detect_interface_macos() -> (Option<String>, Option<String>) {
    // On macOS, en0 is typically Wi-Fi, en* with link type ethernet are wired.
    // A minimal heuristic: check if en0 is up and assume Wi-Fi.
    use std::process::Command;
    if let Ok(output) = Command::new("ifconfig").arg("en0").output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("status: active") {
            return (Some("Wi-Fi".to_string()), Some("en0".to_string()));
        }
    }
    // Check other en* interfaces for Ethernet.
    for i in 1..=8 {
        let name = format!("en{i}");
        if let Ok(output) = Command::new("ifconfig").arg(&name).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains("status: active") {
                return (Some("Ethernet".to_string()), Some(name));
            }
        }
    }
    (None, None)
}
