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

/// One reading of the host network state.
///
/// The reading feeds two consumers: the Local profile state in the
/// registry, and the view that `network local` renders. One reading
/// serves both, so the two consumers always report the same interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProbe {
    /// The primary local IP address.
    pub primary_ip: Option<String>,
    /// The type and the name of the primary interface, in that order.
    /// An example value is `(Some("Wi-Fi"), Some("wlan0"))`.
    pub interface: (Option<String>, Option<String>),
}

/// Read the host network state once.
///
/// The function blocks. It reads the system network tables, and on
/// macOS it starts the `route` and `ifconfig` commands. An async
/// caller runs it through `tokio::task::spawn_blocking`.
///
/// On Linux the reading comes from a netlink dump. The follower of the
/// interface events reads the host with the same dump at each kernel
/// notice. A one-shot read and a watch therefore report the same
/// interface. A failed dump falls back to the generic probe.
///
/// The interface probe runs only when the host has an address. Without
/// an address the reading carries no interface.
pub fn probe_local() -> LocalProbe {
    #[cfg(target_os = "linux")]
    if let Some(reading) = super::local_watch::read_host() {
        return reading;
    }
    probe_generic()
}

/// Read the host network state with the address probe and the interface
/// probe of the platform.
fn probe_generic() -> LocalProbe {
    let primary_ip = primary_ip();
    let interface = if primary_ip.is_some() {
        detect_interface()
    } else {
        (None, None)
    };
    LocalProbe {
        primary_ip,
        interface,
    }
}

/// Return the primary local IP address as a string, or `None`.
pub(crate) fn primary_ip() -> Option<String> {
    // Use a UDP connect trick to find the default route address.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let addr = socket.local_addr().ok()?;
    Some(addr.ip().to_string())
}

/// Build the local view from one probe reading.
///
/// The caller reads the system state with `probe_local` and then calls
/// this function. The split keeps the state selection and the field set
/// testable for every state, also for a state that the host cannot
/// produce. It also lets a caller reuse one reading for the registry
/// state and for the view.
pub(crate) fn view_from_probe(probe: &LocalProbe, discovered_count: usize) -> LocalView {
    // Attempt to find the primary interface.
    if let Some(ip) = &probe.primary_ip {
        let (iface_type, iface_name) = &probe.interface;
        let state = match iface_type.as_deref() {
            Some("Wi-Fi") => NetworkState::Wifi,
            Some("Ethernet") => NetworkState::Ethernet,
            _ => NetworkState::NoPointNearby,
        };
        LocalView {
            state,
            interface_type: iface_type.clone(),
            interface_name: iface_name.clone(),
            local_ip: Some(ip.clone()),
            discovered_count: Some(discovered_count as u64),
            permission_name: None,
            settings_path: None,
        }
    } else {
        // No usable interface. The view carries no interface, no
        // address, and no discovery result.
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
/// platform-specific logic. `probe_local` calls it.
pub(crate) fn detect_interface() -> (Option<String>, Option<String>) {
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

/// Read the interface type from the output of `ifconfig -v <name>`.
///
/// The input is the output of one named interface. A multi-interface
/// dump is out of scope: the parser reads the whole text as one
/// interface, so the last `status:` line and the last `type:` line win.
///
/// macOS prints a `type:` line for every interface, for example
/// `type: Ethernet` or `type: Wi-Fi`. The function returns the type
/// only for an active interface. It returns `None` when the interface
/// is not active, when the output holds no type line, or when the type
/// is neither Wi-Fi nor Ethernet.
///
/// The interface name gives no reliable type. A Mac with a built-in
/// Ethernet port names that port `en0`, and names Wi-Fi `en1`. A Mac
/// without an Ethernet port names Wi-Fi `en0`. The `type:` line is the
/// system's own answer.
///
/// The function is pure. It takes the command output as text, so the
/// unit tests run on every platform. Only the macOS probe calls it, so
/// the build keeps it on macOS and in a test build.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_ifconfig_type(output: &str) -> Option<String> {
    let mut active = false;
    let mut kind: Option<&str> = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("status:") {
            active = value.trim() == "active";
        } else if let Some(value) = line.strip_prefix("type:") {
            kind = Some(value.trim());
        }
    }
    if !active {
        return None;
    }
    match kind {
        Some("Wi-Fi") => Some("Wi-Fi".to_string()),
        Some("Ethernet") => Some("Ethernet".to_string()),
        _ => None,
    }
}

/// Read the interface name from the output of `route -n get default`.
///
/// The command prints an `interface:` line that names the interface of
/// the default route. The function returns `None` when the output
/// holds no such line, for example when the host has no default route.
///
/// The function is pure. It takes the command output as text, so the
/// unit tests run on every platform. Only the macOS probe calls it, so
/// the build keeps it on macOS and in a test build.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_default_route_interface(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(|value| value.trim().to_string())
        .filter(|name| !name.is_empty())
}

#[cfg(target_os = "macos")]
fn detect_interface_macos() -> (Option<String>, Option<String>) {
    use std::process::Command;

    /// Read the type of one interface with `ifconfig -v`.
    fn probe(name: &str) -> Option<String> {
        let output = Command::new("ifconfig").arg("-v").arg(name).output().ok()?;
        parse_ifconfig_type(&String::from_utf8_lossy(&output.stdout))
    }

    // The default route names the interface that carries the traffic.
    let from_route = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()
        .and_then(|out| parse_default_route_interface(&String::from_utf8_lossy(&out.stdout)));
    if let Some(name) = from_route {
        return match probe(&name) {
            Some(kind) => (Some(kind), Some(name)),
            // The route names an interface of another type, for
            // example a tunnel. The view reports no interface.
            None => (None, None),
        };
    }
    // Without a default route, scan the built-in interface slots. The
    // first active interface with a known type wins.
    for index in 0..=8 {
        let name = format!("en{index}");
        if let Some(kind) = probe(&name) {
            return (Some(kind), Some(name));
        }
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Wi-Fi probe gives the Wi-Fi state with the full field set and
    /// no permission fields.
    ///
    /// Falsification: return `NetworkState::Ethernet` for the "Wi-Fi"
    /// interface type -> the state assertion fails.
    #[test]
    fn wifi_probe_gives_the_wifi_state() {
        let view = view_from_probe(
            &LocalProbe {
                primary_ip: Some("192.0.2.10".to_string()),
                interface: (Some("Wi-Fi".to_string()), Some("wlan0".to_string())),
            },
            0,
        );
        assert_eq!(view.state, NetworkState::Wifi);
        assert_eq!(view.interface_type.as_deref(), Some("Wi-Fi"));
        assert_eq!(view.interface_name.as_deref(), Some("wlan0"));
        assert_eq!(view.local_ip.as_deref(), Some("192.0.2.10"));
        assert_eq!(view.discovered_count, Some(0));
        assert!(view.permission_name.is_none());
        assert!(view.settings_path.is_none());
    }

    /// An Ethernet probe gives the Ethernet state and carries the
    /// discovered count.
    ///
    /// Falsification: drop the discovered count from the active branch
    /// -> the count assertion fails.
    #[test]
    fn ethernet_probe_gives_the_ethernet_state() {
        let view = view_from_probe(
            &LocalProbe {
                primary_ip: Some("192.0.2.11".to_string()),
                interface: (Some("Ethernet".to_string()), Some("eth0".to_string())),
            },
            3,
        );
        assert_eq!(view.state, NetworkState::Ethernet);
        assert_eq!(view.interface_type.as_deref(), Some("Ethernet"));
        assert_eq!(view.discovered_count, Some(3));
        assert!(view.permission_name.is_none());
        assert!(view.settings_path.is_none());
    }

    /// An address without an interface type gives the no-Point-nearby
    /// state. The view keeps the address and invents no interface.
    ///
    /// Falsification: map the unknown interface type to
    /// `NetworkState::Ethernet` -> the state assertion fails.
    #[test]
    fn probe_without_an_interface_type_gives_no_point_nearby() {
        let view = view_from_probe(
            &LocalProbe {
                primary_ip: Some("192.0.2.12".to_string()),
                interface: (None, None),
            },
            0,
        );
        assert_eq!(view.state, NetworkState::NoPointNearby);
        assert!(view.interface_type.is_none());
        assert!(view.interface_name.is_none());
        assert_eq!(view.local_ip.as_deref(), Some("192.0.2.12"));
    }

    /// A probe without an address gives the no-interface state. Every
    /// state-specific field stays absent: the view invents no interface,
    /// no address, and no discovery result.
    ///
    /// Falsification: return `Some(discovered_count as u64)` in the
    /// no-interface branch -> the discovery assertion fails.
    #[test]
    fn probe_without_an_address_gives_no_interface() {
        let view = view_from_probe(
            &LocalProbe {
                primary_ip: None,
                interface: (Some("Wi-Fi".to_string()), Some("wlan0".to_string())),
            },
            7,
        );
        assert_eq!(view.state, NetworkState::NoInterface);
        assert!(view.interface_type.is_none());
        assert!(view.interface_name.is_none());
        assert!(view.local_ip.is_none());
        assert!(view.discovered_count.is_none());
        assert!(view.permission_name.is_none());
        assert!(view.settings_path.is_none());
    }

    /// Captured `ifconfig -v en0` output of a Mac mini. The wired port
    /// is `en0` on that model. The host address and the hardware
    /// address carry documentation values.
    const ETHERNET_ACTIVE: &str = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 17
\tether 02:00:5e:10:00:00
\tinet 192.0.2.11 netmask 0xffffff00 broadcast 192.0.2.255
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect (1000baseT <full-duplex,energy-efficient-ethernet>)
\tstatus: active
\tmax mtu: 16000
\tgeneration id: 17
\ttype: Ethernet
\tagent domain:Skywalk type:NetIf flags:0xa443 desc:\"Userspace Networking\"
\tagent domain:Skywalk type:FlowSwitch flags:0x4483 desc:\"Userspace Networking\"
\tlink rate: 1.00 Gbps
";

    /// Captured `ifconfig -v en1` output of the same Mac mini, with the
    /// status line set to `active`. The Wi-Fi radio of the validation
    /// host stays off, so the capture of an active radio is not
    /// available. Every other line comes from the host.
    const WIFI_ACTIVE: &str = "\
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 14
\tether 02:00:5e:10:00:01
\tinet 192.0.2.12 netmask 0xffffff00 broadcast 192.0.2.255
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect
\tstatus: active
\tmax mtu: 1500
\tgeneration id: 14
\ttype: Wi-Fi
\tagent domain:Skywalk type:NetIf flags:0xa443 desc:\"Userspace Networking\"
\tagent domain:WiFiManager type:CallInProgress flags:0x3d desc:\"WiFi\"
";

    /// Captured `ifconfig -v en1` output of the same Mac mini. The
    /// Wi-Fi radio is off, so the status line reads `inactive`.
    const WIFI_INACTIVE: &str = "\
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 14
\tether 02:00:5e:10:00:01
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect
\tstatus: inactive
\tmax mtu: 1500
\tgeneration id: 14
\ttype: Wi-Fi
\tlink quality: -2 (off)
";

    /// Captured `ifconfig en0` output of the same Mac mini, without the
    /// `-v` flag. The plain form prints no type line.
    const NO_TYPE_LINE: &str = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:5e:10:00:00
\tinet 192.0.2.11 netmask 0xffffff00 broadcast 192.0.2.255
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect (1000baseT <full-duplex,energy-efficient-ethernet>)
\tstatus: active
";

    /// Captured `route -n get default` output of the same Mac mini.
    const DEFAULT_ROUTE: &str = "\
   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";

    /// The parser reads the Ethernet type of an active wired port, also
    /// when that port is `en0`. The old code read the name and called
    /// every active `en0` a Wi-Fi interface.
    ///
    /// Falsification: return the fixed "Wi-Fi" label from the parser
    /// -> this test fails.
    #[test]
    fn ifconfig_parser_reads_the_ethernet_type() {
        assert_eq!(
            parse_ifconfig_type(ETHERNET_ACTIVE).as_deref(),
            Some("Ethernet")
        );
    }

    /// The parser reads the Wi-Fi type of an active radio, also when
    /// the radio is `en1`.
    ///
    /// Falsification: return the fixed "Ethernet" label from the parser
    /// -> this test fails.
    #[test]
    fn ifconfig_parser_reads_the_wifi_type() {
        assert_eq!(parse_ifconfig_type(WIFI_ACTIVE).as_deref(), Some("Wi-Fi"));
    }

    /// An inactive interface gives no type. The probe must skip a
    /// present but unused interface.
    ///
    /// Falsification: drop the status check from the parser -> the
    /// parser returns "Wi-Fi" and this test fails.
    #[test]
    fn ifconfig_parser_skips_an_inactive_interface() {
        assert_eq!(parse_ifconfig_type(WIFI_INACTIVE), None);
    }

    /// Output without a type line gives no type. The `type:` line
    /// needs the `-v` flag, so the parser must not guess without it.
    ///
    /// Falsification: return "Ethernet" for a missing type line -> this
    /// test fails.
    #[test]
    fn ifconfig_parser_needs_the_type_line() {
        assert_eq!(parse_ifconfig_type(NO_TYPE_LINE), None);
    }

    /// The route parser reads the interface name of the default route.
    ///
    /// Falsification: read the `gateway:` line instead -> the name
    /// assertion fails.
    #[test]
    fn route_parser_reads_the_default_interface() {
        assert_eq!(
            parse_default_route_interface(DEFAULT_ROUTE).as_deref(),
            Some("en0")
        );
    }

    /// A host without a default route gives no interface name. The
    /// command prints an error line only.
    ///
    /// Falsification: return `Some(String::new())` for missing output
    /// -> the assertion fails.
    #[test]
    fn route_parser_without_a_default_route_gives_no_name() {
        assert_eq!(
            parse_default_route_interface("route: writing to routing socket: not in table"),
            None
        );
    }

    // Excluded state: `NetworkState::PermissionOff`. No code path
    // builds it. The macOS local-network permission check is not
    // implemented, so no probe input can reach that state.
}
