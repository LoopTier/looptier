//! CLI output formatters for the `network` subcommands.
//!
//! The rows of `network peers` come from the daemon of the network.
//! That daemon carries the text of another node. Every cell of a row
//! therefore holds the visible form of its value.

use crate::commands::text::visible_one_line;
use lptr::i18n::Catalog;
use lptr_ipc::{
    NetworkAddResult, NetworkListResult, NetworkLocalResult, NetworkPeersResult, NetworkShowResult,
};
use std::fmt::Write;

/// Print the `network list` output.
pub fn print_network_list(cat: &Catalog, result: &NetworkListResult) {
    println!(
        "{:<16} {:<12} {:<24} {}",
        cat.header_network(),
        cat.get("header-type"),
        cat.get("header-state"),
        cat.header_address()
    );
    for row in &result.networks {
        println!(
            "{:<16} {:<12} {:<24} {}",
            row.id, row.network_type, row.state, row.address
        );
    }
}

/// Print the `network local` output.
pub fn print_network_local(cat: &Catalog, result: &NetworkLocalResult) {
    println!("{}: {}", cat.get("label-state"), result.state);
    if let Some(ref iface_type) = result.interface_type {
        println!("{}: {}", cat.get("label-interface-type"), iface_type);
    }
    if let Some(ref iface_name) = result.interface_name {
        println!("{}: {}", cat.get("label-interface-name"), iface_name);
    }
    if let Some(ref ip) = result.local_ip {
        println!("{}: {}", cat.get("label-local-ip"), ip);
    }
    if let Some(count) = result.discovered_count {
        // The daemon sends the number. The client renders the line in
        // the user's language.
        let text = if count == 0 {
            cat.get("msg-discovery-no-point")
        } else {
            cat.getn1("msg-discovery-points-nearby", "count", count as i64)
        };
        println!("{}: {text}", cat.get("label-discovery"));
    }
    if let Some(ref perm) = result.permission_name {
        println!("{}: {}", cat.get("label-permission"), perm);
    }
    if let Some(ref path) = result.settings_path {
        println!("{}: {}", cat.get("label-settings-path"), path);
    }
}

/// Print the `network show` output.
pub fn print_network_show(cat: &Catalog, result: &NetworkShowResult) {
    match result {
        NetworkShowResult::Local(local) => print_network_local(cat, local),
        NetworkShowResult::Tailscale(ts) => {
            println!("{}: {}", cat.get("label-type"), ts.network_type);
            println!("{}: {}", cat.get("label-state"), ts.state);
            if !ts.ips.is_empty() {
                println!("{}: {}", cat.get("label-ips"), ts.ips.join(", "));
            }
            if !ts.tailnet_name.is_empty() {
                println!("{}: {}", cat.get("label-tailnet"), ts.tailnet_name);
            }
            println!("{}: {}", cat.get("label-auth-state"), ts.auth_state);
        }
        NetworkShowResult::Easytier(et) => {
            println!("{}: {}", cat.get("label-type"), et.network_type);
            println!("{}: {}", cat.get("label-state"), et.state);
            if !et.virtual_ipv4.is_empty() {
                println!("{}: {}", cat.get("label-virtual-ip"), et.virtual_ipv4);
            }
            if !et.hostname.is_empty() {
                println!("{}: {}", cat.get("label-hostname"), et.hostname);
            }
            if !et.network_name.is_empty() {
                println!("{}: {}", cat.get("label-network-name"), et.network_name);
            }
            if !et.node_version.is_empty() {
                println!("{}: {}", cat.get("label-version"), et.node_version);
            }
        }
    }
}

/// Print the `network peers` output.
///
/// The first line labels the rows as Network Peers. A Network Peer is a
/// node of the transport network, never a Point. The state line follows,
/// so an empty list still tells the user why no peer appears. An older
/// daemon sends no state. The state is then empty and the line stays
/// away.
pub fn print_network_peers(cat: &Catalog, result: &NetworkPeersResult) {
    print!("{}", format_network_peers(cat, result));
}

/// Format the `network peers` output as a displayable string.
///
/// The state line stays away when the state is empty. Every other line
/// always appears.
pub fn format_network_peers(cat: &Catalog, result: &NetworkPeersResult) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "{}", cat.get("msg-network-peers-title"));
    if !result.state.is_empty() {
        let _ = writeln!(buf, "{}: {}", cat.get("label-state"), result.state);
    }
    if result.peers.is_empty() {
        let _ = writeln!(buf, "{}", cat.get("msg-no-network-peers"));
        return buf;
    }
    let _ = writeln!(
        buf,
        "{:<24} {:<20} {}",
        cat.get("header-peer-name"),
        cat.header_address(),
        cat.get("header-presence")
    );
    // Every cell of a row comes from the daemon of the network. The
    // row therefore holds the visible form of each one.
    for peer in &result.peers {
        let _ = writeln!(
            buf,
            "{:<24} {:<20} {}",
            visible_one_line(&peer.name),
            visible_one_line(&peer.address),
            visible_one_line(&peer.presence)
        );
    }
    buf
}

/// Print the `network add` result.
pub fn print_network_add(cat: &Catalog, result: &NetworkAddResult) {
    println!(
        "{}",
        cat.get2(
            "msg-network-added",
            "name",
            &result.name,
            "state",
            &result.state
        )
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::NetworkPeerRow;

    /// Build a peers result with one peer and the given state.
    fn peers_result(state: &str) -> NetworkPeersResult {
        NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
            }],
            state: state.to_string(),
        }
    }

    /// An older daemon sends no state. The state is then empty, and the
    /// output holds no state line.
    ///
    /// Falsification: remove the emptiness condition in
    /// `format_network_peers`, so the state line always renders -> this
    /// test fails.
    #[test]
    fn format_peers_omits_the_empty_state() {
        let cat = Catalog::english();

        let text = format_network_peers(&cat, &peers_result(""));

        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("Network Peers"), "got: {text}");
        assert!(
            !text.lines().any(|line| line.starts_with("State:")),
            "an empty state must render no state line, got: {text}"
        );
        assert!(text.contains("198.51.100.2"), "got: {text}");
    }

    /// A new daemon sends the state. The output holds the state line
    /// after the title.
    #[test]
    fn format_peers_renders_the_state() {
        let cat = Catalog::english();

        let text = format_network_peers(&cat, &peers_result("joined"));

        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("Network Peers"), "got: {text}");
        assert_eq!(lines.next(), Some("State: joined"), "got: {text}");
        assert!(text.contains("198.51.100.2"), "got: {text}");
    }

    /// A row of the peer list holds the visible form of every cell.
    ///
    /// The daemon of the network carries the text of another node. The
    /// name of this case holds the escape character of a terminal. It
    /// also holds an override of the writing direction and a line
    /// break. The row keeps one line, and no character of the name
    /// reaches a terminal as a command.
    ///
    /// Falsification: pass `peer.name` to the row in
    /// `format_network_peers`. The first assertion then goes RED.
    #[test]
    fn format_peers_holds_the_visible_row() {
        let cat = Catalog::english();
        let result = NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node\u{1b}[31m\u{202e}A\nB".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
            }],
            state: "joined".to_string(),
        };

        let text = format_network_peers(&cat, &result);

        assert!(
            text.contains("node\\x1b[31m\\u{202e}A B"),
            "the row holds the visible name: {text}"
        );
        assert_eq!(text.lines().count(), 4, "the row keeps one line: {text}");
        assert!(!text.contains('\u{1b}'), "no escape reaches the row");
        assert!(!text.contains('\u{202e}'), "no override reaches the row");
    }
}
