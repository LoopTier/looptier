//! CLI output formatters for the `network` subcommands.

use lptr::i18n::Catalog;
use lptr_ipc::{
    NetworkAddResult, NetworkListResult, NetworkLocalResult, NetworkPeersResult, NetworkShowResult,
};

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
    println!("{}", cat.get("msg-network-peers-title"));
    if !result.state.is_empty() {
        println!("{}: {}", cat.get("label-state"), result.state);
    }
    if result.peers.is_empty() {
        println!("{}", cat.get("msg-no-network-peers"));
        return;
    }
    println!(
        "{:<24} {:<20} {}",
        cat.get("header-peer-name"),
        cat.header_address(),
        cat.get("header-presence")
    );
    for peer in &result.peers {
        println!("{:<24} {:<20} {}", peer.name, peer.address, peer.presence);
    }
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
