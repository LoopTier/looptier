//! CLI output formatters for the `network` subcommands.
//!
//! The rows of `network peers` come from the daemon of the network.
//! That daemon carries the text of another node. Every cell of a row
//! therefore holds the visible form of its value.

use crate::commands::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};
use lptr::client::ClientError;
use lptr::i18n::Catalog;
use lptr::watch::{ListForm, WatchView, decode};
use lptr_ipc::{
    ChangeBody, NetworkAddResult, NetworkLifecycleResult, NetworkListResult, NetworkLocalResult,
    NetworkPeerDial, NetworkPeerRow, NetworkPeersResult, NetworkShowResult,
};
use std::fmt::Write;

/// Print the `network list` output.
///
/// A profile without an address, such as a stopped one, prints `-` in
/// the ADDRESS column.
pub fn print_network_list(cat: &Catalog, result: &NetworkListResult) {
    println!(
        "{:<16} {:<12} {:<24} {}",
        cat.header_network(),
        cat.get("header-type"),
        cat.get("header-state"),
        cat.header_address()
    );
    for row in &result.networks {
        let address = if row.address.is_empty() {
            "-"
        } else {
            row.address.as_str()
        };
        println!(
            "{:<16} {:<12} {:<24} {}",
            row.id, row.network_type, row.state, address
        );
    }
}

/// Print the `network local` output.
pub fn print_network_local(cat: &Catalog, result: &NetworkLocalResult) {
    print!("{}", network_local_table(cat, result));
}

/// Print the `network local` output as JSON.
///
/// The keys are the fields of the reply, as stable English words. A
/// field that the Service does not send stays away.
pub fn print_network_local_json(result: &NetworkLocalResult) {
    println!(
        "{}",
        serde_json::to_string_pretty(&network_local_json(result)).unwrap_or_default()
    );
}

/// The JSON object of the local status, as `network local --json` prints it.
pub fn network_local_json(result: &NetworkLocalResult) -> serde_json::Value {
    serde_json::to_value(result).unwrap_or_default()
}

/// The keys of the `network local` result, in the order of its lines.
const LOCAL_KEYS: [&str; 7] = [
    "state",
    "interface_type",
    "interface_name",
    "local_ip",
    "discovered_count",
    "permission_name",
    "settings_path",
];

/// Build the lines of the `network local` output.
///
/// A key that the Service does not send prints no line.
pub fn network_local_table(cat: &Catalog, result: &NetworkLocalResult) -> String {
    let mut buf = String::new();
    for key in LOCAL_KEYS {
        if let Some(line) = local_line(cat, result, key) {
            let _ = writeln!(buf, "{line}");
        }
    }
    buf
}

/// The line of one key of the `network local` output, or `None` when
/// the result holds no value for the key.
fn local_line(cat: &Catalog, result: &NetworkLocalResult, key: &str) -> Option<String> {
    let (label, value) = match key {
        "state" => ("label-state", Some(result.state.clone())),
        "interface_type" => ("label-interface-type", result.interface_type.clone()),
        "interface_name" => ("label-interface-name", result.interface_name.clone()),
        "local_ip" => ("label-local-ip", result.local_ip.clone()),
        "discovered_count" => (
            "label-discovery",
            // The daemon sends the number. The client renders the line
            // in the user's language.
            result.discovered_count.map(|count| {
                if count == 0 {
                    cat.get("msg-discovery-no-point")
                } else {
                    cat.getn1("msg-discovery-points-nearby", "count", count as i64)
                }
            }),
        ),
        "permission_name" => ("label-permission", result.permission_name.clone()),
        "settings_path" => ("label-settings-path", result.settings_path.clone()),
        _ => return None,
    };
    value.map(|value| format!("{}: {value}", cat.get(label)))
}

/// The view of `network local --watch`.
///
/// Every change is a field change: one key of the result. On a pipe the
/// line of a change is the line of the key, as the one-shot form prints
/// it. A key that went away prints its label with `-`.
#[derive(Debug, Default)]
pub struct NetworkLocalWatch {
    /// The result after the last change.
    result: Option<NetworkLocalResult>,
}

impl WatchView for NetworkLocalWatch {
    fn snapshot(&mut self, body: &[u8]) -> Result<serde_json::Value, ClientError> {
        let result: NetworkLocalResult = decode(body)?;
        let value = network_local_json(&result);
        self.result = Some(result);
        Ok(value)
    }

    fn change(&mut self, cat: &Catalog, change: &ChangeBody) -> Result<Vec<String>, ClientError> {
        let ChangeBody::Field { field, value } = change else {
            return Ok(Vec::new());
        };
        let Some(result) = self.result.as_mut() else {
            return Err(ClientError::Protocol(
                "a change came before the snapshot".to_string(),
            ));
        };
        match field.as_str() {
            "state" => result.state = decode(value)?,
            "interface_type" => result.interface_type = decode(value)?,
            "interface_name" => result.interface_name = decode(value)?,
            "local_ip" => result.local_ip = decode(value)?,
            "discovered_count" => result.discovered_count = decode(value)?,
            "permission_name" => result.permission_name = decode(value)?,
            "settings_path" => result.settings_path = decode(value)?,
            // A key of a later Service has no line here yet.
            _ => return Ok(Vec::new()),
        }
        let line = local_line(cat, result, field).unwrap_or_else(|| {
            let label = match field.as_str() {
                "interface_type" => "label-interface-type",
                "interface_name" => "label-interface-name",
                "local_ip" => "label-local-ip",
                "discovered_count" => "label-discovery",
                "permission_name" => "label-permission",
                "settings_path" => "label-settings-path",
                _ => "label-state",
            };
            format!("{}: -", cat.get(label))
        });
        Ok(vec![line])
    }

    fn write_table(&self, cat: &Catalog, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        match &self.result {
            Some(result) => out.write_all(network_local_table(cat, result).as_bytes()),
            None => Ok(()),
        }
    }
}

/// Print the `network show` output as JSON.
///
/// The document holds the keys of the reply, as stable English words,
/// with the `kind` of the profile. The state words stay English.
pub fn print_network_show_json(result: &NetworkShowResult) {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::to_value(result).unwrap_or_default())
            .unwrap_or_default()
    );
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
            for line in tailscale_show_lines(cat, ts) {
                println!("{line}");
            }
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
            println!(
                "{}: {}",
                cat.get("label-enabled"),
                if et.enabled { "true" } else { "false" }
            );
            if !et.address.is_empty() {
                println!("{}: {}", cat.get("label-address"), et.address);
            }
            for peer in &et.peers {
                println!("{}", peer_line(cat, peer));
            }
        }
        NetworkShowResult::Tailcat(tc) => {
            for line in tailcat_show_lines(cat, tc) {
                println!("{line}");
            }
        }
    }
}

/// The lines of `network show` of a Tailcat profile.
///
/// The six fields are the type, the state, and the enabled flag. Then
/// come the tunnel address, the relay source, and the relay region. An
/// `error` state adds the line of its cause after the state. A field
/// without a value reads `-`. The state words and the causes stay
/// English. Each refused Point adds one line after the six fields,
/// in the order of the reply. The line holds the cause and the name.
pub fn tailcat_show_lines(cat: &Catalog, tc: &lptr_ipc::NetworkShowTailcat) -> Vec<String> {
    let mut lines = vec![
        format!("{}: {}", cat.get("label-type"), tc.network_type),
        format!("{}: {}", cat.get("label-state"), tc.state),
    ];
    if let Some(cause) = &tc.cause {
        lines.push(format!(
            "{}: {}",
            cat.get("label-cause"),
            visible_one_line(cause)
        ));
    }
    let region = tc.region.map(|r| r.to_string());
    lines.extend([
        format!(
            "{}: {}",
            cat.get("label-enabled"),
            if tc.enabled { "true" } else { "false" }
        ),
        format!(
            "{}: {}",
            cat.get("label-tunnel-address"),
            tc.address.as_deref().unwrap_or("-")
        ),
        format!(
            "{}: {}",
            cat.get("label-relay"),
            visible_one_line(&tc.relay)
        ),
        format!(
            "{}: {}",
            cat.get("label-relay-region"),
            region.as_deref().unwrap_or("-")
        ),
    ]);
    for refused in &tc.refused {
        lines.push(format!(
            "{}: {} ({})",
            cat.get("label-cause"),
            visible_one_line(&refused.cause),
            visible_one_line(&refused.point)
        ));
    }
    lines
}

/// The Tailscale lines of `network show` after the auth state.
///
/// The lines carry the enabled flag, the hostname, and the control
/// server. The map poll of the control server and one line per health
/// text follow. The login URL comes last, while the node needs a
/// login. The words `connected`
/// and `disconnected` stay English, as the state words do. The URL is
/// never localized.
pub fn tailscale_show_lines(cat: &Catalog, ts: &lptr_ipc::NetworkShowTailscale) -> Vec<String> {
    let mut lines = vec![format!(
        "{}: {}",
        cat.get("label-enabled"),
        if ts.enabled { "true" } else { "false" }
    )];
    if !ts.hostname.is_empty() {
        lines.push(format!("{}: {}", cat.get("label-hostname"), ts.hostname));
    }
    if !ts.control_server.is_empty() {
        lines.push(format!(
            "{}: {}",
            cat.get("label-control-server"),
            ts.control_server
        ));
    }
    lines.push(format!(
        "{}: {}",
        cat.get("label-control"),
        if ts.control_connected {
            "connected"
        } else {
            "disconnected"
        }
    ));
    for text in &ts.health {
        lines.push(format!(
            "{}: {}",
            cat.get("label-health"),
            visible_one_line(text)
        ));
    }
    if let Some(url) = &ts.auth_url {
        lines.push(format!("{}: {url}", cat.get("label-login-url")));
    }
    lines
}

/// The line of one peer URL of `network show`.
///
/// The line carries the URL. With a running instance it carries the
/// connector word of the URL. A URL that is not connected also carries
/// its cause. The connector words stay English, as the state words do.
fn peer_line(cat: &Catalog, peer: &NetworkPeerDial) -> String {
    match (&peer.status, &peer.cause) {
        (Some(status), Some(cause)) => cat.get3(
            "msg-network-peer-cause",
            "url",
            &peer.url,
            "status",
            status,
            "cause",
            cause,
        ),
        (Some(status), None) => cat.get2(
            "msg-network-peer-status",
            "url",
            &peer.url,
            "status",
            status,
        ),
        (None, _) => cat.get1("msg-network-peer-url", "url", &peer.url),
    }
}

/// Print the result of `network set`.
///
/// The first line names the changed fields. A restart adds the restart
/// line and the count of the closed Sessions.
pub fn print_network_set(cat: &Catalog, result: &NetworkLifecycleResult) {
    println!(
        "{}",
        cat.get1("msg-network-changed", "fields", &result.changed.join(", "))
    );
    if result.restarted {
        print_network_lifecycle(cat, result, true);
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

/// Print the `network peers` output as JSON.
///
/// The keys are the fields of the reply, as stable English words. The
/// values stay raw, so a name keeps every byte that the node sent.
pub fn print_network_peers_json(result: &NetworkPeersResult) {
    println!(
        "{}",
        serde_json::to_string_pretty(&network_peers_json(result)).unwrap_or_default()
    );
}

/// The JSON object of the peers, as `network peers --json` prints it.
pub fn network_peers_json(result: &NetworkPeersResult) -> serde_json::Value {
    serde_json::to_value(result).unwrap_or_default()
}

/// The JSON object of one peer, as `network peers --json` prints it.
pub fn network_peer_json(peer: &NetworkPeerRow) -> serde_json::Value {
    serde_json::to_value(peer).unwrap_or_default()
}

/// The headers of the columns of a peer: NAME, ADDRESS, PRESENCE,
/// PATH, and LATENCY.
pub fn peer_headers(cat: &Catalog) -> Vec<String> {
    vec![
        cat.get("header-peer-name"),
        cat.header_address(),
        cat.get("header-presence"),
        cat.get("header-path"),
        cat.header_latency(),
    ]
}

/// The cells of one peer, in the order of [`peer_headers`].
///
/// Every cell comes from the daemon of the network, so every cell holds
/// its visible form. The PATH cell reads `direct`, `relay`, or `relay`
/// and the name of the next hop. The LATENCY cell reads the whole
/// milliseconds as a bare integer, with no unit. A row without a value
/// reads `-` in that cell.
pub fn peer_cells(_cat: &Catalog, peer: &NetworkPeerRow) -> Vec<String> {
    let path = match (peer.path.as_deref(), peer.relay.as_deref()) {
        (None, _) => "-".to_string(),
        (Some("relay"), Some(relay)) => format!("relay {relay}"),
        (Some(kind), _) => kind.to_string(),
    };
    let latency = match peer.latency_ms {
        Some(ms) => ms.to_string(),
        None => "-".to_string(),
    };
    vec![
        visible_one_line(&peer.name),
        visible_one_line(&peer.address),
        visible_one_line(&peer.presence),
        visible_one_line(&path),
        latency,
    ]
}

/// Set the `state` field of the peers and name its line.
fn peers_field(
    cat: &Catalog,
    result: &mut NetworkPeersResult,
    field: &str,
    value: &[u8],
) -> Result<Option<String>, ClientError> {
    if field != "state" {
        return Ok(None);
    }
    result.state = decode(value)?;
    Ok(Some(format!(
        "{}: {}",
        cat.get("label-state"),
        result.state
    )))
}

/// The parts of `network peers` that its watch needs.
///
/// The key of a row is the overlay address of the peer. The `state` of
/// the profile is a field.
pub fn network_peers_form() -> ListForm<NetworkPeersResult, NetworkPeerRow> {
    ListForm {
        rows: |result| &mut result.peers,
        key: |peer| peer.address.clone(),
        json: network_peers_json,
        row_json: network_peer_json,
        table: format_network_peers,
        headers: peer_headers,
        cells: peer_cells,
        field: peers_field,
    }
}

/// Format the `network peers` output as a displayable string.
///
/// The state line stays away when the state is empty. Every other line
/// always appears.
///
/// Every cell of a row comes from the daemon of the network, so every
/// cell holds its visible form. The width of a column comes from that
/// form, counted in the columns of a terminal. A wide name therefore
/// never moves the table.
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

    let headers = peer_headers(cat);
    let rows: Vec<Vec<String>> = result
        .peers
        .iter()
        .map(|peer| peer_cells(cat, peer))
        .collect();

    // Each column but the last keeps the width of its widest cell.
    let mut widths: Vec<usize> = headers.iter().map(|header| width_of(header)).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(width_of(cell));
        }
    }

    let gap = " ".repeat(COLUMN_GAP);
    let line = |cells: &[String]| -> String {
        let last = cells.len().saturating_sub(1);
        cells
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                if index == last {
                    cell.clone()
                } else {
                    pad_to(cell, widths[index])
                }
            })
            .collect::<Vec<_>>()
            .join(&gap)
    };
    let _ = writeln!(buf, "{}", line(&headers));
    for row in &rows {
        let _ = writeln!(buf, "{}", line(row));
    }
    buf
}

/// Print the result of `network up`, `network down`, or `network
/// reconnect`.
///
/// The first line names the profile and its state word. A restart
/// says so. With `with_sessions` the line with the count of the closed
/// Sessions follows.
pub fn print_network_lifecycle(
    cat: &Catalog,
    result: &NetworkLifecycleResult,
    with_sessions: bool,
) {
    let key = if result.restarted {
        "msg-network-restarted"
    } else {
        "msg-network-state"
    };
    println!(
        "{}",
        cat.get2(key, "name", &result.name, "state", &result.state)
    );
    if with_sessions {
        println!(
            "{}",
            cat.get1(
                "msg-network-sessions-closed",
                "count",
                &result.sessions_closed.to_string()
            )
        );
    }
    // A removal whose logout failed names the machine that stays on
    // the control server.
    if result.logout_failed {
        println!(
            "{}",
            cat.get1(
                "msg-network-logout-key-stays",
                "hostname",
                result.hostname.as_deref().unwrap_or("-")
            )
        );
    }
}

/// Print the `network add` result.
///
/// A Tailscale add without a key adds the login URL and the hint of
/// `network login`.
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
    if let Some(url) = &result.auth_url {
        println!("{}", login_url_line(cat, url));
        println!(
            "{}",
            cat.get1("msg-network-login-hint", "name", &result.name)
        );
    }
}

/// The line of a login URL: `Log in at: <url>`.
pub fn login_url_line(cat: &Catalog, url: &str) -> String {
    cat.get1("msg-network-login-url", "url", url)
}

/// The line of one state change during a login.
pub fn login_state_line(cat: &Catalog, name: &str, state: &str) -> String {
    cat.get2("msg-network-login-state", "name", name, "state", state)
}

/// The last line of a login.
///
/// A node that was joined before the command gives the line that says
/// that nothing changed. Every other login gives the state word and
/// the addresses. A login that gave the node a new machine identity
/// adds a second line that says so.
pub fn login_done_line(cat: &Catalog, result: &lptr_ipc::NetworkLoginResult) -> String {
    if result.already_joined {
        return cat.get1("msg-network-login-joined", "name", &result.name);
    }
    let done = cat.get3(
        "msg-network-login-done",
        "name",
        &result.name,
        "state",
        &result.state,
        "ips",
        &result.ips.join(", "),
    );
    if result.identity_changed {
        return format!("{done}\n{}", cat.get("msg-network-identity-changed"));
    }
    done
}

/// Print the result of `network logout`: the logout line and the count
/// of the closed Sessions.
pub fn print_network_logout(cat: &Catalog, result: &NetworkLifecycleResult) {
    println!(
        "{}",
        cat.get2(
            "msg-network-logout-done",
            "name",
            &result.name,
            "state",
            &result.state
        )
    );
    println!(
        "{}",
        cat.get1(
            "msg-network-sessions-closed",
            "count",
            &result.sessions_closed.to_string()
        )
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::NetworkPeerRow;

    /// The show lines of a Tailcat profile hold the six fields. An
    /// `error` state adds its cause, and an absent value reads `-`.
    ///
    /// Falsification: drop the cause line of `tailcat_show_lines`. The
    /// second assertion then goes RED.
    #[test]
    fn tailcat_show_lines_hold_the_six_fields() {
        let cat = Catalog::english();
        let mut tc = lptr_ipc::NetworkShowTailcat {
            id: "tailcat-01".to_string(),
            name: "cat".to_string(),
            network_type: "tailcat".to_string(),
            state: "joined".to_string(),
            cause: None,
            enabled: true,
            address: Some("fd7a:115c:a1e0::1".to_string()),
            relay: "relay.example.org".to_string(),
            region: Some(900),
            refused: Vec::new(),
        };
        assert_eq!(
            tailcat_show_lines(&cat, &tc),
            [
                "Type: tailcat",
                "State: joined",
                "Enabled: true",
                "Tunnel address: fd7a:115c:a1e0::1",
                "Relay: relay.example.org",
                "Relay region: 900",
            ]
        );
        tc.state = "error".to_string();
        tc.cause = Some("relay_unreachable".to_string());
        tc.address = None;
        tc.region = None;
        let lines = tailcat_show_lines(&cat, &tc);
        assert_eq!(lines[1..3], ["State: error", "Cause: relay_unreachable"]);
        assert_eq!(lines[4], "Tunnel address: -");
        assert_eq!(lines[6], "Relay region: -");
    }

    /// Each refused Point adds one cause line after the six fields, in
    /// the order of the list. A control character of a name takes its
    /// escape. An empty list adds no line.
    ///
    /// Falsification: drop the loop over the refused Points in
    /// `tailcat_show_lines`. The first assertion then goes RED.
    #[test]
    fn tailcat_show_lines_list_each_refused_point() {
        let cat = Catalog::english();
        let refused = |point: &str| lptr_ipc::NetworkRefusedPoint {
            point: point.to_string(),
            cause: "relay_differs".to_string(),
        };
        let mut tc = lptr_ipc::NetworkShowTailcat {
            id: "tailcat-01".to_string(),
            name: "cat".to_string(),
            network_type: "tailcat".to_string(),
            state: "joined".to_string(),
            cause: None,
            enabled: true,
            address: None,
            relay: "relay.example.org".to_string(),
            region: Some(900),
            refused: vec![refused("alpha"), refused("be\u{1b}[2Jta")],
        };
        let lines = tailcat_show_lines(&cat, &tc);
        assert_eq!(
            lines[6..],
            [
                "Cause: relay_differs (alpha)",
                "Cause: relay_differs (be\\x1b[2Jta)",
            ],
            "{lines:?}"
        );
        assert_eq!(lines[5], "Relay region: 900", "the six fields come first");

        tc.refused.clear();
        let lines = tailcat_show_lines(&cat, &tc);
        assert_eq!(lines.len(), 6, "no cause line: {lines:?}");
        assert!(!lines.iter().any(|line| line.contains("relay_differs")));
    }

    /// Build a login result for the network "home" in the state joined.
    fn login_result(identity_changed: bool) -> lptr_ipc::NetworkLoginResult {
        lptr_ipc::NetworkLoginResult {
            id: "net-1".to_string(),
            name: "home".to_string(),
            state: "joined".to_string(),
            ips: vec!["100.64.0.1".to_string()],
            identity_changed,
            already_joined: false,
        }
    }

    /// The done line of a login. A login that gave the node a new
    /// machine identity adds the identity-changed line below it. A
    /// login that kept the identity gives the done line alone.
    ///
    /// Falsification: remove the identity condition in
    /// `login_done_line`. The first result then has one line and the
    /// test goes RED.
    #[test]
    fn login_done_line_names_a_changed_identity() {
        let cat = Catalog::english();
        let done = "joined \"home\" (joined): 100.64.0.1";

        let changed = login_done_line(&cat, &login_result(true));
        let lines: Vec<&str> = changed.lines().collect();
        assert_eq!(lines.len(), 2, "two lines: {changed}");
        assert_eq!(lines[0], done, "the done line comes first: {changed}");
        assert!(
            lines[1].starts_with("the node identity changed:"),
            "the second line names the identity change: {changed}"
        );

        let kept = login_done_line(&cat, &login_result(false));
        assert_eq!(kept, done, "a kept identity gives the done line alone");
    }

    /// Build a peers result with one peer and the given state.
    fn peers_result(state: &str) -> NetworkPeersResult {
        NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node".to_string(),
                address: "198.51.100.2".to_string(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            }],
            state: state.to_string(),
        }
    }

    /// The PATH and LATENCY cells of a direct, a relayed, and a row
    /// without a path. A Tailscale row carries no path, so both cells
    /// read `-`. The LATENCY cell holds the bare integer, with no unit.
    ///
    /// Falsification: print the kind alone in the PATH cell of
    /// `peer_cells`. The relayed row then reads `relay` and goes RED.
    /// Add the unit to the LATENCY cell, and the direct row goes RED.
    #[test]
    fn peer_cells_show_the_path_and_the_latency() {
        let cat = Catalog::english();
        let row = |path: Option<&str>, relay: Option<&str>, latency_ms| NetworkPeerRow {
            name: "node".to_string(),
            address: "198.51.100.2".to_string(),
            presence: "online".to_string(),
            path: path.map(str::to_string),
            relay: relay.map(str::to_string),
            latency_ms,
        };
        let tail = |peer: &NetworkPeerRow| peer_cells(&cat, peer)[3..].to_vec();
        assert_eq!(tail(&row(Some("direct"), None, Some(3))), ["direct", "3"]);
        assert_eq!(
            tail(&row(Some("relay"), Some("public-node"), Some(41))),
            ["relay public-node", "41"]
        );
        assert_eq!(tail(&row(None, None, None)), ["-", "-"]);
        assert_eq!(
            peer_headers(&cat)[3..],
            ["PATH".to_string(), "LATENCY".to_string()],
            "the two columns follow PRESENCE"
        );
        let text = format_network_peers(
            &cat,
            &NetworkPeersResult {
                peers: vec![row(Some("relay"), Some("public-node"), Some(41))],
                state: "joined".to_string(),
            },
        );
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[2].ends_with("PATH               LATENCY"),
            "the header names both columns: {text}"
        );
        assert!(
            lines[3].ends_with("relay public-node  41"),
            "the row holds both cells: {text}"
        );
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

    /// Every row of the peer list keeps the columns of the table.
    ///
    /// The name of the first row holds two Chinese characters. Each
    /// one takes two columns of a terminal. The name of the second row
    /// holds an escape, which is longer than the character it stands
    /// for. The presence cell of both rows therefore starts at one
    /// column only when the width counts the columns.
    ///
    /// Falsification: count the characters of a cell in `width_of` of
    /// `commands/text.rs`. The first assertion then goes RED.
    #[test]
    fn format_peers_lines_the_columns_up() {
        let cat = Catalog::english();
        let result = NetworkPeersResult {
            peers: vec![
                NetworkPeerRow {
                    name: "节点".to_string(),
                    address: "198.51.100.2".to_string(),
                    presence: "online".to_string(),
                    path: None,
                    relay: None,
                    latency_ms: None,
                },
                NetworkPeerRow {
                    name: "node\u{1b}[31m".to_string(),
                    address: "198.51.100.3".to_string(),
                    presence: "offline".to_string(),
                    path: None,
                    relay: None,
                    latency_ms: None,
                },
            ],
            state: "joined".to_string(),
        };

        let text = format_network_peers(&cat, &result);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "a title, a state, a header, two rows");

        // The measure reads the crate of the width itself. A measure
        // through the helper of the table would pass with any rule.
        let start = |line: &str, cell: &str| {
            let index = line
                .find(cell)
                .unwrap_or_else(|| panic!("the line must hold {cell}: {line}"));
            unicode_width::UnicodeWidthStr::width(&line[..index])
        };
        let column = start(lines[2], &cat.get("header-presence"));
        assert_eq!(
            start(lines[3], "online"),
            column,
            "the wide name keeps the column of the presence: {}",
            lines[3]
        );
        assert_eq!(
            start(lines[4], "offline"),
            column,
            "the escaped name keeps the column of the presence: {}",
            lines[4]
        );
    }

    /// A row of the peer list holds the visible form of every cell.
    ///
    /// The daemon of the network carries the text of another node. The
    /// three cells of this case hold the escape character of a
    /// terminal. They also hold an override of the writing direction
    /// or a line break. The row keeps one line, and no character of a
    /// cell reaches a terminal as a command.
    ///
    /// Falsification: pass `peer.name` to the row in
    /// `format_network_peers`. The first assertion then goes RED.
    #[test]
    fn format_peers_holds_the_visible_row() {
        let cat = Catalog::english();
        let result = NetworkPeersResult {
            peers: vec![NetworkPeerRow {
                name: "node\u{1b}[31m\u{202e}A\nB".to_string(),
                address: "198.51.100.2\u{1b}[32m\nC".to_string(),
                presence: "online\u{1b}[33m\u{202e}D".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            }],
            state: "joined".to_string(),
        };

        let text = format_network_peers(&cat, &result);

        assert!(
            text.contains("node\\x1b[31m\\u{202e}A B"),
            "the row holds the visible name: {text}"
        );
        assert!(
            text.contains("198.51.100.2\\x1b[32m C"),
            "the row holds the visible address: {text}"
        );
        assert!(
            text.contains("online\\x1b[33m\\u{202e}D"),
            "the row holds the visible presence: {text}"
        );
        assert_eq!(text.lines().count(), 4, "the row keeps one line: {text}");
        assert!(!text.contains('\u{1b}'), "no escape reaches the row");
        assert!(!text.contains('\u{202e}'), "no override reaches the row");
    }
}
