//! Handlers for the `lptr grant` commands.
//!
//! `grant list`, `grant show`, and `grant revoke` read and change the
//! grants of this Point. `grant add`, `grant requests`, `grant allow`,
//! and `grant deny` run the link flow.

use lptr::i18n::Catalog;
use lptr_ipc::{
    GrantAddResult, GrantAllowResult, GrantListResult, GrantRequestsList, GrantRevokeResult,
    GrantShowResult,
};

/// Return the status word of a Point from the message catalog.
fn status_word(cat: &Catalog, online: bool) -> String {
    if online {
        cat.status_online()
    } else {
        cat.status_offline()
    }
}

/// Print the Points that control this Point as a table.
///
/// The columns are POINT, NAME, GRANTED, and STATUS. POINT holds the
/// short ID. GRANTED holds the grant time in UTC. STATUS is online when
/// the Point has an open Session or a discovery entry. Without a row
/// the command prints the catalog message. Every label comes from the
/// message catalog.
pub fn print_grant_list(cat: &Catalog, result: &GrantListResult) {
    if result.points.is_empty() {
        println!("{}", cat.msg_no_grants());
        return;
    }

    let header_point = cat.header_point();
    let header_name = cat.header_peer_name();
    let header_granted = cat.header_granted();
    let header_status = cat.header_status();

    let rows: Vec<(String, String, String, String)> = result
        .points
        .iter()
        .map(|p| {
            (
                p.short_id.clone(),
                p.name.clone(),
                lptr_daemon::format_unix_time(p.granted),
                status_word(cat, p.online),
            )
        })
        .collect();

    let mut w_point = header_point.chars().count();
    let mut w_name = header_name.chars().count();
    let mut w_granted = header_granted.chars().count();
    for (point, name, granted, _) in &rows {
        w_point = w_point.max(point.chars().count());
        w_name = w_name.max(name.chars().count());
        w_granted = w_granted.max(granted.chars().count());
    }

    println!(
        "{:<w_point$}  {:<w_name$}  {:<w_granted$}  {}",
        header_point, header_name, header_granted, header_status,
    );
    for (point, name, granted, status) in &rows {
        println!("{point:<w_point$}  {name:<w_name$}  {granted:<w_granted$}  {status}");
    }
}

/// Print the Points that control this Point as JSON.
///
/// The keys are stable English words, and the values stay raw.
/// `granted` holds the Unix time in seconds.
pub fn print_grant_list_json(result: &GrantListResult) {
    let points: Vec<serde_json::Value> = result
        .points
        .iter()
        .map(|p| {
            serde_json::json!({
                "short_id": p.short_id,
                "name": p.name,
                "granted": p.granted,
                "online": p.online,
            })
        })
        .collect();
    let json = serde_json::json!({ "points": points });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// Print one Point that controls this Point.
///
/// The lines hold the Point ID, the name, the grant time, and the
/// status. The last known address, its network, and the process count
/// follow. Every label comes from the message catalog.
pub fn print_grant_show(cat: &Catalog, result: &GrantShowResult) {
    println!("{}:  {}", cat.label_point_id(), result.id);
    println!("{}:  {}", cat.label_name(), result.name);
    println!(
        "{}:  {}",
        cat.label_granted(),
        lptr_daemon::format_unix_time(result.granted)
    );
    println!(
        "{}:  {}",
        cat.label_status(),
        status_word(cat, result.online)
    );
    println!("{}:  {}", cat.label_address(), result.address);
    println!("{}:  {}", cat.label_network(), result.network);
    println!("{}:  {}", cat.label_processes(), result.processes);
}

/// Print one Point that controls this Point as JSON.
///
/// The keys are stable English words, and the values stay raw.
pub fn print_grant_show_json(result: &GrantShowResult) {
    let json = serde_json::json!({
        "id": result.id,
        "short_id": result.short_id,
        "name": result.name,
        "granted": result.granted,
        "online": result.online,
        "address": result.address,
        "network": result.network,
        "processes": result.processes,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// Print the report of `grant revoke`.
///
/// The first line names the Point. The second line holds the number of
/// closed Sessions and the number of ended processes.
pub fn print_grant_revoke(cat: &Catalog, result: &GrantRevokeResult) {
    println!("{}", cat.msg_grant_revoked(&result.short_id, &result.name));
    println!(
        "{}",
        cat.msg_grant_revoke_counts(result.sessions_closed, result.processes_ended)
    );
}

/// Print the report of `grant add` and say whether it succeeded.
///
/// The peer gains control in the `granted` state, and it already holds
/// control in the `exists` state. Both states are a success, and the
/// command exits with zero.
///
/// Every other state ends the command without a grant. The line names
/// the failure, and the caller exits with the error code.
pub fn print_grant_add(cat: &Catalog, result: &GrantAddResult) -> bool {
    match result.state.as_str() {
        "granted" => {
            println!("{}", cat.msg_grant_complete(&result.peer_short_id));
            true
        }
        "exists" => {
            println!("{}", cat.msg_grant_exists(&result.peer_short_id));
            true
        }
        "cancelled" => {
            eprintln!("{}", cat.get("msg-link-cancelled"));
            false
        }
        _ => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.msg_link_failed(&cat.msg_link_denied_or_failed())
            );
            false
        }
    }
}

/// Print the list of inbound link requests as a table.
///
/// The columns are ID, POINT, NAME, KIND, and REMAINING. ID holds the
/// request ID, and POINT holds the short ID of the peer. REMAINING holds
/// the seconds left in the pending window. The KIND value is `control`
/// when the peer asks for control of this Point. It is `grant` when the
/// peer offers control of itself. All labels and both kind values come
/// from the message catalog.
pub fn print_grant_requests(cat: &Catalog, list: &GrantRequestsList) {
    if list.requests.is_empty() {
        println!("{}", cat.msg_no_grant_requests());
        return;
    }

    let header_id = cat.header_request_id();
    let header_point = cat.header_point();
    let header_name = cat.header_peer_name();
    let header_kind = cat.header_kind();
    let header_remaining = cat.header_remaining();

    // The kind value of a row. An unknown value prints as it arrived, so
    // the row never hides a request.
    let kind_of = |kind: &str| match kind {
        "control" => cat.kind_control(),
        "grant" => cat.kind_grant(),
        other => other.to_string(),
    };

    let mut w_id = header_id.len();
    let mut w_point = header_point.len();
    let mut w_name = header_name.len();
    let mut w_kind = header_kind.len();
    for r in &list.requests {
        w_id = w_id.max(r.id.len());
        w_point = w_point.max(r.peer_short_id.len());
        w_name = w_name.max(r.peer_name.chars().count());
        w_kind = w_kind.max(kind_of(&r.kind).chars().count());
    }

    println!(
        "{:<w_id$}  {:<w_point$}  {:<w_name$}  {:<w_kind$}  {}",
        header_id, header_point, header_name, header_kind, header_remaining,
    );

    for r in &list.requests {
        println!(
            "{:<w_id$}  {:<w_point$}  {:<w_name$}  {:<w_kind$}  {}s",
            r.id,
            r.peer_short_id,
            r.peer_name,
            kind_of(&r.kind),
            r.remaining_secs,
        );
    }
}

/// Print the verification cards for `grant allow`.
pub fn print_grant_allow(cat: &Catalog, result: &GrantAllowResult) {
    for (i, card) in result.cards.iter().enumerate() {
        println!("{}", cat.format_card(i + 1, card));
    }
    println!("{}", cat.msg_pick_prompt());
}
