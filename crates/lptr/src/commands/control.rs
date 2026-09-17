//! Handlers for `lptr control list`, `lptr control status`, and `lptr
//! control cancel`.

use super::link_table::{LinkRow, print_link_table};
use lptr::i18n::Catalog;
use lptr_ipc::{ControlListResult, ControlStatusInfo};

/// Print the Points that this Point controls as a table.
///
/// The columns are POINT, NAME, SINCE, and STATUS. POINT holds the
/// short ID. SINCE holds the link time in UTC. STATUS is online when
/// the Point has an open Session or a discovery entry. Without a row
/// the command prints the catalog message. Every label comes from the
/// message catalog.
pub fn print_control_list(cat: &Catalog, result: &ControlListResult) {
    let rows: Vec<LinkRow<'_>> = result
        .points
        .iter()
        .map(|p| LinkRow {
            short_id: &p.short_id,
            name: &p.name,
            time: p.since,
            online: p.online,
        })
        .collect();
    print_link_table(cat, &cat.header_since(), &cat.msg_no_control_links(), &rows);
}

/// Print the Points that this Point controls as JSON.
///
/// The keys are stable English words, and the values stay raw.
/// `since` holds the Unix time in seconds.
pub fn print_control_list_json(result: &ControlListResult) {
    let points: Vec<serde_json::Value> = result
        .points
        .iter()
        .map(|p| {
            serde_json::json!({
                "short_id": p.short_id,
                "name": p.name,
                "since": p.since,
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

/// Print the status of a link request. The header label comes from
/// the catalog. State and direction values are stable protocol labels
/// shared with `--json` output and stay in English.
pub fn print_control_status(cat: &Catalog, info: &ControlStatusInfo) {
    let label = cat.header_status();
    println!(
        "{label}: {id} {peer} ({name}) [{state}] {secs}s {dir}",
        id = info.id,
        peer = info.peer_short_id,
        name = info.peer_name,
        state = info.state,
        secs = info.remaining_secs,
        dir = info.direction,
    );
}
