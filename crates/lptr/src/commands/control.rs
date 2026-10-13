//! Handlers for `lptr control list`, `lptr control status`, and `lptr
//! control cancel`.
//!
//! The name of a peer comes from the record of that peer. A link
//! request carries a name that the peer claims. Every human line
//! therefore holds the visible form of such a name. The `--json` form
//! carries the exact name.

use super::link_table::{LinkRow, format_link_table, link_cells, link_headers};
use crate::commands::text::visible_one_line;
use lptr::i18n::Catalog;
use lptr::watch::ListForm;
use lptr_ipc::{ControlListResult, ControlStatusInfo, ControlledPointInfo};

/// Print the Points that this Point controls as a table.
///
/// The columns are POINT, NAME, SINCE, and STATUS. POINT holds the
/// short ID. SINCE holds the link time in UTC. STATUS is online when
/// the Point has an open Session or a discovery entry. Without a row
/// the command prints the catalog message. Every label comes from the
/// message catalog.
pub fn print_control_list(cat: &Catalog, result: &ControlListResult) {
    print!("{}", control_list_table(cat, result));
}

/// Build the table of the Points that this Point controls.
pub fn control_list_table(cat: &Catalog, result: &ControlListResult) -> String {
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
    format_link_table(cat, &cat.header_since(), &cat.msg_no_control_links(), &rows)
}

/// Print the Points that this Point controls as JSON.
///
/// The keys are stable English words, and the values stay raw.
/// `since` holds the Unix time in seconds.
pub fn print_control_list_json(result: &ControlListResult) {
    let json = control_list_json(result);
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The JSON object of the list, as `control list --json` prints it.
pub fn control_list_json(result: &ControlListResult) -> serde_json::Value {
    let points: Vec<serde_json::Value> = result.points.iter().map(controlled_json).collect();
    serde_json::json!({ "points": points })
}

/// The JSON object of one row, as `control list --json` prints it.
pub fn controlled_json(p: &ControlledPointInfo) -> serde_json::Value {
    serde_json::json!({
        "short_id": p.short_id,
        "name": p.name,
        "since": p.since,
        "online": p.online,
    })
}

/// The parts of `control list` that its watch needs.
///
/// The key of a row is its short ID. The cells are those of the table.
pub fn control_list_form() -> ListForm<ControlListResult, ControlledPointInfo> {
    ListForm {
        rows: |result| &mut result.points,
        key: |p| p.short_id.clone(),
        json: control_list_json,
        row_json: controlled_json,
        table: control_list_table,
        headers: |cat| link_headers(cat, &cat.header_since()),
        cells: |cat, p| {
            link_cells(
                cat,
                &LinkRow {
                    short_id: &p.short_id,
                    name: &p.name,
                    time: p.since,
                    online: p.online,
                },
            )
        },
        field: lptr::watch::no_field::<ControlListResult>,
    }
}

/// Print the status of a link request. The header label comes from
/// the catalog. State and direction values are stable protocol labels
/// shared with `--json` output and stay in English.
pub fn print_control_status(cat: &Catalog, info: &ControlStatusInfo) {
    println!("{}", format_control_status(cat, info));
}

/// Build the status line of a link request.
///
/// The line holds the visible form of the name that the peer claims,
/// on one line. Every other value of the line comes from this Point.
pub fn format_control_status(cat: &Catalog, info: &ControlStatusInfo) -> String {
    let label = cat.header_status();
    format!(
        "{label}: {id} {peer} ({name}) [{state}] {secs}s {dir}",
        id = info.id,
        peer = info.peer_short_id,
        name = visible_one_line(&info.peer_name),
        state = info.state,
        secs = info.remaining_secs,
        dir = info.direction,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name that no terminal must receive as it stands.
    ///
    /// The name holds the escape character of a terminal. It also
    /// holds an override of the writing direction, a line break, and
    /// a Chinese character.
    const UNSAFE_NAME: &str = "desk\u{1b}[31m\u{202e}A\n名";

    /// The visible form of [`UNSAFE_NAME`] on one line.
    const VISIBLE_NAME: &str = "desk\\x1b[31m\\u{202e}A 名";

    /// The status line holds the visible name of the peer.
    ///
    /// The name of the claim reaches no terminal as it stands, and the
    /// line stays one line.
    ///
    /// Falsification: pass `info.peer_name` to the line in
    /// `format_control_status`. The first assertion then goes RED.
    #[test]
    fn the_status_line_holds_the_visible_name() {
        let cat = Catalog::english();
        let info = ControlStatusInfo {
            id: "0a1b2c3d".to_string(),
            peer_short_id: "6a7b8c9d0e1f".to_string(),
            peer_name: UNSAFE_NAME.to_string(),
            state: "pending".to_string(),
            remaining_secs: 30,
            direction: "inbound".to_string(),
        };

        let line = format_control_status(&cat, &info);

        assert!(
            line.contains(&format!("({VISIBLE_NAME})")),
            "the line holds the visible name: {line}"
        );
        assert_eq!(line.lines().count(), 1, "the line stays one line: {line}");
        assert!(!line.contains('\u{1b}'), "no escape reaches the line");
        assert!(!line.contains('\u{202e}'), "no override reaches the line");
        assert!(
            line.contains("0a1b2c3d") && line.contains("[pending]") && line.contains("inbound"),
            "the line keeps every value of this Point: {line}"
        );
    }
}
