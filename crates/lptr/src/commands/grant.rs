//! Handlers for the `lptr grant` commands.
//!
//! `grant list`, `grant show`, and `grant revoke` read and change the
//! grants of this Point. `grant add`, `grant requests`, `grant allow`,
//! and `grant deny` run the link flow.
//!
//! The name of a peer comes from the record of that peer. An inbound
//! request carries a name that the peer claims. Every human line
//! therefore holds the visible form of such a name. The `--json` form
//! carries the exact name.

use super::link_table::{LinkRow, format_link_table, link_cells, link_headers, status_word};
use crate::commands::text::{COLUMN_GAP, pad_to, visible, visible_one_line, width_of};
use lptr::i18n::Catalog;
use lptr::watch::ListForm;
use lptr_ipc::{
    GrantAddResult, GrantAllowResult, GrantListResult, GrantRequestInfo, GrantRequestsList,
    GrantRevokeResult, GrantShowResult, GrantedPointInfo,
};

/// Print the Points that control this Point as a table.
///
/// The columns are POINT, NAME, GRANTED, and STATUS. POINT holds the
/// short ID. GRANTED holds the grant time in UTC. STATUS is online when
/// the Point has an open Session or a discovery entry. Without a row
/// the command prints the catalog message. Every label comes from the
/// message catalog.
pub fn print_grant_list(cat: &Catalog, result: &GrantListResult) {
    print!("{}", grant_list_table(cat, result));
}

/// Build the table of the Points that control this Point.
pub fn grant_list_table(cat: &Catalog, result: &GrantListResult) -> String {
    let rows: Vec<LinkRow<'_>> = result
        .points
        .iter()
        .map(|p| LinkRow {
            short_id: &p.short_id,
            name: &p.name,
            time: p.granted,
            online: p.online,
        })
        .collect();
    format_link_table(cat, &cat.header_granted(), &cat.msg_no_grants(), &rows)
}

/// Print the Points that control this Point as JSON.
///
/// The keys are stable English words, and the values stay raw.
/// `granted` holds the Unix time in seconds.
pub fn print_grant_list_json(result: &GrantListResult) {
    let json = grant_list_json(result);
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The JSON object of the list, as `grant list --json` prints it.
pub fn grant_list_json(result: &GrantListResult) -> serde_json::Value {
    let points: Vec<serde_json::Value> = result.points.iter().map(granted_json).collect();
    serde_json::json!({ "points": points })
}

/// The JSON object of one row, as `grant list --json` prints it.
pub fn granted_json(p: &GrantedPointInfo) -> serde_json::Value {
    serde_json::json!({
        "short_id": p.short_id,
        "name": p.name,
        "granted": p.granted,
        "online": p.online,
    })
}

/// The parts of `grant list` that its watch needs.
///
/// The key of a row is its short ID. The cells are those of the table.
pub fn grant_list_form() -> ListForm<GrantListResult, GrantedPointInfo> {
    ListForm {
        rows: |result| &mut result.points,
        key: |p| p.short_id.clone(),
        json: grant_list_json,
        row_json: granted_json,
        table: grant_list_table,
        headers: |cat| link_headers(cat, &cat.header_granted()),
        cells: |cat, p| {
            link_cells(
                cat,
                &LinkRow {
                    short_id: &p.short_id,
                    name: &p.name,
                    time: p.granted,
                    online: p.online,
                },
            )
        },
        field: lptr::watch::no_field::<GrantListResult>,
    }
}

/// Print one Point that controls this Point.
///
/// The lines hold the Point ID, the name, the grant time, and the
/// status. The last known address, its network, and the process count
/// follow. Every label comes from the message catalog.
///
/// The name line holds the visible form of the name of the record.
/// The address line and the network line hold the visible form too.
/// A route hint of the store carries both values, and a peer can
/// name the route of a hint.
pub fn print_grant_show(cat: &Catalog, result: &GrantShowResult) {
    println!("{}:  {}", cat.label_point_id(), result.id);
    println!("{}:  {}", cat.label_name(), visible(&result.name));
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
    println!("{}:  {}", cat.label_address(), visible(&result.address));
    println!("{}:  {}", cat.label_network(), visible(&result.network));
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
///
/// The first line holds the visible form of the name of the record, on
/// one line.
pub fn print_grant_revoke(cat: &Catalog, result: &GrantRevokeResult) {
    println!(
        "{}",
        cat.msg_grant_revoked(&result.short_id, &visible_one_line(&result.name))
    );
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
    print!("{}", format_grant_requests(cat, list));
}

/// Print the inbound link requests as JSON.
///
/// The keys are the fields of the reply, as stable English words. The
/// values stay raw. `remaining_secs` holds the seconds of the window.
pub fn print_grant_requests_json(list: &GrantRequestsList) {
    println!(
        "{}",
        serde_json::to_string_pretty(&grant_requests_json(list)).unwrap_or_default()
    );
}

/// The JSON object of the requests, as `grant requests --json` prints it.
pub fn grant_requests_json(list: &GrantRequestsList) -> serde_json::Value {
    serde_json::to_value(list).unwrap_or_default()
}

/// The JSON object of one request, as `grant requests --json` prints it.
pub fn grant_request_json(request: &GrantRequestInfo) -> serde_json::Value {
    serde_json::to_value(request).unwrap_or_default()
}

/// The headers of the columns of a request: ID, POINT, NAME, KIND, and
/// REMAINING.
pub fn request_headers(cat: &Catalog) -> Vec<String> {
    vec![
        cat.header_request_id(),
        cat.header_point(),
        cat.header_peer_name(),
        cat.header_kind(),
        cat.header_remaining(),
    ]
}

/// The cells of one request, in the order of [`request_headers`].
///
/// The name and an unknown kind value come from the peer, so both cells
/// hold their visible form. The kind cell holds the catalog word of a
/// known kind.
pub fn request_cells(cat: &Catalog, request: &GrantRequestInfo) -> Vec<String> {
    let kind = match request.kind.as_str() {
        "control" => cat.kind_control(),
        "grant" => cat.kind_grant(),
        other => visible_one_line(other),
    };
    vec![
        request.id.clone(),
        request.peer_short_id.clone(),
        visible_one_line(&request.peer_name),
        kind,
        format!("{}s", request.remaining_secs),
    ]
}

/// The parts of `grant requests` that its watch needs.
///
/// The key of a row is the request ID.
pub fn grant_requests_form() -> ListForm<GrantRequestsList, GrantRequestInfo> {
    ListForm {
        rows: |list| &mut list.requests,
        key: |request| request.id.clone(),
        json: grant_requests_json,
        row_json: grant_request_json,
        table: format_grant_requests,
        headers: request_headers,
        cells: request_cells,
        field: lptr::watch::no_field::<GrantRequestsList>,
    }
}

/// Build the table of the inbound link requests.
///
/// NAME holds the visible form of the name that the peer claims, on
/// one line. Every column keeps the columns of its widest cell.
pub fn format_grant_requests(cat: &Catalog, list: &GrantRequestsList) -> String {
    if list.requests.is_empty() {
        return format!("{}\n", cat.msg_no_grant_requests());
    }

    let headers = request_headers(cat);
    let rows: Vec<Vec<String>> = list
        .requests
        .iter()
        .map(|request| request_cells(cat, request))
        .collect();

    // Every column but the last keeps the columns of its widest cell.
    let last = headers.len().saturating_sub(1);
    let mut widths: Vec<usize> = headers.iter().map(|header| width_of(header)).collect();
    for cells in &rows {
        for (width, cell) in widths.iter_mut().zip(cells) {
            *width = (*width).max(width_of(cell));
        }
    }

    let gap = " ".repeat(COLUMN_GAP);
    let line = |cells: &[String]| -> String {
        let mut text = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index == last {
                text.push_str(cell);
            } else {
                text.push_str(&pad_to(cell, widths[index]));
                text.push_str(&gap);
            }
        }
        text.push('\n');
        text
    };
    let mut table = line(&headers);
    for cells in &rows {
        table.push_str(&line(cells));
    }
    table
}

/// Print the verification cards for `grant allow`.
pub fn print_grant_allow(cat: &Catalog, result: &GrantAllowResult) {
    for (i, card) in result.cards.iter().enumerate() {
        println!("{}", cat.format_card(i + 1, card));
    }
    println!("{}", cat.msg_pick_prompt());
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::GrantRequestInfo;

    /// A name that no terminal must receive as it stands.
    ///
    /// The name holds the escape character of a terminal. It also
    /// holds an override of the writing direction, a line break, and
    /// a Chinese character.
    const UNSAFE_NAME: &str = "desk\u{1b}[31m\u{202e}A\n名";

    /// The visible form of [`UNSAFE_NAME`] in a row.
    const VISIBLE_NAME: &str = "desk\\x1b[31m\\u{202e}A 名";

    /// Build one request list of two rows.
    ///
    /// The first row carries the unsafe name. The second row carries a
    /// short name, so the two rows differ in width.
    fn requests() -> GrantRequestsList {
        GrantRequestsList {
            requests: vec![
                GrantRequestInfo {
                    id: "0a1b2c3d".to_string(),
                    peer_short_id: "6a7b8c9d0e1f".to_string(),
                    peer_name: UNSAFE_NAME.to_string(),
                    kind: "control".to_string(),
                    remaining_secs: 30,
                },
                GrantRequestInfo {
                    id: "1a2b3c4d".to_string(),
                    peer_short_id: "7a8b9c0d1e2f".to_string(),
                    peer_name: "aa".to_string(),
                    kind: "grant".to_string(),
                    remaining_secs: 20,
                },
                // A kind value that this version does not name comes
                // from the peer as it stands.
                GrantRequestInfo {
                    id: "2a3b4c5d".to_string(),
                    peer_short_id: "8a9b0c1d2e3f".to_string(),
                    peer_name: "bb".to_string(),
                    kind: "later\u{1b}[31m\nkind".to_string(),
                    remaining_secs: 10,
                },
            ],
        }
    }

    /// The NAME cell of a request row holds the visible name.
    ///
    /// The row keeps one line, and no character of the name reaches a
    /// terminal as a command. A kind value that this version does not
    /// name comes from the peer too, and it takes the same form.
    ///
    /// Falsification: pass `r.peer_name` to the row in
    /// `format_grant_requests`. The first assertion then goes RED.
    #[test]
    fn the_request_row_holds_the_visible_name() {
        let cat = Catalog::english();
        let table = format_grant_requests(&cat, &requests());
        let lines: Vec<&str> = table.lines().collect();

        assert_eq!(lines.len(), 4, "one header and three rows: {table}");
        assert!(
            lines[1].contains(VISIBLE_NAME),
            "the row holds the visible name: {}",
            lines[1]
        );
        assert!(
            lines[3].contains("later\\x1b[31m kind"),
            "an unknown kind stands in its visible form: {}",
            lines[3]
        );
        assert!(!table.contains('\u{1b}'), "no escape reaches the table");
        assert!(!table.contains('\u{202e}'), "no override reaches the table");
    }

    /// Every row of the request table keeps the columns of the table.
    ///
    /// The wide name of the first row holds a Chinese character. That
    /// character takes two columns, so a count of characters would
    /// move the columns of that row.
    ///
    /// Falsification: count the characters of a cell in `width_of` of
    /// `commands/text.rs`. The assertion on the second row then goes
    /// RED.
    #[test]
    fn the_columns_of_the_request_table_line_up() {
        let cat = Catalog::english();
        let table = format_grant_requests(&cat, &requests());
        let lines: Vec<&str> = table.lines().collect();

        // The measure reads the crate of the width itself. A measure
        // through the helper of the table would pass with any rule.
        let start = |line: &str, cell: &str| {
            let index = line
                .find(cell)
                .unwrap_or_else(|| panic!("the line must hold {cell}: {line}"));
            unicode_width::UnicodeWidthStr::width(&line[..index])
        };
        let kind = start(lines[0], &cat.header_kind());
        assert_eq!(
            start(lines[1], &cat.kind_control()),
            kind,
            "the wide name keeps the column of the kind: {}",
            lines[1]
        );
        assert_eq!(
            start(lines[2], &cat.kind_grant()),
            kind,
            "the short name keeps the column of the kind: {}",
            lines[2]
        );
    }

    /// An empty list prints the message of the catalog alone.
    ///
    /// Falsification: build the header without a row in
    /// `format_grant_requests`. The line count then goes RED.
    #[test]
    fn an_empty_request_list_holds_the_message() {
        let cat = Catalog::english();
        let table = format_grant_requests(
            &cat,
            &GrantRequestsList {
                requests: Vec::new(),
            },
        );
        assert_eq!(table, format!("{}\n", cat.msg_no_grant_requests()));
    }
}
