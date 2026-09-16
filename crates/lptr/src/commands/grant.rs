//! Handlers for `lptr grant add`, `lptr grant requests`, `lptr grant
//! allow`, and `lptr grant deny`.

use lptr::i18n::Catalog;
use lptr_ipc::{GrantAddResult, GrantAllowResult, GrantRequestsList};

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
