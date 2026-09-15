//! Handlers for `lptr grant requests`, `lptr grant allow`, and
//! `lptr grant deny`.

use lptr::i18n::Catalog;
use lptr_ipc::{GrantAllowResult, GrantRequestsList};

/// Print the list of inbound link requests.
pub fn print_grant_requests(cat: &Catalog, list: &GrantRequestsList) {
    if list.requests.is_empty() {
        println!("{}", cat.msg_no_grant_requests());
        return;
    }
    for r in &list.requests {
        println!(
            "{} {} ({}) {}s",
            r.id, r.peer_short_id, r.peer_name, r.remaining_secs,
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
