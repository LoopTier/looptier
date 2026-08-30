//! Handlers for `lptr access requests`, `lptr access allow`, and
//! `lptr access deny`.

use lptr::i18n::Catalog;
use lptr_ipc::{AccessAllowResult, AccessRequestsList};

/// Print the list of inbound pairing requests.
pub fn print_access_requests(cat: &Catalog, list: &AccessRequestsList) {
    if list.requests.is_empty() {
        println!("{}", cat.msg_no_access_requests());
        return;
    }
    for r in &list.requests {
        println!(
            "{} {} ({}) {}s",
            r.id, r.peer_short_id, r.peer_name, r.remaining_secs,
        );
    }
}

/// Print the verification cards for `access allow`.
pub fn print_access_allow(cat: &Catalog, result: &AccessAllowResult) {
    for (i, card) in result.cards.iter().enumerate() {
        println!("{}", cat.format_card(i + 1, card));
    }
    println!("{}", cat.msg_pick_prompt());
}
