//! Handlers for `lptr access requests`, `lptr access allow`, and
//! `lptr access deny`.

use lptr::i18n;
use lptr_ipc::{AccessAllowResult, AccessRequestsList};

/// Print the list of inbound pairing requests.
///
/// Not called until the daemon IPC socket connects `access requests` to the
/// running service.
#[allow(dead_code)]
pub fn print_access_requests(list: &AccessRequestsList) {
    if list.requests.is_empty() {
        println!("{}", i18n::msg_no_access_requests());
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
///
/// Not called until the daemon IPC socket connects `access allow` to the
/// running service.
#[allow(dead_code)]
pub fn print_access_allow(result: &AccessAllowResult) {
    for (i, card) in result.cards.iter().enumerate() {
        println!("{}", i18n::format_card(i + 1, card));
    }
    println!("{}", i18n::msg_pick_prompt());
}
