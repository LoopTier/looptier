//! Handlers for `lptr pair request`, `lptr pair status`, and `lptr pair cancel`.

use lptr::i18n;
use lptr_ipc::{PairRequestInfo, PairStatusInfo};

/// Print the result of a created pairing request.
#[allow(dead_code)]
pub fn print_pair_request(info: &PairRequestInfo) {
    println!(
        "{}",
        i18n::msg_pair_request_created(&info.id, &info.target_short_id, info.remaining_secs)
    );
}

/// Print the status of a pairing request.
///
/// Not called until the daemon IPC socket connects `pair status` to the
/// running service.
#[allow(dead_code)]
pub fn print_pair_status(info: &PairStatusInfo) {
    println!(
        "{} {} ({}) [{}] {}s {}",
        info.id,
        info.peer_short_id,
        info.peer_name,
        info.state,
        info.remaining_secs,
        info.direction,
    );
}
