//! Handlers for `lptr control status` and `lptr control cancel`.

use lptr::i18n::Catalog;
use lptr_ipc::ControlStatusInfo;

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
