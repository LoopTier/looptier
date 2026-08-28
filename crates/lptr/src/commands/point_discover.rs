//! Handler for `lptr point discover`.

use lptr::i18n;
use lptr_ipc::DiscoverResult;

/// Print the discover results as a table.
///
/// Columns: POINT (short ID), ADDRESS, PORT. All labels come from the message
/// catalog.
pub fn print_discover_result(result: &DiscoverResult) {
    if result.points.is_empty() {
        println!("{}", i18n::msg_no_points_found());
        return;
    }

    // Compute column widths.
    let header_point = i18n::header_point();
    let header_addr = i18n::header_address();
    let header_port = i18n::header_port();

    let mut w_point = header_point.len();
    let mut w_addr = header_addr.len();
    let mut w_port = header_port.len();

    // Each point may have multiple addresses. Show one row per address, with
    // the point ID on the first row only. For now, pick the first address.
    for p in &result.points {
        w_point = w_point.max(p.short_id.len());
        let addr = p.addrs.first().map(|a| a.as_str()).unwrap_or("-");
        w_addr = w_addr.max(addr.len());
        let port_str = p.port.to_string();
        w_port = w_port.max(port_str.len());
    }

    // Print header.
    println!(
        "{:<w_point$}  {:<w_addr$}  {:<w_port$}",
        header_point,
        header_addr,
        header_port,
        w_point = w_point,
        w_addr = w_addr,
        w_port = w_port,
    );

    // Print rows.
    for p in &result.points {
        let addr = p.addrs.first().map(|a| a.as_str()).unwrap_or("-");
        println!(
            "{:<w_point$}  {:<w_addr$}  {:<w_port$}",
            p.short_id,
            addr,
            p.port,
            w_point = w_point,
            w_addr = w_addr,
            w_port = w_port,
        );
    }
}
