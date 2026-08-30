//! Handler for `lptr point discover`.

use lptr::i18n::Catalog;
use lptr_ipc::DiscoverResult;

/// Print the discover results as a table.
///
/// Columns: POINT (short ID), ADDRESS, PORT. All labels come from the
/// message catalog.
pub fn print_discover_result(cat: &Catalog, result: &DiscoverResult) {
    if result.points.is_empty() {
        println!("{}", cat.msg_no_points_found());
        return;
    }

    let header_point = cat.header_point();
    let header_addr = cat.header_address();
    let header_port = cat.header_port();

    let mut w_point = header_point.len();
    let mut w_addr = header_addr.len();
    let mut w_port = header_port.len();

    for p in &result.points {
        w_point = w_point.max(p.short_id.len());
        let addr = p.addrs.first().map(|a| a.as_str()).unwrap_or("-");
        w_addr = w_addr.max(addr.len());
        let port_str = p.port.to_string();
        w_port = w_port.max(port_str.len());
    }

    println!(
        "{:<w_point$}  {:<w_addr$}  {:<w_port$}",
        header_point, header_addr, header_port,
    );

    for p in &result.points {
        let addr = p.addrs.first().map(|a| a.as_str()).unwrap_or("-");
        println!(
            "{:<w_point$}  {:<w_addr$}  {:<w_port$}",
            p.short_id, addr, p.port,
        );
    }
}
