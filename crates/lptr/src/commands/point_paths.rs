//! Handler for `lptr point paths`.

use lptr::i18n::{self, MessageCatalog};
use lptr_ipc::PathsResult;
use std::fmt::Write;

/// Print the paths table.
///
/// Uses the English catalog.
pub fn print_paths(result: &PathsResult) {
    print!("{}", format_paths(i18n::english(), result));
}

/// Format the paths table as a displayable string.
///
/// Each path produces one row. The active path is marked with `*`.
/// The caller supplies the catalog so that the function is safe for
/// concurrent use without a global lock.
pub fn format_paths(cat: &dyn MessageCatalog, result: &PathsResult) -> String {
    let mut buf = String::new();

    if result.paths.is_empty() {
        let _ = writeln!(buf, "{}", cat.msg_no_paths());
        return buf;
    }

    let h_net = cat.header_network();
    let h_addr = cat.header_address();
    let h_port = cat.header_port();
    let h_lat = cat.header_latency();

    let mut w_net = h_net.len();
    let mut w_addr = h_addr.len();
    let mut w_port = h_port.len();
    let mut w_lat = h_lat.len();

    let mut lat_strings = Vec::with_capacity(result.paths.len());
    for p in &result.paths {
        w_net = w_net.max(p.network.len());
        w_addr = w_addr.max(p.address.len());
        w_port = w_port.max(p.port.to_string().len());
        let lat_str = match p.latency_us {
            Some(us) => format!("{:.1} ms", us as f64 / 1000.0),
            None => "-".to_string(),
        };
        w_lat = w_lat.max(lat_str.len());
        lat_strings.push(lat_str);
    }

    // Header row with space for the active marker.
    let _ = writeln!(
        buf,
        "  {:<w_net$}  {:<w_addr$}  {:<w_port$}  {:<w_lat$}",
        h_net, h_addr, h_port, h_lat,
    );

    for (p, lat) in result.paths.iter().zip(&lat_strings) {
        let marker = if p.active { "*" } else { " " };
        let _ = writeln!(
            buf,
            "{marker} {:<w_net$}  {:<w_addr$}  {:<w_port$}  {:<w_lat$}",
            p.network, p.address, p.port, lat,
        );
    }

    buf
}
