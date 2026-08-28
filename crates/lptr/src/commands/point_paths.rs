//! Handler for `lptr point paths`.

use lptr::i18n;
use lptr_ipc::PathsResult;

/// Print the paths table.
pub fn print_paths(result: &PathsResult) {
    if result.paths.is_empty() {
        println!("{}", i18n::msg_no_paths());
        return;
    }

    let h_net = i18n::header_network();
    let h_addr = i18n::header_address();
    let h_port = i18n::header_port();
    let h_lat = i18n::header_latency();

    let mut w_net = h_net.len();
    let mut w_addr = h_addr.len();
    let mut w_port = h_port.len();
    let mut w_lat = h_lat.len();

    for p in &result.paths {
        w_net = w_net.max(p.network.len());
        w_addr = w_addr.max(p.address.len());
        w_port = w_port.max(p.port.to_string().len());
        let lat_str = match p.latency_us {
            Some(us) => format!("{:.1} ms", us as f64 / 1000.0),
            None => "-".to_string(),
        };
        w_lat = w_lat.max(lat_str.len());
    }

    // Add space for the active marker.
    println!(
        "  {:<w_net$}  {:<w_addr$}  {:<w_port$}  {:<w_lat$}",
        h_net, h_addr, h_port, h_lat,
    );

    for p in &result.paths {
        let marker = if p.active { "*" } else { " " };
        let lat_str = match p.latency_us {
            Some(us) => format!("{:.1} ms", us as f64 / 1000.0),
            None => "-".to_string(),
        };
        println!(
            "{marker} {:<w_net$}  {:<w_addr$}  {:<w_port$}  {:<w_lat$}",
            p.network, p.address, p.port, lat_str,
        );
    }
}
