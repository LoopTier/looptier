//! Handler for `lptr point discover`.

use lptr::i18n::Catalog;
use lptr_ipc::{DiscoverResult, LinkDirection};

/// Return the LINK word of one Point from the message catalog.
///
/// A Point without a link shows the word of the empty value.
fn link_word(cat: &Catalog, link: LinkDirection) -> String {
    match link {
        LinkDirection::None => cat.link_none(),
        LinkDirection::Control => cat.link_control(),
        LinkDirection::Grant => cat.link_grant(),
        LinkDirection::Both => cat.link_both(),
    }
}

/// Print the discover results as a table.
///
/// Columns: POINT (short ID), ADDRESS, PORT, LINK. LINK names the
/// direction of the link with that Point. All labels come from the
/// message catalog.
pub fn print_discover_result(cat: &Catalog, result: &DiscoverResult) {
    if result.points.is_empty() {
        println!("{}", cat.msg_no_points_found());
        return;
    }

    let header_point = cat.header_point();
    let header_addr = cat.header_address();
    let header_port = cat.header_port();
    let header_link = cat.header_link();

    let cells: Vec<(&str, &str, String, String)> = result
        .points
        .iter()
        .map(|p| {
            (
                p.short_id.as_str(),
                p.addrs.first().map(|a| a.as_str()).unwrap_or("-"),
                p.port.to_string(),
                link_word(cat, p.link),
            )
        })
        .collect();

    let mut w_point = header_point.chars().count();
    let mut w_addr = header_addr.chars().count();
    let mut w_port = header_port.chars().count();
    for (point, addr, port, _) in &cells {
        w_point = w_point.max(point.chars().count());
        w_addr = w_addr.max(addr.chars().count());
        w_port = w_port.max(port.chars().count());
    }

    println!(
        "{:<w_point$}  {:<w_addr$}  {:<w_port$}  {}",
        header_point, header_addr, header_port, header_link,
    );

    for (point, addr, port, link) in &cells {
        println!("{point:<w_point$}  {addr:<w_addr$}  {port:<w_port$}  {link}");
    }
}

/// Print the discover results as JSON.
///
/// The keys are stable English words, and the values stay raw. `link`
/// holds `none`, `control`, `grant`, or `both`. An overlay peer carries
/// no Device ID, so its `device_id` and `short_id` are empty.
pub fn print_discover_result_json(result: &DiscoverResult) {
    let points: Vec<serde_json::Value> = result
        .points
        .iter()
        .map(|p| {
            serde_json::json!({
                "device_id": p.device_id,
                "short_id": p.short_id,
                "addrs": p.addrs,
                "port": p.port,
                "link": p.link.as_str(),
            })
        })
        .collect();
    let json = serde_json::json!({ "points": points });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}
