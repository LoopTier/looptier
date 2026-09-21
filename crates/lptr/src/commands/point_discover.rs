//! Handler for `lptr point discover`.
//!
//! The address of an overlay row comes from the daemon of that
//! network. The table therefore holds the visible form of every
//! address. The `--json` form carries the exact address.

use crate::commands::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};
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

/// The address cell of a Point without an address.
const NO_ADDRESS: &str = "-";

/// Print the discover results as a table.
///
/// The table itself comes from [`format_discover_result`].
pub fn print_discover_result(cat: &Catalog, result: &DiscoverResult) {
    print!("{}", format_discover_result(cat, result));
}

/// Build the table of the discovered Points.
///
/// Columns: POINT (short ID), ADDRESS, PORT, LINK. LINK names the
/// direction of the link with that Point. All labels come from the
/// message catalog.
///
/// ADDRESS holds the visible form of the address, on one line. Every
/// column keeps the columns of its widest cell.
pub fn format_discover_result(cat: &Catalog, result: &DiscoverResult) -> String {
    if result.points.is_empty() {
        return format!("{}\n", cat.msg_no_points_found());
    }

    let header_point = cat.header_point();
    let header_addr = cat.header_address();
    let header_port = cat.header_port();
    let header_link = cat.header_link();

    let cells: Vec<(&str, String, String, String)> = result
        .points
        .iter()
        .map(|p| {
            (
                p.short_id.as_str(),
                p.addrs
                    .first()
                    .map(|a| visible_one_line(a))
                    .unwrap_or_else(|| NO_ADDRESS.to_string()),
                p.port.to_string(),
                link_word(cat, p.link),
            )
        })
        .collect();

    let mut w_point = width_of(&header_point);
    let mut w_addr = width_of(&header_addr);
    let mut w_port = width_of(&header_port);
    for (point, addr, port, _) in &cells {
        w_point = w_point.max(width_of(point));
        w_addr = w_addr.max(width_of(addr));
        w_port = w_port.max(width_of(port));
    }

    let gap = " ".repeat(COLUMN_GAP);
    let mut table = format!(
        "{}{gap}{}{gap}{}{gap}{}\n",
        pad_to(&header_point, w_point),
        pad_to(&header_addr, w_addr),
        pad_to(&header_port, w_port),
        header_link,
    );
    for (point, addr, port, link) in &cells {
        table.push_str(&format!(
            "{}{gap}{}{gap}{}{gap}{link}\n",
            pad_to(point, w_point),
            pad_to(addr, w_addr),
            pad_to(port, w_port),
        ));
    }
    table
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

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::DiscoveredPointInfo;

    /// Build one row of the table.
    fn row(short_id: &str, address: &str) -> DiscoveredPointInfo {
        DiscoveredPointInfo {
            device_id: String::new(),
            short_id: short_id.to_string(),
            addrs: vec![address.to_string()],
            port: 7777,
            target_capable: true,
            link: LinkDirection::None,
        }
    }

    /// The address cell of a row holds the visible address.
    ///
    /// An overlay daemon names the address of a peer. The address of
    /// this case holds the escape character of a terminal. It also
    /// holds a line break. The row keeps one line, and the LINK column
    /// starts at one terminal column in both rows.
    ///
    /// Falsification: pass the address of the Point to the cell in
    /// `format_discover_result`. The first assertion then goes RED.
    #[test]
    fn the_row_holds_the_visible_address() {
        let cat = Catalog::english();
        let result = DiscoverResult {
            points: vec![
                row("6a7b8c9d0e1f", "100.64.0.2\u{1b}[31m\n名"),
                row("7a8b9c0d1e2f", "198.51.100.2"),
            ],
        };

        let table = format_discover_result(&cat, &result);
        let lines: Vec<&str> = table.lines().collect();

        assert_eq!(lines.len(), 3, "one header and two rows: {table}");
        assert!(
            lines[1].contains("100.64.0.2\\x1b[31m 名"),
            "the row holds the visible address: {}",
            lines[1]
        );
        assert!(!table.contains('\u{1b}'), "no escape reaches the table");

        let word = cat.link_none();
        // The measure reads the crate of the width itself. A measure
        // through the helper of the table would pass with any rule.
        let start = |line: &str, cell: &str| {
            let index = line
                .find(cell)
                .unwrap_or_else(|| panic!("the line must hold {cell}: {line}"));
            unicode_width::UnicodeWidthStr::width(&line[..index])
        };
        assert_eq!(
            start(lines[1], &word),
            start(lines[2], &word),
            "both rows keep the column of the link: {table}"
        );
    }
}
