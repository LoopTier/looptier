//! Handler for `lptr point paths`.
//!
//! The rows come from the route hints of the store and from the live
//! Session. A peer can name the route of a hint. Every row therefore
//! holds the visible form of its network and its address. The
//! `--json` form carries the exact values.

use crate::commands::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};
use lptr::i18n::Catalog;
use lptr::watch::ListForm;
use lptr_ipc::{PathInfo, PathsResult};
use std::fmt::Write;

/// Print the paths table.
pub fn print_paths(cat: &Catalog, result: &PathsResult) {
    print!("{}", format_paths(cat, result));
}

/// Print the paths as JSON.
///
/// The keys are stable English words, and the values stay raw. A path
/// without a measured latency carries `null`.
pub fn print_paths_json(result: &PathsResult) {
    let json = paths_json(result);
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The JSON object of the paths, as `point paths --json` prints it.
pub fn paths_json(result: &PathsResult) -> serde_json::Value {
    let paths: Vec<serde_json::Value> = result.paths.iter().map(path_json).collect();
    serde_json::json!({ "paths": paths })
}

/// The JSON object of one path, as `point paths --json` prints it.
pub fn path_json(p: &PathInfo) -> serde_json::Value {
    serde_json::json!({
        "network": p.network,
        "address": p.address,
        "port": p.port,
        "latency_us": p.latency_us,
        "active": p.active,
        "draining": p.draining,
    })
}

/// The headers of the columns of a path: NETWORK, ADDRESS, PORT,
/// LATENCY, and ACTIVE.
pub fn path_headers(cat: &Catalog) -> Vec<String> {
    vec![
        cat.header_network(),
        cat.header_address(),
        cat.header_port(),
        cat.header_latency(),
        cat.header_active(),
    ]
}

/// The cells of one path, in the order of [`path_headers`].
///
/// The network cell and the address cell hold the visible form of
/// their value, on one line. The ACTIVE cell reads draining on the row
/// of a draining Session.
pub fn path_cells(cat: &Catalog, p: &PathInfo) -> Vec<String> {
    let latency = match p.latency_us {
        Some(us) => format!("{:.1} ms", us as f64 / 1000.0),
        None => "-".to_string(),
    };
    let active = if p.draining {
        cat.path_draining()
    } else {
        cat.format_bool(p.active)
    };
    vec![
        visible_one_line(&p.network),
        visible_one_line(&p.address),
        p.port.to_string(),
        latency,
        active,
    ]
}

/// The parts of `point paths` that its watch needs.
///
/// The key of a row is its network, its address, and its port.
pub fn paths_form() -> ListForm<PathsResult, PathInfo> {
    ListForm {
        rows: |result| &mut result.paths,
        key: |p| format!("{}\u{0}{}\u{0}{}", p.network, p.address, p.port),
        json: paths_json,
        row_json: path_json,
        table: format_paths,
        headers: path_headers,
        cells: path_cells,
        field: lptr::watch::no_field::<PathsResult>,
    }
}

/// Format the paths table as a displayable string.
///
/// Each path produces one row. The active path is marked with `*`, and
/// its ACTIVE cell reads yes. The row of a draining Session reads
/// draining. Every other row reads no.
///
/// The network cell and the address cell hold the visible form of
/// their value, on one line. Every column keeps the columns of its
/// widest cell, so a wide character never moves the table.
pub fn format_paths(cat: &Catalog, result: &PathsResult) -> String {
    let mut buf = String::new();

    if result.paths.is_empty() {
        let _ = writeln!(buf, "{}", cat.msg_no_paths());
        return buf;
    }

    let h_net = cat.header_network();
    let h_addr = cat.header_address();
    let h_port = cat.header_port();
    let h_lat = cat.header_latency();
    let h_active = cat.header_active();

    let mut w_net = width_of(&h_net);
    let mut w_addr = width_of(&h_addr);
    let mut w_port = width_of(&h_port);
    let mut w_lat = width_of(&h_lat);

    // The network and the address come from a route hint or from the
    // Session. Both cells therefore stand in their visible form.
    let mut cells = Vec::with_capacity(result.paths.len());
    for p in &result.paths {
        let [network, address, port, latency, active]: [String; 5] = path_cells(cat, p)
            .try_into()
            .unwrap_or_else(|_| Default::default());
        w_net = w_net.max(width_of(&network));
        w_addr = w_addr.max(width_of(&address));
        w_port = w_port.max(width_of(&port));
        w_lat = w_lat.max(width_of(&latency));
        cells.push((network, address, port, latency, active));
    }

    let gap = " ".repeat(COLUMN_GAP);
    let _ = writeln!(
        buf,
        "  {}{gap}{}{gap}{}{gap}{}{gap}{}",
        pad_to(&h_net, w_net),
        pad_to(&h_addr, w_addr),
        pad_to(&h_port, w_port),
        pad_to(&h_lat, w_lat),
        h_active,
    );

    for (p, (network, address, port, latency, active)) in result.paths.iter().zip(&cells) {
        let marker = if p.active { "*" } else { " " };
        let _ = writeln!(
            buf,
            "{marker} {}{gap}{}{gap}{}{gap}{}{gap}{active}",
            pad_to(network, w_net),
            pad_to(address, w_addr),
            pad_to(port, w_port),
            pad_to(latency, w_lat),
        );
    }

    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::PathInfo;

    /// One row of the paths table.
    fn row(network: &str, active: bool) -> PathInfo {
        PathInfo {
            network: network.to_string(),
            address: "127.0.0.1".to_string(),
            port: 47100,
            latency_us: None,
            active,
            draining: false,
        }
    }

    /// The ACTIVE column reads yes on the active path and no elsewhere.
    ///
    /// Falsification: print `p.active` as `no` on every row. The yes
    /// assertion then goes RED.
    #[test]
    fn active_column_marks_the_active_path() {
        let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
        let result = PathsResult {
            paths: vec![row("local", false), row("et-1", true)],
        };
        let text = format_paths(&cat, &result);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "the header and two rows: {text}");
        assert!(lines[0].trim_end().ends_with("ACTIVE"), "{text}");
        assert!(lines[1].trim_end().ends_with("no"), "{text}");
        assert!(lines[1].starts_with("  local"), "{text}");
        assert!(lines[2].trim_end().ends_with("yes"), "{text}");
        assert!(lines[2].starts_with("* et-1"), "{text}");
    }

    /// The ACTIVE column reads draining on the row of a draining Session.
    ///
    /// Falsification: print the boolean on every row. The draining row
    /// then reads no, and its assertion goes RED.
    #[test]
    fn active_column_marks_the_draining_session() {
        let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
        let mut draining = row("local", false);
        draining.draining = true;
        let result = PathsResult {
            paths: vec![row("local", true), draining],
        };
        let text = format_paths(&cat, &result);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "the header and two rows: {text}");
        assert!(lines[1].starts_with("* local"), "{text}");
        assert!(lines[1].trim_end().ends_with("yes"), "{text}");
        assert!(lines[2].starts_with("  local"), "{text}");
        assert!(lines[2].trim_end().ends_with("draining"), "{text}");
    }
}
