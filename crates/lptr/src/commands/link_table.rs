//! The table of `lptr control list` and `lptr grant list`.
//!
//! Both commands print one row for each Point of one link direction.
//! The columns are POINT, NAME, a time column, and STATUS. Every label
//! comes from the message catalog.
//!
//! The name of a row comes from the record of a peer. The table
//! therefore prints the visible form of that name. The `--json` form
//! of both commands carries the exact name.

use crate::commands::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};
use lptr::i18n::Catalog;

/// One row of a link table.
pub struct LinkRow<'a> {
    /// The short (12-character) Device ID.
    pub short_id: &'a str,
    /// The display name that the record holds.
    pub name: &'a str,
    /// The time of the direction marker (Unix timestamp in seconds).
    pub time: u64,
    /// Whether the Point has an open Session or a discovery entry.
    pub online: bool,
}

/// Return the status word of a Point from the message catalog.
pub fn status_word(cat: &Catalog, online: bool) -> String {
    if online {
        cat.status_online()
    } else {
        cat.status_offline()
    }
}

/// The headers of the columns of a link row: POINT, NAME, the time
/// column, and STATUS.
pub fn link_headers(cat: &Catalog, time_header: &str) -> Vec<String> {
    vec![
        cat.header_point(),
        cat.header_peer_name(),
        time_header.to_string(),
        cat.header_status(),
    ]
}

/// The cells of one link row, in the order of [`link_headers`].
///
/// NAME holds the visible form of the name of the record, on one line.
/// The time column holds the marker time in UTC.
pub fn link_cells(cat: &Catalog, row: &LinkRow<'_>) -> Vec<String> {
    vec![
        row.short_id.to_string(),
        visible_one_line(row.name),
        lptr_daemon::format_unix_time(row.time),
        status_word(cat, row.online),
    ]
}

/// Build the table of one link direction.
///
/// The columns are POINT, NAME, the time column, and STATUS.
/// `time_header` names the time column. The time column holds the
/// marker time in UTC. Without a row the table holds `empty_message`
/// alone.
///
/// NAME holds the visible form of the name of the record, on one
/// line. Every column keeps the columns of its widest cell. A name of
/// an East Asian script therefore lines the table up.
pub fn format_link_table(
    cat: &Catalog,
    time_header: &str,
    empty_message: &str,
    rows: &[LinkRow<'_>],
) -> String {
    if rows.is_empty() {
        return format!("{empty_message}\n");
    }

    let header_point = cat.header_point();
    let header_name = cat.header_peer_name();
    let header_status = cat.header_status();

    let cells: Vec<(&str, String, String, String)> = rows
        .iter()
        .map(|row| {
            (
                row.short_id,
                visible_one_line(row.name),
                lptr_daemon::format_unix_time(row.time),
                status_word(cat, row.online),
            )
        })
        .collect();

    let mut w_point = width_of(&header_point);
    let mut w_name = width_of(&header_name);
    let mut w_time = width_of(time_header);
    for (point, name, time, _) in &cells {
        w_point = w_point.max(width_of(point));
        w_name = w_name.max(width_of(name));
        w_time = w_time.max(width_of(time));
    }

    let gap = " ".repeat(COLUMN_GAP);
    let mut table = format!(
        "{}{gap}{}{gap}{}{gap}{}\n",
        pad_to(&header_point, w_point),
        pad_to(&header_name, w_name),
        pad_to(time_header, w_time),
        header_status,
    );
    for (point, name, time, status) in &cells {
        table.push_str(&format!(
            "{}{gap}{}{gap}{}{gap}{status}\n",
            pad_to(point, w_point),
            pad_to(name, w_name),
            pad_to(time, w_time),
        ));
    }
    table
}
