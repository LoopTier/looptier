//! The table of `lptr control list` and `lptr grant list`.
//!
//! Both commands print one row for each Point of one link direction.
//! The columns are POINT, NAME, a time column, and STATUS. Every label
//! comes from the message catalog.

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

/// Print the rows of one link direction as a table.
///
/// The columns are POINT, NAME, the time column, and STATUS.
/// `time_header` names the time column. The time column holds the
/// marker time in UTC. Without a row the table prints `empty_message`
/// alone.
pub fn print_link_table(
    cat: &Catalog,
    time_header: &str,
    empty_message: &str,
    rows: &[LinkRow<'_>],
) {
    if rows.is_empty() {
        println!("{empty_message}");
        return;
    }

    let header_point = cat.header_point();
    let header_name = cat.header_peer_name();
    let header_status = cat.header_status();

    let cells: Vec<(&str, &str, String, String)> = rows
        .iter()
        .map(|row| {
            (
                row.short_id,
                row.name,
                lptr_daemon::format_unix_time(row.time),
                status_word(cat, row.online),
            )
        })
        .collect();

    let mut w_point = header_point.chars().count();
    let mut w_name = header_name.chars().count();
    let mut w_time = time_header.chars().count();
    for (point, name, time, _) in &cells {
        w_point = w_point.max(point.chars().count());
        w_name = w_name.max(name.chars().count());
        w_time = w_time.max(time.chars().count());
    }

    println!(
        "{:<w_point$}  {:<w_name$}  {:<w_time$}  {}",
        header_point, header_name, time_header, header_status,
    );
    for (point, name, time, status) in &cells {
        println!("{point:<w_point$}  {name:<w_name$}  {time:<w_time$}  {status}");
    }
}
