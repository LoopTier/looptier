//! Handler for `lptr point list`.

use lptr::i18n::Catalog;
use lptr_ipc::PointListResult;

/// Print the list of paired Points as a table.
pub fn print_point_list(cat: &Catalog, result: &PointListResult) {
    if result.points.is_empty() {
        println!("{}", cat.msg_no_paired_points());
        return;
    }

    let header_point = cat.header_point();
    let header_name = cat.label_name();
    let header_status = cat.header_status();
    let header_network = cat.header_network();
    let header_last_seen = cat.header_last_seen();

    let mut w_point = header_point.len();
    let mut w_name = header_name.len();
    let mut w_status = header_status.len();
    let mut w_network = header_network.len();
    let mut w_last_seen = header_last_seen.len();

    for p in &result.points {
        w_point = w_point.max(p.short_id.len());
        w_name = w_name.max(p.name.len());
        let status = if p.online {
            cat.status_online()
        } else {
            cat.status_offline()
        };
        w_status = w_status.max(status.len());
        w_network = w_network.max(p.network.len());
        w_last_seen = w_last_seen.max(p.last_seen.len());
    }

    println!(
        "{:<w_point$}  {:<w_name$}  {:<w_status$}  {:<w_network$}  {:<w_last_seen$}",
        header_point, header_name, header_status, header_network, header_last_seen,
    );

    for p in &result.points {
        let status = if p.online {
            cat.status_online()
        } else {
            cat.status_offline()
        };
        println!(
            "{:<w_point$}  {:<w_name$}  {:<w_status$}  {:<w_network$}  {:<w_last_seen$}",
            p.short_id, p.name, status, p.network, p.last_seen,
        );
    }
}
