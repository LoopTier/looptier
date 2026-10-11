//! Handlers for `lptr status` and `lptr service status`.

use lptr::i18n::Catalog;
use lptr_ipc::{ServiceInfoResult, StatusResult};
use std::fmt::Write;

/// Print the full status overview to stdout.
///
/// Every human-readable string goes through the catalog. The
/// `--json` output (separate function) uses raw English keys by design.
pub fn print_status(cat: &Catalog, result: &StatusResult) {
    print!("{}", status_table(cat, result));
}

/// Build the lines of the status overview.
pub fn status_table(cat: &Catalog, result: &StatusResult) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "{}:  {}", cat.label_point_id(), result.point.short_id);
    let _ = writeln!(buf, "{}:  {}", cat.label_name(), result.point.name);
    let _ = writeln!(
        buf,
        "{}:  {}",
        cat.label_can_control(),
        cat.format_bool(result.point.can_control)
    );
    let _ = writeln!(
        buf,
        "{}:  {}",
        cat.label_can_be_controlled(),
        cat.format_bool(result.point.can_be_controlled)
    );
    let _ = writeln!(buf);
    let _ = writeln!(
        buf,
        "{}",
        cat.status_service_line(
            &result.service.state,
            &result.service.version,
            result.service.uptime_seconds,
        )
    );
    let _ = writeln!(
        buf,
        "{}",
        cat.status_links_line(
            result.links.control,
            result.links.grant,
            result.links.online
        )
    );
    let _ = writeln!(buf, "{}", cat.status_requests_line(result.requests.pending));
    let _ = writeln!(buf, "{}", cat.status_sessions_line(result.sessions));
    let _ = writeln!(buf, "{}", cat.status_processes_line(result.processes));
    let adv = cat.format_bool(result.discovery.advertising);
    let _ = writeln!(buf, "{}", cat.status_discovery_line(&adv));
    buf
}

/// Print the status as JSON.
pub fn print_status_json(result: &StatusResult) {
    let json = status_json(result);
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The JSON object of the status, as `status --json` prints it.
pub fn status_json(result: &StatusResult) -> serde_json::Value {
    serde_json::json!({
        "point": {
            "id": result.point.id,
            "short_id": result.point.short_id,
            "name": result.point.name,
            "can_control": result.point.can_control,
            "can_be_controlled": result.point.can_be_controlled,
        },
        "service": {
            "state": result.service.state,
            "version": result.service.version,
            "uptime_seconds": result.service.uptime_seconds,
        },
        "links": {
            "control": result.links.control,
            "grant": result.links.grant,
            "online": result.links.online,
        },
        "requests": {
            "pending": result.requests.pending,
        },
        "sessions": result.sessions,
        "processes": result.processes,
        "discovery": {
            "advertising": result.discovery.advertising,
        },
    })
}

/// Print the service info (for `lptr service status`).
pub fn print_service_info(cat: &Catalog, result: &ServiceInfoResult) {
    println!(
        "{}",
        cat.status_service_line(&result.state, &result.version, result.uptime_seconds)
    );
}
