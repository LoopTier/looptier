//! Handlers for `lptr status` and `lptr service status`.

use lptr::i18n::Catalog;
use lptr_ipc::{ServiceInfoResult, StatusResult};

/// Print the full status overview to stdout.
///
/// Every human-readable string goes through the catalog. The
/// `--json` output (separate function) uses raw English keys by design.
pub fn print_status(cat: &Catalog, result: &StatusResult) {
    println!("{}:  {}", cat.label_point_id(), result.point.short_id);
    println!("{}:  {}", cat.label_name(), result.point.name);
    println!(
        "{}:  {}",
        cat.label_can_control(),
        cat.format_bool(result.point.can_control)
    );
    println!(
        "{}:  {}",
        cat.label_can_be_controlled(),
        cat.format_bool(result.point.can_be_controlled)
    );
    println!();
    println!(
        "{}",
        cat.status_service_line(
            &result.service.state,
            &result.service.version,
            result.service.uptime_seconds,
        )
    );
    println!(
        "{}",
        cat.status_links_line(
            result.links.control,
            result.links.grant,
            result.links.online
        )
    );
    println!("{}", cat.status_requests_line(result.requests.pending));
    println!("{}", cat.status_sessions_line(result.sessions));
    println!("{}", cat.status_processes_line(result.processes));
    let adv = cat.format_bool(result.discovery.advertising);
    println!("{}", cat.status_discovery_line(&adv));
}

/// Print the status as JSON.
pub fn print_status_json(result: &StatusResult) {
    let json = serde_json::json!({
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
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// Print the service info (for `lptr service status`).
pub fn print_service_info(cat: &Catalog, result: &ServiceInfoResult) {
    println!(
        "{}",
        cat.status_service_line(&result.state, &result.version, result.uptime_seconds)
    );
}
