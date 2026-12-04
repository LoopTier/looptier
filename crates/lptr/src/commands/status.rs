//! Handlers for `lptr status` and `lptr service status`.

use lptr::client::ClientError;
use lptr::i18n::Catalog;
use lptr::watch::WatchView;
use lptr_ipc::{
    ChangeBody, ServiceInfoResult, StatusDiscovery, StatusLinks, StatusRequests, StatusResult,
    decode_body,
};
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
            "commit": checked_build(result.service.build.as_deref())
                .and_then(lptr_build::parse)
                .and_then(|parts| parts.commit),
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
///
/// The line names the build text of the Service. A Service before the
/// build text names its package version.
pub fn print_service_info(cat: &Catalog, result: &ServiceInfoResult) {
    println!(
        "{}",
        cat.status_service_line(&result.state, service_build(result), result.uptime_seconds)
    );
}

/// The build text of the Service of a `service_info` answer, or its
/// package version when it sends no build text.
pub fn service_build(result: &ServiceInfoResult) -> &str {
    checked_build(result.build.as_deref()).unwrap_or(&result.version)
}

/// A build text of an IPC answer, when it has the form of a build text.
///
/// The CLI prints the text. A text with a space, a path, or a control
/// byte thus reads as no text.
pub fn checked_build(build: Option<&str>) -> Option<&str> {
    build.filter(|build| lptr_cap_terminal::holder::state::is_build_text(build))
}

/// The view of `status --watch`.
///
/// The view keeps the last status. A field change replaces one key of
/// it. The view then names the line that the one-shot form prints for
/// that key.
#[derive(Debug, Default)]
pub struct StatusWatch {
    /// The status after the last change.
    result: Option<StatusResult>,
}

/// Decode one embedded value of a watch update.
fn decoded<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ClientError> {
    decode_body(body).map_err(|error| ClientError::Protocol(error.to_string()))
}

impl WatchView for StatusWatch {
    fn snapshot(&mut self, body: &[u8]) -> Result<serde_json::Value, ClientError> {
        let result: StatusResult = decoded(body)?;
        let value = status_json(&result);
        self.result = Some(result);
        Ok(value)
    }

    fn change(&mut self, cat: &Catalog, change: &ChangeBody) -> Result<Vec<String>, ClientError> {
        let ChangeBody::Field { field, value } = change else {
            return Ok(Vec::new());
        };
        let Some(result) = self.result.as_mut() else {
            return Err(ClientError::Protocol(
                "a change came before the snapshot".to_string(),
            ));
        };
        let line = match field.as_str() {
            "links" => {
                result.links = decoded::<StatusLinks>(value)?;
                cat.status_links_line(
                    result.links.control,
                    result.links.grant,
                    result.links.online,
                )
            }
            "requests" => {
                result.requests = decoded::<StatusRequests>(value)?;
                cat.status_requests_line(result.requests.pending)
            }
            "sessions" => {
                result.sessions = decoded(value)?;
                cat.status_sessions_line(result.sessions)
            }
            "processes" => {
                result.processes = decoded(value)?;
                cat.status_processes_line(result.processes)
            }
            "discovery" => {
                result.discovery = decoded::<StatusDiscovery>(value)?;
                let adv = cat.format_bool(result.discovery.advertising);
                cat.status_discovery_line(&adv)
            }
            // A key of a later Service has no line here yet.
            _ => return Ok(Vec::new()),
        };
        Ok(vec![line])
    }

    fn write_table(&self, cat: &Catalog, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        match &self.result {
            Some(result) => out.write_all(status_table(cat, result).as_bytes()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr::watch::{Feed, Form};
    use lptr_ipc::{StatusPoint, StatusService, WatchUpdate, encode_body};

    /// One status with every count at zero.
    fn status() -> StatusResult {
        StatusResult {
            point: StatusPoint {
                id: "a".repeat(52),
                short_id: "a".repeat(12),
                name: "desk".to_string(),
                can_control: true,
                can_be_controlled: true,
            },
            service: StatusService {
                state: "running".to_string(),
                version: "0.1.0".to_string(),
                uptime_seconds: 5,
                build: Some("0.1.0+012345678".to_string()),
            },
            links: StatusLinks {
                control: 0,
                grant: 0,
                online: 0,
            },
            requests: StatusRequests { pending: 0 },
            sessions: 0,
            processes: 0,
            discovery: StatusDiscovery { advertising: false },
        }
    }

    /// The update bodies of the snapshot and of three field changes.
    fn updates() -> Vec<Vec<u8>> {
        let field = |name: &str, value: Vec<u8>| {
            encode_body(&WatchUpdate::Change(ChangeBody::Field {
                field: name.to_string(),
                value,
            }))
            .expect("a change")
        };
        vec![
            encode_body(&WatchUpdate::Snapshot(
                encode_body(&status()).expect("a body"),
            ))
            .expect("a snapshot"),
            field("processes", encode_body(&1usize).expect("a value")),
            field(
                "links",
                encode_body(&StatusLinks {
                    control: 1,
                    grant: 0,
                    online: 1,
                })
                .expect("a value"),
            ),
            field(
                "discovery",
                encode_body(&StatusDiscovery { advertising: true }).expect("a value"),
            ),
        ]
    }

    /// Run the updates through one form and return the output.
    fn run(form: Form) -> String {
        let cat = Catalog::english();
        let mut view = StatusWatch::default();
        let mut out = Vec::new();
        {
            let mut feed = Feed::new(&cat, form, &mut view, &mut out);
            for update in updates() {
                feed.take(&update).expect("the update prints");
            }
        }
        String::from_utf8(out).expect("utf-8")
    }

    /// The pipe form prints the table once and then the changed line of
    /// the table per field. The JSON form keeps the keys of the one-shot
    /// JSON. The terminal form redraws the whole table with the new
    /// values.
    ///
    /// Falsification: return the sessions line for the `processes` field
    /// in `StatusWatch::change`. The pipe assertion goes RED.
    #[test]
    fn status_watch_forms() {
        let cat = Catalog::english();
        let table = status_table(&cat, &status());
        let pipe = run(Form::Pipe);
        let expected = format!(
            "{table}processes: 1\nlinks: 1 control, 0 grant, 1 online\ndiscovery: advertising {}\n",
            cat.format_bool(true)
        );
        assert_eq!(pipe, expected, "the table once, then one line per change");

        let json = run(Form::Json);
        let lines: Vec<&str> = json.lines().collect();
        assert_eq!(lines.len(), 4, "{json}");
        let snapshot: serde_json::Value = serde_json::from_str(lines[0]).expect("json");
        let mut expected = status_json(&status());
        expected["event"] = serde_json::json!("snapshot");
        assert_eq!(
            snapshot, expected,
            "the snapshot keys equal the one-shot JSON"
        );
        assert!(
            lines[0].starts_with("{\"event\":\"snapshot\","),
            "{}",
            lines[0]
        );
        assert_eq!(
            lines[1],
            "{\"event\":\"change\",\"field\":\"processes\",\"value\":1}"
        );
        assert_eq!(
            lines[2],
            "{\"event\":\"change\",\"field\":\"links\",\"value\":{\"control\":1,\"grant\":0,\"online\":1}}"
        );

        let terminal = run(Form::Terminal);
        let frames: Vec<&str> = terminal.split("\x1b[H\x1b[2J").collect();
        assert_eq!(frames.len(), 5, "one redraw per update: {terminal:?}");
        assert!(frames[0].is_empty(), "the redraw comes first");
        assert!(frames[4].contains("processes: 1"), "{}", frames[4]);
        assert!(
            frames[4].contains("links: 1 control, 0 grant, 1 online"),
            "{}",
            frames[4]
        );
        assert!(!terminal.contains("added"), "no kind word on a terminal");
    }

    /// A build text passes. A text outside the holder rule reads as no
    /// text.
    ///
    /// Falsification: let `checked_build` pass every text. The control
    /// byte then reaches the answer, and the assertion goes RED.
    #[test]
    fn a_bad_build_text_reads_as_no_text() {
        assert_eq!(
            checked_build(Some("0.1.0+012345678.dirty")),
            Some("0.1.0+012345678.dirty")
        );
        for bad in ["0.1.0 +012345678", "/usr/bin/lptr", "0.1.0\x1b[2J", ""] {
            assert_eq!(checked_build(Some(bad)), None, "{bad:?}");
        }
        assert_eq!(checked_build(None), None);
    }
}
