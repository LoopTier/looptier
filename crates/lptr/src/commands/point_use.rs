//! Handler for `lptr point use`, and the hook of `lptr point remove`.
//!
//! `point use <point>` resolves the argument against the Points that
//! this Point controls. The list comes from the `control_list` reply of
//! the Service, so the CLI never reads the trust store. One match writes
//! the default Point table of the CLI config file. Every failure writes
//! nothing.

use std::path::Path;

use lptr::client::{self, ClientError};
use lptr::defaults::{self, CliConfig, DefaultPoint, POINT_VAR, SOURCE_CONFIG};
use lptr::i18n::Catalog;
use lptr::output::{eprint_line, print_line};
use lptr::text::visible_one_line;
use lptr_identity::DeviceId;
use lptr_identity::device_id::PrefixError;
use lptr_ipc::{CMD_CONTROL_LIST, ControlListResult, ControlledPointInfo, EXIT_CODE_ERROR};

/// Run `point use` and return the exit code of the command.
///
/// With `clear`, the call removes the default Point. With a Point, it
/// stores that Point. With neither, it shows the default and its source.
pub fn run(cat: &Catalog, data_dir: &Path, point: Option<String>, clear: bool, json: bool) -> i32 {
    let mut config = match defaults::config_dir().and_then(|dir| CliConfig::load(&dir)) {
        Ok(config) => config,
        Err(error) => return error.report(cat),
    };
    if clear {
        return clear_default(cat, &mut config, json);
    }
    match point {
        Some(prefix) => set_default(cat, data_dir, &mut config, &prefix, json),
        None => {
            show_default(cat, &config, json);
            0
        }
    }
}

/// Remove the default Point after `point remove` of that Point.
///
/// `removed` is the full Device ID that the Service reports for the
/// removed record. A stored default with that ID goes, and the call
/// prints one line. The answer is false when the config does not load
/// or does not save. The call then prints the error line.
pub fn clear_after_remove(cat: &Catalog, removed: &str) -> bool {
    let loaded = defaults::config_dir().and_then(|dir| CliConfig::load(&dir));
    let mut config = match loaded {
        Ok(config) => config,
        Err(error) => {
            error.report(cat);
            return false;
        }
    };
    let matches = config
        .default_point()
        .is_some_and(|point| point.id.eq_ignore_ascii_case(removed));
    if !matches {
        return true;
    }
    config.clear_default_point();
    match config.save() {
        Ok(()) => {
            print_line(cat.get("msg-default-point-removed"));
            true
        }
        Err(error) => {
            error.report(cat);
            false
        }
    }
}

/// Remove the default Point and print one line.
fn clear_default(cat: &Catalog, config: &mut CliConfig, json: bool) -> i32 {
    let Some(removed) = config.clear_default_point() else {
        if json {
            print_line(serde_json::json!({ "default": null }));
        } else {
            print_line(cat.get("msg-default-point-none-set"));
        }
        return 0;
    };
    if let Err(error) = config.save() {
        return error.report(cat);
    }
    if json {
        print_line(serde_json::json!({ "default": null }));
    } else {
        print_line(cat.get2(
            "msg-default-point-cleared",
            "name",
            &visible_one_line(&removed.name),
            "short",
            removed.short_id(),
        ));
    }
    0
}

/// Print the default Point and its source, or that none is set.
///
/// `LPTR_POINT` wins over the config, as in a connect command. The
/// variable holds no name, so its line shows the value alone.
fn show_default(cat: &Catalog, config: &CliConfig, json: bool) {
    if let Some(value) = defaults::point_from_env() {
        if json {
            print_line(serde_json::json!({
                "id": value,
                "short_id": short_text(&value),
                "name": null,
                "source": POINT_VAR,
            }));
        } else {
            print_line(cat.get2(
                "msg-default-point-show-env",
                "value",
                &visible_one_line(&value),
                "source",
                POINT_VAR,
            ));
        }
        return;
    }
    match config.default_point() {
        Some(point) if json => print_line(point_json(point)),
        Some(point) => print_line(cat.get3(
            "msg-default-point-show",
            "name",
            &visible_one_line(&point.name),
            "short",
            point.short_id(),
            "source",
            SOURCE_CONFIG,
        )),
        None if json => print_line(serde_json::json!({ "default": null })),
        None => print_line(cat.get("msg-default-point-none")),
    }
}

/// Resolve a prefix against the controlled Points and store the match.
fn set_default(
    cat: &Catalog,
    data_dir: &Path,
    config: &mut CliConfig,
    prefix: &str,
    json: bool,
) -> i32 {
    let list = match control_list(data_dir) {
        Ok(list) => list,
        Err(error) => {
            eprint_line(format_args!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&error)
            ));
            return match error {
                ClientError::ServiceStopped => lptr_ipc::EXIT_CODE_STOPPED,
                _ => EXIT_CODE_ERROR,
            };
        }
    };
    let Some(rows) = rows_with_ids(&list.points) else {
        eprint_line(format_args!(
            "{}: {}",
            cat.error_prefix(),
            cat.get("error-service-older")
        ));
        return EXIT_CODE_ERROR;
    };
    let ids: Vec<DeviceId> = rows.iter().map(|(id, _)| id.clone()).collect();
    let index = match DeviceId::resolve_prefix(prefix, &ids) {
        Ok(index) => index,
        Err(error) => return report_prefix_error(cat, prefix, &error, &rows),
    };
    let (id, name) = &rows[index];
    let point = DefaultPoint {
        id: id.full(),
        name: name.clone(),
        set_at: lptr_daemon::format_rfc3339_utc(unix_now()),
    };
    config.set_default_point(point.clone());
    if let Err(error) = config.save() {
        return error.report(cat);
    }
    if json {
        print_line(point_json(&point));
    } else {
        print_line(cat.get2(
            "msg-default-point-set",
            "name",
            &visible_one_line(&point.name),
            "short",
            point.short_id(),
        ));
    }
    0
}

/// The rows of a control list that carry a full Device ID, with their
/// names.
///
/// A row of an earlier Service has no full ID. It cannot be stored, so
/// it takes no part in the match. The answer is nothing when the list
/// has rows and none carries an ID. The Service is then older than
/// this command line, and the person restarts it.
fn rows_with_ids(points: &[ControlledPointInfo]) -> Option<Vec<(DeviceId, String)>> {
    let rows: Vec<(DeviceId, String)> = points
        .iter()
        .filter_map(|row| {
            DeviceId::parse(&row.id)
                .ok()
                .map(|id| (id, row.name.clone()))
        })
        .collect();
    if rows.is_empty() && !points.is_empty() {
        return None;
    }
    Some(rows)
}

/// Print the error of a prefix that matched no Point or more than one.
///
/// An ambiguous prefix names each match by its short ID and its name.
fn report_prefix_error(
    cat: &Catalog,
    prefix: &str,
    error: &PrefixError,
    rows: &[(DeviceId, String)],
) -> i32 {
    let shown = visible_one_line(prefix);
    let line = match error {
        PrefixError::TooShort { len, min } => cat.get2(
            "error-prefix-too-short",
            "len",
            &len.to_string(),
            "min",
            &min.to_string(),
        ),
        PrefixError::NoMatch { .. } => cat.get1("error-point-unknown", "prefix", &shown),
        PrefixError::Ambiguous { matches, .. } => {
            let named: Vec<String> = rows
                .iter()
                .filter(|(id, _)| matches.contains(&id.full()))
                .map(|(id, name)| format!("{} ({})", id.short(), visible_one_line(name)))
                .collect();
            cat.get2(
                "error-point-ambiguous",
                "prefix",
                &shown,
                "matches",
                &named.join(", "),
            )
        }
    };
    eprint_line(format_args!("{}: {line}", cat.error_prefix()));
    EXIT_CODE_ERROR
}

/// The JSON object of a stored default Point.
fn point_json(point: &DefaultPoint) -> serde_json::Value {
    serde_json::json!({
        "id": point.id,
        "short_id": point.short_id(),
        "name": point.name,
        "source": SOURCE_CONFIG,
    })
}

/// The first characters of a value, up to the length of a short ID.
fn short_text(value: &str) -> String {
    value
        .chars()
        .take(lptr_identity::device_id::SHORT_LEN)
        .collect()
}

/// Read the Points that this Point controls from the Service.
fn control_list(data_dir: &Path) -> Result<ControlListResult, ClientError> {
    let runtime = tokio::runtime::Runtime::new().map_err(ClientError::Io)?;
    runtime.block_on(async {
        let body = client::call_simple(data_dir, CMD_CONTROL_LIST)
            .await?
            .ok_or_else(|| ClientError::Protocol("no result body".to_string()))?;
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))
    })
}

/// The current time in Unix seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One row of a control list of a test.
    fn row(id: &str, name: &str) -> ControlledPointInfo {
        ControlledPointInfo {
            id: id.to_string(),
            short_id: id.chars().take(12).collect(),
            name: name.to_string(),
            since: 0,
            online: false,
        }
    }

    /// Rows with an ID enter the match. A list whose rows all lack an
    /// ID comes from an older Service and gives no rows. An empty list
    /// gives an empty match.
    ///
    /// Falsification: let `rows_with_ids` answer the filtered rows for
    /// every list. The older-Service assertion then goes RED.
    #[test]
    fn rows_without_ids_name_an_older_service() {
        let full = DeviceId::from_spki(&[7u8; 91]);
        let rows = rows_with_ids(&[row(&full.full(), "desk"), row("", "old")]);
        assert_eq!(rows, Some(vec![(full, "desk".to_string())]));
        assert_eq!(
            rows_with_ids(&[row("", "old"), row("", "older")]),
            None,
            "a list with no ID at all comes from an older Service"
        );
        assert_eq!(rows_with_ids(&[]), Some(Vec::new()));
    }
}
