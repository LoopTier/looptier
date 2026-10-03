//! Command-line tests of `lptr point use` and of the default Point hook
//! of `lptr point remove`.
//!
//! One Controller and its Targets run inside the test process, over the
//! loopback address. Each command reads a CLI config directory of its
//! case. No case advertises or browses on the local network.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::default_point::{POINT_VAR, Points, config_text, first_err_line};
use lptr_identity::{DeviceId, SpkiDer};
use lptr_trust::store::{ControlLink, PeerRecord};

/// The display name of the controlled Point of the cases.
const OFFICE: &str = "office";

/// Read the default Point table of a config text.
fn default_table(text: &str) -> toml::Table {
    let table: toml::Table = text.parse().expect("the config must be TOML");
    table
        .get("default_point")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_else(|| panic!("the config must hold the default Point: {text}"))
}

/// `point use` with a prefix stores the full ID, the name, and the time.
///
/// The command prints the name and the short ID. The config directory
/// gets mode 0700 and the file mode 0600.
///
/// Falsification: store the argument in place of the matched full ID in
/// `set_default` of `commands/point_use.rs`. The ID assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stores_the_full_id_and_the_name() {
    let points = Points::start(&[OFFICE]).await;
    let prefix = points.prefix(0, 4);

    let output = points.run(&["point", "use", &prefix]).await;
    assert_eq!(output.code, 0, "point use must pass: {}", output.stderr);
    let stdout = output.stdout_text();
    assert!(stdout.contains(OFFICE), "the name: {stdout}");
    assert!(
        stdout.contains(&points.short_id(0)),
        "the short ID: {stdout}"
    );

    let text = config_text(&points.config()).expect("the config file must exist");
    let table = default_table(&text);
    assert_eq!(
        table.get("id").and_then(toml::Value::as_str),
        Some(points.full_id(0).as_str()),
        "the full ID: {text}"
    );
    assert_eq!(
        table.get("name").and_then(toml::Value::as_str),
        Some(OFFICE),
        "the name: {text}"
    );
    let set_at = table
        .get("set_at")
        .and_then(toml::Value::as_str)
        .expect("the set time");
    assert!(
        set_at.len() == 20 && set_at.ends_with('Z') && set_at.as_bytes()[10] == b'T',
        "the set time in RFC 3339 and UTC: {set_at}"
    );

    let dir_mode = std::fs::metadata(points.config())
        .expect("the directory")
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o700, "the directory mode");
    let file_mode = std::fs::metadata(points.config().join("config.toml"))
        .expect("the file")
        .permissions()
        .mode();
    assert_eq!(file_mode & 0o777, 0o600, "the file mode");
}

/// `point use` without a Point shows the default and its source.
///
/// With no default the command says so and exits 0. With a stored
/// default it shows the name, the short ID, and `config`. The JSON form
/// holds `id`, `short_id`, `name`, and `source`. `LPTR_POINT` wins, and
/// its source shows.
///
/// Falsification: read the config before the variable in `show_default`.
/// The variable assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shows_the_default_and_its_source() {
    let points = Points::start(&[OFFICE]).await;

    let none = points.run(&["point", "use"]).await;
    assert_eq!(none.code, 0, "no default exits 0: {}", none.stderr);
    assert!(
        none.stdout_text().contains("no default Point is set"),
        "no default: {}",
        none.stdout_text()
    );
    let none_json = points.run(&["point", "use", "--json"]).await;
    let value: serde_json::Value =
        serde_json::from_slice(&none_json.stdout).expect("the JSON of no default");
    assert_eq!(value, serde_json::json!({ "default": null }));

    let set = points.run(&["point", "use", &points.prefix(0, 8)]).await;
    assert_eq!(set.code, 0, "point use must pass: {}", set.stderr);

    let shown = points.run(&["point", "use"]).await;
    assert_eq!(shown.code, 0, "show exits 0: {}", shown.stderr);
    let line = shown.stdout_text();
    assert!(line.contains(OFFICE), "the name: {line}");
    assert!(line.contains(&points.short_id(0)), "the short ID: {line}");
    assert!(line.contains("config"), "the source: {line}");

    let json = points.run(&["point", "use", "--json"]).await;
    assert_eq!(json.code, 0, "the JSON show exits 0: {}", json.stderr);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).expect("the JSON form");
    assert_eq!(
        value,
        serde_json::json!({
            "id": points.full_id(0),
            "short_id": points.short_id(0),
            "name": OFFICE,
            "source": "config",
        })
    );

    let other = points.prefix(0, 6);
    let from_env = points
        .run_with(&points.config(), &[(POINT_VAR, &other)], &["point", "use"])
        .await;
    assert_eq!(from_env.code, 0, "show exits 0: {}", from_env.stderr);
    let line = from_env.stdout_text();
    assert!(
        line.contains("LPTR_POINT") && line.contains(&other),
        "the variable source: {line}"
    );
}

/// `point use --clear` removes the default and prints one line.
///
/// A second clear says that none was set and exits 0. `--clear` with a
/// Point is a usage error.
///
/// Falsification: keep the table in `CliConfig::clear_default_point`.
/// The table assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clear_removes_the_default() {
    let points = Points::start(&[OFFICE]).await;
    let prefix = points.prefix(0, 8);
    let set = points.run(&["point", "use", &prefix]).await;
    assert_eq!(set.code, 0, "point use must pass: {}", set.stderr);

    let cleared = points.run(&["point", "use", "--clear"]).await;
    assert_eq!(cleared.code, 0, "the clear passes: {}", cleared.stderr);
    assert_eq!(cleared.lines().len(), 1, "one line: {:?}", cleared.lines());
    let text = config_text(&points.config()).unwrap_or_default();
    assert!(!text.contains("default_point"), "the table is gone: {text}");

    let again = points.run(&["point", "use", "--clear"]).await;
    assert_eq!(again.code, 0, "a second clear exits 0: {}", again.stderr);
    assert!(
        again.stdout_text().contains("no default Point was set"),
        "none was set: {}",
        again.stdout_text()
    );

    let both = points.run(&["point", "use", &prefix, "--clear"]).await;
    assert_eq!(both.code, 2, "--clear with a Point: {}", both.stderr);
}

/// An ambiguous or an unknown prefix fails and writes nothing.
///
/// The Controller controls two Points whose IDs share every character
/// but the last. The shared prefix names both. A prefix of no Point
/// names that prefix.
///
/// The two IDs share their short form, so the error names each match
/// by its name too. The case reads both names.
///
/// Falsification: store the first match of an ambiguous prefix in
/// `set_default`. The exit assertion of the shared prefix goes RED.
/// Name one match alone in `report_prefix_error` (a `.take(1)` after
/// the filter). The `twin-1` assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_prefix_writes_nothing() {
    let points = Points::start(&[]).await;
    let base = DeviceId::from_spki(&[13u8; 91]).full();
    let head = &base[..base.len() - 1];
    let ids = [format!("{head}a"), format!("{head}q")];
    for (index, id) in ids.iter().enumerate() {
        let device_id = DeviceId::parse(id).expect("the seeded ID must parse");
        points
            .controller
            .daemon()
            .trust_store()
            .lock()
            .expect("the trust store lock")
            .insert(PeerRecord {
                device_id,
                public_key_spki: SpkiDer::from(vec![index as u8; 91]),
                display_name: format!("twin-{index}"),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(ControlLink { since: 1000 }),
            })
            .expect("the record must be written");
    }

    let shared = &base[..8];
    let ambiguous = points.run(&["point", "use", shared]).await;
    assert_eq!(ambiguous.code, 1, "the shared prefix: {}", ambiguous.stderr);
    for id in &ids {
        assert!(
            ambiguous.stderr.contains(&id[..12]),
            "the error names {}: {}",
            &id[..12],
            ambiguous.stderr
        );
    }
    for name in ["twin-0", "twin-1"] {
        assert!(
            ambiguous.stderr.contains(name),
            "the error names the match {name}: {}",
            ambiguous.stderr
        );
    }

    let unknown = points.run(&["point", "use", "zzzz"]).await;
    assert_eq!(unknown.code, 1, "the unknown prefix: {}", unknown.stderr);
    assert!(
        first_err_line(&unknown).contains("\"zzzz\""),
        "the error names the prefix: {}",
        unknown.stderr
    );
    assert!(
        !points.config().exists(),
        "no config file after both commands"
    );
}

/// `point remove` of the default Point removes the default.
///
/// The remove of another Point keeps the default. The remove of the
/// default Point removes the table and prints one line. A connect
/// command then fails with the hint of `point use`.
///
/// Falsification: drop the call of `clear_after_remove` in `main.rs`.
/// The table assertion of the second remove goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_clears_the_default() {
    let points = Points::start(&["alpha", "beta"]).await;
    let set = points.run(&["point", "use", &points.prefix(0, 8)]).await;
    assert_eq!(set.code, 0, "point use must pass: {}", set.stderr);

    let other = points.run(&["point", "remove", &points.prefix(1, 8)]).await;
    assert_eq!(other.code, 0, "the remove passes: {}", other.stderr);
    let text = config_text(&points.config()).expect("the config");
    assert!(
        text.contains(&points.full_id(0)),
        "the default stays: {text}"
    );

    let default = points.run(&["point", "remove", &points.prefix(0, 8)]).await;
    assert_eq!(default.code, 0, "the remove passes: {}", default.stderr);
    let text = config_text(&points.config()).unwrap_or_default();
    assert!(!text.contains("default_point"), "the table is gone: {text}");
    let removed: Vec<String> = default
        .lines()
        .into_iter()
        .filter(|line| line.contains("default Point"))
        .collect();
    assert_eq!(removed.len(), 1, "one line: {:?}", default.lines());

    let list = points.run(&["terminal", "list"]).await;
    assert_eq!(list.code, 1, "no default: {}", list.stderr);
    assert!(
        list.stderr.contains("lptr point use"),
        "the hint: {}",
        list.stderr
    );
}

/// The remove hook compares the removed Device ID, not the typed prefix.
///
/// The stored default is a stale ID that shares the 8-character prefix
/// of Point `beta`. The remove of `beta` by that prefix keeps the
/// stale default. A config that does not load then makes a remove exit
/// with 1 after the record is gone.
///
/// Falsification: compare the stored ID with the prefix of the remove
/// in `clear_after_remove` (the earlier form). The stale default then
/// goes, and the first assertion goes RED. Let `clear_after_remove`
/// answer true after a load error. The exit 1 assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_compares_the_removed_id() {
    let points = Points::start(&["alpha", "beta"]).await;
    let config = points.config();
    std::fs::create_dir_all(&config).expect("the config directory");
    let beta = points.full_id(1);
    let last = if beta.ends_with('a') { 'b' } else { 'a' };
    let stale = format!("{}{last}", &beta[..beta.len() - 1]);
    let text = format!(
        "[default_point]\nid = \"{stale}\"\nname = \"gone\"\nset_at = \"2026-10-02T00:00:00Z\"\n"
    );
    std::fs::write(config.join("config.toml"), &text).expect("the config file");

    let removed = points.run(&["point", "remove", &points.prefix(1, 8)]).await;
    assert_eq!(removed.code, 0, "the remove passes: {}", removed.stderr);
    assert_eq!(
        config_text(&config).as_deref(),
        Some(text.as_str()),
        "a stale default with the same prefix stays"
    );
    assert!(
        !removed.stdout_text().contains("default Point"),
        "no line of a removed default: {}",
        removed.stdout_text()
    );

    std::fs::write(config.join("config.toml"), "[default_point\n").expect("the broken config");
    let broken = points.run(&["point", "remove", &points.prefix(0, 8)]).await;
    assert_eq!(
        broken.code, 1,
        "a config error fails the remove: {}",
        broken.stderr
    );
    assert!(
        broken
            .stderr
            .contains(&config.join("config.toml").display().to_string()),
        "the error names the config file: {}",
        broken.stderr
    );
    let again = points.run(&["point", "remove", &points.prefix(0, 8)]).await;
    assert_eq!(
        again.code, 1,
        "the record of alpha is gone: {}",
        again.stderr
    );
    assert!(
        again.stderr.contains("no link"),
        "the second remove finds no record: {}",
        again.stderr
    );
}
