#![allow(missing_docs)]
#![cfg(not(any(feature = "net-tailscale", feature = "net-easytier")))]
//! Tests for feature-gated behavior.
//!
//! These tests verify the build with overlay features disabled.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// With overlay features disabled, `network list` shows Local and
/// `network add tailscale` returns an absent-feature error.
///
/// Falsification: enable the tailscale feature -> the add command
/// succeeds (or returns a different error) and the test fails.
#[test]
fn local_only_build() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // network list must show Local.
    let list = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("network list must run");
    assert!(list.status.success(), "network list must succeed");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_out.contains("local"),
        "network list must show Local: {list_out}"
    );

    // network add tailscale must fail with a clear error.
    let add = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "test-ts",
            "--auth-key-stdin",
            "--control-server",
            "http://localhost:0",
        ])
        .write_stdin("fake-key\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("network add must run");
    assert!(
        !add.status.success(),
        "network add tailscale must fail in a Local-only build"
    );
    let add_err = String::from_utf8_lossy(&add.stderr);
    // The error must indicate the network type is absent or unsupported.
    assert!(
        add_err.contains("tailscale")
            || add_err.contains("unknown")
            || add_err.contains("unsupported")
            || add_err.contains("failed"),
        "the error must reference the absent feature: {add_err}"
    );
}

/// A planted tailscale profile in the Local-only build shows the error
/// state after rejoin. The service records the feature-absent condition
/// as an error so the user sees a clear state instead of a silent
/// joining.
///
/// Falsification: remove the type_enabled guard in rejoin_saved_profiles
/// -> the profile stays in the joining state and this test fails.
#[test]
fn planted_tailscale_shows_error() {
    let tmp = tempfile::TempDir::new().unwrap();

    // Plant a tailscale profile in the registry file before the service
    // starts.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "ts-planted-001",
            "type": "tailscale",
            "display_name": "planted-ts",
            "origin": "configured",
            "params": {
                "control_server": "http://localhost:0",
                "hostname": "test"
            },
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    // Create the state directory so the service finds a valid profile.
    std::fs::create_dir_all(tmp.path().join("net").join("ts-planted-001")).unwrap();

    let _svc = ServiceProcess::start(tmp.path());

    // Poll until the rejoin path records the error state. The rejoin
    // runs after the service ready line, so a short poll is needed
    // under parallel test load.
    let mut list_out = String::new();
    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let list = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args(["network", "list"])
            .output()
            .expect("network list must run");
        assert!(list.status.success(), "network list must succeed");
        list_out = String::from_utf8_lossy(&list.stdout).to_string();
        if list_out.contains("error") {
            break;
        }
    }
    assert!(
        list_out.contains("ts-planted-001"),
        "the planted profile must appear by ID: {list_out}"
    );
    assert!(
        list_out.contains("error"),
        "the planted profile must show the error state in a Local-only build: {list_out}"
    );
}

/// Plant one EasyTier profile with its secret file in a data directory.
///
/// The entry carries the enabled flag. The answer is the profile ID.
fn plant_easytier_profile(data_dir: &std::path::Path, name: &str, enabled: bool) -> String {
    let id = format!("easytier-planted-{name}");
    let path = data_dir.join("networks.json");
    let mut file: serde_json::Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| serde_json::json!({ "v": 1, "profiles": [] }));
    file["profiles"]
        .as_array_mut()
        .expect("the profile list")
        .push(serde_json::json!({
            "id": id,
            "type": "easytier",
            "display_name": name,
            "origin": "configured",
            "enabled": enabled,
            "params": { "network_id": "planted-net", "peers": [], "address": "auto" },
            "added_utc": 1000
        }));
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let folder = data_dir.join("net").join(&id);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("secret"), "planted-secret\n").unwrap();
    id
}

/// Run one network command against a data directory.
fn network(data_dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .arg("network")
        .args(args)
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("the network command must run")
}

/// Poll `network list` until it holds `needle`, or not.
fn list_shows(data_dir: &std::path::Path, needle: &str) -> String {
    let mut out = String::new();
    for _ in 0..10 {
        let list = network(data_dir, &["list"]);
        assert!(list.status.success(), "network list must succeed");
        out = String::from_utf8_lossy(&list.stdout).to_string();
        if out.contains(needle) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    out
}

/// The management commands keep the file profile on a Local-only
/// build.
///
/// The enabled profile reads `error` after the rejoin. `up` and
/// `reconnect` exit 1 with `join_failed` and the absent type. `set`,
/// `down`, and `remove` succeed on the file, and the folder of the
/// removed profile is gone.
///
/// Falsification: let `set_profile` of `lptr-daemon/src/lib.rs`
/// restart a profile without a stack. The set then fails on the
/// absent type, and the set assertion goes RED.
#[test]
fn planted_easytier_commands_on_a_local_only_build() {
    let tmp = tempfile::TempDir::new().unwrap();
    let id = plant_easytier_profile(tmp.path(), "enabled-net", true);
    let _svc = ServiceProcess::start(tmp.path());
    let list = list_shows(tmp.path(), "error");
    assert!(
        list.contains(&id) && list.contains("error"),
        "the enabled profile reads error: {list}"
    );

    for command in ["up", "reconnect"] {
        let output = network(tmp.path(), &[command, "enabled-net"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains("join failed") && stderr.contains("easytier"),
            "{command} names the absent type: {stderr}"
        );
    }
    let set = network(tmp.path(), &["set", "enabled-net", "--address", "auto"]);
    let stdout = String::from_utf8_lossy(&set.stdout);
    assert!(
        set.status.success(),
        "the set works on the file: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    assert!(stdout.contains("changed: address"), "{stdout}");
    assert!(!stdout.contains("restarted"), "{stdout}");
    let down = network(tmp.path(), &["down", "enabled-net"]);
    assert!(
        down.status.success(),
        "the down works on the file: {}",
        String::from_utf8_lossy(&down.stderr)
    );
    assert!(
        String::from_utf8_lossy(&down.stdout).contains("stopped"),
        "the state word"
    );
    let remove = network(tmp.path(), &["remove", "enabled-net"]);
    assert!(
        remove.status.success(),
        "the remove works on the file: {}",
        String::from_utf8_lossy(&remove.stderr)
    );
    assert!(
        !tmp.path().join("net").join(&id).exists(),
        "the folder of the removed profile is gone"
    );
    let list = network(tmp.path(), &["list"]);
    assert!(
        !String::from_utf8_lossy(&list.stdout).contains(&id),
        "the list has no row of the removed profile"
    );
}

/// A planted stopped profile reads `stopped` on a Local-only build.
///
/// The rejoin skips it before the type check, so it never reads
/// `error`.
///
/// Falsification: move the enabled check of `rejoin_saved_profiles`
/// after the type check. The profile then reads error, and the
/// assertion goes RED.
#[test]
fn a_planted_stopped_easytier_profile_reads_stopped() {
    let tmp = tempfile::TempDir::new().unwrap();
    let id = plant_easytier_profile(tmp.path(), "stopped-net", false);
    let _svc = ServiceProcess::start(tmp.path());
    let list = list_shows(tmp.path(), "stopped");
    let row = list
        .lines()
        .find(|line| line.contains(&id))
        .unwrap_or_else(|| panic!("the list holds the profile: {list}"));
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells.get(2), Some(&"stopped"), "the state cell: {row}");
    assert_eq!(cells.get(3), Some(&"-"), "the address cell: {row}");
}

/// Plant one Tailscale profile with a node state file in a data
/// directory.
///
/// The entry carries the enabled flag and a closed loopback port as its
/// control server. The answer is the profile ID.
fn plant_tailscale_profile(data_dir: &std::path::Path, name: &str, enabled: bool) -> String {
    let id = format!("tailscale-planted-{name}");
    let path = data_dir.join("networks.json");
    let mut file: serde_json::Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| serde_json::json!({ "v": 1, "profiles": [] }));
    file["profiles"]
        .as_array_mut()
        .expect("the profile list")
        .push(serde_json::json!({
            "id": id,
            "type": "tailscale",
            "display_name": name,
            "origin": "configured",
            "enabled": enabled,
            "params": { "control_server": "http://127.0.0.1:9", "hostname": "planted-host" },
            "added_utc": 1000
        }));
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let folder = data_dir.join("net").join(&id);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("tailscaled.state"), "{}").unwrap();
    id
}

/// The Tailscale commands keep the file profile on a Local-only build.
///
/// The enabled profile reads `error` after the rejoin, and the stopped
/// one reads `stopped`. `login`, `logout`, `up`, and `reconnect` exit 1
/// with `join_failed` and the absent type. `set --hostname`, `down`, and
/// `remove` succeed on the file. `remove` prints no logout line, and the
/// folder of the removed profile is gone.
///
/// Falsification: drop the feature check of `logout_before_removal` in
/// `lptr-daemon/src/lib.rs`. The planted state file then names the
/// machine, and the logout-line assertion goes RED.
#[test]
fn planted_tailscale_commands_on_a_local_only_build() {
    let tmp = tempfile::TempDir::new().unwrap();
    let id = plant_tailscale_profile(tmp.path(), "ts-on", true);
    let stopped = plant_tailscale_profile(tmp.path(), "ts-off", false);
    let _svc = ServiceProcess::start(tmp.path());
    let list = list_shows(tmp.path(), "error");
    let state_of = |list: &str, id: &str| {
        list.lines()
            .find(|line| line.contains(id))
            .and_then(|row| row.split_whitespace().nth(2).map(str::to_string))
            .unwrap_or_else(|| panic!("the list holds {id}: {list}"))
    };
    assert_eq!(state_of(&list, &id), "error", "the enabled profile: {list}");
    assert_eq!(
        state_of(&list, &stopped),
        "stopped",
        "the stopped profile: {list}"
    );

    for command in ["login", "logout", "up", "reconnect"] {
        let output = network(tmp.path(), &[command, "ts-on"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains("join failed") && stderr.contains("tailscale"),
            "{command} names the absent type: {stderr}"
        );
    }
    let set = network(tmp.path(), &["set", "ts-on", "--hostname", "x"]);
    let stdout = String::from_utf8_lossy(&set.stdout);
    assert!(
        set.status.success(),
        "the set works on the file: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    assert!(stdout.contains("changed: hostname"), "{stdout}");
    let down = network(tmp.path(), &["down", "ts-on"]);
    assert!(
        down.status.success(),
        "the down works on the file: {}",
        String::from_utf8_lossy(&down.stderr)
    );
    assert!(
        String::from_utf8_lossy(&down.stdout).contains("stopped"),
        "the state word"
    );
    let remove = network(tmp.path(), &["remove", "ts-on"]);
    let removed = format!(
        "{}{}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr)
    );
    assert!(
        remove.status.success(),
        "the remove works on the file: {removed}"
    );
    assert!(
        !removed.contains("stays on the control server"),
        "the remove prints no logout line: {removed}"
    );
    assert!(
        !tmp.path().join("net").join(&id).exists(),
        "the folder of the removed profile is gone"
    );
}

/// A planted stopped Tailscale profile reads `stopped` on a Local-only
/// build, with no address.
///
/// Falsification: move the enabled check of `rejoin_saved_profiles`
/// after the type check. The profile then reads error, and the
/// assertion goes RED.
#[test]
fn a_planted_stopped_tailscale_profile_reads_stopped() {
    let tmp = tempfile::TempDir::new().unwrap();
    let id = plant_tailscale_profile(tmp.path(), "ts-stopped", false);
    let _svc = ServiceProcess::start(tmp.path());
    let list = list_shows(tmp.path(), "stopped");
    let row = list
        .lines()
        .find(|line| line.contains(&id))
        .unwrap_or_else(|| panic!("the list holds the profile: {list}"));
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells.get(2), Some(&"stopped"), "the state cell: {row}");
    assert_eq!(cells.get(3), Some(&"-"), "the address cell: {row}");
}

/// Plant one Tailcat profile with a key file in a data directory.
///
/// The entry carries the enabled flag. The answer is the profile ID.
fn plant_tailcat_profile(data_dir: &std::path::Path, name: &str, enabled: bool) -> String {
    let id = format!("tailcat-planted-{name}");
    let path = data_dir.join("networks.json");
    let mut file: serde_json::Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| serde_json::json!({ "v": 1, "profiles": [] }));
    file["profiles"]
        .as_array_mut()
        .expect("the profile list")
        .push(serde_json::json!({
            "id": id,
            "type": "tailcat",
            "display_name": name,
            "origin": "configured",
            "enabled": enabled,
            "params": { "relay": "public" },
            "added_utc": 1000
        }));
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let folder = data_dir.join("net").join(&id);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("keys.json"), "{}").unwrap();
    id
}

/// A build without the Tailcat feature reports the absent type.
///
/// `network add tailcat` exits 1 with `join_failed` and the type. `up`
/// and `reconnect` of the enabled profile fail the same way. The list
/// reads `unsupported` for the enabled entry and `stopped` for the
/// stopped entry.
///
/// Falsification: let the type support of `lptr-daemon/src/lib.rs` give
/// a known type without the feature. The rejoin then records `error`,
/// and the state assertion goes RED.
#[test]
fn lan_tailcat_a_build_without_tailcat_reports_the_absent_type() {
    let tmp = tempfile::TempDir::new().unwrap();
    let enabled = plant_tailcat_profile(tmp.path(), "cat-on", true);
    let stopped = plant_tailcat_profile(tmp.path(), "cat-off", false);
    let _svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let list = list_shows(tmp.path(), "stopped");
    let state_of = |list: &str, id: &str| {
        list.lines()
            .find(|line| line.contains(id))
            .and_then(|row| row.split_whitespace().nth(2).map(str::to_string))
            .unwrap_or_else(|| panic!("the list holds {id}: {list}"))
    };
    assert_eq!(state_of(&list, &enabled), "unsupported", "{list}");
    assert_eq!(state_of(&list, &stopped), "stopped", "{list}");

    let add = network(tmp.path(), &["add", "tailcat", "--name", "cat"]);
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert_eq!(add.status.code(), Some(1), "add: {stderr}");
    assert!(
        stderr.contains("join failed") && stderr.contains("tailcat"),
        "add names the absent type: {stderr}"
    );
    for command in ["up", "reconnect"] {
        let output = network(tmp.path(), &[command, "cat-on"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains("join failed") && stderr.contains("tailcat"),
            "{command} names the absent type: {stderr}"
        );
    }
    let list = network(tmp.path(), &["list"]);
    let list = String::from_utf8_lossy(&list.stdout);
    assert_eq!(state_of(&list, &enabled), "unsupported", "{list}");
    assert_eq!(state_of(&list, &stopped), "stopped", "{list}");
}

/// The agent commands work on the local-only build.
///
/// A Service of this build has the fake `codex` alone on its `PATH`.
/// `agent add`, `agent list`, and `agent remove` each exit 0. The list
/// reads `available`. The file holds the entry after the add and no
/// entry after the removal. `agent session list` answers the empty list
/// with exit 0, as a line and as JSON.
///
/// Falsification: let the agent provider depend on an overlay feature.
/// The commands then meet no flow on this build, and the test goes RED.
#[test]
fn agent_commands_on_a_local_only_build() {
    let fakes = common::agents::FakeAgents::new();
    fakes.write("codex");
    let tmp = tempfile::TempDir::new().unwrap();
    let config = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::builder(tmp.path())
        .env("PATH", &fakes.bin().display().to_string())
        .env("HOME", &fakes.home().display().to_string())
        .without_local_discovery()
        .start();
    let agent = |args: &[&str]| {
        lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .env("LPTR_CONFIG_DIR", config.path())
            .env_remove("LPTR_POINT")
            .arg("agent")
            .args(args)
            .timeout(std::time::Duration::from_secs(30))
            .output()
            .expect("the agent command must run")
    };
    let added = agent(&["add", "a-1", "--type", "codex", "--name", "A"]);
    assert_eq!(added.status.code(), Some(0), "{added:?}");
    assert_eq!(common::agents::registry_ids(tmp.path()), ["a-1"]);
    let list = agent(&["list"]);
    assert_eq!(list.status.code(), Some(0), "{list:?}");
    let out = String::from_utf8_lossy(&list.stdout);
    let row = out.lines().nth(1).unwrap_or_default();
    assert!(
        row.starts_with("a-1") && row.contains(" available "),
        "the list reads available: {out}"
    );
    let sessions = agent(&["session", "list"]);
    assert_eq!(sessions.status.code(), Some(0), "{sessions:?}");
    assert_eq!(
        String::from_utf8_lossy(&sessions.stdout).trim_end(),
        lptr::i18n::Catalog::english().get("msg-agent-session-list-empty"),
        "the empty list line"
    );
    let sessions = agent(&["session", "list", "--json"]);
    assert_eq!(sessions.status.code(), Some(0), "{sessions:?}");
    let document: serde_json::Value =
        serde_json::from_slice(&sessions.stdout).expect("the list is one JSON document");
    assert_eq!(document["sessions"], serde_json::json!([]));
    assert_eq!(document["saved"], serde_json::json!([]));
    let removed = agent(&["remove", "a-1"]);
    assert_eq!(removed.status.code(), Some(0), "{removed:?}");
    assert!(
        common::agents::registry(tmp.path()).is_some(),
        "the file stays"
    );
    assert!(common::agents::registry_ids(tmp.path()).is_empty());
}
