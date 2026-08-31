//! CLI tests for `lptr network list` and `lptr network local`.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// A clean service shows exactly one profile: Local.
#[test]
fn network_list_shows_local() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["network", "list"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("local"),
        "output must contain 'local': {stdout}"
    );
    // Exactly one data row (plus the header line).
    let data_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("local"))
        .collect();
    assert_eq!(
        data_lines.len(),
        1,
        "must have exactly one local row: {stdout}"
    );
}

/// An unknown-type entry in the registry file shows as unsupported.
#[test]
fn network_list_unknown_type_shows_unsupported() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Plant a registry file with an unknown type before starting.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured"
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();

    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["network", "list"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("unsupported"),
        "output must contain 'unsupported': {stdout}"
    );
    assert!(
        stdout.contains("frobnet"),
        "output must contain the unknown type: {stdout}"
    );
}

/// `lptr network local` prints the local interface state.
#[test]
fn network_local_shows_state() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["network", "local"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // The output must contain exactly one of the five state words.
    let states = [
        "wifi",
        "ethernet",
        "no-point-nearby",
        "permission-off",
        "no-interface",
    ];
    let matched: Vec<&&str> = states
        .iter()
        .filter(|s| stdout.contains(**s))
        .collect();
    assert_eq!(
        matched.len(),
        1,
        "must match exactly one local state: {stdout}"
    );
}
