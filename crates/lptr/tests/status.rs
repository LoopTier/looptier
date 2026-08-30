//! CLI tests for `lptr status`, `lptr status --json`, and `lptr service status`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use tempfile::TempDir;

/// `lptr status` shows the Point, service, peers, and discovery fields.
#[test]
fn overview_fields() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    assert!(stdout.contains("Point ID"), "must show Point ID: {stdout}");
    assert!(stdout.contains("service:"), "must show service: {stdout}");
    assert!(stdout.contains("peers:"), "must show peers: {stdout}");
    assert!(
        stdout.contains("discovery:"),
        "must show discovery: {stdout}"
    );
}

/// `lptr status --json` prints valid JSON with the stable key set.
#[test]
fn json_shape() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["status", "--json"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("output must be valid JSON");

    // Verify the stable key set.
    assert!(json["point"]["id"].is_string(), "point.id must exist");
    assert!(
        json["point"]["short_id"].is_string(),
        "point.short_id must exist"
    );
    assert!(json["point"]["name"].is_string(), "point.name must exist");
    assert!(
        json["point"]["can_control"].is_boolean(),
        "point.can_control must exist"
    );
    assert!(
        json["point"]["can_be_controlled"].is_boolean(),
        "point.can_be_controlled must exist"
    );
    assert!(
        json["service"]["state"].is_string(),
        "service.state must exist"
    );
    assert!(
        json["service"]["version"].is_string(),
        "service.version must exist"
    );
    assert!(
        json["service"]["uptime_seconds"].is_number(),
        "service.uptime_seconds must exist"
    );
    assert!(
        json["peers"]["paired"].is_number(),
        "peers.paired must exist"
    );
    assert!(
        json["peers"]["online"].is_number(),
        "peers.online must exist"
    );
    assert!(
        json["discovery"]["advertising"].is_boolean(),
        "discovery.advertising must exist"
    );
}

/// `lptr service status` exits 0 when running, 3 when stopped.
#[test]
fn service_status_exit_codes() {
    let tmp = TempDir::new().unwrap();

    // Stopped: exit 3.
    let output = lptr_cmd(tmp.path())
        .args(["service", "status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert();

    let code = output.get_output().status.code().unwrap_or(-1);
    assert_eq!(
        code,
        lptr_ipc::EXIT_CODE_STOPPED,
        "stopped service must exit 3, got {code}"
    );

    // Running: exit 0.
    let _svc = ServiceProcess::start(tmp.path());

    lptr_cmd(tmp.path())
        .args(["service", "status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();
}
