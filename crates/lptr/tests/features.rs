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
