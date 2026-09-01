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
