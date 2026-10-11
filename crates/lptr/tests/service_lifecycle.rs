//! CLI tests for the service lifecycle: socket permissions, second instance,
//! stale socket, and signal shutdown.

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

/// The socket file has permission 0600 and the data directory has 0700.
#[test]
fn socket_permissions() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let sock_path = tmp.path().join("lptr.sock");
    assert!(sock_path.exists(), "socket file must exist");
    let meta = fs::metadata(&sock_path).expect("socket metadata");
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must have mode 0600, got {mode:04o}");

    let dir_meta = fs::metadata(tmp.path()).expect("data dir metadata");
    let dir_mode = dir_meta.permissions().mode() & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "data dir must have mode 0700, got {dir_mode:04o}"
    );
}

/// A second `service run` exits with a clear error when the lock is held.
#[test]
fn second_instance_exits() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("another service instance"),
        "error must name the running instance, got: {stderr}"
    );
}

/// A stale socket file from a crash is replaced on start.
#[test]
fn stale_socket_replaced() {
    let tmp = TempDir::new().unwrap();

    // Create the data directory and a stale socket file.
    fs::create_dir_all(tmp.path()).unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = tmp.path().join("lptr.sock");
    fs::write(&sock_path, b"stale").unwrap();
    assert!(sock_path.exists(), "stale socket must exist before start");

    // Start the service. It must remove the stale socket and bind.
    let _svc = ServiceProcess::start(tmp.path());

    // The socket file must exist (the new one, not the stale one).
    assert!(sock_path.exists(), "socket must exist after start");

    // The service must be ready (the ready line was already parsed by start).
}

/// Signal shutdown removes the socket file and exits 0 within the
/// bound of the stop.
#[test]
fn signal_shutdown() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    let sock_path = tmp.path().join("lptr.sock");
    assert!(sock_path.exists(), "socket must exist while running");

    // Send SIGTERM to the service.
    unsafe {
        libc::kill(svc.pid(), libc::SIGTERM);
    }

    // Wait for the service to exit.
    let status = svc.wait(std::time::Duration::from_secs(5));
    assert!(
        status.is_some(),
        "service must exit within 5 seconds of SIGTERM"
    );
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(0),
        "the service exits 0 on SIGTERM"
    );

    // The socket file must be removed.
    assert!(!sock_path.exists(), "socket must be removed after shutdown");
}

/// The stop of `service run` is the one daemon method, not an inline
/// copy of its steps. The source of the binary calls `shutdown_then`
/// and holds no call of the steps that it covers. The discovery
/// handles reach their teardown thread only through the hook of that
/// method. No drop of them therefore comes before the Session close.
///
/// Falsification: call `stop_sessions` before `shutdown_then` in the
/// stop sequence of `main.rs`. The inline-copy assertion goes RED.
#[test]
fn service_run_calls_the_daemon_shutdown() {
    let source = include_str!("../src/main.rs");
    assert!(
        source.contains(".shutdown_then(Some(_rejoin_handle), hand_over)"),
        "service run calls the daemon stop method with its hook"
    );
    assert!(
        source.contains("discovery_teardown((_browse, _registration), DISCOVERY_HAND_OVER_WAIT)")
            && source.contains("discovery_tx.send(handles)")
            && source.contains("discovery_rx.recv_timeout(bound)"),
        "the discovery handles pass through the hook of the stop"
    );
    for early_drop in ["drop(_browse)", "drop(_registration)"] {
        assert!(
            !source.contains(early_drop),
            "main.rs drops no discovery handle outside the hook: {early_drop}"
        );
    }
    for step in [
        ".stop_sessions()",
        ".shutdown_overlays()",
        ".signal_shutdown()",
        "clipboard.stop()",
    ] {
        assert!(
            !source.contains(step),
            "main.rs holds no inline copy of the step {step}"
        );
    }
}
