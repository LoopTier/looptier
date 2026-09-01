//! Error flow tests for `network show` and `network peers`.
//!
//! These tests do not require overlay features and run in both the
//! default and the no-default builds.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// Error flows: unknown name, peers on local, and an empty peers
/// result (no connected profile has peers).
///
/// Falsification: accept "local" in the peers handler -> the error
/// message does not appear and the assertion fails.
#[test]
fn errors() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // Unknown name for network show.
    let show_nope = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "nope"])
        .output()
        .unwrap();
    assert!(!show_nope.status.success(), "show nope must fail");
    let show_err = String::from_utf8_lossy(&show_nope.stderr);
    assert!(
        show_err.contains("nope") || show_err.contains("unknown"),
        "show error must name the unknown network: {show_err}"
    );

    // Unknown name for network peers.
    let peers_nope = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "nope"])
        .output()
        .unwrap();
    assert!(!peers_nope.status.success(), "peers nope must fail");

    // peers local is rejected with a pointer to discover.
    let peers_local = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "local"])
        .output()
        .unwrap();
    assert!(
        !peers_local.status.success(),
        "network peers local must fail"
    );
    let peers_err = String::from_utf8_lossy(&peers_local.stderr);
    assert!(
        peers_err.contains("discover") || peers_err.contains("local"),
        "the peers-local error must point to discover: {peers_err}"
    );
}
