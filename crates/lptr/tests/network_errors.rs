//! Error flow tests for `network show` and `network peers`.
//!
//! These tests do not require overlay features and run in both the
//! default and the no-default builds.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// Error flows: an unknown name names every known profile, and
/// `network peers local` points to `point discover`.
///
/// The registry holds a planted second profile, so the known list must
/// carry more than the built-in entry.
///
/// Falsification: send an empty string in place of the known names in
/// the `network show` handler of `lptr-daemon/src/router.rs` -> the
/// error carries no known profile and the list assertions fail.
#[test]
fn errors() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Plant a second profile so the known list is not a constant.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();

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
        show_err.contains("unknown network \"nope\""),
        "the show error must name the unknown network: {show_err}"
    );
    // The error must list the known profiles: the built-in one and the
    // planted one.
    let known = show_err
        .split_once("known profiles: ")
        .map(|(_, rest)| rest.trim().to_string())
        .unwrap_or_else(|| panic!("the show error must list the known profiles: {show_err}"));
    assert!(
        known.contains("Local"),
        "the known list must carry the built-in profile: {show_err}"
    );
    assert!(
        known.contains("FrobNet"),
        "the known list must carry the planted profile: {show_err}"
    );

    // Unknown name for network peers: the same known list.
    let peers_nope = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "nope"])
        .output()
        .unwrap();
    assert!(!peers_nope.status.success(), "peers nope must fail");
    let peers_nope_err = String::from_utf8_lossy(&peers_nope.stderr);
    assert!(
        peers_nope_err.contains("unknown network \"nope\""),
        "the peers error must name the unknown network: {peers_nope_err}"
    );
    assert!(
        peers_nope_err.contains("Local") && peers_nope_err.contains("FrobNet"),
        "the peers error must list the known profiles: {peers_nope_err}"
    );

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
        peers_err.contains("point discover"),
        "the peers-local error must point to point discover: {peers_err}"
    );
}

/// A parameter error of the Service names its detail on the CLI.
///
/// `network add easytier` sends a bad address, then a secret with a NUL
/// byte. The Service refuses both before any write. The CLI prints the
/// field and the cause of each on stderr, and nothing on stdout. It
/// exits with the error code.
///
/// Falsification: let `ipc_error_key` of `lptr/src/i18n.rs` give the
/// key of the error. The CLI then prints the short line without the
/// detail, and the stderr assertion goes RED.
#[test]
fn lan_a_parameter_error_names_its_detail_on_the_cli() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let cases = [
        (
            "not-an-address",
            "s",
            "address: not-an-address is not auto, an IPv4 address, or an IPv4 CIDR",
        ),
        ("auto", "a\0b", "secret: the value holds a NUL byte"),
    ];
    for (address, secret, detail) in cases {
        let output = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args([
                "network",
                "add",
                "easytier",
                "--name",
                "bad-values",
                "--network-id",
                "n",
                "--secret-stdin",
                "--address",
                address,
            ])
            .write_stdin(format!("{secret}\n"))
            .timeout(std::time::Duration::from_secs(30))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(lptr_ipc::EXIT_CODE_ERROR),
            "{address}: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "{address}: nothing on stdout: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            stderr,
            format!("error: invalid command parameters: {detail}\n"),
            "{address}: the line names the detail"
        );
    }
}
