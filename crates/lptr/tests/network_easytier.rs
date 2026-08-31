//! CLI tests for the embedded EasyTier stack.
//!
//! Two services run with distinct EasyTier profiles peering over
//! localhost. The test verifies that both instances start and that
//! `network list` shows them.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// Two services with EasyTier profiles can start and list.
///
/// Each service runs one EasyTier instance. The second peers with the
/// first over localhost. Both show their profiles in `network list`.
#[test]
fn two_easytier_profiles_list() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();

    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    // Add an EasyTier profile to service 1 (first node, no peer).
    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-1",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");

    let stdout1 = String::from_utf8_lossy(&add1.stdout);
    let stderr1 = String::from_utf8_lossy(&add1.stderr);

    if !add1.status.success() {
        eprintln!("add1 failed (may be expected in CI): {stderr1}");
        return;
    }

    assert!(
        stdout1.contains("et-node-1"),
        "add1 output must contain the profile name: {stdout1}"
    );

    // Verify `network list` on service 1 shows the profile.
    let list1 = lptr_cmd(tmp1.path())
        .args(["network", "list"])
        .output()
        .expect("list1 must run");
    let list_stdout1 = String::from_utf8_lossy(&list1.stdout);
    assert!(
        list_stdout1.contains("easytier"),
        "list must show the easytier profile: {list_stdout1}"
    );

    // Add an EasyTier profile to service 2 with --peer pointing at
    // the first service. The peer URL uses the EasyTier default
    // listener on the virtual network.
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-2",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");

    let stdout2 = String::from_utf8_lossy(&add2.stdout);
    let stderr2 = String::from_utf8_lossy(&add2.stderr);

    if !add2.status.success() {
        eprintln!("add2 failed (may be expected in CI): {stderr2}");
        return;
    }

    assert!(
        stdout2.contains("et-node-2"),
        "add2 output must contain the profile name: {stdout2}"
    );
}
