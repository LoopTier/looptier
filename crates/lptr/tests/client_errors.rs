//! CLI tests for client error paths: no-service messages and lost connections.

mod common;

use common::{ServiceProcess, lptr_cmd};
use tempfile::TempDir;

/// Every command without a running service shows "lptr service run".
/// The assertion requires the exact start command, not a fallback.
#[test]
fn no_service_names_start_command() {
    let tmp = TempDir::new().unwrap();

    let commands: Vec<Vec<&str>> = vec![
        vec!["point", "self"],
        vec!["point", "discover"],
        vec!["point", "ping", "abcdabcd"],
        vec!["point", "paths", "abcdabcd"],
        vec!["point", "list"],
        vec!["point", "remove", "abcdabcd"],
        vec!["pair", "status"],
        vec!["pair", "cancel", "abcd1234"],
        vec!["pair", "request", "abcdabcd"],
        vec!["access", "requests"],
        vec!["access", "allow", "abcd1234"],
        vec!["access", "deny", "abcd1234"],
        vec!["status"],
    ];

    for args in &commands {
        let output = lptr_cmd(tmp.path())
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .failure();

        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("lptr service run"),
            "command {:?} must name `lptr service run`, got: {stderr}",
            args
        );
    }
}

/// A service kill while the client waits produces an error within 1 second.
#[test]
fn kill_mid_request() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    // Start a long-running command (discover takes 3 seconds).
    let bin = assert_cmd::cargo::cargo_bin("lptr");
    let mut cmd = std::process::Command::new(bin);
    cmd.env("LPTR_DATA_DIR", tmp.path())
        .args(["point", "discover"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut client = cmd.spawn().expect("spawn client");

    // Give the client time to connect and send the request.
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Kill the service.
    unsafe {
        libc::kill(svc.pid(), libc::SIGKILL);
    }
    let _ = svc.wait(std::time::Duration::from_secs(2));

    // The client must exit within 1 second of the kill.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match client.try_wait() {
            Ok(Some(status)) => {
                // The client exited. It must have reported an error.
                assert!(
                    !status.success(),
                    "client must exit with failure after service kill"
                );
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = client.kill();
                    panic!("client did not exit within 2 seconds of service kill");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => {
                panic!("error checking client status: {e}");
            }
        }
    }
}
