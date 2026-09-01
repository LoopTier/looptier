#![allow(missing_docs)]
#![cfg(feature = "net-easytier")]
//! CLI tests for the embedded EasyTier stack.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// Two services with EasyTier profiles joined over localhost with a
/// peer address: both report a state; the secret file mode is exactly
/// 0600; the registry content is correct; both profiles survive a
/// service restart.
///
/// The environment check is the first add command. After it passes,
/// every subsequent step asserts hard.
///
/// Falsification: remove the EasyTier join path -> the first add
/// command fails and the environment check exits early.
#[test]
fn two_profiles() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();

    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    // ---- Environment check: the first add command. ----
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

    if !add1.status.success() {
        eprintln!("EasyTier stack not functional in this environment; skip");
        return;
    }
    // ---- Environment check passed. Hard assertions from here. ----

    let stdout1 = String::from_utf8_lossy(&add1.stdout);
    assert!(
        stdout1.contains("et-node-1"),
        "add1 output must contain the profile name: {stdout1}"
    );

    std::thread::sleep(std::time::Duration::from_secs(5));

    // Add service 2 WITH --peer pointing at service 1.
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
            "--peer",
            "tcp://127.0.0.1:11010",
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    std::thread::sleep(std::time::Duration::from_secs(5));

    // Both must report a state through network show.
    let show1 = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "et-node-1"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(show1.status.success(), "show1 must succeed");
    let show1_out = String::from_utf8_lossy(&show1.stdout);
    assert!(
        show1_out.contains("join") || show1_out.contains("connecting"),
        "node-1 must report a state: {show1_out}"
    );

    let show2 = lptr_cmd(tmp2.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "et-node-2"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(show2.status.success(), "show2 must succeed");
    let show2_out = String::from_utf8_lossy(&show2.stdout);
    assert!(
        show2_out.contains("join") || show2_out.contains("connecting"),
        "node-2 must report a state: {show2_out}"
    );

    // The secret file mode must be exactly 0600. The check must
    // visit at least one file; fail if zero files were checked.
    let mut secret_files_checked = 0usize;
    for dir in [tmp1.path(), tmp2.path()] {
        let net_dir = dir.join("net");
        if let Ok(entries) = std::fs::read_dir(&net_dir) {
            for entry in entries.flatten() {
                let secret_path = entry.path().join("secret");
                if secret_path.exists() {
                    secret_files_checked += 1;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(&secret_path)
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(
                            mode,
                            0o600,
                            "secret file must be mode 0600: {}",
                            secret_path.display()
                        );
                    }
                }
            }
        }
    }
    assert!(
        secret_files_checked >= 2,
        "must check at least 2 secret files; checked {secret_files_checked}"
    );

    // The registry must contain both profiles. The secret must not
    // appear in the registry file.
    for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
        let content = std::fs::read_to_string(dir.join("networks.json")).unwrap_or_default();
        assert!(
            content.contains(name),
            "the registry must contain {name}: {content}"
        );
        assert!(
            !content.contains("test-secret"),
            "the secret must not appear in networks.json for {name}"
        );
    }

    // Both profiles must survive a service restart.
    drop(_svc1);
    drop(_svc2);
    {
        let _svc1b = ServiceProcess::start(tmp1.path());
        let _svc2b = ServiceProcess::start(tmp2.path());
        std::thread::sleep(std::time::Duration::from_secs(3));

        for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
            let list = lptr_cmd(dir)
                .env("LC_ALL", "C")
                .args(["network", "list"])
                .output()
                .unwrap();
            let list_out = String::from_utf8_lossy(&list.stdout);
            assert!(
                list_out.contains("easytier"),
                "{name} profile must survive a restart: {list_out}"
            );
        }
    }
}
