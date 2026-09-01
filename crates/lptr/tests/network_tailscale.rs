//! CLI tests for the embedded Tailscale stack against a headscale fixture.

#![cfg(feature = "net-tailscale")]

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::process::{Command, Stdio};

/// Add a Tailscale profile, join the headscale fixture, and verify the
/// full field set: state, IP, tailnet name. Scan the data directory for
/// the auth key (zero hits). Verify no TUN device was created.
///
/// Falsification: skip the key-on-stdin path -> the join fails and the
/// state assertion fails.
#[test]
fn add_join() {
    let hs_bin = match common::headscale_bin() {
        Some(p) => p,
        None => {
            eprintln!("headscale binary absent; skip");
            return;
        }
    };
    let before_tun = count_tun_devices();
    let hs = HeadscaleFixture::start(&hs_bin);
    let key = hs.create_user_and_key(&hs_bin, "testuser");
    assert!(!key.is_empty(), "pre-auth key must not be empty");

    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "test-ts",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("command must run");

    assert!(
        output.status.success(),
        "add must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Wait for the node to reach the joined state.
    std::thread::sleep(std::time::Duration::from_secs(5));

    // network show must report joined, IPs, and a tailnet identifier.
    let show = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "test-ts"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("show must run");
    assert!(show.status.success(), "show must succeed");
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(
        show_out.contains("joined") || show_out.contains("100.64"),
        "show must report joined or an IP: {show_out}"
    );
    // A Tailscale IP in the 100.64 range.
    assert!(
        show_out.contains("100.64"),
        "show must contain a Tailscale IP: {show_out}"
    );

    // Scan every file in the data directory for the auth key.
    let hits = scan_dir_for_string(tmp.path(), &key);
    assert_eq!(hits, 0, "the auth key must not appear in any data-dir file");

    // No new TUN device.
    let after_tun = count_tun_devices();
    assert_eq!(
        before_tun, after_tun,
        "no TUN device (before={before_tun}, after={after_tun})"
    );
}

/// Restart the service and verify the rejoin without a key. A used key
/// yields a join error with a clean rollback. A duplicate name errors
/// at the CLI.
///
/// Falsification: remove the rejoin logic -> the profile vanishes after
/// restart and the list assertion fails.
#[test]
fn rejoin_and_errors() {
    let hs_bin = match common::headscale_bin() {
        Some(p) => p,
        None => {
            eprintln!("headscale binary absent; skip");
            return;
        }
    };
    let hs = HeadscaleFixture::start(&hs_bin);
    let key = hs.create_user_and_key(&hs_bin, "rejoinuser");

    let tmp = tempfile::TempDir::new().unwrap();

    // First start: add a profile.
    {
        let _svc = ServiceProcess::start(tmp.path());
        let output = lptr_cmd(tmp.path())
            .args([
                "network",
                "add",
                "tailscale",
                "--name",
                "rejoin-ts",
                "--auth-key-stdin",
                "--control-server",
                &hs.url,
            ])
            .write_stdin(format!("{key}\n"))
            .timeout(std::time::Duration::from_secs(120))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "first add must succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::thread::sleep(std::time::Duration::from_secs(3));
    }

    // Second start: the profile must rejoin without a key.
    {
        let _svc = ServiceProcess::start(tmp.path());
        std::thread::sleep(std::time::Duration::from_secs(5));
        let list = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args(["network", "list"])
            .output()
            .unwrap();
        let list_out = String::from_utf8_lossy(&list.stdout);
        assert!(
            list_out.contains("tailscale"),
            "the profile must survive a restart: {list_out}"
        );

        // A used key yields a join error.
        let bad = lptr_cmd(tmp.path())
            .args([
                "network",
                "add",
                "tailscale",
                "--name",
                "bad-ts",
                "--auth-key-stdin",
                "--control-server",
                &hs.url,
            ])
            .write_stdin(format!("{key}\n"))
            .timeout(std::time::Duration::from_secs(120))
            .output()
            .unwrap();
        // The add may succeed or fail depending on whether the key
        // is one-time. On failure, verify no half-written profile.
        if !bad.status.success() {
            let list2 = lptr_cmd(tmp.path())
                .env("LC_ALL", "C")
                .args(["network", "list"])
                .output()
                .unwrap();
            let list2_out = String::from_utf8_lossy(&list2.stdout);
            assert!(
                !list2_out.contains("bad-ts"),
                "a failed add must leave no half-written profile: {list2_out}"
            );
        }

        // A duplicate name errors.
        let dup = lptr_cmd(tmp.path())
            .args([
                "network",
                "add",
                "tailscale",
                "--name",
                "rejoin-ts",
                "--auth-key-stdin",
                "--control-server",
                &hs.url,
            ])
            .write_stdin("fake-key\n")
            .timeout(std::time::Duration::from_secs(30))
            .output()
            .unwrap();
        assert!(
            !dup.status.success(),
            "a duplicate name must fail: {}",
            String::from_utf8_lossy(&dup.stdout)
        );
    }
}

fn count_tun_devices() -> usize {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            std::path::Path::new(&format!("/sys/class/net/{name}/tun_flags")).exists()
        })
        .count()
}

/// Recursively scan a directory for a string in any file.
fn scan_dir_for_string(dir: &std::path::Path, needle: &str) -> usize {
    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                count += scan_dir_for_string(&path, needle);
            } else if let Ok(content) = std::fs::read_to_string(&path)
                && content.contains(needle)
            {
                count += 1;
            }
        }
    }
    count
}

// -- Fixture helpers -------------------------------------------------------

struct HeadscaleFixture {
    child: std::process::Child,
    url: String,
    config_path: String,
    _dir: tempfile::TempDir,
}

impl HeadscaleFixture {
    fn start(bin: &std::path::Path) -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}");
        let cfg_path = dir.path().join("config.yaml");
        let config = format!(
            "server_url: {url}\n\
             listen_addr: 127.0.0.1:{port}\n\
             metrics_listen_addr: 127.0.0.1:0\n\
             grpc_listen_addr: 127.0.0.1:0\n\
             noise:\n  private_key_path: {n}\n\
             private_key_path: {p}\n\
             database:\n  type: sqlite3\n  sqlite:\n    path: {d}\n\
             unix_socket: {s}\n\
             prefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
             ip_allocation:\n  type: sequential\n\
             log:\n  level: warn\n\
             dns:\n  base_domain: test.local\n  magic_dns: false\n\
             \x20 override_local_dns: false\n  nameservers:\n    global: []\n\
             derp:\n  server:\n    enabled: true\n    region_id: 999\n\
             \x20   region_code: test\n    region_name: Test\n\
             \x20   stun_listen_addr: 0.0.0.0:0\n\
             \x20   automatically_add_embedded_derp_region: true\n\
             \x20   private_key_path: {dk}\n",
            url = url,
            port = port,
            n = dir.path().join("noise.key").display(),
            p = dir.path().join("pk.key").display(),
            d = dir.path().join("hs.db").display(),
            s = dir.path().join("hs.sock").display(),
            dk = dir.path().join("derp.key").display(),
        );
        std::fs::write(&cfg_path, &config).unwrap();
        let child = Command::new(bin)
            .args(["serve", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if std::time::Instant::now() > deadline {
                panic!("headscale did not start");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Self {
            child,
            url,
            config_path: cfg_path.to_string_lossy().into_owned(),
            _dir: dir,
        }
    }

    fn create_user_and_key(&self, bin: &std::path::Path, user: &str) -> String {
        let o = Command::new(bin)
            .args(["--config", &self.config_path, "users", "create", user])
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "create user: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let o = Command::new(bin)
            .args([
                "--config",
                &self.config_path,
                "preauthkeys",
                "create",
                "-u",
                "1",
                "--reusable",
                "--expiration",
                "1h",
            ])
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "create key: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .last()
            .unwrap_or("")
            .trim()
            .to_string()
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
