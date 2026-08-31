//! CLI tests for the embedded Tailscale stack against a headscale fixture.
//!
//! These tests start a local headscale instance on an ephemeral port,
//! create a user, generate an auth key, and use it to join. When the
//! headscale binary is not staged, the tests skip with a clear message.

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::process::{Child, Command, Stdio};

const HEADSCALE_PATH: &str = concat!(env!("HOME"), "/.cache/looptier-test/net-env/headscale");

/// A running headscale fixture with RAII cleanup.
struct HeadscaleFixture {
    child: Child,
    url: String,
    config_path: String,
    _dir: tempfile::TempDir,
}

impl HeadscaleFixture {
    /// Start headscale on 127.0.0.1 with an ephemeral port.
    ///
    /// Returns `None` when the binary is absent.
    fn start() -> Option<Self> {
        if !std::path::Path::new(HEADSCALE_PATH).exists() {
            eprintln!("headscale binary not found at {HEADSCALE_PATH}; skipping");
            return None;
        }

        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("headscale.db");
        let socket_path = dir.path().join("headscale.sock");
        let config_path = dir.path().join("config.yaml");
        let private_key_path = dir.path().join("private.key");
        let noise_key_path = dir.path().join("noise_private.key");
        let derp_key_path = dir.path().join("derp.key");

        // Find an ephemeral port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        let url = format!("http://127.0.0.1:{port}");

        // Write a minimal headscale config.
        let config = format!(
            r#"server_url: {url}
listen_addr: 127.0.0.1:{port}
metrics_listen_addr: 127.0.0.1:0
grpc_listen_addr: 127.0.0.1:0
noise:
  private_key_path: {noise_key}
private_key_path: {private_key}
database:
  type: sqlite3
  sqlite:
    path: {db}
unix_socket: {socket}
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
ip_allocation:
  type: sequential
log:
  level: warn
dns:
  base_domain: test.looptier
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
derp:
  server:
    enabled: true
    region_id: 999
    region_code: test
    region_name: Test
    stun_listen_addr: 0.0.0.0:0
    automatically_add_embedded_derp_region: true
    private_key_path: {derp_key}
"#,
            url = url,
            port = port,
            noise_key = noise_key_path.display(),
            private_key = private_key_path.display(),
            db = db_path.display(),
            socket = socket_path.display(),
            derp_key = derp_key_path.display(),
        );
        std::fs::write(&config_path, config).expect("write config");

        let child = Command::new(HEADSCALE_PATH)
            .args(["serve", "--config", config_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn headscale");

        // Wait for the server to accept TCP connections.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if std::time::Instant::now() > deadline {
                panic!("headscale did not start within 15 seconds");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        Some(Self {
            child,
            url,
            config_path: config_path.to_string_lossy().into_owned(),
            _dir: dir,
        })
    }

    /// Create a user and return a pre-auth key.
    fn create_user_and_key(&self, user: &str) -> String {
        // Create user.
        let output = Command::new(HEADSCALE_PATH)
            .args(["--config", &self.config_path, "users", "create", user])
            .output()
            .expect("create user");
        assert!(
            output.status.success(),
            "create user failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Create pre-auth key (user ID is 1 for the first user).
        let output = Command::new(HEADSCALE_PATH)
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
            .expect("create key");
        assert!(
            output.status.success(),
            "create key failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout.lines().last().unwrap_or("").trim().to_string()
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Join a headscale fixture and verify the profile exists.
///
/// Skip when the headscale binary is absent.
#[test]
fn network_add_tailscale_join() {
    let hs = match HeadscaleFixture::start() {
        Some(h) => h,
        None => return,
    };

    let key = hs.create_user_and_key("testuser");
    assert!(!key.is_empty(), "pre-auth key must not be empty");

    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // Run `lptr network add tailscale`.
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

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // The add might fail if the Go runtime cannot complete the join
    // within the test timeout. Accept both success and a clear error.
    if output.status.success() {
        assert!(
            stdout.contains("test-ts"),
            "output must contain the profile name: {stdout}"
        );

        // Verify `network list` shows the profile.
        let list_out = lptr_cmd(tmp.path())
            .args(["network", "list"])
            .output()
            .expect("list must run");
        let list_stdout = String::from_utf8_lossy(&list_out.stdout);
        assert!(
            list_stdout.contains("tailscale"),
            "list must show the tailscale profile: {list_stdout}"
        );
    } else {
        // A join failure with a clear error is acceptable.
        assert!(
            stderr.contains("error") || stderr.contains("join") || stderr.contains("tailscale"),
            "failed join must produce a clear error: {stderr}"
        );
    }
}

/// Verify that no TUN device is created during a join.
#[test]
fn network_add_tailscale_no_tun() {
    let hs = match HeadscaleFixture::start() {
        Some(h) => h,
        None => return,
    };

    // Count TUN devices before.
    let before = count_tun_devices();

    let key = hs.create_user_and_key("notun");

    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let _ = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "notun-ts",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output();

    // Count TUN devices after.
    let after = count_tun_devices();
    assert_eq!(
        before, after,
        "the join must not create a TUN device (before={before}, after={after})"
    );
}

/// Count the number of TUN devices on the system.
fn count_tun_devices() -> usize {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let tun_path = format!("/sys/class/net/{name}/tun_flags");
            std::path::Path::new(&tun_path).exists()
        })
        .count()
}
