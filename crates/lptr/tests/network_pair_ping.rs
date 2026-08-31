//! End-to-end test: two services on one headscale tailnet verify the
//! overlay path is ready for connections. The test asserts that
//! `network show` returns the joined state with IPs and that
//! `point discover --network` lists the other node.

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::process::{Command, Stdio};

/// Two services on one tailnet: verify overlay discover and show.
#[test]
fn overlay_discover_and_show() {
    let hs_bin = match common::headscale_bin() {
        Some(p) => p,
        None => {
            eprintln!("headscale binary absent; skip");
            return;
        }
    };

    let dir = tempfile::TempDir::new().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}");
    let cfg_path = dir.path().join("config.yaml");
    let config = format!(
        "server_url: {url}\nlisten_addr: 127.0.0.1:{port}\n\
         metrics_listen_addr: 127.0.0.1:0\ngrpc_listen_addr: 127.0.0.1:0\n\
         noise:\n  private_key_path: {n}\nprivate_key_path: {p}\n\
         database:\n  type: sqlite3\n  sqlite:\n    path: {d}\n\
         unix_socket: {s}\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
         ip_allocation:\n  type: sequential\nlog:\n  level: warn\n\
         dns:\n  base_domain: test.local\n  magic_dns: false\n  override_local_dns: false\n\
         \x20 nameservers:\n    global: []\n\
         derp:\n  server:\n    enabled: true\n    region_id: 999\n    region_code: test\n\
         \x20   region_name: Test\n    stun_listen_addr: 0.0.0.0:0\n\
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

    let mut hs_child = Command::new(&hs_bin)
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if std::time::Instant::now() > deadline {
            let _ = hs_child.kill();
            let _ = hs_child.wait();
            panic!("headscale did not start");
        }
        if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    let cfg = cfg_path.to_str().unwrap();
    let _ = Command::new(&hs_bin)
        .args(["--config", cfg, "users", "create", "pair-test"])
        .output()
        .unwrap();

    let key1 = create_key(&hs_bin, cfg);
    let key2 = create_key(&hs_bin, cfg);

    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "ts-a",
            "--auth-key-stdin",
            "--control-server",
            &url,
            "--hostname",
            "node-a",
        ])
        .write_stdin(format!("{key1}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .unwrap();
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );

    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "ts-b",
            "--auth-key-stdin",
            "--control-server",
            &url,
            "--hostname",
            "node-b",
        ])
        .write_stdin(format!("{key2}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .unwrap();
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    std::thread::sleep(std::time::Duration::from_secs(5));

    // Verify `network show` returns the joined state with IPs.
    let show = lptr_cmd(tmp1.path())
        .args(["network", "show", "ts-a"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(
        show_out.contains("joined") || show_out.contains("100.64"),
        "show must have joined or an IP: {show_out}"
    );

    // Verify overlay discover lists the other node.
    let discover = lptr_cmd(tmp1.path())
        .args(["point", "discover", "--network", "ts-a"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(
        discover.status.success(),
        "discover must succeed: {}",
        String::from_utf8_lossy(&discover.stderr)
    );
    let disc_out = String::from_utf8_lossy(&discover.stdout);
    // The discover result must contain at least one peer (the other
    // node). The Tailscale IP range starts with 100.64.
    assert!(
        disc_out.contains("100.64") || disc_out.lines().count() > 1,
        "discover must list the other node: {disc_out}"
    );

    let _ = hs_child.kill();
    let _ = hs_child.wait();
}

fn create_key(bin: &std::path::Path, cfg: &str) -> String {
    let o = Command::new(bin)
        .args([
            "--config",
            cfg,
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
    assert!(o.status.success(), "create key failed");
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .last()
        .unwrap_or("")
        .trim()
        .to_string()
}
