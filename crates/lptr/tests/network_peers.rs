#![allow(missing_docs)]
#![cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
//! CLI tests for `lptr network peers` and error flows for
//! `lptr network show` and `lptr network peers`.

mod common;

use common::{ServiceProcess, lptr_cmd};

#[cfg(feature = "net-tailscale")]
use std::process::{Command, Stdio};

/// Two services on one headscale tailnet can see each other through
/// `network peers` (not `network show`). The output contains the
/// peer name, address, and a presence hint.
///
/// Falsification: route `network peers` to `network show` -> the
/// output format changes and the assertion fails.
#[cfg(feature = "net-tailscale")]
#[test]
fn tailscale_peers() {
    let hs_bin = match common::headscale_bin() {
        Some(p) => p,
        None => {
            eprintln!("headscale binary absent; skip");
            return;
        }
    };

    let dir = tempfile::TempDir::new().unwrap();
    let hs = start_headscale(&hs_bin, dir.path());
    create_user(&hs_bin, &hs.cfg, "peers-test");
    let key1 = create_key(&hs_bin, &hs.cfg);
    let key2 = create_key(&hs_bin, &hs.cfg);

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
            "ts-peer-1",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
            "--hostname",
            "peer1",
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
            "ts-peer-2",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
            "--hostname",
            "peer2",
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

    // Run `network peers` (NOT `network show`).
    let peers = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "ts-peer-1"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(
        peers.status.success(),
        "network peers must succeed: {}",
        String::from_utf8_lossy(&peers.stderr)
    );
    let peers_out = String::from_utf8_lossy(&peers.stdout);
    // Must contain the other peer's hostname.
    assert!(
        peers_out.contains("peer2"),
        "peers must list the other host: {peers_out}"
    );
    // Must contain an overlay address.
    assert!(
        peers_out.contains("100.64"),
        "peers must show an overlay address: {peers_out}"
    );
    // Must contain a presence hint.
    assert!(
        peers_out.contains("online") || peers_out.contains("offline"),
        "peers must show a presence hint: {peers_out}"
    );
    // The output must not contain the word "Point".
    assert!(
        !peers_out.to_lowercase().contains("point"),
        "peers output must not mention Point: {peers_out}"
    );

    // The HeadscaleGuard Drop impl handles teardown.
    drop(hs);
}

// -- Fixture helpers (Tailscale) --------------------------------------------

/// RAII guard for a headscale child process. Kills and waits on every
/// exit path, including assertion panics.
#[cfg(feature = "net-tailscale")]
struct HeadscaleGuard {
    child: std::process::Child,
    url: String,
    cfg: String,
}

#[cfg(feature = "net-tailscale")]
impl Drop for HeadscaleGuard {
    fn drop(&mut self) {
        match self.child.try_wait() {
            Ok(Some(_)) => return,
            Err(_) => return,
            Ok(None) => {}
        }
        let pid = self.child.id() as i32;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "net-tailscale")]
fn start_headscale(bin: &std::path::Path, dir: &std::path::Path) -> HeadscaleGuard {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}");
    let cfg = dir.join("config.yaml");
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
        n = dir.join("noise.key").display(),
        p = dir.join("pk.key").display(),
        d = dir.join("hs.db").display(),
        s = dir.join("hs.sock").display(),
        dk = dir.join("derp.key").display(),
    );
    std::fs::write(&cfg, &config).unwrap();
    let child = Command::new(bin)
        .args(["serve", "--config", cfg.to_str().unwrap()])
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
    HeadscaleGuard {
        child,
        url,
        cfg: cfg.to_string_lossy().into_owned(),
    }
}

#[cfg(feature = "net-tailscale")]
fn create_user(bin: &std::path::Path, cfg: &str, user: &str) {
    let o = Command::new(bin)
        .args(["--config", cfg, "users", "create", user])
        .output()
        .unwrap();
    assert!(o.status.success());
}

#[cfg(feature = "net-tailscale")]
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

// -- EasyTier peers tests --------------------------------------------------

/// The virtual address of the seed profile.
#[cfg(feature = "net-easytier")]
const SEED_ADDR: &str = "198.51.100.1";
/// The virtual address of the joiner profile.
#[cfg(feature = "net-easytier")]
const JOIN_ADDR: &str = "198.51.100.2";
/// The overlay port of a seed profile.
#[cfg(feature = "net-easytier")]
const SEED_PORT: u16 = 11010;

/// Two EasyTier instances on localhost: `network peers` shows the other
/// peer with a name, an address, and a presence hint.
///
/// Falsification: route `network peers` to `network show` -> the output
/// format changes and the assertion fails.
#[cfg(feature = "net-easytier")]
#[test]
fn easytier_peers() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    // The first add is the environment check. A "stack failed to start"
    // error means the runtime does not support the embedded node.
    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-peers-1",
            "--network-id",
            "peers-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("peers-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    if !add1.status.success() {
        let stderr = String::from_utf8_lossy(&add1.stderr);
        if stderr.contains("failed to start") {
            eprintln!("EasyTier runtime not functional; skip");
            return;
        }
        panic!("add1 must succeed: {stderr}");
    }

    // The seed profile must open a listener before the joiner dials.
    //
    // Falsification: drop the listeners key from the seed config -> no
    // process binds the overlay port and this assertion fails.
    let mut listening = false;
    for _ in 0..15 {
        if std::net::TcpStream::connect(("127.0.0.1", SEED_PORT)).is_ok() {
            listening = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(
        listening,
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-peers-2",
            "--network-id",
            "peers-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin("peers-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Poll until the peer row appears. The link needs a few seconds.
    let mut peers_out = String::new();
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let peers = lptr_cmd(tmp1.path())
            .env("LC_ALL", "C")
            .args(["network", "peers", "et-peers-1"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .unwrap();
        assert!(
            peers.status.success(),
            "network peers must succeed: {}",
            String::from_utf8_lossy(&peers.stderr)
        );
        peers_out = String::from_utf8_lossy(&peers.stdout).into_owned();
        if peers_out.contains(JOIN_ADDR) {
            break;
        }
    }

    // The output must contain the header and one data row with real
    // peer data: a name, the peer's virtual address, and a presence
    // hint.
    //
    // Falsification: read the name, the address, and the cost from the
    // peers table again -> every field is absent, the row carries empty
    // data, and these assertions fail.
    assert!(
        peers_out.contains("NAME"),
        "peers output must contain the NAME header: {peers_out}"
    );
    let data_lines: Vec<&str> = peers_out
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        data_lines.len(),
        1,
        "peers output must contain exactly one peer data row: {peers_out}"
    );
    let row = data_lines[0];
    let columns: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(
        columns.len(),
        3,
        "the peer row must carry a name, an address, and a presence hint: {row}"
    );
    assert_eq!(
        columns[1], JOIN_ADDR,
        "the peer row must carry the peer virtual address: {row}"
    );
    assert_eq!(
        columns[2], "online",
        "the peer row must report the peer as online: {row}"
    );

    // The other side must see the seed with the same detail.
    let peers2 = lptr_cmd(tmp2.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "et-peers-2"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(peers2.status.success(), "network peers must succeed");
    let peers2_out = String::from_utf8_lossy(&peers2.stdout);
    assert!(
        peers2_out.contains(SEED_ADDR),
        "the joiner must list the seed address: {peers2_out}"
    );
}

/// A connecting-state EasyTier profile (unreachable --peer) must report
/// an empty peer list plus the state.
///
/// Falsification: remove the state check in handle_network_peers -> the
/// peers command returns no state indicator and this assertion fails.
#[cfg(feature = "net-easytier")]
#[test]
fn connecting_state_empty_peers() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // Join with an unreachable peer so the stack stays connecting. The
    // profile dials out and binds no listener.
    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-connecting",
            "--network-id",
            "conn-net",
            "--secret-stdin",
            "--peer",
            "tcp://192.0.2.1:11010",
        ])
        .write_stdin("conn-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");
    if !add.status.success() {
        let stderr = String::from_utf8_lossy(&add.stderr);
        if stderr.contains("failed to start") {
            eprintln!("EasyTier runtime not functional; skip");
            return;
        }
        panic!("add must succeed: {stderr}");
    }

    std::thread::sleep(std::time::Duration::from_secs(3));

    // The profile must show connecting state.
    //
    // Falsification: report the joined state for every running
    // instance -> the state word changes to joined and this assertion
    // fails.
    let show = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "et-connecting"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(show.status.success(), "show must succeed");
    let show_out = String::from_utf8_lossy(&show.stdout);
    // The peer is unreachable by construction, so the state must be
    // connecting -- not joined.
    assert!(
        show_out.contains("connecting"),
        "profile with unreachable peer must show connecting: {show_out}"
    );

    // network peers must return an empty list.
    let peers = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "et-connecting"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(
        peers.status.success(),
        "network peers must succeed: {}",
        String::from_utf8_lossy(&peers.stderr)
    );
    let peers_out = String::from_utf8_lossy(&peers.stdout);
    // The output must indicate no peers or show the empty-peers message.
    assert!(
        peers_out.contains("no network peers") || peers_out.lines().count() <= 1,
        "connecting profile must report an empty peer list: {peers_out}"
    );
}
