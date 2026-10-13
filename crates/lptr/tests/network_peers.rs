#![allow(missing_docs)]
#![cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
//! CLI tests for `lptr network peers` and error flows for
//! `lptr network show` and `lptr network peers`.

mod common;

use common::{ServiceProcess, detail_field, lptr_cmd};

#[cfg(feature = "net-tailscale")]
use std::process::{Command, Stdio};

/// The label that names the rows of the peers list.
const PEERS_LABEL: &str = "Network Peers";

/// Return the data rows of a peers table.
///
/// The rows follow the column header, which starts with the NAME
/// column. Returns an empty list when the output holds no header.
fn peer_rows(peers_out: &str) -> Vec<&str> {
    let lines: Vec<&str> = peers_out.lines().collect();
    let Some(header) = lines.iter().position(|l| l.starts_with("NAME")) else {
        return Vec::new();
    };
    lines[header + 1..]
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect()
}

/// Two services on one headscale tailnet can see each other through
/// `network peers` (not `network show`). The list carries the Network
/// Peers label, the NAME column, and one row with the peer name, the
/// overlay address, and a presence hint. The word Point appears
/// nowhere.
///
/// Falsification: print the Point label in place of the Network Peers
/// label in `lptr/src/commands/network.rs` -> the label assertion and
/// the no-Point assertion both fail.
#[cfg(feature = "net-tailscale")]
#[test]
fn lan_tailscale_peers() {
    let hs_bin = common::headscale_bin();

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
    // The list must carry the Network Peers label and the NAME column.
    assert!(
        peers_out.contains(PEERS_LABEL),
        "the peers list must carry the {PEERS_LABEL} label: {peers_out}"
    );
    assert!(
        peers_out.contains("NAME"),
        "the peers list must carry the NAME column: {peers_out}"
    );
    // The state line must report the joined profile.
    assert_eq!(
        detail_field(&peers_out, "State").as_deref(),
        Some("joined"),
        "the peers list must carry the profile state: {peers_out}"
    );
    // Exactly one row, with the peer name, the overlay address, and a
    // presence hint.
    let rows = peer_rows(&peers_out);
    assert_eq!(
        rows.len(),
        1,
        "the peers list must hold exactly one row: {peers_out}"
    );
    let columns: Vec<&str> = rows[0].split_whitespace().collect();
    assert_eq!(
        columns.len(),
        3,
        "the peer row must carry a name, an address, and a presence hint: {}",
        rows[0]
    );
    assert_eq!(
        columns[0], "peer2",
        "the NAME column must carry the peer hostname: {}",
        rows[0]
    );
    assert!(
        columns[1].starts_with("100.64."),
        "the peer row must carry the overlay address: {}",
        rows[0]
    );
    assert!(
        matches!(columns[2], "online" | "idle" | "offline"),
        "the peer row must carry a presence hint: {}",
        rows[0]
    );
    // A Network Peer is no Point: the word must appear nowhere.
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
    /// The facts of the server for the fixture log.
    tracked: common::fixture_log::Tracked,
}

#[cfg(feature = "net-tailscale")]
impl HeadscaleGuard {
    /// End the server and reap it. The answer is the observed end.
    fn stop(&mut self) -> common::fixture_log::End {
        use common::fixture_log::End;
        match self.child.try_wait() {
            Ok(Some(status)) => return End::of(status),
            Err(_) => return End::Unobserved,
            Ok(None) => {}
        }
        let pid = self.child.id() as i32;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return End::of(status),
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
        End::of_wait(self.child.wait())
    }
}

#[cfg(feature = "net-tailscale")]
impl Drop for HeadscaleGuard {
    fn drop(&mut self) {
        let end = self.stop();
        self.tracked.log_stop(end);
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
    let mut command = Command::new(bin);
    command
        .args(["serve", "--config", cfg.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().unwrap();
    let tracked = common::fixture_log::Tracked::child(&command, &child)
        .listen(format!("127.0.0.1:{port}"))
        .config(&cfg);
    tracked.log_start();
    // The guard owns the server from here on, so a failed start below
    // ends it through the drop.
    let guard = HeadscaleGuard {
        child,
        url,
        cfg: cfg.to_string_lossy().into_owned(),
        tracked,
    };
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
    guard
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
///
/// The value matches the listener port of the embedded stack. It is
/// not the EasyTier default port 11010, which a local EasyTier tool
/// can already own on a validation host.
#[cfg(feature = "net-easytier")]
const SEED_PORT: u16 = 21010;

/// Two EasyTier instances on localhost: `network peers` shows the
/// Network Peers label, the NAME column, and the other peer with a
/// name, an address, and a presence hint. The word Point appears
/// nowhere.
///
/// Falsification: print the Point label in place of the Network Peers
/// label in `lptr/src/commands/network.rs` -> the label assertion and
/// the no-Point assertion both fail.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_easytier_peers() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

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
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );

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

    // The output must carry the Network Peers label, the state, the
    // column header, and one data row with real peer data: a name, the
    // peer's virtual address, and a presence hint.
    //
    // Falsification: read the name, the address, and the cost from the
    // peers table again -> every field is absent, the row carries empty
    // data, and these assertions fail.
    assert!(
        peers_out.contains(PEERS_LABEL),
        "the peers list must carry the {PEERS_LABEL} label: {peers_out}"
    );
    assert!(
        peers_out.contains("NAME"),
        "peers output must contain the NAME header: {peers_out}"
    );
    assert_eq!(
        detail_field(&peers_out, "State").as_deref(),
        Some("joined"),
        "the peers list must carry the profile state: {peers_out}"
    );
    let data_lines = peer_rows(&peers_out);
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
    // Both instances run on this host, so the NAME column must carry
    // the host name.
    let host_name = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .expect("the test host must have a readable hostname");
    assert_eq!(
        columns[0], host_name,
        "the NAME column must carry the peer host name: {row}"
    );
    assert_eq!(
        columns[1], JOIN_ADDR,
        "the peer row must carry the peer virtual address: {row}"
    );
    assert_eq!(
        columns[2], "online",
        "the peer row must report the peer as online: {row}"
    );
    // A Network Peer is no Point: the word must appear nowhere.
    assert!(
        !peers_out.to_lowercase().contains("point"),
        "peers output must not mention Point: {peers_out}"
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

/// Run `lptr <args>` with one line on stdin and require exit 0.
#[cfg(feature = "net-easytier")]
fn run_ok(dir: &std::path::Path, args: &[&str], stdin: &str) {
    let out = lptr_cmd(dir)
        .args(args)
        .write_stdin(stdin)
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the command must run");
    assert!(
        out.status.success(),
        "{args:?} must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The kind and the address of one row line of a JSON watch, or
/// `None` for another line.
#[cfg(feature = "net-easytier")]
fn row_change(line: &str) -> Option<(String, String)> {
    let value: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
    assert_eq!(value["event"], "change", "a change line: {line}");
    let kind = value["kind"].as_str()?;
    let address = value["row"]["address"].as_str()?;
    Some((kind.to_string(), address.to_string()))
}

/// `network peers --watch` on an EasyTier seed shows a joiner `added`
/// once and `removed` once, by its address. The joiner leaves when its
/// Service stops. The rows follow the peer notices of the embedded
/// node. No line comes after the leave.
///
/// Falsification: drop the route notice from the route table rebuild of
/// the vendored core. The `added` line never comes.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_easytier_peers_watch() {
    use std::time::Duration;
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let svc2 = ServiceProcess::start(tmp2.path());
    run_ok(
        tmp1.path(),
        &[
            "network",
            "add",
            "easytier",
            "--name",
            "et-watch-1",
            "--network-id",
            "watch-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ],
        "watch-secret\n",
    );
    let mut watch = common::watch::WatchChild::spawn(
        tmp1.path(),
        &["network", "peers", "et-watch-1", "--watch", "--json"],
        "C",
    );
    let snapshot: serde_json::Value =
        serde_json::from_str(&watch.next(Duration::from_secs(30)).1).expect("a JSON line");
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    assert_eq!(snapshot["peers"], serde_json::json!([]), "{snapshot}");

    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    run_ok(
        tmp2.path(),
        &[
            "network",
            "add",
            "easytier",
            "--name",
            "et-watch-2",
            "--network-id",
            "watch-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ],
        "watch-secret\n",
    );
    let mut rows = Vec::new();
    let mut until_row = |watch: &mut common::watch::WatchChild, kind: &str| loop {
        let (_, line) = watch.next(Duration::from_secs(30));
        if let Some(row) = row_change(&line) {
            let done = row.0 == kind && row.1 == JOIN_ADDR;
            rows.push(row);
            if done {
                return;
            }
        }
    };
    until_row(&mut watch, "added");
    // The joiner leaves with its Service. The CLI has no command that
    // takes a profile down.
    drop(svc2);
    until_row(&mut watch, "removed");
    // A quiet watch: no more line for the joiner.
    while let Some((_, line)) = watch.try_next(Duration::from_secs(2)) {
        if let Some(row) = row_change(&line) {
            rows.push(row);
        }
    }
    assert_eq!(
        rows,
        [
            ("added".to_string(), JOIN_ADDR.to_string()),
            ("removed".to_string(), JOIN_ADDR.to_string()),
        ],
        "one added and one removed line; seen {:?}",
        watch.seen
    );
}

/// A connecting-state EasyTier profile (unreachable --peer) must report
/// an empty peer list plus the connecting state, in `network show` and
/// in the peers output itself.
///
/// Falsification: make EasytierNode::state_sync return
/// `StackState::Joined` for every snapshot -> both outputs print
/// "joined" and the connecting assertions fail.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_connecting_state_empty_peers() {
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
            "tcp://192.0.2.1:21010",
        ])
        .write_stdin("conn-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");
    assert!(
        add.status.success(),
        "add must succeed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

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

    // network peers must return an empty list together with the state.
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
    assert!(
        peers_out.contains(PEERS_LABEL),
        "the peers list must carry the {PEERS_LABEL} label: {peers_out}"
    );
    // The empty list must carry the state, so the user reads the
    // reason for the empty list in the same output.
    assert_eq!(
        detail_field(&peers_out, "State").as_deref(),
        Some("connecting"),
        "the empty peer list must carry the connecting state: {peers_out}"
    );
    assert!(
        peers_out.contains("no network peers"),
        "connecting profile must report an empty peer list: {peers_out}"
    );
    assert!(
        peer_rows(&peers_out).is_empty(),
        "connecting profile must show no peer row: {peers_out}"
    );
}
