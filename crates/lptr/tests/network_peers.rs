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
        5,
        "the peer row must carry a name, an address, a presence hint, and two path cells: {}",
        rows[0]
    );
    // A Tailscale node gives no path yet, so both path cells read a dash.
    assert_eq!(
        columns[3..],
        ["-", "-"],
        "the PATH and LATENCY cells of a Tailscale row: {}",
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
         disable_check_updates: true\n\
         noise:\n  private_key_path: {n}\nprivate_key_path: {p}\n\
         database:\n  type: sqlite3\n  sqlite:\n    path: {d}\n\
         unix_socket: {s}\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
         ip_allocation:\n  type: sequential\nlog:\n  level: warn\n\
         dns:\n  base_domain: test.local\n  magic_dns: false\n  override_local_dns: false\n\
         \x20 nameservers:\n    global: []\n\
         derp:\n  server:\n    enabled: true\n    region_id: 999\n    region_code: test\n\
         \x20   region_name: Test\n    stun_listen_addr: 127.0.0.1:0\n\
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

#[cfg(feature = "net-easytier")]
use common::easytier::{JOIN_ADDR, SEED_ADDR, seed_port, wait_for_listener};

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
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {}",
        seed_port()
    );

    let peer_url = format!("tcp://127.0.0.1:{}", seed_port());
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
    assert!(
        columns.len() >= 5,
        "the peer row must carry a name, an address, a presence hint, a path, and a latency: {row}"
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

    let peer_url = format!("tcp://127.0.0.1:{}", seed_port());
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
    // joining -- not joined.
    assert!(
        show_out.contains("joining"),
        "profile with unreachable peer must show joining: {show_out}"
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
        Some("joining"),
        "the empty peer list must carry the joining state: {peers_out}"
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

/// The network ID and the secret of the path cases.
#[cfg(feature = "net-easytier")]
const PATH_NETWORK: (&str, &str) = ("path-net", "path-secret");

/// Start a seed and one joiner toward it on the lane port.
///
/// The seed runs in `seed_dir` as `n` at the seed address. The joiner
/// runs in `join_dir` as `n` at the join address.
#[cfg(feature = "net-easytier")]
fn start_seed_and_joiner(
    seed_dir: &std::path::Path,
    join_dir: &std::path::Path,
) -> (ServiceProcess, ServiceProcess) {
    let seed = ServiceProcess::start(seed_dir);
    let joiner = ServiceProcess::start(join_dir);
    let (network_id, secret) = PATH_NETWORK;
    common::easytier::add_profile(seed_dir, "n", network_id, secret, SEED_ADDR, &[]);
    assert!(wait_for_listener(15), "the seed must open the listener");
    let seed_url = common::easytier::seed_url();
    common::easytier::add_profile(join_dir, "n", network_id, secret, JOIN_ADDR, &[&seed_url]);
    (seed, joiner)
}

/// The JSON rows of `network peers n --json` in one data folder.
#[cfg(feature = "net-easytier")]
fn peers_json_rows(data_dir: &std::path::Path) -> Vec<serde_json::Value> {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["network", "peers", "n", "--json"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("network peers must run");
    assert!(
        output.status.success(),
        "network peers --json must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("a JSON document");
    document["peers"].as_array().cloned().unwrap_or_default()
}

/// Poll the JSON rows of one data folder until one row of `address`
/// meets `ready`, inside `secs` seconds. Returns that row, or the last
/// row of the address.
#[cfg(feature = "net-easytier")]
fn wait_for_row(
    data_dir: &std::path::Path,
    address: &str,
    secs: u64,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> Option<serde_json::Value> {
    let mut last = None;
    for _ in 0..secs {
        let row = peers_json_rows(data_dir)
            .into_iter()
            .find(|row| row["address"] == address);
        if let Some(row) = row {
            if ready(&row) {
                return Some(row);
            }
            last = Some(row);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    last
}

/// The LAN peer of a seed is direct, with an integer latency.
///
/// A seed and a joiner run on this host. Within 30 s the table of the
/// seed shows the joiner with PATH `direct` and an integer LATENCY. The
/// JSON row carries `"path":"direct"`, `"relay":null`, and an integer
/// `latency_ms`. The row keeps the keys of the baseline beside the
/// three new keys, and its key stays the address.
///
/// Falsification: return `PathKind::Relay` for every hop count in
/// `PathKind::of_cost` of `lptr-transport/src/stack.rs`. The path
/// assertions go RED.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_easytier_peers_show_a_direct_path() {
    let seed_dir = tempfile::TempDir::new().unwrap();
    let join_dir = tempfile::TempDir::new().unwrap();
    let _services = start_seed_and_joiner(seed_dir.path(), join_dir.path());

    let row = wait_for_row(seed_dir.path(), JOIN_ADDR, 30, |row| {
        row["latency_ms"].is_u64()
    })
    .expect("the seed lists the joiner");
    eprintln!("the row of the joiner on the seed: {row}");
    assert_eq!(row["path"], "direct", "{row}");
    assert_eq!(row["relay"], serde_json::Value::Null, "{row}");
    assert!(row["latency_ms"].is_u64(), "an integer latency: {row}");
    let mut keys: Vec<&str> = row
        .as_object()
        .expect("a row object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["address", "latency_ms", "name", "path", "presence", "relay"],
        "the baseline keys and the three new keys: {row}"
    );

    let table = lptr_cmd(seed_dir.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", "n"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("network peers must run");
    let text = String::from_utf8_lossy(&table.stdout).into_owned();
    let header = text
        .lines()
        .find(|line| line.starts_with("NAME"))
        .unwrap_or_else(|| panic!("the column header: {text}"));
    let header_columns: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        header_columns,
        ["NAME", "ADDRESS", "PRESENCE", "PATH", "LATENCY"],
        "{text}"
    );
    let line = peer_rows(&text)
        .into_iter()
        .find(|line| line.contains(JOIN_ADDR))
        .unwrap_or_else(|| panic!("the joiner row: {text}"));
    let cells: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(cells[3], "direct", "the PATH cell: {line}");
    assert!(
        cells[4].parse::<u32>().is_ok() && cells.len() == 5,
        "the LATENCY cell holds the bare whole milliseconds: {line}"
    );
}

/// A third node relays two joiners that open no direct connection.
///
/// A seed A and two joiners B and C toward A run on this host. B and C
/// set `LPTR_TEST_EASYTIER_DISABLE_P2P=1` (the flag default is
/// `disable_p2p = false`, `toml.rs:42` of the vendored core). Within
/// 30 s the JSON row of C on B carries `"path":"relay"`. Its relay is
/// the host name of A, and its `latency_ms` is an integer. The row of A reads
/// `direct`. All three nodes run on this host, so the host name of A is
/// the host name of this host.
///
/// Falsification: read the relay name from the route itself, not from
/// its next hop, in `peers_from_info` of
/// `lptr-transport/src/easytier.rs`. The relay then names C. Both run
/// here, so that mutant names the same host. The path kind is the
/// strong clause: return `PathKind::Direct` in `PathKind::of_cost`, and
/// the path assertion goes RED.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_easytier_peers_show_a_relay_path() {
    let seed_dir = tempfile::TempDir::new().unwrap();
    let b_dir = tempfile::TempDir::new().unwrap();
    let c_dir = tempfile::TempDir::new().unwrap();
    let _seed = ServiceProcess::start(seed_dir.path());
    let _b = ServiceProcess::builder(b_dir.path())
        .env("LPTR_TEST_EASYTIER_DISABLE_P2P", "1")
        .start();
    let _c = ServiceProcess::builder(c_dir.path())
        .env("LPTR_TEST_EASYTIER_DISABLE_P2P", "1")
        .start();
    let (network_id, secret) = PATH_NETWORK;
    common::easytier::add_profile(seed_dir.path(), "n", network_id, secret, SEED_ADDR, &[]);
    assert!(wait_for_listener(15), "the seed must open the listener");
    let seed_url = common::easytier::seed_url();
    common::easytier::add_profile(
        b_dir.path(),
        "n",
        network_id,
        secret,
        JOIN_ADDR,
        &[&seed_url],
    );
    common::easytier::add_profile(
        c_dir.path(),
        "n",
        network_id,
        secret,
        common::easytier::THIRD_ADDR,
        &[&seed_url],
    );

    let host_name = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .expect("the test host must have a readable hostname");
    let relayed = wait_for_row(b_dir.path(), common::easytier::THIRD_ADDR, 30, |row| {
        row["path"] == "relay" && row["latency_ms"].is_u64()
    })
    .expect("B lists C");
    eprintln!("the row of C on B: {relayed}");
    assert_eq!(relayed["path"], "relay", "C is relayed: {relayed}");
    assert_eq!(
        relayed["relay"].as_str(),
        Some(host_name.as_str()),
        "the relay is A: {relayed}"
    );
    assert!(
        relayed["latency_ms"].is_u64(),
        "an integer latency: {relayed}"
    );
    let seed_row = peers_json_rows(b_dir.path())
        .into_iter()
        .find(|row| row["address"] == SEED_ADDR)
        .expect("B lists A");
    assert_eq!(seed_row["path"], "direct", "A is direct: {seed_row}");
}

/// One JSON line of a watch.
#[cfg(feature = "net-easytier")]
fn watch_line(line: &str) -> serde_json::Value {
    serde_json::from_str(line).unwrap_or_else(|_| panic!("a JSON line: {line}"))
}

/// The watch of the joiner sees `down`, `up`, and `reconnect`.
///
/// After `down` the watch prints the seed row `removed` and then the
/// `state` line with `stopped`. After `up` it prints a `state` line and
/// the seed row `added` within 30 s, in either order. After `reconnect`
/// it prints
/// `removed` and then `added` for the seed row. The watch prints no
/// `updated` line: the path stays direct, and a latency change alone
/// prints nothing.
///
/// The seed row of the snapshot and of each `added` line carries an
/// integer `latency_ms`, the live value of `network peers`.
///
/// Falsification: drop the publish of the empty peer set in
/// `close_profile_stack` of `lptr-daemon/src/lib.rs`. The `removed`
/// line after `down` never comes, and the wait goes RED. Send the
/// notice rows alone in `follow_notices` of
/// `lptr-transport/src/easytier.rs`. The `added` row then has no
/// latency, and the latency assertion goes RED.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_easytier_peers_watch_sees_down_and_reconnect() {
    use std::time::Duration;
    let seed_dir = tempfile::TempDir::new().unwrap();
    let join_dir = tempfile::TempDir::new().unwrap();
    let _services = start_seed_and_joiner(seed_dir.path(), join_dir.path());
    wait_for_row(join_dir.path(), SEED_ADDR, 30, |_| true).expect("the joiner lists the seed");

    let mut watch = common::watch::WatchChild::spawn(
        join_dir.path(),
        &["network", "peers", "n", "--watch", "--json"],
        "C",
    );
    let snapshot = watch_line(&watch.next(Duration::from_secs(30)).1);
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    let measured = |row: &serde_json::Value| row["latency_ms"].is_u64();
    let seed_row = snapshot["peers"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["address"] == SEED_ADDR))
        .unwrap_or_else(|| panic!("the seed row of the snapshot: {snapshot}"));
    assert!(
        measured(seed_row),
        "the snapshot row carries an integer latency: {snapshot}"
    );
    let mut lines = Vec::new();
    let mut until = |watch: &mut common::watch::WatchChild,
                     want: &dyn Fn(&serde_json::Value) -> bool|
     -> serde_json::Value {
        loop {
            let (_, line) = watch.next(Duration::from_secs(30));
            let value = watch_line(&line);
            lines.push(value.clone());
            if want(&value) {
                return value;
            }
        }
    };
    let row_of = |kind: &'static str| {
        move |value: &serde_json::Value| {
            value["kind"] == kind && value["row"]["address"] == SEED_ADDR
        }
    };
    let state_of = |state: &'static str| {
        move |value: &serde_json::Value| value["field"] == "state" && value["value"] == state
    };

    let down = common::easytier::network_command(join_dir.path(), &["down", "n"]);
    assert!(down.status.success(), "the down must succeed");
    until(&mut watch, &row_of("removed"));
    let stopped = until(&mut watch, &|value| value["field"] == "state");
    assert!(
        state_of("stopped")(&stopped),
        "the state line after the removed row: {stopped}"
    );

    // The view gives the rows of one report before its state line.
    let up = common::easytier::network_command(join_dir.path(), &["up", "n"]);
    assert!(up.status.success(), "the up must succeed");
    let mut state_seen = None;
    let mut added_seen = None;
    while state_seen.is_none() || added_seen.is_none() {
        let value = until(&mut watch, &|value| {
            value["field"] == "state" || row_of("added")(value)
        });
        if value["field"] == "state" {
            state_seen = Some(value);
        } else {
            added_seen = Some(value);
        }
    }
    let state = state_seen.expect("a state line after the up");
    let added = added_seen.expect("the added row after the up");
    assert!(
        measured(&added["row"]),
        "the added row after the up carries an integer latency: {added}"
    );
    assert_ne!(
        state["value"], "stopped",
        "a new state after the up: {state}"
    );

    let reconnect = common::easytier::network_command(join_dir.path(), &["reconnect", "n"]);
    assert!(reconnect.status.success(), "the reconnect must succeed");
    until(&mut watch, &row_of("removed"));
    let added = until(&mut watch, &row_of("added"));
    assert!(
        measured(&added["row"]),
        "the added row after the reconnect carries an integer latency: {added}"
    );

    while let Some((_, line)) = watch.try_next(Duration::from_secs(2)) {
        lines.push(watch_line(&line));
    }
    let updated: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|value| value["kind"] == "updated")
        .collect();
    assert!(updated.is_empty(), "no updated line: {updated:?}");
    let field = |value: &serde_json::Value| value["field"] == "state";
    let row = |value: &serde_json::Value| value["row"]["address"] == SEED_ADDR;
    assert!(
        lines.iter().any(field) && lines.iter().any(row),
        "the lines hold the state and the rows: {lines:?}"
    );
}

/// The peers of a Tailscale profile show the path of each peer.
///
/// The Controller pings the Target over the tailnet. Within 45 s the
/// Target row carries PATH `direct` or `relay test` and LATENCY `-`.
/// `test` is the embedded DERP region of the fixture. The JSON row carries `path`
/// `direct` or `relay`, `relay` null or `test`, and `latency_ms` null.
///
/// Falsification: drop the path of `peers_from_status` in
/// `lptr-transport/src/tailscale.rs`. The PATH cell reads `-`, and the
/// path assertion goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
fn lan_tailscale_peers_show_the_path() {
    let linked = common::headscale::LinkedNodes::start();
    let ping = lptr_cmd(linked.controller())
        .env("LC_ALL", "C")
        .args(["point", "ping", "--network", "t", &linked.target_short])
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("the ping must run");
    assert!(
        ping.status.success(),
        "the ping: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    let peers = lptr_cmd(linked.controller())
        .env("LC_ALL", "C")
        .args(["network", "peers", "t"])
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("peers must run");
    let text = String::from_utf8_lossy(&peers.stdout).into_owned();
    let row = peer_rows(&text)
        .into_iter()
        .find(|row| row.contains(&linked.target_address))
        .unwrap_or_else(|| panic!("the Target row: {text}"));
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells.last(), Some(&"-"), "LATENCY reads -: {row}");
    let path = cells[3..cells.len() - 1].join(" ");
    assert!(
        path == "direct" || path == "relay test",
        "PATH reads direct or relay test: {row}"
    );
    let json = lptr_cmd(linked.controller())
        .env("LC_ALL", "C")
        .args(["network", "peers", "t", "--json"])
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("peers must run");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    let row = value["peers"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["address"] == linked.target_address.as_str())
        })
        .unwrap_or_else(|| panic!("the Target row: {value}"))
        .clone();
    assert!(
        (row["path"] == "direct" && row["relay"].is_null())
            || (row["path"] == "relay" && row["relay"] == "test"),
        "the path fields: {row}"
    );
    assert!(row["latency_ms"].is_null(), "no latency: {row}");
}
