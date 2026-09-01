#![allow(missing_docs)]
#![cfg(feature = "net-tailscale")]
//! End-to-end tests for the overlay (headscale/tailscale) path.
//!
//! `overlay_discover_and_show` verifies that `network show` returns the
//! joined state with IPs and that `point discover --network` lists the
//! other node.
//!
//! `overlay_pair_and_ping` pairs two services through the overlay with
//! `pair request --network`, runs the card verification, and then pings
//! the paired device over the established channel.

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Shared headscale fixture
// ---------------------------------------------------------------------------

/// A running headscale server with two pre-auth keys.
struct HeadscaleFixture {
    child: Child,
    url: String,
    key1: String,
    key2: String,
    _dir: tempfile::TempDir,
}

impl HeadscaleFixture {
    /// Start a headscale server and create two pre-auth keys.
    ///
    /// Panics when the headscale binary is absent. See
    /// [`common::headscale_bin`] for the lookup rule.
    fn start() -> Self {
        let hs_bin = common::headscale_bin();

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

        let mut child = Command::new(&hs_bin)
            .args(["serve", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("headscale did not start");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let cfg = cfg_path.to_str().unwrap();
        let _ = Command::new(&hs_bin)
            .args(["--config", cfg, "users", "create", "pair-test"])
            .output()
            .unwrap();

        let key1 = create_key(&hs_bin, cfg);
        let key2 = create_key(&hs_bin, cfg);

        HeadscaleFixture {
            child,
            url,
            key1,
            key2,
            _dir: dir,
        }
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Join both services to the headscale tailnet.
fn join_tailnet(tmp1: &std::path::Path, tmp2: &std::path::Path, url: &str, key1: &str, key2: &str) {
    let add1 = lptr_cmd(tmp1)
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "ts-a",
            "--auth-key-stdin",
            "--control-server",
            url,
            "--hostname",
            "node-a",
        ])
        .write_stdin(format!("{key1}\n"))
        .timeout(Duration::from_secs(120))
        .output()
        .unwrap();
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );

    let add2 = lptr_cmd(tmp2)
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "ts-b",
            "--auth-key-stdin",
            "--control-server",
            url,
            "--hostname",
            "node-b",
        ])
        .write_stdin(format!("{key2}\n"))
        .timeout(Duration::from_secs(120))
        .output()
        .unwrap();
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Let the tailnet settle.
    std::thread::sleep(Duration::from_secs(5));
}

/// The budget of the pre-pair wait, in seconds.
#[cfg(target_os = "macos")]
const LOCAL_WAIT_BUDGET_SECS: u64 = 30;

/// The cap on the timeout of one polled command, in seconds.
#[cfg(target_os = "macos")]
const LOCAL_WAIT_POLL_SECS: u64 = 20;

/// The captured result of one polled command.
///
/// The wait keeps the stdout, the stderr, and the exit status. A
/// command can fail for a real reason, such as an IPC error. The panic
/// message then shows that reason, not an empty stdout.
#[cfg(target_os = "macos")]
struct PollOutput {
    stdout: String,
    stderr: String,
    status: String,
}

#[cfg(target_os = "macos")]
impl std::fmt::Display for PollOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "status={} stdout={:?} stderr={:?}",
            self.status, self.stdout, self.stderr
        )
    }
}

/// Run one poll command of the pre-pair wait.
///
/// The timeout is the smaller of the poll cap and the time that is
/// left in the budget. The command therefore never runs past the
/// deadline. Returns `None` when the budget already ended.
///
/// `assert_cmd` kills the child on a timeout and reports the kill
/// signal as the exit status. A spawn failure or a wait failure gives
/// an error instead. Both cases become a `PollOutput` for the
/// diagnostics.
#[cfg(target_os = "macos")]
fn poll_command(
    data_dir: &std::path::Path,
    args: &[&str],
    deadline: std::time::Instant,
) -> Option<PollOutput> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let timeout = remaining.min(Duration::from_secs(LOCAL_WAIT_POLL_SECS));
    match lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(timeout)
        .output()
    {
        Ok(out) => Some(PollOutput {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            status: out.status.to_string(),
        }),
        Err(e) => Some(PollOutput {
            stdout: String::new(),
            stderr: e.to_string(),
            status: format!("no exit status: {e}"),
        }),
    }
}

/// Read the discovery count from a `network local` view.
///
/// The English view prints `Discovery: <n> Point(s) nearby`, or
/// `Discovery: no Point nearby` for an empty cache. The caller sets
/// `LC_ALL=C` to get the English text. Returns `None` when the view
/// holds no discovery line, or when the value starts with no number.
#[cfg(target_os = "macos")]
fn discovery_count(stdout: &str) -> Option<u64> {
    let value = common::detail_field(stdout, "Discovery")?;
    value.split_whitespace().next()?.parse().ok()
}

/// Render the short Device ID of a full Device ID string.
///
/// `point self` prints the full 52-character ID. The POINT column of
/// `point discover` holds the short form. The daemon builds that
/// column with `DeviceId::short`, so this helper parses the string and
/// calls the same method. It panics when the string is no Device ID.
#[cfg(target_os = "macos")]
fn short_device_id(full_id: &str) -> String {
    lptr_identity::DeviceId::parse(full_id)
        .unwrap_or_else(|e| panic!("`point self` must print a full Device ID [{full_id}]: {e}"))
        .short()
}

/// Wait until `data_dir` can dial the Point `short_id` over Local.
///
/// The wait needs two signals in the same round:
///
/// 1. The cache signal. `network local` prints a discovery count. The
///    daemon builds that count from the length of its discovery cache,
///    which only the continuous browser fills. The dial reads the same
///    cache to build its Local candidates. A count of at least 1
///    therefore proves that the cache holds a Local candidate. The
///    count also holds unpaired Points, and this wait runs before the
///    pair.
/// 2. The identity signal. `point discover --network local` runs its
///    own one-shot browse. The first column of the table is POINT.
///    That column holds the short Device ID. A Local candidate fills
///    the column. An overlay candidate leaves it empty, because the
///    overlay gives reachability, never identity. The signal proves
///    that the peer is the Point on the local network.
///
/// One signal alone is too weak. The browse of `point discover` never
/// touches the daemon cache, so its row can appear before the dial can
/// use the cache. The count alone cannot separate the peer from a
/// stale record of another device.
///
/// The wait repeats both commands until both signals hold, or until
/// the budget ends. A budget miss fails the test. It is never a skip.
/// The panic message shows the last stdout, stderr, and exit status of
/// both commands.
///
/// `short_id` must hold the short Device ID of the peer, not the full
/// ID. A full ID never matches the POINT column, so the wait would
/// burn the whole budget. The entry check therefore fails at once on a
/// value of another length.
///
/// The helper runs on macOS only. Bonjour keeps local discovery alive
/// there.
#[cfg(target_os = "macos")]
fn wait_for_local_candidate(data_dir: &std::path::Path, short_id: &str) {
    assert_eq!(
        short_id.len(),
        lptr_identity::device_id::SHORT_LEN,
        "the wait needs the short Device ID, the form of the POINT \
         column: [{short_id}]"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(LOCAL_WAIT_BUDGET_SECS);
    let mut last_local: Option<PollOutput> = None;
    let mut last_discover: Option<PollOutput> = None;

    while std::time::Instant::now() < deadline {
        // The cache signal.
        let Some(local) = poll_command(data_dir, &["network", "local"], deadline) else {
            break;
        };
        let cache_hit = discovery_count(&local.stdout).is_some_and(|count| count >= 1);
        last_local = Some(local);

        // The identity signal. Skip the header row. Match the POINT
        // column of each data row.
        let Some(discover) = poll_command(
            data_dir,
            &["point", "discover", "--network", "local"],
            deadline,
        ) else {
            break;
        };
        let id_hit = discover
            .stdout
            .lines()
            .skip(1)
            .any(|line| line.split_whitespace().next() == Some(short_id));
        last_discover = Some(discover);

        // Accept the two signals only inside the budget. A result that
        // arrives after the deadline is too late.
        if cache_hit && id_hit && std::time::Instant::now() < deadline {
            return;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(500)));
    }

    let local_report = last_local.map_or_else(|| "not run".to_string(), |p| p.to_string());
    let discover_report = last_discover.map_or_else(|| "not run".to_string(), |p| p.to_string());
    panic!(
        "the Local candidate {short_id} must reach the daemon discovery \
         cache and the local browse in {LOCAL_WAIT_BUDGET_SECS} s; \
         last network local: [{local_report}]; \
         last point discover: [{discover_report}]"
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Two services on one tailnet: verify overlay discover and show.
#[test]
fn overlay_discover_and_show() {
    let hs = HeadscaleFixture::start();

    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    join_tailnet(tmp1.path(), tmp2.path(), &hs.url, &hs.key1, &hs.key2);

    // Verify `network show` returns the joined state with IPs.
    let show = lptr_cmd(tmp1.path())
        .args(["network", "show", "ts-a"])
        .timeout(Duration::from_secs(10))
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
        .timeout(Duration::from_secs(10))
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
    // Discovery candidates must not carry Device IDs. Get both
    // services' full and short IDs and assert they are absent.
    let self1 = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    let self2 = lptr_cmd(tmp2.path())
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    let s1_out = String::from_utf8_lossy(&self1.stdout);
    let s2_out = String::from_utf8_lossy(&self2.stdout);
    let ids: Vec<String> = [&s1_out, &s2_out]
        .iter()
        .flat_map(|out| {
            out.lines()
                .filter(|l| l.contains("ID:"))
                .filter_map(|l| l.split_whitespace().last())
                .map(|s| s.to_string())
        })
        .collect();
    // Each service has a short ID; verify the discover output
    // does not contain any of them (data lines only, skip header).
    for line in disc_out.lines().skip(1) {
        for id in &ids {
            assert!(
                !line.contains(id.as_str()),
                "discover candidates must not carry Device IDs; found {id} in: {line}"
            );
        }
    }
}

/// Two services on one tailnet: list the overlay candidates with
/// `point discover --network`, pair via `pair request --network`,
/// complete the card verification, then ping the paired device.
#[test]
fn pair_ping_fixture_tailnet() {
    let hs = HeadscaleFixture::start();

    let tmp_a = tempfile::TempDir::new().unwrap();
    let tmp_b = tempfile::TempDir::new().unwrap();

    // Disable DNS-SD so the ping must use the overlay path. An invalid
    // DBUS_SYSTEM_BUS_ADDRESS prevents avahi-daemon contact. This works
    // on Linux only. Bonjour ignores the variable, so local discovery
    // on macOS stays alive. The final path assertion holds the
    // platform split.
    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    let _svc_a = ServiceProcess::builder(tmp_a.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();
    let _svc_b = ServiceProcess::builder(tmp_b.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();

    join_tailnet(tmp_a.path(), tmp_b.path(), &hs.url, &hs.key1, &hs.key2);

    // Get device IDs from `point self` with LC_ALL=C to fix the label.
    let self_a = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(self_a.status.success(), "point self A must succeed");
    let self_a_out = String::from_utf8_lossy(&self_a.stdout);
    let short_a = self_a_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for A")
        .to_string();

    let self_b = lptr_cmd(tmp_b.path())
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(
        self_b.status.success(),
        "point self B must succeed: {}",
        String::from_utf8_lossy(&self_b.stderr)
    );
    let self_b_out = String::from_utf8_lossy(&self_b.stdout);
    let short_b = self_b_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for B")
        .to_string();

    // Discover the overlay candidates through the joined profile. The
    // result lists address candidates only: a candidate carries no
    // Device ID, because the overlay gives reachability, never
    // identity.
    //
    // Falsification: print the Device ID of a discovery candidate in
    // `lptr/src/commands/point_discover.rs` -> the Device-ID assertion
    // fails.
    let discover = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "discover", "--network", "ts-a"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("discover must run");
    assert!(
        discover.status.success(),
        "discover must succeed: {}",
        String::from_utf8_lossy(&discover.stderr)
    );
    let disc_out = String::from_utf8_lossy(&discover.stdout);
    let disc_rows: Vec<&str> = disc_out
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(
        !disc_rows.is_empty(),
        "discover must list the other node: {disc_out}"
    );
    assert!(
        disc_rows.iter().any(|l| l.contains("100.64.")),
        "a candidate must carry an overlay address: {disc_out}"
    );
    // No candidate may carry a Device ID: neither the full ID nor its
    // short form.
    for id in [&short_a, &short_b] {
        let short = &id[..id.len().min(12)];
        for row in &disc_rows {
            assert!(
                !row.contains(id.as_str()) && !row.contains(short),
                "a discovery candidate must carry no Device ID: [{row}]"
            );
        }
    }

    // Capture the profile ID for ts-a from `network list`.
    let net_list = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(net_list.status.success(), "network list must succeed");
    let net_list_out = String::from_utf8_lossy(&net_list.stdout);
    // The profile ID is the first column on the row that contains
    // "tailscale" (skip the header and the "local" row).
    let profile_id_a = net_list_out
        .lines()
        .find(|l| l.contains("tailscale"))
        .and_then(|l| l.split_whitespace().next())
        .expect("must find a tailscale profile row in network list")
        .to_string();

    // On macOS, Bonjour keeps local discovery alive. B's Local
    // candidate can reach A at any moment. Wait for that candidate
    // before the dial. The wait removes the race between Bonjour
    // discovery and the dial. Without the wait, the active path
    // depends on the arrival time of the mDNS record. Linux runs no
    // wait, because the invalid D-Bus address stops Avahi there.
    // `short_b` holds the full ID that `point self` prints. The POINT
    // column holds the short form, so render it first.
    #[cfg(target_os = "macos")]
    wait_for_local_candidate(tmp_a.path(), &short_device_id(&short_b));

    // Start A's pair request with --network in the background.
    // The accepted CLI form is `pair request --network <name> <peer>`;
    // the positional is the overlay peer candidate (hostname or address).
    let (mut pair_child, pair_rx, pair_err_rx) =
        spawn_pair_request_network(tmp_a.path(), "node-b", "ts-a");

    // Poll access requests on B until the inbound request appears.
    let mut req_id = String::new();
    let poll_end = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < poll_end {
        std::thread::sleep(Duration::from_secs(2));
        let reqs_out = lptr_cmd(tmp_b.path())
            .args(["access", "requests"])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("access requests");
        let text = String::from_utf8_lossy(&reqs_out.stdout);
        if let Some(id) = text
            .lines()
            .find(|l| {
                l.split_whitespace()
                    .next()
                    .map(|w| w.len() == 8 && w.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or(false)
            })
            .and_then(|l| l.split_whitespace().next())
        {
            req_id = id.to_string();
            break;
        }
    }
    if req_id.is_empty() {
        // Collect diagnostics from the pair request process.
        let mut pair_err_lines = Vec::new();
        while let Ok(l) = pair_err_rx.try_recv() {
            pair_err_lines.push(l);
        }
        let exit_status = pair_child.try_wait().ok().flatten();
        panic!(
            "must find a request ID within 30 s; \
             pair request stderr={pair_err_lines:?} exit={exit_status:?}"
        );
    }

    // Spawn B's `access allow` with stdin and stdout piped.
    let mut allow_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp_b.path())
        .env("LC_ALL", "C")
        .args(["access", "allow", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn access allow");

    let allow_stdout = allow_child.stdout.take().expect("allow stdout");
    let (allow_tx, allow_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(allow_stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = allow_tx.send(l);
                }
                Err(_) => break,
            }
        }
    });

    // Read B's card lines from access allow stdout.
    let mut cards: Vec<String> = Vec::new();
    let card_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < card_deadline {
        match allow_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains("Pick") {
                    break;
                }
                if line.starts_with("1)") || line.starts_with("2)") || line.starts_with("3)") {
                    cards.push(line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert_eq!(cards.len(), 3, "must read exactly 3 card lines from B");

    // Read A's pair request stdout. The overlay path prints a
    // `peer: <id>` line before the emoji triple. Capture both.
    let mut peer_id_line = String::new();
    let triple_line = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut found = String::new();
        while std::time::Instant::now() < deadline {
            match pair_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(l) if l.starts_with("peer:") => {
                    peer_id_line = l;
                    continue;
                }
                Ok(l) if !l.trim().is_empty() => {
                    found = l;
                    break;
                }
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        found
    };
    assert!(
        !triple_line.is_empty(),
        "must read the triple line from A's pair request stdout"
    );
    // The overlay path must show the learned Device ID before the triple.
    assert!(
        !peer_id_line.is_empty(),
        "must read the peer: line from A's pair request stdout"
    );

    // Match the triple against the three cards.
    let triple_body = extract_emoji_body(&triple_line);
    let mut correct_pick: Option<usize> = None;
    for (i, card_line) in cards.iter().enumerate() {
        let card_body = extract_emoji_body(card_line);
        if card_body == triple_body {
            correct_pick = Some(i + 1); // 1-based
            break;
        }
    }
    let pick = correct_pick.unwrap_or_else(|| {
        panic!(
            "no card matches the triple; triple=[{triple_body}] cards={:?}",
            cards
                .iter()
                .map(|c| extract_emoji_body(c))
                .collect::<Vec<_>>()
        )
    });

    // Write the correct pick to B's access allow stdin.
    if let Some(ref mut stdin) = allow_child.stdin {
        writeln!(stdin, "{pick}").expect("write pick to stdin");
    }
    drop(allow_child.stdin.take());

    // Wait for both processes to finish.
    let allow_out = allow_child.wait_with_output().expect("wait access allow");
    let allow_stderr = String::from_utf8_lossy(&allow_out.stderr);
    let pair_status = pair_child.wait().expect("wait pair request");

    assert!(
        allow_out.status.success(),
        "access allow must succeed; stderr=[{allow_stderr}]"
    );
    assert!(
        pair_status.success(),
        "pair request must succeed; exit={pair_status}"
    );

    // Verify both trust stores hold the peer.
    std::thread::sleep(Duration::from_secs(1));

    let status_a = lptr_cmd(tmp_a.path())
        .args(["status", "--json"])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("status A");
    let sa = String::from_utf8_lossy(&status_a.stdout);
    assert!(
        sa.contains("\"paired\":1") || sa.contains("\"paired\": 1"),
        "A must show paired 1; got: {sa}"
    );

    let status_b = lptr_cmd(tmp_b.path())
        .args(["status", "--json"])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("status B");
    let sb = String::from_utf8_lossy(&status_b.stdout);
    assert!(
        sb.contains("\"paired\":1") || sb.contains("\"paired\": 1"),
        "B must show paired 1; got: {sb}"
    );

    // Ping B from A over the paired channel. Run in the background so
    // the session stays alive while we query `point paths` on both.
    let ping_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["point", "ping", &short_b])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn point ping");

    // Wait for the first probe to arrive so the session is established.
    std::thread::sleep(Duration::from_secs(3));

    // Query `point paths` on A (initiator) while the session is live.
    let paths = lptr_cmd(tmp_a.path())
        .args(["point", "paths", &short_b])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("point paths");
    assert!(
        paths.status.success(),
        "point paths must succeed; stderr=[{}]",
        String::from_utf8_lossy(&paths.stderr)
    );
    let paths_out = String::from_utf8_lossy(&paths.stdout);
    assert!(
        paths_out.contains("100.64"),
        "point paths must list an overlay address: {paths_out}"
    );
    // The overlay row must contain the profile ID captured from
    // network list.
    let overlay_line = paths_out
        .lines()
        .find(|l| l.contains("100.64"))
        .unwrap_or_else(|| panic!("must find an overlay path line: {paths_out}"));
    assert!(
        overlay_line.contains(&profile_id_a),
        "the overlay row must contain profile ID {profile_id_a}: [{overlay_line}]"
    );

    // The active path is platform-dependent. The invalid
    // DBUS_SYSTEM_BUS_ADDRESS silences Avahi, not Bonjour. On Linux
    // local discovery stops, so the overlay path is the only path. On
    // macOS local discovery stays alive, and the preferred Local
    // candidate wins. The wait before the pair step makes that winner
    // deterministic: A holds B's Local candidate before the dial.
    // Overlay discovery, pairing, and ping run the same way on both
    // platforms.
    // Falsification: remove the active-marker logic in the paths
    // handler -> the * disappears and the assertion fails.
    #[cfg(target_os = "linux")]
    {
        // With DNS-SD disabled, no Local row must appear.
        assert!(
            !paths_out.contains("local"),
            "point paths must not list a local path when DNS-SD is disabled: {paths_out}"
        );
        // The overlay row must carry the * active marker.
        assert!(
            overlay_line.starts_with('*'),
            "the overlay row must carry the * active marker: [{overlay_line}]"
        );
    }
    #[cfg(target_os = "macos")]
    {
        // The Local path wins by the path preference rule.
        let active_line = paths_out
            .lines()
            .find(|l| l.starts_with('*'))
            .unwrap_or_else(|| panic!("must find an active path line: {paths_out}"));
        assert!(
            active_line.contains("local"),
            "the local row must be the active path: [{active_line}]"
        );
    }

    // Query `point paths` on B (the acceptor) while the inbound session
    // from A is alive. This exercises the inbound set_connected_via path.
    let paths_b = lptr_cmd(tmp_b.path())
        .args(["point", "paths", &short_a])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("point paths B");
    assert!(
        paths_b.status.success(),
        "point paths B must succeed; stderr=[{}]",
        String::from_utf8_lossy(&paths_b.stderr)
    );
    let paths_b_out = String::from_utf8_lossy(&paths_b.stdout);
    // The active row on B follows the same platform rule as on A: the
    // inbound session arrives on the path that A selected.
    #[cfg(target_os = "linux")]
    {
        // The inbound session row carries the profile ID. Find the row
        // that starts with * (active marker) and contains "tailscale".
        let overlay_line_b = paths_b_out
            .lines()
            .find(|l| l.starts_with('*') && l.contains("tailscale"))
            .unwrap_or_else(|| panic!("B must find an active overlay path line: {paths_b_out}"));
        assert!(
            overlay_line_b.starts_with('*'),
            "B's overlay row must carry the * active marker: [{overlay_line_b}]"
        );
    }
    #[cfg(target_os = "macos")]
    {
        // A dialed over the Local path, so B's Local row is active.
        let active_line_b = paths_b_out
            .lines()
            .find(|l| l.starts_with('*'))
            .unwrap_or_else(|| panic!("B must find an active path line: {paths_b_out}"));
        assert!(
            active_line_b.contains("local"),
            "B's local row must be the active path: [{active_line_b}]"
        );
    }

    // Wait for the ping to finish.
    let ping_out = ping_child.wait_with_output().expect("ping wait");
    assert!(
        ping_out.status.success(),
        "ping must succeed; stdout=[{}] stderr=[{}]",
        String::from_utf8_lossy(&ping_out.stdout),
        String::from_utf8_lossy(&ping_out.stderr)
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract the emoji body from a triple line or a card line.
///
/// A triple line is `emoji1 name1   emoji2 name2   emoji3 name3 - 30s`.
/// A card line is `N) emoji1 name1   emoji2 name2   emoji3 name3`.
/// This function returns the `emoji1 name1   emoji2 name2   emoji3 name3`
/// part with leading/trailing whitespace stripped.
fn extract_emoji_body(line: &str) -> String {
    let s = line.trim();
    // Strip card prefix `N) `
    let s = if s.len() > 2 && s.as_bytes()[1] == b')' {
        s[2..].trim_start()
    } else {
        s
    };
    // Strip triple suffix ` - Ns`
    let s = if let Some(idx) = s.rfind(" - ") {
        let after = &s[idx + 3..];
        if after.ends_with('s') && after[..after.len() - 1].parse::<u64>().is_ok() {
            &s[..idx]
        } else {
            s
        }
    } else {
        s
    };
    s.trim().to_string()
}

/// Spawn `lptr pair request` with `--network` and piped stdout/stderr readers.
fn spawn_pair_request_network(
    data_dir: &std::path::Path,
    target: &str,
    network: &str,
) -> (Child, mpsc::Receiver<String>, mpsc::Receiver<String>) {
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .args(["pair", "request", target, "--network", network])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pair request with --network");
    let stdout = child.stdout.take().expect("pair request stdout");
    let stderr = child.stderr.take().expect("pair request stderr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = tx.send(l);
                }
                Err(_) => break,
            }
        }
    });
    let (err_tx, err_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = err_tx.send(l);
                }
                Err(_) => break,
            }
        }
    });
    (child, rx, err_rx)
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
