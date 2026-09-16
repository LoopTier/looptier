#![allow(missing_docs)]
#![cfg(feature = "net-tailscale")]
//! End-to-end tests for the overlay (headscale/tailscale) path.
//!
//! `overlay_discover_and_show` verifies that `network show` returns the
//! joined state with IPs and that `point discover --network` lists the
//! other node.
//!
//! `overlay_link_and_ping` links two services through the overlay with
//! `control request --network`, runs the card verification, and then pings
//! the linked device over the established channel.

mod common;

use common::headscale::{HeadscaleFixture, join_one, join_tailnet};
use common::{SeededMarker, ServiceProcess, lptr_cmd, write_identity, write_seeded_record};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// The budget of the pre-link wait, in seconds.
#[cfg(target_os = "macos")]
const LOCAL_WAIT_BUDGET_SECS: u64 = 30;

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

/// Wait until `service` can dial the Point `short_id` over Local.
///
/// The service prints `discovered: <short id>` on stderr the first time
/// an identity enters its discovery cache. Only the continuous browser
/// fills that cache, and the dial reads the same cache to build its
/// Local candidates. The line is therefore the exact event that the
/// wait needs: it names the peer, and it proves that the dial can use
/// the peer.
///
/// The wait polls the captured stderr of the service until the line
/// appears, or until the budget ends. A budget miss fails the test. It
/// is never a skip. The panic message shows the captured stderr.
///
/// `short_id` must hold the short Device ID of the peer, not the full
/// ID. A full ID never matches the discovery line, so the wait would
/// burn the whole budget. The entry check therefore fails at once on a
/// value of another length.
///
/// The helper runs on macOS only. Bonjour keeps local discovery alive
/// there.
#[cfg(target_os = "macos")]
fn wait_for_local_candidate(service: &ServiceProcess, short_id: &str) {
    assert_eq!(
        short_id.len(),
        lptr_identity::device_id::SHORT_LEN,
        "the wait needs the short Device ID, the form of the discovery \
         line: [{short_id}]"
    );
    let line = format!("discovered: {short_id}");
    let deadline = std::time::Instant::now() + Duration::from_secs(LOCAL_WAIT_BUDGET_SECS);

    while std::time::Instant::now() < deadline {
        if service.captured_stderr().iter().any(|l| l.contains(&line)) {
            return;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(250)));
    }

    panic!(
        "the Local candidate {short_id} must reach the daemon discovery \
         cache in {LOCAL_WAIT_BUDGET_SECS} s; service stderr: {:?}",
        service.captured_stderr()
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
/// `point discover --network`, link via `control request --network`,
/// complete the card verification, then ping the linked device.
#[test]
fn link_ping_fixture_tailnet() {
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
    wait_for_local_candidate(&_svc_a, &short_device_id(&short_b));

    // Start A's control request with --network in the background.
    // The accepted CLI form is `control request --network <name> <peer>`;
    // the positional is the overlay peer candidate (hostname or address).
    let (mut request_child, request_rx, request_err_rx) =
        spawn_control_request_network(tmp_a.path(), "node-b", "ts-a");

    // Poll grant requests on B until the inbound request appears.
    let mut req_id = String::new();
    let poll_end = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < poll_end {
        std::thread::sleep(Duration::from_secs(2));
        let reqs_out = lptr_cmd(tmp_b.path())
            .args(["grant", "requests"])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("grant requests");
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
        // Collect diagnostics from the control request process.
        let mut request_err_lines = Vec::new();
        while let Ok(l) = request_err_rx.try_recv() {
            request_err_lines.push(l);
        }
        let exit_status = request_child.try_wait().ok().flatten();
        panic!(
            "must find a request ID within 30 s; \
             control request stderr={request_err_lines:?} exit={exit_status:?}"
        );
    }

    // Spawn B's `grant allow` with stdin and stdout piped.
    let mut allow_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp_b.path())
        .env("LC_ALL", "C")
        .args(["grant", "allow", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grant allow");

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

    // Read B's card lines from grant allow stdout.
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

    // Read A's control request stdout. The overlay path prints a
    // `peer: <id>` line before the emoji triple. Capture both.
    let mut peer_id_line = String::new();
    let triple_line = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut found = String::new();
        while std::time::Instant::now() < deadline {
            match request_rx.recv_timeout(Duration::from_millis(500)) {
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
        "must read the triple line from A's control request stdout"
    );
    // The overlay path must show the learned Device ID before the triple.
    assert!(
        !peer_id_line.is_empty(),
        "must read the peer: line from A's control request stdout"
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

    // Write the correct pick to B's grant allow stdin.
    if let Some(ref mut stdin) = allow_child.stdin {
        writeln!(stdin, "{pick}").expect("write pick to stdin");
    }
    drop(allow_child.stdin.take());

    // Wait for both processes to finish.
    let allow_out = allow_child.wait_with_output().expect("wait grant allow");
    let allow_stderr = String::from_utf8_lossy(&allow_out.stderr);
    let request_status = request_child.wait().expect("wait control request");

    assert!(
        allow_out.status.success(),
        "grant allow must succeed; stderr=[{allow_stderr}]"
    );
    assert!(
        request_status.success(),
        "control request must succeed; exit={request_status}"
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
        sa.contains("\"linked\":1") || sa.contains("\"linked\": 1"),
        "A must show linked 1; got: {sa}"
    );

    let status_b = lptr_cmd(tmp_b.path())
        .args(["status", "--json"])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("status B");
    let sb = String::from_utf8_lossy(&status_b.stdout);
    assert!(
        sb.contains("\"linked\":1") || sb.contains("\"linked\": 1"),
        "B must show linked 1; got: {sb}"
    );

    // Ping B from A over the linked channel. Run in the background so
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
    // candidate wins. The wait before the link step makes that winner
    // deterministic: A holds B's Local candidate before the dial.
    // Overlay discovery, link, and ping run the same way on both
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

/// Probe: a dial to a tailnet address that no node owns returns.
///
/// The upstream `TsnetDial` dials with `context.Background()`, so a
/// dial to an address that answers nothing never returns, and its
/// blocking thread stays for the life of the process. The overlay
/// export `TsnetDialTimeout` bounds the dial with
/// `TAILSCALE_DIAL_TIMEOUT_SECS`.
///
/// The test waits for the whole dial deadline, so it costs about 38
/// seconds. That cost stays below the 60-second slow mark of the
/// runner. The test runs in the evidence suite, like the 90-second
/// silent-service test, because the headscale fixture is a hard
/// requirement on every host.
///
/// Falsification: bind the dial to the upstream `tailscale_dial` again.
/// The call then never returns and the test hangs.
#[test]
fn unrouted_tailnet_dial_returns_within_the_deadline() {
    use lptr_transport::stack::NetworkStack;

    let hs = HeadscaleFixture::start();
    let dir = tempfile::TempDir::new().unwrap();
    let node = lptr_transport::tailscale::TailscaleNode::join(
        dir.path().join("ts"),
        &hs.url,
        &hs.key1,
        "probe-node",
    )
    .expect("the probe node must join the fixture tailnet");

    // 100.64.0.99 lies inside the prefix of the fixture, and no node
    // owns it. Nothing answers the dial.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the probe needs a runtime");
    let start = std::time::Instant::now();
    let result = runtime.block_on(node.dial("100.64.0.99", lptr_transport::DEFAULT_PORT));
    let elapsed = start.elapsed();
    println!("unrouted tailnet dial returned after {elapsed:?}");

    assert!(
        result.is_err(),
        "a dial to an address that no node owns must fail"
    );
    let budget = Duration::from_secs(lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS + 5);
    assert!(
        elapsed < budget,
        "the dial must return within {budget:?}; it took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// `grant add --network`
// ---------------------------------------------------------------------------

/// The bound of one short `grant add` command of these cases.
const GRANT_COMMAND_BOUND: Duration = Duration::from_secs(90);

/// How long a bare node needs to reach the peer list of the service.
const PEER_LIST_BUDGET_SECS: u64 = 45;

/// Start a service that reaches no local network.
///
/// An invalid D-Bus address stops the Avahi contact on Linux. The
/// service then finds no Point of the local network, so every candidate
/// of the case comes from the overlay.
fn overlay_only_service(data_dir: &std::path::Path) -> ServiceProcess {
    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    ServiceProcess::builder(data_dir)
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start()
}

/// Return the identifier of one network profile.
///
/// The first column of the `network list` row holds the identifier. The
/// hint store keys its entries with that value.
fn profile_id_of(data_dir: &std::path::Path, network_type: &str) -> String {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(Duration::from_secs(10))
        .output()
        .expect("network list must run");
    assert!(output.status.success(), "network list must succeed");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.lines()
        .find(|line| line.contains(network_type))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_else(|| panic!("network list must hold a {network_type} row: {text}"))
        .to_string()
}

/// Poll `network peers` until one address enters the list.
///
/// The overlay peer list is the candidate source of the command. A
/// candidate that is absent gives the target error, so every case waits
/// for the row first.
fn wait_for_overlay_peer(data_dir: &std::path::Path, network: &str, address: &str) -> bool {
    for _ in 0..PEER_LIST_BUDGET_SECS {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["network", "peers", network])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("network peers must run");
        if String::from_utf8_lossy(&output.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// Write one address hint into the hint store of a data directory.
///
/// The hint binds an overlay address of one profile to a Device ID. The
/// Service reads it to name the Point behind a candidate. The file
/// keeps the mode of the store.
fn write_hint(
    data_dir: &std::path::Path,
    device_id: &str,
    profile_id: &str,
    address: &str,
    port: u16,
) {
    let file = serde_json::json!({
        "v": 1,
        "hints": {
            device_id: {
                profile_id: {
                    "address": address,
                    "port": port,
                    "last_success_utc": 1_789_000_000u64,
                    "profile_added_utc": 1_789_000_000u64,
                }
            }
        }
    });
    let path = data_dir.join("paths.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the hint must serialize"),
    )
    .expect("the hint file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the hint file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the hint file must hold the store mode");
}

/// Report whether one line carries the symbols of the ceremony.
///
/// The symbol line ends with the seconds that the window still holds,
/// as `- 30s`. Only a path with a ceremony prints such a line.
fn is_symbol_line(line: &str) -> bool {
    match line.trim().rsplit_once(" - ") {
        Some((_, tail)) => tail.ends_with('s') && tail[..tail.len() - 1].parse::<u64>().is_ok(),
        None => false,
    }
}

/// Return the bytes of the trust file, or `None` when it is absent.
fn trust_bytes(data_dir: &std::path::Path) -> Option<Vec<u8>> {
    std::fs::read(data_dir.join("trust.json")).ok()
}

/// Run one `grant add --network` command and return its end.
fn run_grant_add_network(
    data_dir: &std::path::Path,
    network: &str,
    peer: &str,
) -> std::process::Output {
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["grant", "add", "--network", network, peer])
        .timeout(GRANT_COMMAND_BOUND)
        .output()
        .expect("the command must run")
}

/// Join one bare node to the fixture tailnet and return it.
///
/// The node runs no Service, so nothing answers on the service port.
/// It gives the case an overlay candidate that carries no Point.
fn join_bare_node(
    state_dir: &std::path::Path,
    url: &str,
    key: &str,
    host: &str,
) -> lptr_transport::tailscale::TailscaleNode {
    lptr_transport::tailscale::TailscaleNode::join(state_dir.join("ts"), url, key, host)
        .expect("the bare node must join the fixture tailnet")
}

/// `grant add --network` with a peer that no list holds exits with one.
///
/// The peer list of the profile holds the bare node. The argument of
/// the command names another peer, so the resolution finds no
/// candidate. The error names that argument, and it is the error that
/// the link request gives for the same argument. Nothing is written.
/// The seeded trust file of the dialer keeps its bytes, and the peer
/// directory gains no trust file.
///
/// Falsification: return the first peer row in `resolve_overlay_candidate`
/// of `lptr-daemon/src/ipc_server.rs`. The command then dials the bare
/// node and the exit assertion goes RED.
#[test]
fn grant_add_network_wrong_peer_exits_one() {
    let hs = HeadscaleFixture::start();
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_peer = tempfile::TempDir::new().expect("the peer directory must exist");
    let bare_dir = tempfile::TempDir::new().expect("the node directory must exist");

    write_identity(tmp_peer.path());
    write_identity(tmp_a.path());
    write_seeded_record(tmp_a.path(), tmp_peer.path(), SeededMarker::ControlLink);
    let before_a = trust_bytes(tmp_a.path()).expect("the seeded trust file must exist");

    let _svc_a = overlay_only_service(tmp_a.path());
    join_one(tmp_a.path(), "ts-a", "node-a", &hs.url, &hs.key1);
    let node = join_bare_node(bare_dir.path(), &hs.url, &hs.key2, "node-b");
    let bare_address = node
        .get_ips()
        .into_iter()
        .find(|ip| ip.starts_with("100.64."))
        .expect("the bare node must hold a tailnet address");
    assert!(
        wait_for_overlay_peer(tmp_a.path(), "ts-a", &bare_address),
        "the bare node must reach the peer list of the dialer"
    );

    let output = run_grant_add_network(tmp_a.path(), "ts-a", "node-zzz");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "a peer outside the list must exit with one: {stderr}"
    );
    assert!(
        stderr.contains("no target found"),
        "the error must name the missing target: {stderr}"
    );
    assert!(
        stderr.contains("node-zzz"),
        "the error must name the peer argument: {stderr}"
    );

    // The link request answers the same argument with the same text.
    let request = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "request", "--network", "ts-a", "node-zzz"])
        .timeout(GRANT_COMMAND_BOUND)
        .output()
        .expect("the link request must run");
    assert_eq!(
        request.status.code(),
        output.status.code(),
        "both commands must end the same way"
    );
    assert_eq!(
        String::from_utf8_lossy(&request.stderr),
        stderr,
        "both commands must name the peer with the same text"
    );

    assert_eq!(
        trust_bytes(tmp_a.path()).as_deref(),
        Some(before_a.as_slice()),
        "the failed command must leave the trust file of the dialer as it was"
    );
    assert_eq!(
        trust_bytes(tmp_peer.path()),
        None,
        "the failed command must write no trust file at the peer"
    );
}

/// `grant add --network` with an unknown profile exits with one.
///
/// The name of the command matches no profile of the registry. The
/// error names that name and every profile that the Service knows. It
/// is the error that the link request gives for the same name. The
/// trust file of both directories stays as it was.
///
/// Falsification: drop the name argument of the unknown-network error
/// in `resolve_overlay_candidate` of `lptr-daemon/src/ipc_server.rs`.
/// The error then names no profile and the name assertion goes RED.
#[test]
fn grant_add_network_unknown_profile_exits_one() {
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_peer = tempfile::TempDir::new().expect("the peer directory must exist");

    write_identity(tmp_peer.path());
    write_identity(tmp_a.path());
    write_seeded_record(tmp_a.path(), tmp_peer.path(), SeededMarker::ControlLink);
    let before_a = trust_bytes(tmp_a.path()).expect("the seeded trust file must exist");

    let _svc_a = overlay_only_service(tmp_a.path());

    let output = run_grant_add_network(tmp_a.path(), "no-such-net", "node-b");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "an unknown profile must exit with one: {stderr}"
    );
    assert!(
        stderr.contains("unknown network \"no-such-net\""),
        "the error must name the missing profile: {stderr}"
    );
    assert!(
        stderr.contains("Local"),
        "the error must list the known profiles: {stderr}"
    );

    // The link request answers the same name with the same text.
    let request = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "request", "--network", "no-such-net", "node-b"])
        .timeout(GRANT_COMMAND_BOUND)
        .output()
        .expect("the link request must run");
    assert_eq!(
        request.status.code(),
        output.status.code(),
        "both commands must end the same way"
    );
    assert_eq!(
        String::from_utf8_lossy(&request.stderr),
        stderr,
        "both commands must name the profile with the same text"
    );

    assert_eq!(
        trust_bytes(tmp_a.path()).as_deref(),
        Some(before_a.as_slice()),
        "the failed command must leave the trust file of the dialer as it was"
    );
    assert_eq!(
        trust_bytes(tmp_peer.path()),
        None,
        "the failed command must write no trust file at the peer"
    );
}

/// `grant add --network` to an offline peer fails inside the dial walk.
///
/// The hint binds the address of the bare node to the Device ID of the
/// peer record. The record holds the control-link marker alone, so the
/// command takes the reverse path. That path walks the dial candidates,
/// and the bare node answers no connection on the service port. The
/// walk therefore ends with the dial error inside its own budget, and
/// neither directory gains a marker.
///
/// Falsification: drop the walk budget in `dial_session_by_id` of
/// `lptr-daemon/src/lib.rs`. The dial then runs past the deadline and
/// the elapsed assertion goes RED.
#[test]
fn grant_add_network_offline_peer_fails_within_dial_walk() {
    let hs = HeadscaleFixture::start();
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_peer = tempfile::TempDir::new().expect("the peer directory must exist");
    let bare_dir = tempfile::TempDir::new().expect("the node directory must exist");

    write_identity(tmp_peer.path());
    write_identity(tmp_a.path());
    let peer_id = write_seeded_record(tmp_a.path(), tmp_peer.path(), SeededMarker::ControlLink);
    let before_a = trust_bytes(tmp_a.path()).expect("the seeded trust file must exist");

    let _svc_a = overlay_only_service(tmp_a.path());
    join_one(tmp_a.path(), "ts-a", "node-a", &hs.url, &hs.key1);
    let node = join_bare_node(bare_dir.path(), &hs.url, &hs.key2, "node-b");
    let bare_address = node
        .get_ips()
        .into_iter()
        .find(|ip| ip.starts_with("100.64."))
        .expect("the bare node must hold a tailnet address");
    assert!(
        wait_for_overlay_peer(tmp_a.path(), "ts-a", &bare_address),
        "the bare node must reach the peer list of the dialer"
    );

    // The hint names the Point behind the address, so the command takes
    // the reverse path and no ceremony runs.
    let profile_id = profile_id_of(tmp_a.path(), "tailscale");
    write_hint(
        tmp_a.path(),
        &peer_id,
        &profile_id,
        &bare_address,
        lptr_transport::DEFAULT_PORT,
    );

    let start = std::time::Instant::now();
    let output = run_grant_add_network(tmp_a.path(), "ts-a", &bare_address);
    let elapsed = start.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "an offline peer must exit with one: {stderr}"
    );
    assert!(
        stderr.contains("dial failed") || stderr.contains("no candidate answered"),
        "the command must report the dial error of the walk: {stderr}"
    );
    // The first-contact path reports a transport error and shows the
    // symbols. Neither appears, so the reverse path ran.
    assert!(
        !stderr.contains("transport error"),
        "the hint must select the reverse path: {stderr}"
    );
    assert!(
        !stdout.lines().any(is_symbol_line),
        "the reverse path must show no symbols: {stdout}"
    );
    let walk_bound = Duration::from_secs(lptr_daemon::DIAL_WALK_DEADLINE.as_secs() + 20);
    assert!(
        elapsed < walk_bound,
        "the dial must fail inside the walk budget; it took {elapsed:?}"
    );

    assert_eq!(
        trust_bytes(tmp_a.path()).as_deref(),
        Some(before_a.as_slice()),
        "the failed dial must leave the trust file of the dialer as it was"
    );
    assert_eq!(
        trust_bytes(tmp_peer.path()),
        None,
        "the failed dial must write no trust file at the peer"
    );
}

/// `grant add --network` to a Point with a grant exits with zero.
///
/// The hint names the Point behind the address of the bare node. The
/// record of that Point holds the grant, so the command reports it and
/// opens no connection. The bare node runs no Service, so a dial would
/// fail: the zero exit proves that no dial ran. The trust file of both
/// directories stays as it was.
///
/// Falsification: drop the existing-grant branch of `run_grant_add` in
/// `lptr-daemon/src/ipc_server.rs`. The command then dials the bare
/// node and the exit assertion goes RED.
#[test]
fn grant_add_network_existing_grant_exits_zero() {
    let hs = HeadscaleFixture::start();
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_peer = tempfile::TempDir::new().expect("the peer directory must exist");
    let bare_dir = tempfile::TempDir::new().expect("the node directory must exist");

    write_identity(tmp_peer.path());
    write_identity(tmp_a.path());
    let peer_id = write_seeded_record(tmp_a.path(), tmp_peer.path(), SeededMarker::ControlGrant);
    let before_a = trust_bytes(tmp_a.path()).expect("the seeded trust file must exist");

    let _svc_a = overlay_only_service(tmp_a.path());
    join_one(tmp_a.path(), "ts-a", "node-a", &hs.url, &hs.key1);
    let node = join_bare_node(bare_dir.path(), &hs.url, &hs.key2, "node-b");
    let bare_address = node
        .get_ips()
        .into_iter()
        .find(|ip| ip.starts_with("100.64."))
        .expect("the bare node must hold a tailnet address");
    assert!(
        wait_for_overlay_peer(tmp_a.path(), "ts-a", &bare_address),
        "the bare node must reach the peer list of the dialer"
    );

    let profile_id = profile_id_of(tmp_a.path(), "tailscale");
    write_hint(
        tmp_a.path(),
        &peer_id,
        &profile_id,
        &bare_address,
        lptr_transport::DEFAULT_PORT,
    );

    let start = std::time::Instant::now();
    let output = run_grant_add_network(tmp_a.path(), "ts-a", &bare_address);
    let elapsed = start.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(0),
        "the existing grant must exit with zero: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("already controls this point"),
        "the command must report the existing grant: {stdout} {stderr}"
    );
    // A dial of the bare node would run into the dial deadline. The
    // short answer therefore proves that the command opened none.
    let no_dial_bound = Duration::from_secs(lptr_transport::TAILSCALE_DIAL_TIMEOUT_SECS);
    assert!(
        elapsed < no_dial_bound,
        "the stop must answer without a dial; it took {elapsed:?}"
    );

    assert_eq!(
        trust_bytes(tmp_a.path()).as_deref(),
        Some(before_a.as_slice()),
        "the stop must leave the trust file of the dialer as it was"
    );
    assert_eq!(
        trust_bytes(tmp_peer.path()),
        None,
        "the stop must write no trust file at the peer"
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

/// Spawn `lptr control request` with `--network` and piped stdout/stderr readers.
fn spawn_control_request_network(
    data_dir: &std::path::Path,
    target: &str,
    network: &str,
) -> (Child, mpsc::Receiver<String>, mpsc::Receiver<String>) {
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .args(["control", "request", target, "--network", network])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn control request with --network");
    let stdout = child.stdout.take().expect("control request stdout");
    let stderr = child.stderr.take().expect("control request stderr");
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
