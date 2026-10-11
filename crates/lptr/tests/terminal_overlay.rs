//! Command-line tests of terminal sessions over the overlays, and over a
//! path that drops.
//!
//! The overlay cases start two `lptr service run` processes with an
//! embedded overlay node each. Neither Service reaches the discovery
//! daemon of the platform, so the overlay is the only path. These cases
//! carry the `lan_` prefix: they start Services, and the EasyTier seed
//! binds a fixed port. The runner therefore runs each one alone.
//!
//! The case of the dropped path runs one Target and one Controller inside
//! the test process, over the loopback address. A relay of the case
//! stands between them and drops the path on demand. No part of that case
//! advertises or browses on the local network.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, alive};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, WAIT_BOUND};
use lptr::i18n::Catalog;

/// The detach key of the attach client: `Ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// The bound of the first answer of a shell over an overlay.
///
/// The first command dials the Target over the overlay, so it takes
/// longer than a command over the loopback address.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
const OVERLAY_BOUND: Duration = Duration::from_secs(90);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Type a line that prints a marker, and wait until the screen shows it.
///
/// The marker comes from the arithmetic of the shell, so the echo of the
/// typed line never holds it.
fn wait_marker(client: &mut PtyClient, tag: &str, bound: Duration) {
    client.type_bytes(format!("echo {tag}-$((6*7))\r").as_bytes());
    assert!(
        client.wait_text(&format!("{tag}-42"), bound),
        "the shell must answer: {}",
        client.screen_text()
    );
}

/// Run the flow of a terminal session with a time away.
///
/// The Controller of `controller_dir` starts the session `away` of
/// `/bin/sh` on `target` and enters it. It runs `sleep 3; echo done`,
/// detaches with exit code 0, and waits five seconds. A new attach then
/// shows the output of the time away with no new command.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
fn session_with_time_away(controller_dir: &Path, target: &str) {
    let mut shell = PtyClient::spawn(
        controller_dir,
        &[
            "terminal", "new", target, "--name", "away", "--shell", "/bin/sh",
        ],
        &[],
        80,
        24,
    );
    wait_marker(&mut shell, "ready", OVERLAY_BOUND);
    shell.type_bytes(b"sleep 3; echo done-$((6*7))\r");
    shell.type_bytes(DETACH);
    assert_eq!(
        shell.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "the detach exits with 0: {}",
        shell.screen_text()
    );
    std::thread::sleep(Duration::from_secs(5));
    let mut back = PtyClient::spawn(
        controller_dir,
        &["terminal", "attach", target, "away"],
        &[],
        80,
        24,
    );
    assert!(
        back.wait_text("done-42", OVERLAY_BOUND),
        "the output of the time away: {}",
        back.screen_text()
    );
    back.type_bytes(DETACH);
    assert_eq!(
        back.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "the second detach exits with 0"
    );
}

/// Assert that the overlay carries the Session of the Target.
///
/// The path list marks the active path with a star. Both Services reach
/// no discovery daemon, so the list holds no local row. The overlay row
/// is therefore the active row on every platform.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
fn assert_overlay_path(controller_dir: &Path, target: &str, profile: &str, address: &str) {
    let listed = common::lptr_cmd(controller_dir)
        .env("LC_ALL", "C")
        .args(["point", "paths", target])
        .timeout(OVERLAY_BOUND)
        .output()
        .expect("the path list must run");
    let text = String::from_utf8_lossy(&listed.stdout).into_owned();
    assert!(
        !common::holds_local_row(&text),
        "the local network must reach no Point of this case: {text}"
    );
    let row = text
        .lines()
        .find(|line| line.contains(profile))
        .unwrap_or_else(|| panic!("the path list must hold the overlay row: {text}"));
    assert!(
        row.starts_with('*'),
        "the overlay row must be the active path: [{row}]"
    );
    assert!(
        row.contains(address),
        "the overlay row must name the address of the Target: [{row}]"
    );
}

/// Start a Service that reaches no discovery daemon of the platform.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
fn isolated_service(data_dir: &Path) -> common::ServiceProcess {
    common::ServiceProcess::builder(data_dir)
        .without_local_discovery()
        .start()
}

/// The short Device ID of the Service of one data directory.
#[cfg(any(feature = "net-tailscale", feature = "net-easytier"))]
fn short_of(data_dir: &Path) -> String {
    lptr_identity::DeviceId::parse(&common::link::self_device_id(data_dir))
        .expect("the Device ID must parse")
        .short()
}

// -- Over a headscale tailnet ------------------------------------------------

/// Poll `network show` until the profile reports the joined state.
///
/// Returns the last output.
#[cfg(feature = "net-tailscale")]
fn wait_for_tailnet_join(dir: &Path, name: &str) -> String {
    let mut last = String::new();
    for _ in 0..60 {
        let show = common::lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "show", name])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("show must run");
        last = String::from_utf8_lossy(&show.stdout).into_owned();
        if common::detail_field(&last, "State").as_deref() == Some("joined") {
            return last;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    last
}

/// Return the tailnet address of one joined profile.
#[cfg(feature = "net-tailscale")]
fn tailnet_address(show_out: &str) -> String {
    let ips = common::detail_field(show_out, "IPs")
        .unwrap_or_else(|| panic!("show must carry the address line: {show_out}"));
    ips.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .find(|value| value.starts_with("100.64."))
        .unwrap_or_else(|| panic!("the profile must hold a tailnet address: {show_out}"))
        .to_string()
}

/// Two Services on one headscale tailnet, and the grant of the Target.
///
/// The fields drop in their order. The Services go first, then the
/// tailnet. The holder of the Target and the data directories go last.
#[cfg(feature = "net-tailscale")]
struct HeadscaleEnds {
    /// The Service of the Controller.
    _controller_service: common::ServiceProcess,
    /// The Service of the Target.
    target_service: common::ServiceProcess,
    /// The headscale fixture of the tailnet.
    _tailnet: common::headscale::HeadscaleFixture,
    /// The guard of the holder of the Target.
    _holder: HolderGuard,
    /// The data directory of the Controller.
    controller_dir: tempfile::TempDir,
    /// The data directory of the Target.
    _target_dir: tempfile::TempDir,
    /// The short Device ID of the Target.
    target: String,
    /// The tailnet address of the Target.
    target_address: String,
}

/// Join two Services to one headscale tailnet, and grant the Controller.
///
/// Neither Service reaches a discovery daemon. The Target offers control
/// of itself over the tailnet, and the person at the Controller picks the
/// card. With `target_debug`, the Target writes its debug records.
#[cfg(feature = "net-tailscale")]
fn headscale_ends(target_debug: bool) -> HeadscaleEnds {
    let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let holder = HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let tailnet = common::headscale::HeadscaleFixture::start();
    let controller_service = isolated_service(controller_dir.path());
    let target_service = if target_debug {
        common::ServiceProcess::builder(target_dir.path())
            .without_local_discovery()
            .env("RUST_LOG", "debug")
            .start()
    } else {
        isolated_service(target_dir.path())
    };
    common::headscale::join_one(
        controller_dir.path(),
        "ts-a",
        "node-a",
        &tailnet.url,
        &tailnet.key1,
    );
    common::headscale::join_one(
        target_dir.path(),
        "ts-b",
        "node-b",
        &tailnet.url,
        &tailnet.key2,
    );
    let controller_address = tailnet_address(&wait_for_tailnet_join(controller_dir.path(), "ts-a"));
    let target_address = tailnet_address(&wait_for_tailnet_join(target_dir.path(), "ts-b"));
    assert!(
        common::wait_for_overlay_peer(target_dir.path(), "ts-b", &controller_address),
        "the Controller must reach the peer list of the Target"
    );
    assert!(
        common::wait_for_overlay_peer(controller_dir.path(), "ts-a", &target_address),
        "the Target must reach the peer list of the Controller"
    );

    let run = common::link::drive_grant_add_network(
        target_dir.path(),
        controller_dir.path(),
        &controller_address,
        "ts-b",
        common::link::Pick::True,
    );
    assert!(
        run.request.success(),
        "the offer must complete: {} {}",
        run.request.stdout_text(),
        run.request.stderr_text()
    );
    let target = short_of(target_dir.path());
    HeadscaleEnds {
        _controller_service: controller_service,
        target_service,
        _tailnet: tailnet,
        _holder: holder,
        controller_dir,
        _target_dir: target_dir,
        target,
        target_address,
    }
}

/// The flow of a terminal session with a time away, over a headscale
/// tailnet.
///
/// Two Services join one tailnet and reach no discovery daemon. The
/// Target offers control of itself over the tailnet, and the person at
/// the Controller picks the card. The Controller then starts a session,
/// runs `sleep 3; echo done`, detaches, waits five seconds, and attaches
/// again. The screen shows `done-42` with no new command. The path list
/// holds no local row, and the overlay row is the active path on every
/// platform.
///
/// Falsification: let the holder send no snapshot at an attach (the
/// `send_snapshot` call of the attach command in
/// `lptr-cap-terminal/src/holder/pane.rs`). The second attach then draws
/// nothing, and the `done-42` assertion goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
fn lan_session_over_headscale() {
    let ends = headscale_ends(false);
    session_with_time_away(ends.controller_dir.path(), &ends.target);
    let profile = common::profile_id_of(ends.controller_dir.path(), "tailscale");
    assert_overlay_path(
        ends.controller_dir.path(),
        &ends.target,
        &profile,
        &ends.target_address,
    );
}

/// The bytes of the exec over the tailnet: one gibibyte and one byte.
#[cfg(feature = "net-tailscale")]
const ONE_GIB_AND_ONE: u64 = 1_073_741_825;

/// The bound of the exec of one gibibyte over the tailnet.
#[cfg(feature = "net-tailscale")]
const ONE_GIB_BOUND: Duration = Duration::from_secs(1800);

/// The record of one key refresh in the log of a Service.
#[cfg(feature = "net-tailscale")]
const KEY_UPDATE_LINE: &str = "key update sent";

/// Count the bytes of one stream, and keep the first bytes that are not
/// zero. The thread never holds the whole stream.
#[cfg(feature = "net-tailscale")]
fn count_zeros(
    mut stream: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<(u64, Vec<u8>)> {
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        let mut kept = Vec::new();
        loop {
            let read = match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            total += read as u64;
            kept.extend(buffer[..read].iter().filter(|byte| **byte != 0).take(64));
            kept.truncate(64);
        }
        (total, kept)
    })
}

/// One synchronous exec in a terminal session streams more than one
/// gibibyte over a headscale tailnet. The count stays exact across a key
/// update.
///
/// The Target writes its debug records. The Controller starts the session
/// `s` and runs `head -c 1073741825 /dev/zero` in it. The case counts the
/// output as it arrives and holds no part of it. Every byte arrives, and
/// the exit code is 0. The error output stays empty, and the log of the
/// Target names a key update. The path list names the overlay row as the active
/// path.
///
/// Falsification: let the stream arm of `job::run` drop one block after
/// the first mebibyte. The count then falls short, and the case goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
fn lan_exec_one_gib_over_headscale() {
    use std::process::Stdio;
    let ends = headscale_ends(true);
    let controller = ends.controller_dir.path();
    let started = common::lptr_cmd(controller)
        .env("LC_ALL", "C")
        .args(["terminal", "new", &ends.target, "-d", "--name", "s"])
        .timeout(OVERLAY_BOUND)
        .output()
        .expect("the start must run");
    assert!(
        started.status.success(),
        "the session must start: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    let count = ONE_GIB_AND_ONE.to_string();
    let begun = Instant::now();
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", controller)
        .env("LC_ALL", "C")
        .args([
            "terminal",
            "exec",
            ends.target.as_str(),
            "--session",
            "s",
            "--",
            "head",
            "-c",
            count.as_str(),
            "/dev/zero",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the command line must start");
    let stdout = count_zeros(child.stdout.take().expect("the output must be piped"));
    let stderr = count_zeros(child.stderr.take().expect("the error output must be piped"));
    let deadline = Instant::now() + ONE_GIB_BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().expect("the command line must answer") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the exec must end inside {ONE_GIB_BOUND:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let (out_bytes, out_kept) = stdout.join().expect("the counter must not panic");
    let (err_bytes, _) = stderr.join().expect("the counter must not panic");
    assert_eq!(
        out_bytes,
        ONE_GIB_AND_ONE,
        "every byte arrives in {:?}",
        begun.elapsed()
    );
    assert!(out_kept.is_empty(), "the output holds the zeros alone");
    assert_eq!(err_bytes, 0, "the command line writes no line of its own");
    assert_eq!(status.code(), Some(0), "the code of the command");
    assert!(
        ends.target_service
            .wait_for_log_line(KEY_UPDATE_LINE, Duration::from_secs(10))
            .is_some(),
        "the Session refreshes its keys inside the run"
    );
    let profile = common::profile_id_of(controller, "tailscale");
    assert_overlay_path(controller, &ends.target, &profile, &ends.target_address);
    let stopped = common::lptr_cmd(controller)
        .env("LC_ALL", "C")
        .args(["terminal", "stop", &ends.target, "s"])
        .timeout(OVERLAY_BOUND)
        .output()
        .expect("the stop must run");
    assert!(stopped.status.success(), "the session must stop");
}

// -- Over an EasyTier network ------------------------------------------------

/// The virtual address of the seed profile.
#[cfg(feature = "net-easytier")]
const SEED_ADDR: &str = "198.51.100.1";

/// The virtual address of the joiner profile.
#[cfg(feature = "net-easytier")]
const JOIN_ADDR: &str = "198.51.100.2";

/// The overlay port of a seed profile.
///
/// The value matches the listener port of the embedded stack.
#[cfg(feature = "net-easytier")]
const SEED_PORT: u16 = 21010;

/// Add one EasyTier profile and check that the command succeeded.
///
/// `peer` holds the dial URL of the seed, or `None` for the seed itself.
#[cfg(feature = "net-easytier")]
fn add_easytier_profile(data_dir: &Path, name: &str, address: &str, peer: Option<&str>) {
    let mut args = vec![
        "network",
        "add",
        "easytier",
        "--name",
        name,
        "--network-id",
        "terminal-overlay-net",
        "--secret-stdin",
        "--address",
        address,
    ];
    if let Some(url) = peer {
        args.push("--peer");
        args.push(url);
    }
    let output = common::lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(&args)
        .write_stdin("terminal-overlay-secret\n")
        .timeout(Duration::from_secs(60))
        .output()
        .expect("the profile must be added");
    assert!(
        output.status.success(),
        "the join of {name} must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Poll until one condition of the overlay holds, once per second.
#[cfg(feature = "net-easytier")]
fn poll_seconds(secs: u64, mut ready: impl FnMut() -> bool) -> bool {
    for _ in 0..secs {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// The text of one command of the overlay, under the C locale.
#[cfg(feature = "net-easytier")]
fn network_text(dir: &Path, args: &[&str]) -> String {
    let output = common::lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("the network command must run");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The flow of a terminal session with a time away, over an EasyTier
/// network.
///
/// The Controller holds the seed profile, and the Target joins it over
/// the loopback address. Both Services reach no discovery daemon. The
/// Target offers control of itself over the overlay, and the person at
/// the Controller picks the card. The Controller then starts a session,
/// runs `sleep 3; echo done`, detaches, waits five seconds, and attaches
/// again. The screen shows `done-42` with no new command. The path list
/// holds no local row, and the overlay row is the active path on every
/// platform.
///
/// Falsification: let the holder send no snapshot at an attach (the
/// `send_snapshot` call of the attach command in
/// `lptr-cap-terminal/src/holder/pane.rs`). The second attach then draws
/// nothing, and the `done-42` assertion goes RED.
#[cfg(feature = "net-easytier")]
#[test]
fn lan_session_over_easytier() {
    let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let _holder = HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let _controller_service = isolated_service(controller_dir.path());
    let _target_service = isolated_service(target_dir.path());

    add_easytier_profile(controller_dir.path(), "et-a", SEED_ADDR, None);
    assert!(
        poll_seconds(15, || std::net::TcpStream::connect((
            "127.0.0.1",
            SEED_PORT
        ))
        .is_ok()),
        "the seed profile must open a listener on port {SEED_PORT}"
    );
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    add_easytier_profile(target_dir.path(), "et-b", JOIN_ADDR, Some(&peer_url));
    for (dir, name) in [(controller_dir.path(), "et-a"), (target_dir.path(), "et-b")] {
        assert!(
            poll_seconds(30, || network_text(dir, &["network", "show", name])
                .contains("joined")),
            "the profile {name} must reach the joined state"
        );
    }
    for (dir, name, address) in [
        (controller_dir.path(), "et-a", JOIN_ADDR),
        (target_dir.path(), "et-b", SEED_ADDR),
    ] {
        assert!(
            poll_seconds(30, || network_text(dir, &["network", "peers", name])
                .contains(address)),
            "the peer list of {name} must hold {address}"
        );
    }

    let run = common::link::drive_grant_add_network(
        target_dir.path(),
        controller_dir.path(),
        SEED_ADDR,
        "et-b",
        common::link::Pick::True,
    );
    assert!(
        run.request.success(),
        "the offer must complete: {} {}",
        run.request.stdout_text(),
        run.request.stderr_text()
    );

    let target = short_of(target_dir.path());
    session_with_time_away(controller_dir.path(), &target);
    let profile = common::profile_id_of(controller_dir.path(), "easytier");
    assert_overlay_path(controller_dir.path(), &target, &profile, JOIN_ADDR);
}

// -- A path that drops -------------------------------------------------------

/// A path between the Controller and the Target that the case can drop.
///
/// The relay listens on a loopback port and copies each connection to
/// the listener of the Target. A drop resets every open connection and
/// every new one. A restore copies new connections again. The drop of
/// the value ends the relay and every copy.
struct DroppablePath {
    /// The loopback port of the relay.
    port: u16,
    /// Whether the path carries new connections.
    open: Arc<AtomicBool>,
    /// The reset signal of the open connections.
    dropped: tokio::sync::watch::Sender<bool>,
    /// The accept task of the relay.
    accept: tokio::task::JoinHandle<()>,
    /// The copy tasks of the relay.
    copies: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl DroppablePath {
    /// Start a relay to the listener of the Target at `target_port`.
    async fn start(target_port: u16) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the relay must bind");
        let port = listener
            .local_addr()
            .expect("the relay must report its address")
            .port();
        let open = Arc::new(AtomicBool::new(true));
        let (dropped, _) = tokio::sync::watch::channel(false);
        let copies = Arc::new(Mutex::new(Vec::new()));
        let accept = {
            let open = Arc::clone(&open);
            let dropped = dropped.clone();
            let copies = Arc::clone(&copies);
            tokio::spawn(async move {
                while let Ok((inbound, _)) = listener.accept().await {
                    if !open.load(Ordering::SeqCst) {
                        reset(inbound);
                        continue;
                    }
                    let mut signal = dropped.subscribe();
                    let copy = tokio::spawn(async move {
                        let Ok(outbound) =
                            tokio::net::TcpStream::connect(("127.0.0.1", target_port)).await
                        else {
                            reset(inbound);
                            return;
                        };
                        let (mut inbound, mut outbound) = (inbound, outbound);
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                            _ = signal.wait_for(|dropped| *dropped) => {}
                        }
                        reset(inbound);
                        reset(outbound);
                    });
                    copies
                        .lock()
                        .unwrap_or_else(|held| held.into_inner())
                        .push(copy);
                }
            })
        };
        Self {
            port,
            open,
            dropped,
            accept,
            copies,
        }
    }

    /// Drop the path: reset every connection, and every new one.
    fn drop_path(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.dropped.send_replace(true);
    }

    /// Restore the path for new connections.
    fn restore(&self) {
        self.dropped.send_replace(false);
        self.open.store(true, Ordering::SeqCst);
    }
}

impl Drop for DroppablePath {
    fn drop(&mut self) {
        self.accept.abort();
        for copy in self
            .copies
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .drain(..)
        {
            copy.abort();
        }
    }
}

/// Close one connection with a reset, as a path that drops.
fn reset(stream: tokio::net::TcpStream) {
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

/// Let the Controller reach the Target through a relay port.
fn route_through(fixture: &Fixture, port: u16) {
    fixture.controllers[0]
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock must hold")
        .insert(lptr_transport::DiscoveredPoint {
            device_id: fixture.target.device_id(),
            addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            target_capable: true,
            seen_at: Instant::now(),
        });
}

/// The ID and the shell PID of the session `lost` in the list of the
/// holder of the Target.
async fn lost_in_holder(data_dir: &Path) -> Option<(String, u32, u32)> {
    let mut connection = lptr_cap_terminal::client::connect(data_dir)
        .await
        .expect("the holder must answer");
    connection
        .send(&lptr_cap_terminal::session_msg::SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match connection.recv().await {
        Ok(lptr_cap_terminal::session_msg::SessionMsg::Sessions { list, .. }) => list
            .into_iter()
            .find(|summary| summary.name == "lost")
            .map(|summary| (summary.id, summary.attached, summary.shell_pid)),
        other => panic!("the list must come: {other:?}"),
    }
}

/// A lost Session ends the attach, and the terminal session stays.
///
/// The Controller reaches the Target through a relay of the case. It
/// starts the session `lost` and enters it, and the shell prints
/// `before-42`. The relay then drops the path: it resets both
/// connections. The client reports the lost Session and exits with code
/// 1. The holder still holds the session with its shell and no client.
/// The relay restores the path. A new attach shows `before-42` from the
/// grid of the holder with no new command, and the shell still answers.
///
/// Falsification: let the relay of the Target stop the session of its
/// request when its stream ends (`TerminalService::relay` in
/// `lptr-daemon/src/process/terminal.rs`). The session then ends with the
/// lost Session, and the holder assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_session_keeps_session() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let path = DroppablePath::start(fixture.target.port()).await;
    route_through(&fixture, path.port);
    let prefix = fixture.target_prefix();

    let mut attached = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &[
            "terminal", "new", &prefix, "--name", "lost", "--shell", "/bin/sh",
        ],
        &[],
        80,
        24,
    );
    wait_marker(&mut attached, "ready", PTY_BOUND);
    wait_marker(&mut attached, "before", PTY_BOUND);
    let (id, clients, shell) = lost_in_holder(fixture.target.dir())
        .await
        .expect("the holder holds the session");
    assert_eq!(clients, 1, "one client is attached");

    path.drop_path();
    let status = attached
        .wait_exit(WAIT_BOUND)
        .expect("the client must end at the loss of the path");
    assert_eq!(status.code(), Some(1), "a lost Session exits with code 1");
    assert!(
        squash(&attached.screen_text()).contains(&squash(&cat.get("error-session-lost"))),
        "the client reports the lost Session: {}",
        attached.screen_text()
    );
    let deadline = Instant::now() + WAIT_BOUND;
    while lost_in_holder(fixture.target.dir())
        .await
        .is_some_and(|(_, clients, _)| clients != 0)
    {
        assert!(
            Instant::now() < deadline,
            "the client must leave the holder"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        lost_in_holder(fixture.target.dir()).await,
        Some((id.clone(), 0, shell)),
        "the session stays with its shell and no client"
    );
    assert!(
        alive(i32::try_from(shell).expect("the shell PID fits")),
        "the shell still runs"
    );

    path.restore();
    let mut again = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, "lost"],
        &[],
        80,
        24,
    );
    assert!(
        again.wait_text("before-42", PTY_BOUND),
        "the attach restores the screen: {}",
        again.screen_text()
    );
    wait_marker(&mut again, "after", PTY_BOUND);
    again.type_bytes(DETACH);
    assert_eq!(
        again.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "the detach exits with 0"
    );
    assert_eq!(
        lost_in_holder(fixture.target.dir()).await,
        Some((id, 0, shell)),
        "the same session with the same shell"
    );
}

// -- The network flag with Local and EasyTier ------------------------------

/// One Controller inside the test process and one Target process.
///
/// The Controller finds the Target on the loopback address, so the
/// Local network gives a path. Both ends also join one EasyTier
/// network, and the Controller holds a route hint of the Target on it.
/// The fields drop in their order: the Target goes before its holder
/// and its data directory.
#[cfg(feature = "net-easytier")]
struct TwoPaths {
    /// The Service of the Target.
    _target_service: common::ServiceProcess,
    /// The guard of the holder of the Target.
    _holder: HolderGuard,
    /// The data directory of the Target.
    _target_dir: tempfile::TempDir,
    /// The Controller, inside the test process.
    controller: common::services::Service,
    /// The short Device ID of the Target.
    target: String,
    /// The Device of the Target.
    target_id: lptr_identity::DeviceId,
    /// The profile ID of the EasyTier profile of the Controller.
    profile: String,
}

#[cfg(feature = "net-easytier")]
impl TwoPaths {
    /// Start both ends, join the overlay, and record the route hint.
    async fn start() -> Self {
        use common::seeded::{Markers, write_trust_named};
        let mut controller = common::services::Service::start();
        controller.serve_ipc();
        let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
        let holder = HolderGuard {
            data_dir: target_dir.path().to_path_buf(),
        };
        common::write_identity(target_dir.path());
        write_trust_named(
            target_dir.path(),
            &[(
                controller.dir(),
                Markers {
                    grant: Some(1_789_000_000),
                    link: None,
                },
                "desk",
            )],
        );
        let target_service = isolated_service(target_dir.path());
        controller.seed_peer_process(target_dir.path(), "target", target_service.port);

        add_easytier_profile(controller.dir(), "et-a", SEED_ADDR, None);
        assert!(
            poll_seconds(15, || std::net::TcpStream::connect((
                "127.0.0.1",
                SEED_PORT
            ))
            .is_ok()),
            "the seed profile must open a listener on port {SEED_PORT}"
        );
        let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
        add_easytier_profile(target_dir.path(), "et-b", JOIN_ADDR, Some(&peer_url));
        for (dir, name, address) in [
            (controller.dir(), "et-a", JOIN_ADDR),
            (target_dir.path(), "et-b", SEED_ADDR),
        ] {
            assert!(
                poll_seconds(30, || network_text(dir, &["network", "show", name])
                    .contains("joined")),
                "the profile {name} must reach the joined state"
            );
            assert!(
                poll_seconds(30, || network_text(dir, &["network", "peers", name])
                    .contains(address)),
                "the peer list of {name} must hold {address}"
            );
        }

        let target_id =
            lptr_identity::DeviceId::parse(&common::link::self_device_id(target_dir.path()))
                .expect("the Device ID must parse");
        let profile = common::profile_id_of(controller.dir(), "easytier");
        let mut hints = lptr_daemon::network::hints::HintStore::load(controller.dir());
        hints.put(
            &target_id.full(),
            &profile,
            JOIN_ADDR,
            lptr_transport::DEFAULT_PORT,
            1000,
            1000,
        );
        hints.save().expect("the route hint must be saved");
        Self {
            _target_service: target_service,
            _holder: holder,
            _target_dir: target_dir,
            controller,
            target: target_id.short(),
            target_id,
            profile,
        }
    }

    /// Run one command of the Controller and collect its output.
    async fn run(&self, arguments: &[&str]) -> common::services::Output {
        let mut command = common::services::Fixture::command(self.controller.dir(), "C");
        command.args(arguments);
        common::services::wait_for_output(common::services::Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }

    /// The live Session of the Controller with the Target.
    fn session(&self) -> Option<(lptr_secure::session::SessionId, Option<String>)> {
        self.controller
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock")
            .get(&self.target_id)
            .map(|session| {
                (
                    session.id(),
                    session.connected_profile().map(str::to_string),
                )
            })
    }

    /// The rows of `point paths --json`: the network and the active mark.
    async fn paths(&self) -> Vec<(String, bool)> {
        let listed = self.run(&["point", "paths", &self.target, "--json"]).await;
        assert_eq!(listed.code, 0, "the path list: {}", listed.stderr);
        let json: serde_json::Value =
            serde_json::from_slice(&listed.stdout).expect("the path list must be JSON");
        json["paths"]
            .as_array()
            .expect("the path list holds rows")
            .iter()
            .map(|row| {
                (
                    row["network"].as_str().unwrap_or_default().to_string(),
                    row["active"].as_bool().expect("each row holds active"),
                )
            })
            .collect()
    }
}

/// The log line of a dial of the Service.
#[cfg(feature = "net-easytier")]
const DIALED: &str = "session dialed";

/// The log line of a closed unused Session.
#[cfg(feature = "net-easytier")]
const REPLACED: &str = "closed a session with no open stream";

/// `--network` opens the Session over the named overlay with Local up.
///
/// No Session exists. `terminal list --network et-a` dials over the
/// overlay, and the log of the Controller names the profile ID of
/// `et-a`, not its display name. The path list
/// then marks the overlay row active, in the table and in the JSON. A
/// ping with `--network et-a` then gets each probe answer over that
/// Session, with no new dial.
///
/// Falsification: let `dial_session_on` ignore the network (pass `None`
/// to `filter_candidates`). The walk then takes Local first, and the
/// log and the active row assertions go RED.
#[cfg(feature = "net-easytier")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_network_flag_picks_the_overlay() {
    let log = common::log_sink::LogSink::install();
    let ends = TwoPaths::start().await;
    assert_eq!(ends.session(), None, "no Session before the command");

    let listed = ends
        .run(&["terminal", "list", &ends.target, "--network", "et-a"])
        .await;
    assert_eq!(
        listed.code, 0,
        "the list over the overlay: {}",
        listed.stderr
    );
    let dials = log.lines_with(DIALED);
    assert_eq!(dials.len(), 1, "one dial: {dials:?}");
    assert!(
        dials[0].contains(&format!("network {})", ends.profile)),
        "the log names the overlay by its profile ID: {dials:?}"
    );
    assert_eq!(
        ends.session().and_then(|(_, profile)| profile),
        Some(ends.profile.clone()),
        "the Session runs over the overlay"
    );

    let table = ends.run(&["point", "paths", &ends.target]).await;
    assert_eq!(table.code, 0, "the path table: {}", table.stderr);
    let text = table.stdout_text();
    let overlay = text
        .lines()
        .find(|line| line.contains(&ends.profile))
        .unwrap_or_else(|| panic!("the overlay row: {text}"));
    assert!(
        overlay.starts_with('*') && overlay.trim_end().ends_with("yes"),
        "the overlay row is active: [{overlay}]"
    );
    let local = text
        .lines()
        .find(|line| {
            line.trim_start_matches('*')
                .trim_start()
                .starts_with("local")
        })
        .unwrap_or_else(|| panic!("the local row: {text}"));
    assert!(
        local.trim_end().ends_with("no"),
        "the local row is not active: [{local}]"
    );

    // A ping that names the overlay uses the live overlay Session.
    let (session, _) = ends.session().expect("the list leaves a Session");
    let pinged = ends
        .run(&["point", "ping", &ends.target, "--network", "et-a"])
        .await;
    assert_eq!(
        pinged.code, 0,
        "the ping over the overlay: {}",
        pinged.stderr
    );
    assert!(
        pinged.stdout_text().contains("4 received"),
        "each probe answers over the overlay: {}",
        pinged.stdout_text()
    );
    assert_eq!(
        ends.session(),
        Some((session, Some(ends.profile.clone()))),
        "the ping keeps the overlay Session"
    );
    let dials = log.lines_with(DIALED);
    assert_eq!(dials.len(), 1, "the ping dials nothing: {dials:?}");
}

/// An open stream over Local stops a switch to the overlay.
///
/// An attach over Local holds the Session. `terminal list --network
/// et-a` exits 1 and names `local`. The attach still answers, and the
/// path list still marks Local active.
///
/// Falsification: let `LiveSessionChoice::decide` ignore the stream
/// count. The list then replaces the Session, and the exit assertion
/// goes RED.
#[cfg(feature = "net-easytier")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_open_stream_blocks_the_switch() {
    let ends = TwoPaths::start().await;
    let mut shell = PtyClient::spawn(
        ends.controller.dir(),
        &[
            "terminal",
            "new",
            &ends.target,
            "--name",
            "held",
            "--shell",
            "/bin/sh",
        ],
        &[],
        80,
        24,
    );
    wait_marker(&mut shell, "ready", OVERLAY_BOUND);
    let (first, profile) = ends.session().expect("the attach holds a Session");
    assert_eq!(profile, None, "the attach runs over Local");

    let refused = ends
        .run(&["terminal", "list", &ends.target, "--network", "et-a"])
        .await;
    assert_eq!(refused.code, 1, "the switch is refused: {}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("runs over the network local and has an open stream"),
        "the message names local: {}",
        refused.stderr
    );
    wait_marker(&mut shell, "after", PTY_BOUND);
    assert_eq!(
        ends.session().map(|(id, _)| id),
        Some(first),
        "the Session stays"
    );
    let rows = ends.paths().await;
    let active: Vec<&(String, bool)> = rows.iter().filter(|(_, active)| *active).collect();
    assert_eq!(
        active,
        vec![&("local".to_string(), true)],
        "Local stays the active path: {rows:?}"
    );

    shell.type_bytes(DETACH);
    assert_eq!(
        shell.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "the detach exits with 0"
    );
    let stopped = ends.run(&["terminal", "stop", &ends.target, "held"]).await;
    assert_eq!(stopped.code, 0, "the stop: {}", stopped.stderr);
}

/// An unused Session over Local is replaced by one over the overlay.
///
/// A ping opens a Session over Local and leaves no stream. `terminal
/// list --network et-a` closes that Session and dials the overlay. The
/// log names the close. Exactly one path row is active, and it is the
/// overlay row.
///
/// Falsification: let `keep_or_close` answer the old Session for
/// `Replace`. The list then runs over Local, and the identifier and
/// active row assertions go RED.
#[cfg(feature = "net-easytier")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_unused_session_is_replaced() {
    let log = common::log_sink::LogSink::install();
    let ends = TwoPaths::start().await;
    let pinged = ends.run(&["point", "ping", &ends.target]).await;
    assert_eq!(pinged.code, 0, "the ping over Local: {}", pinged.stderr);
    let (first, profile) = ends.session().expect("the ping leaves a Session");
    assert_eq!(profile, None, "the ping runs over Local");

    let listed = ends
        .run(&["terminal", "list", &ends.target, "--network", "et-a"])
        .await;
    assert_eq!(
        listed.code, 0,
        "the list over the overlay: {}",
        listed.stderr
    );
    let (second, profile) = ends.session().expect("the list leaves a Session");
    assert_ne!(second, first, "the old Session closed");
    assert_eq!(
        profile,
        Some(ends.profile.clone()),
        "the new Session runs over the overlay"
    );
    let closed = log.lines_with(REPLACED);
    assert_eq!(closed.len(), 1, "one close: {closed:?}");
    assert!(
        closed[0].contains(&format!("(network local, wanted {})", ends.profile)),
        "the log names both networks, the overlay by its profile ID: {closed:?}"
    );

    let rows = ends.paths().await;
    let active: Vec<&(String, bool)> = rows.iter().filter(|(_, active)| *active).collect();
    assert_eq!(
        active,
        vec![&(ends.profile.clone(), true)],
        "exactly the overlay row is active: {rows:?}"
    );
}
