#![allow(missing_docs)]
#![cfg(feature = "net-tailscale")]
//! CLI tests for the embedded Tailscale stack against a headscale fixture.

mod common;

use common::headscale::{admin_call, join_one};
use common::link::{Pick, drive_grant_add_network, self_device_id};
use common::{
    ServiceProcess, address_hint, detail_field, holds_local_row, lptr_cmd, profile_id_of,
    record_of, request_ids, wait_for_overlay_peer,
};
use std::process::{Command, Stdio};

/// Poll `network show` until the profile reports the joined state.
///
/// Returns the last output.
fn wait_for_joined(dir: &std::path::Path, name: &str, secs: u64) -> String {
    let mut last = String::new();
    for _ in 0..secs {
        let show = lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "show", name])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("show must run");
        last = String::from_utf8_lossy(&show.stdout).into_owned();
        if detail_field(&last, "State").as_deref() == Some("joined") {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    last
}

/// Return the host part of a control-server URL.
///
/// The fixture reports that host as the tailnet name.
fn control_server_host(url: &str) -> String {
    url.trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Add a Tailscale profile, join the headscale fixture, and verify the
/// full field set: the joined state word, the Tailscale address, and
/// the tailnet name. Scan the data directory for the auth key (zero
/// hits). Verify no TUN device was created.
///
/// Falsification: return the empty string for the tailnet name in the
/// `network show` handler of `lptr-daemon/src/router.rs` -> the client
/// prints no tailnet line and the tailnet assertion fails.
#[test]
fn lan_add_join() {
    let hs_bin = common::headscale_bin();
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
    let show_out = wait_for_joined(tmp.path(), "test-ts", 30);

    // `network show` must report the joined state word together with
    // the Tailscale address and the tailnet name.
    assert_eq!(
        detail_field(&show_out, "State").as_deref(),
        Some("joined"),
        "show must report the joined state: {show_out}"
    );
    let ips = detail_field(&show_out, "IPs")
        .unwrap_or_else(|| panic!("show must carry the address line: {show_out}"));
    assert!(
        ips.contains("100.64."),
        "the joined profile must carry a Tailscale address: {show_out}"
    );
    // The tailnet name must name the fixture control server.
    assert_eq!(
        detail_field(&show_out, "Tailnet"),
        Some(control_server_host(&hs.url)),
        "show must carry the tailnet name: {show_out}"
    );

    // Scan every file in the data directory for the auth key (raw
    // bytes, not just UTF-8 files).
    let hits = scan_dir_for_bytes(tmp.path(), key.as_bytes());
    assert_eq!(hits, 0, "the auth key must not appear in any data-dir file");

    // Also scan the service stdout and stderr for the key.
    let svc_stdout = _svc.captured_stdout().join("\n");
    let svc_stderr = _svc.captured_stderr().join("\n");
    assert!(
        !svc_stdout.contains(&key),
        "the auth key must not appear in service stdout"
    );
    assert!(
        !svc_stderr.contains(&key),
        "the auth key must not appear in service stderr"
    );

    // No new TUN device.
    let after_tun = count_tun_devices();
    assert_eq!(
        before_tun, after_tun,
        "no TUN device (before={before_tun}, after={after_tun})"
    );
}

/// Restart the service and verify the rejoin without a key. The
/// consumed single-use key yields a join error with the backend reason
/// and a clean rollback. A duplicate name errors at the CLI.
///
/// Falsification: remove the rejoin logic -> the profile vanishes after
/// restart and the show assertion fails.
#[test]
fn lan_rejoin_and_errors() {
    let hs_bin = common::headscale_bin();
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

    // Second start: the profile must rejoin without a key. Require the
    // exact joined state and explicit tailnet info. No joining-only or
    // IP-or-test disjunction.
    //
    // Falsification: remove the rejoin logic -> the profile vanishes
    // after restart and the show assertion fails.
    {
        let _svc = ServiceProcess::start(tmp.path());
        let show_out = wait_for_joined(tmp.path(), "rejoin-ts", 30);
        assert_eq!(
            detail_field(&show_out, "State").as_deref(),
            Some("joined"),
            "the rejoined profile must report exactly the joined state: {show_out}"
        );
        // The tailnet info (address from the 100.64 range) must appear.
        let ips = detail_field(&show_out, "IPs")
            .unwrap_or_else(|| panic!("the rejoined profile must carry an address: {show_out}"));
        assert!(
            ips.contains("100.64."),
            "the rejoined profile must show a Tailscale address: {show_out}"
        );

        // The first add consumed the single-use key. A second use must
        // fail with the reason from the control server, not with a
        // timeout and not with a format complaint.
        let bad = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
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
        assert!(
            !bad.status.success(),
            "a consumed key must fail the add; exit={:?}",
            bad.status.code()
        );
        let bad_err = String::from_utf8_lossy(&bad.stderr).into_owned();
        // The message must never carry the key itself. The assertion
        // message names no output, so no artifact can hold the key.
        assert!(
            !bad_err.contains(&key),
            "the add error must not carry the auth key"
        );
        assert!(
            bad_err.contains("join failed"),
            "the add error must name the failed join: {bad_err}"
        );
        assert!(
            bad_err.contains("authkey already used"),
            "the add error must carry the reason from the control server: {bad_err}"
        );
        // The node named its own reason, so the message carries no
        // node log tail. The control server answered the node here:
        // the log holds no failed control dial.
        //
        // Falsification: read the endpoint lines in the up error arm
        // of the transport -> the message grows a node log tail and
        // this assertion fails.
        assert!(
            !bad_err.contains("; the node log shows:"),
            "the exact reason must carry no node log tail: {bad_err}"
        );
        // Verify no half-written profile.
        let list2 = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args(["network", "list"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .unwrap();
        let list2_out = String::from_utf8_lossy(&list2.stdout);
        assert!(
            !list2_out.contains("bad-ts"),
            "a failed add must leave no half-written profile: {list2_out}"
        );

        // A duplicate name errors at the CLI, before any join.
        let dup = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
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
        let dup_err = String::from_utf8_lossy(&dup.stderr);
        assert!(
            dup_err.contains("a profile named \"rejoin-ts\" already exists"),
            "the duplicate-name error must name the profile: {dup_err}"
        );
    }
}

/// A control server on a closed port must fail the add with a cause.
///
/// The join runs into the service deadline. The error must name the
/// control endpoint and the connect failure from the node log. The
/// failed add must leave no profile and no copy of the key on disk.
///
/// The test needs no control server: it holds a loopback port with a
/// socket that never listens. Every connection to that port gets a
/// refusal, and no other process can take the port while the test
/// runs.
///
/// Falsification: drop the cause append from the join deadline arm of
/// the daemon router -> the message names the deadline only, and the
/// endpoint assertion fails.
#[test]
fn lan_unreachable_control_names_cause() {
    // Hold the port for the whole test. The socket binds and never
    // listens, so a connection gets a refusal.
    let closed = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("the socket must open");
    let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    closed.bind(&bind.into()).expect("the bind must work");
    let port = closed
        .local_addr()
        .expect("the socket must carry an address")
        .as_socket_ipv4()
        .expect("the address must be IPv4")
        .port();
    let control = format!("http://127.0.0.1:{port}");

    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // A fake key with the shape of a Tailscale auth key. The join
    // never reaches the control server, so no server checks it.
    let key = "tskey-auth-kNOTAREALKEYCNTRL-0123456789abcdef";

    // Watch the log threads of the service while the add runs. The
    // count must reach one: a node with a live log route holds a
    // reader thread. Without that observation the zero count after the
    // add would pass on a reader that never counted.
    let watcher = watch_node_log_threads(_svc.pid(), std::time::Duration::from_secs(60));

    // The margin covers the IPC round trip and the process start.
    let margin = std::time::Duration::from_secs(15);
    let started = std::time::Instant::now();
    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "closed-ts",
            "--auth-key-stdin",
            "--control-server",
            &control,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(lptr_daemon::NETWORK_JOIN_DEADLINE + margin + std::time::Duration::from_secs(10))
        .output()
        .expect("command must run");
    let elapsed = started.elapsed();

    assert!(
        !output.status.success(),
        "an unreachable control server must fail the add: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        elapsed <= lptr_daemon::NETWORK_JOIN_DEADLINE + margin,
        "the add must fail within the join deadline plus the margin: {elapsed:?}"
    );

    let err = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        err.contains(&format!("127.0.0.1:{port}")),
        "the error must name the control endpoint: {err}"
    );
    assert!(
        err.contains("refused") || err.contains("connect"),
        "the error must name the connect failure: {err}"
    );
    assert!(
        !err.contains(key),
        "the error must not carry the auth key: {err}"
    );

    // The failed add must leave no profile. Only the built-in local
    // network stays.
    let list = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("list must run");
    let list_out = String::from_utf8_lossy(&list.stdout).into_owned();
    let rows: Vec<&str> = list_out.lines().skip(1).filter(|l| !l.is_empty()).collect();
    assert_eq!(rows.len(), 1, "only the local network may stay: {list_out}");
    assert!(
        rows[0].contains("local"),
        "the one row must be the local network: {list_out}"
    );

    // The key must reach no file under the data directory.
    let hits = scan_dir_for_bytes(tmp.path(), key.as_bytes());
    assert_eq!(hits, 0, "the auth key must not appear in any data-dir file");

    // The positive control of the thread count: the service held a
    // node log thread while the join ran.
    let live_threads = watcher.join().expect("the watch thread must not panic");
    assert!(
        live_threads > 0,
        "the service must hold a node log thread while the join runs"
    );

    // The service must let the node of the abandoned join go. The log
    // route of the node ends with the node, so its two threads end.
    //
    // Falsification: drop the close of the abandoned join from the
    // deadline arm of the daemon router -> the threads stay and this
    // assertion fails.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut count = node_log_threads(_svc.pid());
    while count > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(200));
        count = node_log_threads(_svc.pid());
    }
    assert_eq!(
        count, 0,
        "the service must hold no node log thread after the failed add"
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// A saved profile whose control server is on a closed port must fail
/// the rejoin at service start with a cause, and leave no node behind.
///
/// The test plants the profile before the service starts, so the rejoin
/// loop of the start runs the join. The rejoin runs into the service
/// deadline. The profile must reach the error state, the service must
/// name the control endpoint and the connect failure, and the node of
/// the abandoned rejoin must close.
///
/// The test needs no control server: it holds a loopback port with a
/// socket that never listens. Every connection to that port gets a
/// refusal, and no other process can take the port while the test
/// runs.
///
/// Falsification: drop the close of the abandoned rejoin from the
/// deadline arm of `rejoin_saved_profiles` -> the node log threads stay
/// and the thread assertion fails.
#[test]
fn lan_rejoin_of_unreachable_control_closes_node() {
    // Hold the port for the whole test. The socket binds and never
    // listens, so a connection gets a refusal.
    let closed = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("the socket must open");
    let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    closed.bind(&bind.into()).expect("the bind must work");
    let port = closed
        .local_addr()
        .expect("the socket must carry an address")
        .as_socket_ipv4()
        .expect("the address must be IPv4")
        .port();
    let control = format!("http://127.0.0.1:{port}");

    let tmp = tempfile::TempDir::new().unwrap();

    // Plant the profile in the registry file before the service starts.
    // A saved profile needs no key: the rejoin reads the state
    // directory of the node.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "ts-closed-rejoin",
            "type": "tailscale",
            "display_name": "closed-rejoin-ts",
            "origin": "configured",
            "params": {
                "control_server": control,
                "hostname": "looptier-test"
            },
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(tmp.path().join("net").join("ts-closed-rejoin")).unwrap();

    let svc = ServiceProcess::start(tmp.path());

    // Watch the log threads of the service while the rejoin runs. The
    // count must reach one: a node with a live log route holds a
    // reader thread. Without that observation the zero count after the
    // rejoin would pass on a reader that never counted.
    let watcher = watch_node_log_threads(svc.pid(), std::time::Duration::from_secs(60));

    // The rejoin starts after the ready line. Poll until the profile
    // records the error state. The margin covers the close of the
    // abandoned rejoin and the load of a parallel test run.
    let margin = std::time::Duration::from_secs(45);
    let deadline = std::time::Instant::now() + lptr_daemon::NETWORK_JOIN_DEADLINE + margin;
    let show_out = loop {
        let show = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args(["network", "show", "closed-rejoin-ts"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("show must run");
        let current = String::from_utf8_lossy(&show.stdout).into_owned();
        if detail_field(&current, "State").as_deref() == Some("error")
            || std::time::Instant::now() >= deadline
        {
            break current;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    };
    assert_eq!(
        detail_field(&show_out, "State").as_deref(),
        Some("error"),
        "the failed rejoin must record the error state: {show_out}"
    );

    // The service names the reason of the failed rejoin on its log
    // route. The reason must carry the cause from the node log.
    let logged = svc.captured_stderr();
    let line = logged
        .iter()
        .find(|line| line.contains("failed to rejoin"))
        .unwrap_or_else(|| {
            panic!(
                "the service must name the failed rejoin: {}",
                logged.join("\n")
            )
        });
    assert!(
        line.contains(&format!("127.0.0.1:{port}")),
        "the rejoin error must name the control endpoint: {line}"
    );
    assert!(
        line.contains("refused") || line.contains("connect"),
        "the rejoin error must name the connect failure: {line}"
    );

    // The positive control of the thread count: the service held a
    // node log thread while the rejoin ran.
    let live_threads = watcher.join().expect("the watch thread must not panic");
    assert!(
        live_threads > 0,
        "the service must hold a node log thread while the rejoin runs"
    );

    // The service must let the node of the abandoned rejoin go. The log
    // route of the node ends with the node, so its two threads end.
    let thread_deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut count = node_log_threads(svc.pid());
    while count > 0 && std::time::Instant::now() < thread_deadline {
        std::thread::sleep(std::time::Duration::from_millis(200));
        count = node_log_threads(svc.pid());
    }
    assert_eq!(
        count, 0,
        "the service must hold no node log thread after the failed rejoin"
    );

    // The port stays held until the end of the test.
    drop(closed);
}

/// The service stops inside the close bound with one joined profile.
///
/// The close of an embedded node talks to the Go runtime, and it waits
/// for the shutdown of that node. The service runs the close on a
/// blocking thread. It waits for every stack at the same time, and each
/// close runs under [`lptr_daemon::NETWORK_CLOSE_DEADLINE`]. A stop
/// after SIGTERM must therefore stay inside that bound and a margin.
///
/// This case measures the ordinary stop. The close of a live node ends
/// well inside the bound, so the pass proves the healthy path only. It
/// does not prove the bound for a close that overruns the deadline.
/// [`lan_stop_bound_with_a_slow_close`] holds that positive control.
///
/// Falsification: give the service the slow-close hook
/// (`LPTR_TEST_SLOW_CLOSE_SECS=30`) and take the per-stack timeout out
/// of `shutdown_overlays`. The stop then waits for the whole close,
/// and the time assertion fails. The hook alone leaves this case
/// green: the service abandons the close at the deadline.
#[test]
fn lan_stop_bound_with_one_joined_profile() {
    let hs_bin = common::headscale_bin();
    let hs = HeadscaleFixture::start(&hs_bin);
    let key = hs.create_user_and_key(&hs_bin, "stopuser");
    assert!(!key.is_empty(), "the pre-auth key must not be empty");

    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "test-stop",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("the add must run");
    assert!(
        output.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The node must hold a live tailnet, so the close has real work.
    let show_out = wait_for_joined(tmp.path(), "test-stop", 30);
    assert_eq!(
        detail_field(&show_out, "State").as_deref(),
        Some("joined"),
        "the profile must join before the stop: {show_out}"
    );

    // The margin covers the fixed tail of the stop. That tail holds
    // the join of the accept tasks, the discovery unregister, and the
    // shutdown of the runtime. Each one carries its own bound.
    let margin = std::time::Duration::from_secs(3);
    let bound = lptr_daemon::NETWORK_CLOSE_DEADLINE + margin;
    let start = std::time::Instant::now();
    // SAFETY: the process is alive, and the service handle reaps it.
    unsafe { libc::kill(svc.pid(), libc::SIGTERM) };
    let status = svc.wait(bound + std::time::Duration::from_secs(30));
    let elapsed = start.elapsed();
    println!("the stop with one joined profile took {elapsed:?}");
    let status =
        status.unwrap_or_else(|| panic!("the service must exit after SIGTERM, waited {elapsed:?}"));
    assert!(
        status.success(),
        "the service must exit without an error: {status}"
    );
    assert!(
        elapsed <= bound,
        "the stop must stay inside {bound:?}, it took {elapsed:?}"
    );
}

/// The seconds that the slow-close hook holds one node close.
///
/// The value is far past [`lptr_daemon::NETWORK_CLOSE_DEADLINE`], so
/// the service must abandon the close.
const SLOW_CLOSE_SECS: &str = "30";

/// The service stops inside the close bound when a close overruns it.
///
/// This case is the positive control of the bound. The service runs
/// with the slow-close hook of the transport crate. The close of the
/// node then holds its blocking thread for 30 seconds. The service
/// must abandon that close at
/// [`lptr_daemon::NETWORK_CLOSE_DEADLINE`]. It must name the profile
/// in a warning, and it must exit inside the bound and the margin. No
/// later step may wait for the abandoned close. The drop of the stack
/// must leave it, and the runtime shutdown must leave its thread.
///
/// The warning assertion is the control of the hook. A build without
/// the hook closes the node in about one second, and it prints no such
/// warning.
///
/// Falsification: take the `close_started` check out of
/// `impl Drop for TailscaleNode`. The drop of the abandoned stack then
/// runs the close a second time, on the thread of the drop. The
/// shutdown waits for that thread, and the time assertion fails.
#[test]
fn lan_stop_bound_with_a_slow_close() {
    let hs_bin = common::headscale_bin();
    let hs = HeadscaleFixture::start(&hs_bin);
    let key = hs.create_user_and_key(&hs_bin, "slowuser");
    assert!(!key.is_empty(), "the pre-auth key must not be empty");

    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("LPTR_TEST_SLOW_CLOSE_SECS", SLOW_CLOSE_SECS)
        .start();

    let output = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "test-slow-stop",
            "--auth-key-stdin",
            "--control-server",
            &hs.url,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("the add must run");
    assert!(
        output.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The node must hold a live tailnet, so the close has real work.
    let show_out = wait_for_joined(tmp.path(), "test-slow-stop", 30);
    assert_eq!(
        detail_field(&show_out, "State").as_deref(),
        Some("joined"),
        "the profile must join before the stop: {show_out}"
    );

    // The margin covers the tail of the stop after the deadline. That
    // tail holds the join of the accept tasks and the shutdown of the
    // runtime. Each one carries its own bound. The discovery teardown
    // runs beside the close, so it adds no time here.
    let margin = std::time::Duration::from_secs(3);
    let bound = lptr_daemon::NETWORK_CLOSE_DEADLINE + margin;
    // The wait covers the whole hook time, so a failed run reports the
    // time that the stop took.
    let wait = bound + std::time::Duration::from_secs(60);
    let start = std::time::Instant::now();
    // SAFETY: the process is alive, and the service handle reaps it.
    unsafe { libc::kill(svc.pid(), libc::SIGTERM) };
    let status = svc.wait(wait);
    let elapsed = start.elapsed();
    println!("the stop with a slow Tailscale close took {elapsed:?}");
    let status =
        status.unwrap_or_else(|| panic!("the service must exit after SIGTERM, waited {elapsed:?}"));
    assert!(
        status.success(),
        "the service must exit without an error: {status}"
    );
    assert!(
        elapsed <= bound,
        "the stop must stay inside {bound:?}, it took {elapsed:?}"
    );

    // The control of the hook: the service abandoned a close that ran
    // past the deadline, and it named the profile.
    let warning = svc.wait_for_log_line("did not close within the deadline", margin);
    assert!(
        warning.is_some(),
        "the service must warn about the abandoned close: {}",
        svc.captured_stderr().join("\n")
    );
}

/// The bound of one short overlay command of the live case.
const OVERLAY_COMMAND_BOUND: std::time::Duration = std::time::Duration::from_secs(90);

/// Return the tailnet address of one joined profile.
fn tailnet_address(show_out: &str) -> String {
    let ips = detail_field(show_out, "IPs")
        .unwrap_or_else(|| panic!("show must carry the address line: {show_out}"));
    ips.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .find(|value| value.starts_with("100.64."))
        .unwrap_or_else(|| panic!("the profile must hold a tailnet address: {show_out}"))
        .to_string()
}

/// `grant add --network` over headscale, then one exec from the
/// Controller.
///
/// The case runs the three paths of the command over one tailnet.
///
/// 1. B offers control of itself to A. No record exists, so the
///    ceremony runs and the person at A picks the card. The ceremony
///    gives A the route back to B before the command ends. The case
///    reads that route at once, and it writes no route by hand.
/// 2. A pings B over the recorded route. No step of the case touches
///    the file of the routes.
/// 3. The Service of A restarts and the route file moves aside. No
///    Session and no route then name the Point of the candidate. The
///    offer of A therefore runs the ceremony, and a new request
///    appears at B.
/// 4. The route comes back. A offers control of itself to B, and the
///    route names the Point. The reverse path therefore runs, no
///    request appears at B, and no person acts there.
///
/// The offer of step 4 gives A the grant of B. A flow of that kind
/// stops on its own grant, so the ceremony of step 3 must run before
/// it.
///
/// Falsification: return `None` from `resolve_overlay_device` in
/// `lptr-daemon/src/ipc_server.rs`. Step 4 then runs the ceremony, the
/// request count at B grows, and the assertion goes RED. Drop the
/// `accepted_peer_address` call of `listen` in
/// `lptr-transport/src/tailscale.rs`. Step 1 then records no route,
/// and the ping of step 2 fails.
#[test]
fn lan_grant_add_over_headscale_then_ping() {
    let hs_bin = common::headscale_bin();
    let hs = HeadscaleFixture::start(&hs_bin);
    let key_a = hs.create_user_and_key(&hs_bin, "user-a");
    let key_b = hs.create_user_and_key(&hs_bin, "user-b");
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_b = tempfile::TempDir::new().expect("the data directory must exist");

    let svc_a = isolated_service(tmp_a.path());
    let _svc_b = isolated_service(tmp_b.path());
    join_one(tmp_a.path(), "ts-a", "node-a", &hs.url, &key_a);
    join_one(tmp_b.path(), "ts-b", "node-b", &hs.url, &key_b);

    let addr_a = tailnet_address(&wait_for_joined(tmp_a.path(), "ts-a", 60));
    let addr_b = tailnet_address(&wait_for_joined(tmp_b.path(), "ts-b", 60));
    assert!(
        wait_for_overlay_peer(tmp_b.path(), "ts-b", &addr_a),
        "A must reach the peer list of B"
    );
    assert!(
        wait_for_overlay_peer(tmp_a.path(), "ts-a", &addr_b),
        "B must reach the peer list of A"
    );

    let id_a = self_device_id(tmp_a.path());
    let id_b = self_device_id(tmp_b.path());

    // Step 1: the ceremony over the overlay. B offers control of itself
    // and A picks the card that carries the symbols of B.
    let run = drive_grant_add_network(tmp_b.path(), tmp_a.path(), &addr_a, "ts-b", Pick::True);
    assert!(
        run.request.success(),
        "the offer must complete: {} {}",
        run.request.stdout_text(),
        run.request.stderr_text()
    );
    assert!(
        run.request.stdout_text().contains("can now control"),
        "the offer must report the grant: {}",
        run.request.stdout_text()
    );
    let grant_on_b = record_of(tmp_b.path(), &id_a).expect("B must hold a record of A");
    assert!(
        !grant_on_b["control_grant"].is_null(),
        "B must hold the grant of A: {grant_on_b}"
    );
    let link_on_a = record_of(tmp_a.path(), &id_b).expect("A must hold a record of B");
    assert!(
        !link_on_a["control_link"].is_null(),
        "A must hold the control marker of B: {link_on_a}"
    );
    assert!(
        link_on_a["control_grant"].is_null(),
        "A must hold no grant of B yet: {link_on_a}"
    );

    // The ceremony gave the responder the route back to the dialer.
    // The peer records that route before its answer leaves. The case
    // therefore reads the file one time and waits for nothing.
    let profile_a = profile_id_of(tmp_a.path(), "tailscale");
    let recorded = address_hint(tmp_a.path(), &id_b, &profile_a).unwrap_or_else(|| {
        panic!("the ceremony must give A the route of B on profile {profile_a}")
    });
    assert_eq!(
        recorded,
        (addr_b.clone(), lptr_transport::DEFAULT_PORT),
        "A must record the address that reached it"
    );

    // Step 2: the new Controller pings the Point over that route. No
    // step of the case touches the file of the routes.
    let short_b = lptr_identity::DeviceId::parse(&id_b)
        .expect("the Device ID of B must parse")
        .short();
    let ping = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "ping", &short_b])
        .timeout(OVERLAY_COMMAND_BOUND)
        .output()
        .expect("the ping must run");
    assert!(
        ping.status.success(),
        "the ping of the Controller must succeed: {} {}",
        String::from_utf8_lossy(&ping.stdout),
        String::from_utf8_lossy(&ping.stderr)
    );

    // Step 3: the Service of A restarts, so the Session of the ping
    // closes. The route file then moves aside. No source names the
    // Point behind the candidate, so the offer runs the ceremony.
    drop(svc_a);
    let _svc_a = isolated_service(tmp_a.path());
    let rejoined = wait_for_joined(tmp_a.path(), "ts-a", 60);
    assert_eq!(
        detail_field(&rejoined, "State").as_deref(),
        Some("joined"),
        "the profile of A must join again after the restart: {rejoined}"
    );
    assert!(
        wait_for_overlay_peer(tmp_a.path(), "ts-a", &addr_b),
        "B must reach the peer list of A again"
    );
    let paths = tmp_a.path().join("paths.json");
    let saved = tmp_a.path().join("paths.saved");
    std::fs::rename(&paths, &saved).expect("the route file must move aside");

    let before_ids = request_ids(tmp_b.path());
    let mut ceremony = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp_a.path())
        .env("LC_ALL", "C")
        .args(["grant", "add", "--network", "ts-a", &addr_b])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the offer without a route must start");
    let mut new_request = None;
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let ids = request_ids(tmp_b.path());
        if let Some(id) = ids.iter().find(|id| !before_ids.contains(id)) {
            new_request = Some(id.clone());
            break;
        }
    }
    let _ = ceremony.kill();
    let _ = ceremony.wait();
    assert!(
        new_request.is_some(),
        "the offer without a route must run the ceremony at the peer"
    );
    let unchanged_on_a = record_of(tmp_a.path(), &id_b).expect("A must keep its record of B");
    assert!(
        unchanged_on_a["control_grant"].is_null(),
        "an unanswered ceremony must write no grant: {unchanged_on_a}"
    );
    let unchanged_on_b = record_of(tmp_b.path(), &id_a).expect("B must keep its record of A");
    assert!(
        unchanged_on_b["control_link"].is_null(),
        "an unanswered ceremony must write no marker at the peer: {unchanged_on_b}"
    );

    // Step 4: the recorded route comes back. A offers control of
    // itself, and the route names the Point. The reverse path
    // therefore runs. No request appears at B, and no person acts
    // there.
    std::fs::rename(&saved, &paths).expect("the route file must come back");
    let before_ids = request_ids(tmp_b.path());
    let reverse = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["grant", "add", "--network", "ts-a", &addr_b])
        .timeout(OVERLAY_COMMAND_BOUND)
        .output()
        .expect("the reverse offer must run");
    let reverse_out = String::from_utf8_lossy(&reverse.stdout).into_owned();
    let reverse_err = String::from_utf8_lossy(&reverse.stderr).into_owned();
    assert_eq!(
        reverse.status.code(),
        Some(0),
        "the reverse path must exit with zero: {reverse_out} {reverse_err}"
    );
    assert!(
        reverse_out.contains("can now control"),
        "the reverse path must report the grant: {reverse_out} {reverse_err}"
    );
    let after_ids = request_ids(tmp_b.path());
    assert!(
        after_ids.iter().all(|id| before_ids.contains(id)),
        "the reverse path must create no request at the peer: {after_ids:?}"
    );
    let granted_on_a = record_of(tmp_a.path(), &id_b).expect("A must hold a record of B");
    assert!(
        !granted_on_a["control_grant"].is_null(),
        "A must hold the grant of B: {granted_on_a}"
    );
    let linked_on_b = record_of(tmp_b.path(), &id_a).expect("B must hold a record of A");
    assert!(
        !linked_on_b["control_link"].is_null(),
        "B must hold the control marker of A: {linked_on_b}"
    );

    // The path list holds the overlay row of the recorded route.
    let listed = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "paths", &short_b])
        .timeout(OVERLAY_COMMAND_BOUND)
        .output()
        .expect("the path list must run");
    let paths_out = String::from_utf8_lossy(&listed.stdout).into_owned();
    // Both Services reach no discovery daemon, so the list holds no
    // local row. The overlay row is the active row on every platform.
    assert!(
        !holds_local_row(&paths_out),
        "the local network must reach no Point of this case: {paths_out}"
    );
    let overlay_row = paths_out
        .lines()
        .find(|line| line.contains(&profile_a))
        .unwrap_or_else(|| panic!("the path list must hold the overlay row: {paths_out}"));
    assert!(
        overlay_row.starts_with('*'),
        "the overlay row must be the active path: [{overlay_row}]"
    );
    assert!(
        overlay_row.contains(&addr_b),
        "the overlay row must name the address of the peer: [{overlay_row}]"
    );
}

// -- One command of a Point over the tailnet -------------------------------

/// The command that writes to both descriptors and ends with three.
const TWO_STREAM_COMMAND: &str = "echo one; echo first 1>&2; echo two; echo second 1>&2; exit 3";

/// The record of one key refresh in the log of a Service.
const KEY_UPDATE_LINE: &str = "key update sent";

/// The log level of the Target of one linked tailnet.
#[derive(Clone, Copy)]
enum ServiceLog {
    /// Both Services keep the default level.
    Default,
    /// The Target writes its debug records.
    TargetDebug,
}

/// Start a Service that no peer reaches over the local network.
///
/// The builder stops the contact with the discovery daemon of the
/// platform. The tailnet is then the only path of the Service.
fn isolated_service(data_dir: &std::path::Path) -> ServiceProcess {
    ServiceProcess::builder(data_dir)
        .without_local_discovery()
        .start()
}

/// Start an isolated Service that writes its debug records.
fn isolated_debug_service(data_dir: &std::path::Path) -> ServiceProcess {
    ServiceProcess::builder(data_dir)
        .env("RUST_LOG", "debug")
        .without_local_discovery()
        .start()
}

/// Two Services on one tailnet, with the grant of the Target.
///
/// Both Services reach each other over the tailnet alone. Neither one
/// reaches the discovery daemon of the platform, so the local network
/// carries no candidate of this case.
///
/// The fixture drives the real offer of the Target. The Controller then
/// holds the control marker, and the Target holds the grant. The same
/// ceremony records the route of the Target at the Controller.
///
/// The field order ends both Services before the headscale server.
struct LinkedTailnet {
    /// The guard of the session holder of the Target. The holder runs the
    /// command and outlives the Service, so the guard ends it first.
    _holder: common::holders::HolderGuard,
    /// The Service of the Point that runs the command.
    target_service: ServiceProcess,
    /// The Service of the Point that runs the command line.
    _controller_service: ServiceProcess,
    /// The headscale server of the tailnet.
    _fixture: HeadscaleFixture,
    /// The data directory of the Target.
    _target_dir: tempfile::TempDir,
    /// The data directory of the Controller.
    controller_dir: tempfile::TempDir,
    /// The short identifier of the Target.
    target_short: String,
    /// The tailnet address of the Target.
    target_address: String,
    /// The profile identifier of the Controller.
    controller_profile: String,
}

impl LinkedTailnet {
    /// Start both Services and drive the offer of the Target.
    fn start(log: ServiceLog) -> Self {
        let hs_bin = common::headscale_bin();
        let fixture = HeadscaleFixture::start(&hs_bin);
        let controller_key = fixture.create_user_and_key(&hs_bin, "user-a");
        let target_key = fixture.create_user_and_key(&hs_bin, "user-b");
        let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
        let target_dir = tempfile::TempDir::new().expect("the data directory must exist");

        let controller_service = isolated_service(controller_dir.path());
        let target_service = match log {
            ServiceLog::Default => isolated_service(target_dir.path()),
            ServiceLog::TargetDebug => isolated_debug_service(target_dir.path()),
        };
        join_one(
            controller_dir.path(),
            "ts-a",
            "node-a",
            &fixture.url,
            &controller_key,
        );
        join_one(
            target_dir.path(),
            "ts-b",
            "node-b",
            &fixture.url,
            &target_key,
        );

        let controller_address =
            tailnet_address(&wait_for_joined(controller_dir.path(), "ts-a", 60));
        let target_address = tailnet_address(&wait_for_joined(target_dir.path(), "ts-b", 60));
        assert!(
            wait_for_overlay_peer(target_dir.path(), "ts-b", &controller_address),
            "the Controller must reach the peer list of the Target"
        );
        assert!(
            wait_for_overlay_peer(controller_dir.path(), "ts-a", &target_address),
            "the Target must reach the peer list of the Controller"
        );

        let controller_id = self_device_id(controller_dir.path());
        let target_id = self_device_id(target_dir.path());

        // The Target offers control of itself over the tailnet. The
        // person at the Controller picks the card of the Target.
        let run = drive_grant_add_network(
            target_dir.path(),
            controller_dir.path(),
            &controller_address,
            "ts-b",
            Pick::True,
        );
        assert!(
            run.request.success(),
            "the offer must complete: {} {}",
            run.request.stdout_text(),
            run.request.stderr_text()
        );
        let grant = record_of(target_dir.path(), &controller_id)
            .expect("the Target must hold a record of the Controller");
        assert!(
            !grant["control_grant"].is_null(),
            "the Target must hold the grant of the Controller: {grant}"
        );
        let link = record_of(controller_dir.path(), &target_id)
            .expect("the Controller must hold a record of the Target");
        assert!(
            !link["control_link"].is_null(),
            "the Controller must control the Target: {link}"
        );

        // The ceremony gave the Controller the route of the Target.
        let controller_profile = profile_id_of(controller_dir.path(), "tailscale");
        let recorded = address_hint(controller_dir.path(), &target_id, &controller_profile)
            .unwrap_or_else(|| panic!("the ceremony must record the route of the Target"));
        assert_eq!(
            recorded,
            (target_address.clone(), lptr_transport::DEFAULT_PORT),
            "the Controller must record the address of the Target"
        );

        let target_short = lptr_identity::DeviceId::parse(&target_id)
            .expect("the Device ID of the Target must parse")
            .short();

        Self {
            _holder: common::holders::HolderGuard {
                data_dir: target_dir.path().to_path_buf(),
            },
            target_service,
            _controller_service: controller_service,
            _fixture: fixture,
            _target_dir: target_dir,
            controller_dir,
            target_short,
            target_address,
            controller_profile,
        }
    }

    /// The data directory of the Controller.
    fn controller_dir(&self) -> &std::path::Path {
        self.controller_dir.path()
    }

    /// Count the key refresh records in the log of the Target.
    fn key_updates(&self) -> usize {
        self.target_service
            .captured_stdout()
            .into_iter()
            .chain(self.target_service.captured_stderr())
            .filter(|line| line.contains(KEY_UPDATE_LINE))
            .count()
    }

    /// Assert that the overlay carries the Session of the Target.
    ///
    /// The path list marks the active path with a star. Both Services
    /// reach no discovery daemon, so the list holds no local row. The
    /// overlay row is therefore the active row on every platform.
    fn assert_overlay_path(&self) {
        let listed = lptr_cmd(self.controller_dir())
            .env("LC_ALL", "C")
            .args(["point", "paths", self.target_short.as_str()])
            .timeout(OVERLAY_COMMAND_BOUND)
            .output()
            .expect("the path list must run");
        let text = String::from_utf8_lossy(&listed.stdout).into_owned();
        assert!(
            !holds_local_row(&text),
            "the local network must reach no Point of this case: {text}"
        );
        let row = text
            .lines()
            .find(|line| line.contains(&self.controller_profile))
            .unwrap_or_else(|| panic!("the path list must hold the overlay row: {text}"));
        assert!(
            row.starts_with('*'),
            "the overlay row must be the active path: [{row}]"
        );
        assert!(
            row.contains(&self.target_address),
            "the overlay row must name the address of the Target: [{row}]"
        );
    }
}

/// One command over the tailnet keeps both streams and its code.
///
/// The command writes to both descriptors in turn. It then ends with
/// the code three. Each stream keeps its own order at the command
/// line. The path list names the overlay row as the active path, so
/// the tailnet carried the command.
///
/// Falsification: write every block on the standard output in
/// `write_output` (`lptr/src/commands/terminal.rs`). The error output
/// of the case then holds no line of the command and it goes RED.
#[test]
fn lan_exec_over_headscale() {
    let linked = LinkedTailnet::start(ServiceLog::Default);

    let exec = lptr_cmd(linked.controller_dir())
        .env("LC_ALL", "C")
        .args([
            "terminal",
            "exec",
            linked.target_short.as_str(),
            "--",
            TWO_STREAM_COMMAND,
        ])
        .timeout(OVERLAY_COMMAND_BOUND)
        .output()
        .expect("the command must run");
    let stdout = String::from_utf8_lossy(&exec.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&exec.stderr).into_owned();

    assert_eq!(
        stdout, "one\ntwo\n",
        "the output keeps its order: [{stdout}] [{stderr}]"
    );
    assert!(
        stderr.contains("first\nsecond\n"),
        "the error output keeps its order: [{stderr}]"
    );
    assert_eq!(
        exec.status.code(),
        Some(3),
        "the command line exits with the code: [{stdout}] [{stderr}]"
    );
    linked.assert_overlay_path();
}

/// The counted bytes of the large command.
const LARGE_STDOUT_BYTES: u64 = 1_073_741_824;

/// The bytes that the large command writes before the counted phase.
///
/// A Session refreshes its keys after one gibibyte of frames. This
/// phase spends that budget but 64 mebibytes of it. The counted phase
/// therefore crosses the refresh near its start. The case needs no
/// hook, and the Services keep the trigger of the product.
const CHARGE_STDERR_BYTES: u64 = LARGE_STDOUT_BYTES - 64 * 1024 * 1024;

/// The bound of the large command.
///
/// The command moves two gibibytes over the tailnet of one host.
const LARGE_COMMAND_BOUND: std::time::Duration = std::time::Duration::from_secs(1800);

/// The bound on the last read of one counted stream.
const COUNTER_JOIN_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

/// The bytes of one stream that the counter keeps.
///
/// The command writes zero bytes alone. A line of the command line
/// carries text, so the counter keeps it. The bound holds the memory
/// of the case low.
const KEPT_BYTES: usize = 4096;

/// Count the bytes of one stream and keep the bytes that are not zero.
///
/// The thread reads the stream to its end. It answers with the count
/// and the kept bytes. It never holds the whole stream.
fn count_zero_stream(
    mut stream: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<(u64, Vec<u8>)> {
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 256 * 1024];
        let zeros = vec![0u8; buffer.len()];
        let mut total = 0u64;
        let mut kept: Vec<u8> = Vec::new();
        loop {
            let read = match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            total += read as u64;
            // The comparison of two slices reads the block at once.
            if buffer[..read] != zeros[..read] {
                for byte in &buffer[..read] {
                    if *byte != 0 && kept.len() < KEPT_BYTES {
                        kept.push(*byte);
                    }
                }
            }
        }
        (total, kept)
    })
}

/// Join one counter thread inside a bound.
fn join_counter(handle: std::thread::JoinHandle<(u64, Vec<u8>)>, label: &str) -> (u64, Vec<u8>) {
    let deadline = std::time::Instant::now() + COUNTER_JOIN_BOUND;
    while !handle.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the counter of the {label} must reach the end of the stream"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    handle
        .join()
        .unwrap_or_else(|_| panic!("the counter of the {label} must not panic"))
}

/// Wait for one command line inside a bound.
///
/// The call ends a command line that passes the bound. No case
/// therefore waits without an end.
fn wait_bounded(
    child: &mut std::process::Child,
    bound: std::time::Duration,
) -> std::process::ExitStatus {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return status,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(error) => panic!("the command line must answer: {error}"),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("the command line must end inside {bound:?}");
}

/// One gibibyte crosses a key refresh with its exact count.
///
/// The command writes two phases. The charge phase spends the volume
/// budget of the Session but 64 mebibytes. The counted phase then
/// writes one gibibyte, and the Session refreshes its keys near the
/// start of that phase.
///
/// The case counts both streams as they arrive. It holds no phase in
/// memory. The command line writes no line of its own, so no deadline
/// ended the stream. The path list names the overlay row as the active
/// path, so the tailnet carried the command.
///
/// Falsification: drop one block of `read_blocks` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) after the first megabyte.
/// The count of the counted phase then falls short and the case goes
/// RED.
#[test]
fn lan_one_gib_across_key_update_exact_count() {
    let linked = LinkedTailnet::start(ServiceLog::TargetDebug);
    assert_eq!(
        linked.key_updates(),
        0,
        "the Session must carry no refresh before the command"
    );

    let command = format!(
        "head -c {CHARGE_STDERR_BYTES} /dev/zero 1>&2; head -c {LARGE_STDOUT_BYTES} /dev/zero; \
         exit 7"
    );
    let started = std::time::Instant::now();
    let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", linked.controller_dir())
        .env("LC_ALL", "C")
        .args([
            "terminal",
            "exec",
            linked.target_short.as_str(),
            "--",
            command.as_str(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the command line must start");
    let stdout = count_zero_stream(child.stdout.take().expect("the output must be piped"));
    let stderr = count_zero_stream(child.stderr.take().expect("the error output must be piped"));
    let status = wait_bounded(&mut child, LARGE_COMMAND_BOUND);
    let elapsed = started.elapsed();
    let (out_bytes, out_kept) = join_counter(stdout, "output");
    let (err_bytes, err_kept) = join_counter(stderr, "error output");

    assert_eq!(
        out_bytes, LARGE_STDOUT_BYTES,
        "every byte of the counted phase must arrive in {elapsed:?}"
    );
    assert!(
        out_kept.is_empty(),
        "the output must carry the bytes of the command alone"
    );
    assert_eq!(
        err_bytes, CHARGE_STDERR_BYTES,
        "every byte of the charge phase must arrive in {elapsed:?}"
    );
    assert!(
        err_kept.is_empty(),
        "the command line must write no line of its own: {}",
        String::from_utf8_lossy(&err_kept)
    );
    assert_eq!(
        status.code(),
        Some(7),
        "the command line exits with the code of the command"
    );
    linked.assert_overlay_path();

    // The record of the refresh can lag the end of the command line.
    assert!(
        linked
            .target_service
            .wait_for_log_line(KEY_UPDATE_LINE, std::time::Duration::from_secs(10))
            .is_some(),
        "the Session must refresh its keys inside the run"
    );
    assert!(
        linked.key_updates() >= 1,
        "the Session must refresh its keys inside the run"
    );
}

/// The name prefix of the two log threads of one embedded node.
const LOG_THREAD_PREFIX: &str = "tsnet-log";

/// The extra places in the thread list buffer of the macOS reader.
///
/// The reader asks for the thread count first and for the list second.
/// The service can start a thread between the two calls, and the
/// kernel then cuts the list at the buffer end. The margin keeps the
/// cut away from a leaked log thread.
#[cfg(target_os = "macos")]
const THREAD_LIST_MARGIN: usize = 32;

/// Watch the node log threads of one process and report the count.
///
/// A count of zero after a close proves nothing by itself: a reader
/// that never started leaves the same count. The watcher therefore
/// names the count that the service reached while its join ran, and
/// the test asserts that count before it asserts the zero.
///
/// The thread stops at the first count above zero, or at the bound.
/// Both platform branches of [`node_log_threads`] serve it.
fn watch_node_log_threads(pid: i32, bound: std::time::Duration) -> std::thread::JoinHandle<usize> {
    std::thread::Builder::new()
        .name("log-thread-watch".to_string())
        .spawn(move || {
            let deadline = std::time::Instant::now() + bound;
            loop {
                let count = node_log_threads(pid);
                if count > 0 || std::time::Instant::now() >= deadline {
                    return count;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        })
        .expect("the watch thread must start")
}

/// Count the node log threads of one process.
///
/// Linux names each thread in `/proc/<pid>/task/<tid>/comm`. macOS
/// gives the name in the `pth_name` field of the thread info, which
/// the `libproc` crate reads. Any other target stops the test: a
/// silent count of zero would pass the leak assertion on every run.
fn node_log_threads(pid: i32) -> usize {
    #[cfg(target_os = "linux")]
    {
        let dir = std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap_or_else(|e| panic!("the task directory of process {pid} must open: {e}"));
        dir.flatten()
            .filter(|task| {
                std::fs::read_to_string(task.path().join("comm"))
                    .map(|comm| comm.trim_end().starts_with(LOG_THREAD_PREFIX))
                    .unwrap_or(false)
            })
            .count()
    }
    #[cfg(target_os = "macos")]
    {
        use libproc::libproc::proc_pid::{ListThreads, listpidinfo, pidinfo};
        use libproc::libproc::task_info::TaskInfo;
        use libproc::libproc::thread_info::ThreadInfo;

        let task = pidinfo::<TaskInfo>(pid, 0)
            .unwrap_or_else(|e| panic!("the task info of process {pid} must be readable: {e}"));
        let places = task.pti_threadnum.max(0) as usize + THREAD_LIST_MARGIN;
        let threads = listpidinfo::<ListThreads>(pid, places)
            .unwrap_or_else(|e| panic!("the thread list of process {pid} must be readable: {e}"));
        threads
            .into_iter()
            .filter(|tid| {
                pidinfo::<ThreadInfo>(pid, *tid)
                    .map(|info| thread_name(&info.pth_name).starts_with(LOG_THREAD_PREFIX))
                    .unwrap_or(false)
            })
            .count()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        panic!("this target offers no thread name source; the leak check needs one");
    }
}

/// Read the name of one thread from its fixed C buffer.
///
/// The kernel writes the name and one NUL byte. The rest of the buffer
/// holds no name.
#[cfg(target_os = "macos")]
fn thread_name(raw: &[std::os::raw::c_char]) -> String {
    let bytes: Vec<u8> = raw
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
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

/// Recursively scan a directory for a byte pattern in any file (raw
/// bytes, not just UTF-8 files).
fn scan_dir_for_bytes(dir: &std::path::Path, needle: &[u8]) -> usize {
    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                count += scan_dir_for_bytes(&path, needle);
            } else if let Ok(content) = std::fs::read(&path)
                && content.windows(needle.len()).any(|w| w == needle)
            {
                count += 1;
            }
        }
    }
    count
}

// -- Fixture helpers -------------------------------------------------------

/// The bound of the start of one headscale server.
const SERVER_START_BOUND: std::time::Duration = std::time::Duration::from_secs(15);

/// A running headscale server that its drop ends.
///
/// The guard owns the child from the spawn on. Every end of the start,
/// a panic included, therefore ends the server and reaps it.
struct ServerChild {
    /// The server process.
    child: std::process::Child,
    /// The facts of the server for the fixture log.
    tracked: common::fixture_log::Tracked,
}

impl ServerChild {
    /// Spawn one headscale server with the given configuration.
    ///
    /// The server listens on `port` of the loopback address.
    fn spawn(bin: &std::path::Path, config_path: &str, port: u16) -> Self {
        let mut command = Command::new(bin);
        command
            .args(["serve", "--config", config_path])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn().expect("the headscale server must start");
        let tracked = common::fixture_log::Tracked::child(&command, &child)
            .listen(format!("127.0.0.1:{port}"))
            .config(std::path::Path::new(config_path));
        tracked.log_start();
        Self { child, tracked }
    }

    /// Report the end of the server, or `None` while it runs.
    fn ended(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }
}

impl ServerChild {
    /// End the server and reap it. The answer is the observed end.
    fn stop(&mut self) -> common::fixture_log::End {
        use common::fixture_log::End;
        // Check whether the process already exited before sending a
        // signal. This avoids killing a reused PID.
        match self.child.try_wait() {
            Ok(Some(status)) => return End::of(status),
            Err(_) => return End::Unobserved,
            Ok(None) => {}
        }
        // Send SIGTERM for a clean shutdown.
        let pid = self.child.id() as i32;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        // Wait up to 2 seconds for the process to exit.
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
        // SIGKILL as a fallback.
        let _ = self.child.kill();
        End::of_wait(self.child.wait())
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        let end = self.stop();
        self.tracked.log_stop(end);
    }
}

struct HeadscaleFixture {
    /// The guard of the server process. Its drop ends the server.
    ///
    /// The field comes first, so the server ends before the fixture
    /// removes its directory.
    _server: ServerChild,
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
             disable_check_updates: true\n\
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
             \x20   stun_listen_addr: 127.0.0.1:0\n\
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
        let mut server = ServerChild::spawn(
            bin,
            cfg_path
                .to_str()
                .expect("the configuration path must be text"),
            port,
        );
        // The guard holds the server. A panic of the deadline therefore
        // ends it and reaps it.
        let deadline = std::time::Instant::now() + SERVER_START_BOUND;
        loop {
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the headscale server must listen inside {SERVER_START_BOUND:?}; \
                 the server ended with {:?}",
                server.ended()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Self {
            _server: server,
            url,
            config_path: cfg_path.to_string_lossy().into_owned(),
            _dir: dir,
        }
    }

    /// Create a user and one single-use pre-auth key.
    ///
    /// The key is not reusable, so a second join with the same key must
    /// fail with the reason from the control server.
    fn create_user_and_key(&self, bin: &std::path::Path, user: &str) -> String {
        admin_call(
            bin,
            &["--config", &self.config_path, "users", "create", user],
            "user create",
        );
        let key = admin_call(
            bin,
            &[
                "--config",
                &self.config_path,
                "preauthkeys",
                "create",
                "-u",
                "1",
                "--expiration",
                "1h",
            ],
            "key create",
        );
        String::from_utf8_lossy(&key.stdout)
            .lines()
            .last()
            .unwrap_or("")
            .trim()
            .to_string()
    }
}

/// Every test Service carries the panic switch of the Tailscale control
/// plane in its environment.
///
/// The node of a test Service then panics before it logs in to the
/// Tailscale control plane. No test thus reaches that plane by mistake.
/// The test reads the environment of the running Service from `/proc`.
///
/// Falsification: drop the `cmd.env` call of the panic switch in
/// `ServiceProcess::start_inner`. Or misspell the name of the switch in
/// the harness. The environment then lacks the variable, and the
/// assertion goes RED.
#[cfg(target_os = "linux")]
#[test]
fn lan_a_test_service_carries_the_control_plane_panic_switch() {
    let tmp = tempfile::TempDir::new().expect("the data directory must exist");
    let service = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let environ = std::fs::read(format!("/proc/{}/environ", service.pid()))
        .expect("the environment of the Service must be readable");
    // The literal name, not the constant of the harness: a wrong name
    // in the harness then fails here.
    let wanted = b"TS_PANIC_IF_HIT_MAIN_CONTROL=1";
    assert!(
        environ
            .split(|byte| *byte == 0)
            .any(|entry| entry == wanted.as_slice()),
        "the Service carries TS_PANIC_IF_HIT_MAIN_CONTROL=1"
    );
}

/// A case value of the panic switch gives way to the value of the
/// harness.
///
/// The case sets `TS_PANIC_IF_HIT_MAIN_CONTROL=0` on the builder. The
/// running Service still carries `1`, because the harness sets the
/// switch after the variables of a case.
///
/// Falsification: set the switch before the variables of a case in
/// `ServiceProcess::start_inner`. The Service then carries `0`, and the
/// assertion goes RED.
#[cfg(target_os = "linux")]
#[test]
fn lan_a_case_value_of_the_panic_switch_gives_way_to_the_harness() {
    let tmp = tempfile::TempDir::new().expect("the data directory must exist");
    let service = ServiceProcess::builder(tmp.path())
        .env("TS_PANIC_IF_HIT_MAIN_CONTROL", "0")
        .without_local_discovery()
        .start();
    let environ = std::fs::read(format!("/proc/{}/environ", service.pid()))
        .expect("the environment of the Service must be readable");
    let entries: Vec<&[u8]> = environ.split(|byte| *byte == 0).collect();
    assert!(
        entries.contains(&b"TS_PANIC_IF_HIT_MAIN_CONTROL=1".as_slice()),
        "the Service carries TS_PANIC_IF_HIT_MAIN_CONTROL=1"
    );
    assert!(
        !entries.contains(&b"TS_PANIC_IF_HIT_MAIN_CONTROL=0".as_slice()),
        "the case value gives way"
    );
}

/// A `service run` built with `lptr_cmd` carries the panic switch.
///
/// The test reads the environment of the command and starts no
/// Service.
///
/// Falsification: drop the switch of `lptr_cmd`. The command then lacks
/// the variable, and the assertion goes RED.
#[test]
fn a_service_run_of_lptr_cmd_carries_the_panic_switch() {
    let tmp = tempfile::TempDir::new().expect("the data directory must exist");
    let mut command = lptr_cmd(tmp.path());
    command.args(["service", "run"]);
    let switch = command
        .get_envs()
        .find(|(key, _)| *key == std::ffi::OsStr::new("TS_PANIC_IF_HIT_MAIN_CONTROL"))
        .and_then(|(_, value)| value);
    assert_eq!(
        switch,
        Some(std::ffi::OsStr::new("1")),
        "the command carries TS_PANIC_IF_HIT_MAIN_CONTROL=1"
    );
}
