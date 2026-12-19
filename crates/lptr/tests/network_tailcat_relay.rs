#![allow(missing_docs)]
#![cfg(feature = "net-tailcat")]
//! CLI tests of a Tailcat profile whose relay map or relay server fails.
//!
//! Each test starts the test relay server in the test process. The
//! Service gets the address of the relay server and of its relay map
//! through the test variables of the test build. A test takes the map or
//! the relay server down and brings it back. No test reaches a public
//! relay server. No Service of this file advertises on the local
//! network.

mod common;

use common::easytier::{JOIN_ADDR, SEED_ADDR, add_profile, seed_url, wait_for_listener};
use common::pty::{PTY_BOUND, PtyClient};
use common::tailcat::{OWN_RELAY_HOST, TestRelay};
use common::tailcat_services::{
    DETACH, EXCHANGE_WAIT, ForceRelay, LOG_FILTER, NETWORK, Services, a_session_profile,
    close_session, exchanged, lptr, own_tunnel_address, peer_rows, ping_until_pass, profile_dir,
    profile_id, run_case, shown, start_b, tailcat_only,
};
use common::{ServiceProcess, detail_field, lptr_cmd};
use lptr::i18n::Catalog;
use lptr_daemon::network::tailcat::{KEYS_FILE, load_peer};
use std::path::Path;
use std::time::{Duration, Instant};

/// The bound of one CLI command of these tests. It holds the join
/// deadline and the start of the client.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The bound of the return to `joined` with no command.
const RETURN_BOUND: Duration = Duration::from_secs(120);

/// The wait for the `error` state with its cause.
const ERROR_WAIT: Duration = Duration::from_secs(90);

/// The wait for the joined state of the EasyTier profile.
const EASYTIER_WAIT: Duration = Duration::from_secs(60);

/// The network ID of the EasyTier profile.
const EASYTIER_NETWORK: &str = "tailcat-relay-beside-easytier";

/// The secret of the EasyTier profile.
const EASYTIER_SECRET: &str = "a-test-secret-of-the-easytier-profile";

/// Run one `lptr network` command against a data folder.
fn network(dir: &Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(dir)
        .env("LC_ALL", "C")
        .arg("network")
        .args(args)
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the network command must run")
}

/// The stdout and the stderr of one output.
fn texts(output: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The `network show --json` document of `name`, or null.
fn show_json(dir: &Path, name: &str) -> serde_json::Value {
    let show = network(dir, &["show", name, "--json"]);
    serde_json::from_slice(&show.stdout).unwrap_or(serde_json::Value::Null)
}

/// Poll `network show --json` of `name` until `ready` accepts the
/// document, or until `bound` passes. Give the last document.
///
/// A document that comes after the bound does not count. The answer is
/// then `{"late": <document>}`, which holds no state.
fn wait_for_show(
    dir: &Path,
    name: &str,
    bound: Duration,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + bound;
    loop {
        let shown = show_json(dir, name);
        if Instant::now() > deadline {
            return serde_json::json!({ "late": shown });
        }
        if ready(&shown) || Instant::now() == deadline {
            return shown;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Whether a document reads `error` with the cause `cause`.
fn is_error_with(shown: &serde_json::Value, cause: &str) -> bool {
    shown["state"] == "error" && shown["cause"] == cause
}

/// The cells of the `network list` row of the Tailcat type.
fn tailcat_row(dir: &Path) -> Vec<String> {
    let list = network(dir, &["list"]);
    let (stdout, _) = texts(&list);
    stdout
        .lines()
        .map(|line| line.split_whitespace().map(str::to_string).collect())
        .find(|cells: &Vec<String>| cells.get(1).map(String::as_str) == Some("tailcat"))
        .unwrap_or_default()
}

/// Add a Tailcat network that must read `joined`.
fn add_joined(dir: &Path, name: &str, relay: Option<&str>) {
    let mut args = vec!["add", "tailcat", "--name", name];
    if let Some(relay) = relay {
        args.extend(["--relay", relay]);
    }
    let output = network(dir, &args);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "the add must pass: {stderr}");
    assert_eq!(stdout, format!("added \"{name}\" (joined)\n"));
}

/// Give the Service of `dir` a joined EasyTier profile `et`.
///
/// The profile is the seed. The Service of `peer_dir` joins it, so the
/// seed has a route and reads `joined`.
fn join_easytier(dir: &Path, peer_dir: &Path) {
    add_profile(dir, "et", EASYTIER_NETWORK, EASYTIER_SECRET, SEED_ADDR, &[]);
    assert!(wait_for_listener(15), "the seed listens");
    add_profile(
        peer_dir,
        "et",
        EASYTIER_NETWORK,
        EASYTIER_SECRET,
        JOIN_ADDR,
        &[&seed_url()],
    );
    let shown = wait_for_show(dir, "et", EASYTIER_WAIT, |s| s["state"] == "joined");
    assert_eq!(shown["state"], "joined", "the EasyTier profile: {shown}");
}

/// A Service start with a failing relay map reads `error` with the cause
/// `relay_map_failed`, in `network list` and in `network show`. The
/// profile tries again by itself and reads `joined` after the map comes
/// back. The EasyTier profile of the same Service reads `joined`.
///
/// Falsification: record the `error` state with no cause in
/// `record_tailcat_failure` of `lptr-daemon/src/lib.rs`. The show then
/// gives no cause, and the first assertion goes RED.
#[test]
fn lan_tailcat_a_failed_map_fetch_reads_error_and_tries_again() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let peer = tempfile::TempDir::new().unwrap();
    let svc = relay.service(tmp.path()).start();
    let _peer_svc = ServiceProcess::builder(peer.path())
        .without_local_discovery()
        .start();
    add_joined(tmp.path(), "cat", None);
    join_easytier(tmp.path(), peer.path());
    drop(svc);

    relay.set_map_down(true);
    let _svc = relay.service(tmp.path()).start();
    let shown = wait_for_show(tmp.path(), "cat", ERROR_WAIT, |s| {
        is_error_with(s, "relay_map_failed")
    });
    assert!(
        is_error_with(&shown, "relay_map_failed"),
        "show --json reads the cause: {shown}"
    );
    let row = tailcat_row(tmp.path());
    assert_eq!(row[2..4], ["error:", "relay_map_failed"], "{row:?}");
    let show = network(tmp.path(), &["show", "cat"]);
    let (stdout, _) = texts(&show);
    assert_eq!(detail_field(&stdout, "State").as_deref(), Some("error"));
    assert_eq!(
        detail_field(&stdout, "Cause").as_deref(),
        Some("relay_map_failed")
    );
    let other = wait_for_show(tmp.path(), "et", EASYTIER_WAIT, |s| s["state"] == "joined");
    assert_eq!(other["state"], "joined", "the EasyTier profile: {other}");

    relay.set_map_down(false);
    let back = Instant::now();
    let shown = wait_for_show(tmp.path(), "cat", RETURN_BOUND, |s| s["state"] == "joined");
    assert_eq!(shown["state"], "joined", "the profile tries again: {shown}");
    assert!(
        shown.get("cause").is_none(),
        "no cause when joined: {shown}"
    );
    println!("joined {:?} after the map came back", back.elapsed());
}

/// A relay server that refuses the Point gives the cause
/// `relay_refused` after `network up`. The profile reads `joined` again
/// after the relay server comes back, with no command. The EasyTier
/// profile of the same Service reads `joined`.
#[test]
fn lan_tailcat_a_refusal_reads_relay_refused() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let peer = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    let _peer_svc = ServiceProcess::builder(peer.path())
        .without_local_discovery()
        .start();
    add_joined(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    join_easytier(tmp.path(), peer.path());
    let down = network(tmp.path(), &["down", "cat"]);
    assert!(down.status.success(), "the down must pass");

    relay.set_relay_down(true);
    let up = network(tmp.path(), &["up", "cat"]);
    let (stdout, stderr) = texts(&up);
    println!("up: {:?} {stdout}{stderr}", up.status.code());
    let shown = wait_for_show(tmp.path(), "cat", ERROR_WAIT, |s| {
        is_error_with(s, "relay_refused")
    });
    assert!(
        is_error_with(&shown, "relay_refused"),
        "show --json reads the cause: {shown}"
    );
    let other = show_json(tmp.path(), "et");
    assert_eq!(other["state"], "joined", "the EasyTier profile: {other}");

    relay.set_relay_down(false);
    let back = Instant::now();
    let shown = wait_for_show(tmp.path(), "cat", RETURN_BOUND, |s| s["state"] == "joined");
    assert_eq!(
        shown["state"], "joined",
        "the profile reads joined: {shown}"
    );
    println!("joined {:?} after the relay came back", back.elapsed());
}

/// Run one `lptr network` command in the German locale.
fn network_in_german(dir: &Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(dir)
        .env("LC_ALL", "de_DE.UTF-8")
        .env("LANG", "de_DE.UTF-8")
        .arg("network")
        .args(args)
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the network command must run")
}

/// Run one `lptr network` command in the German locale until `ready`
/// accepts its stdout, or until [`ERROR_WAIT`] passes. Give the last
/// stdout.
fn wait_in_german(dir: &Path, args: &[&str], ready: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + ERROR_WAIT;
    loop {
        let (stdout, _) = texts(&network_in_german(dir, args));
        if ready(&stdout) || Instant::now() >= deadline {
            return stdout;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The keys of one JSON document, in their order.
fn json_keys(value: &serde_json::Value) -> Vec<String> {
    value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

/// The show of a Tailcat profile in the `error` state, in the German
/// locale. The labels of the text form are German. The JSON keys, the
/// state word, and the cause code stay English, in both forms.
#[test]
fn lan_tailcat_a_german_show_keeps_the_english_keys_states_and_causes() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    add_joined(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let down = network(tmp.path(), &["down", "cat"]);
    assert!(down.status.success(), "the down must pass");
    relay.set_relay_down(true);
    let up = network(tmp.path(), &["up", "cat"]);
    println!("up: {:?}", up.status.code());
    let english = wait_for_show(tmp.path(), "cat", ERROR_WAIT, |s| {
        is_error_with(s, "relay_refused")
    });
    assert!(
        is_error_with(&english, "relay_refused"),
        "the English show reads the cause: {english}"
    );

    let stdout = wait_in_german(tmp.path(), &["show", "cat", "--json"], |out| {
        serde_json::from_str::<serde_json::Value>(out)
            .is_ok_and(|shown| is_error_with(&shown, "relay_refused"))
    });
    let german: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert_eq!(german["state"], "error", "the state word: {german}");
    assert_eq!(german["cause"], "relay_refused", "the cause code: {german}");
    assert_eq!(
        json_keys(&german),
        json_keys(&english),
        "the JSON keys stay English"
    );

    let stdout = wait_in_german(tmp.path(), &["show", "cat"], |out| {
        detail_field(out, "Zustand").as_deref() == Some("error")
    });
    assert_eq!(
        detail_field(&stdout, "Zustand").as_deref(),
        Some("error"),
        "the German label and the English state word: {stdout}"
    );
    assert_eq!(
        detail_field(&stdout, "Ursache").as_deref(),
        Some("relay_refused"),
        "the German label and the English cause code: {stdout}"
    );
}

/// A relay map that takes the connection and never answers holds the
/// start of a saved Tailcat profile. The Service answers while the start
/// waits. The profile reads `error` with `relay_map_failed` inside the
/// join deadline. The EasyTier profile of the same Service reads
/// `joined`.
///
/// Falsification: let `rejoin_saved_profiles` in
/// `lptr-daemon/src/lib.rs` skip a saved Tailcat profile. The profile
/// then never leaves `joining`, and the state assertion goes RED.
#[test]
fn lan_tailcat_a_hung_relay_map_ends_the_start_inside_the_join_deadline() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let peer = tempfile::TempDir::new().unwrap();
    let svc = relay.service(tmp.path()).start();
    let _peer_svc = ServiceProcess::builder(peer.path())
        .without_local_discovery()
        .start();
    add_joined(tmp.path(), "cat", None);
    join_easytier(tmp.path(), peer.path());
    drop(svc);

    // The listener takes each connection in the kernel and never
    // answers. It lives until the end of the test.
    let hung = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
    let port = hung.local_addr().expect("the socket has an address").port();
    let hung_url = format!("http://127.0.0.1:{port}/derpmap.json");
    let _svc = relay
        .service(tmp.path())
        .env(lptr_transport::tailcat::MAP_URL_VAR, &hung_url)
        .start();
    let started = Instant::now();
    let first = show_json(tmp.path(), "cat");
    assert_eq!(first["state"], "joining", "the start waits: {first}");

    let shown = wait_for_show(tmp.path(), "cat", ERROR_WAIT, |s| s["state"] != "joining");
    let elapsed = started.elapsed();
    println!("the start ended after {elapsed:?}: {shown}");
    assert_eq!(shown["state"], "error", "the start ends: {shown}");
    assert!(
        is_error_with(&shown, "relay_map_failed"),
        "the cause names the relay map: {shown}"
    );
    assert!(
        elapsed <= lptr_daemon::NETWORK_JOIN_DEADLINE,
        "the start ends inside the join deadline: {elapsed:?}"
    );
    let other = show_json(tmp.path(), "et");
    assert_eq!(other["state"], "joined", "the EasyTier profile: {other}");
}

/// Whether a TCP connection to the relay port of `relay` opens.
fn relay_port_answers(relay: &TestRelay) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], relay.relay_port()));
    std::net::TcpStream::connect_timeout(&address, Duration::from_secs(5)).is_ok()
}

/// The stop of the test relay server closes its port, and the start
/// opens the same port again. The refuse mode keeps the port open. The
/// region of the relay keeps its port through each change.
///
/// Falsification: let the stop of the relay listener in the test hooks
/// of the transport crate keep its socket open. The port then answers
/// after the stop, and the second assertion goes RED.
#[test]
fn lan_tailcat_the_test_relay_stops_and_starts_on_the_same_port() {
    let relay = TestRelay::start();
    assert!(relay_port_answers(&relay), "a started relay answers");
    relay.stop_relay();
    assert!(
        !relay_port_answers(&relay),
        "a stopped relay gives no answer"
    );
    relay.start_relay();
    assert!(
        relay_port_answers(&relay),
        "the relay answers after the start"
    );
    relay.set_relay_down(true);
    assert!(
        relay_port_answers(&relay),
        "a refusing relay takes the connection"
    );
    relay.set_relay_down(false);
}

/// A relay value that is not `public` and not a DNS name is a bad
/// value. Another case of `public`, such as `Public`, is a bad value
/// too. A bad value ends `network set` with the usage exit code. The
/// end comes before any IPC call. The usage line names the value.
///
/// Falsification: drop the value check of `cmd_network_set`. The command
/// then calls the Service, which is not there, and the exit code goes
/// RED.
#[test]
fn a_bad_relay_value_of_set_is_a_usage_error() {
    let tmp = tempfile::TempDir::new().expect("the data folder must exist");
    for value in ["not a host", "Public"] {
        let output = network(tmp.path(), &["set", NETWORK, "--relay", value]);
        let (stdout, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(2), "{value}: {stderr}");
        assert!(stdout.is_empty(), "no output: {stdout}");
        let line = Catalog::english().get1("usage-network-relay", "value", value);
        assert!(stderr.contains(&line), "the usage line: {stderr}");
    }
}

/// The bound of the first `status` answer after a start: the join
/// deadline of a profile start.
const STATUS_BOUND: Duration = lptr_daemon::NETWORK_JOIN_DEADLINE;

/// The time from `since` to the first `status` answer of the Service of
/// `dir`, or nothing past [`STATUS_BOUND`]. An answer that comes after
/// the bound does not count.
async fn first_status(dir: &Path, since: Instant) -> Option<Duration> {
    loop {
        let answered = lptr(dir, &["status"]).await.status.success();
        let elapsed = since.elapsed();
        if elapsed > STATUS_BOUND {
            return None;
        }
        if answered {
            return Some(elapsed);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The time between two reads of `network show` in a case that reads
/// the state on a clock.
const READ_STEP: Duration = Duration::from_secs(10);

/// Read `network show cat --json` of the Service of `dir` every 10 s
/// until `ready` accepts it, or until `bound` passes from `since`.
///
/// The answer is `Ok` with the accepted answer. An answer that comes
/// after the bound does not count. The answer is then `Err` with the
/// last answer.
async fn read_every_step(
    dir: &Path,
    since: Instant,
    bound: Duration,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value, serde_json::Value> {
    loop {
        let value = shown(dir).await;
        if since.elapsed() > bound {
            return Err(value);
        }
        if ready(&value) {
            return Ok(value);
        }
        if since.elapsed() + READ_STEP > bound {
            return Err(value);
        }
        tokio::time::sleep(READ_STEP).await;
    }
}

/// Both Services and the test relay server stop. Both Services then
/// start while the relay server is down. Each Service answers `status`
/// inside the join deadline, and its profile reads `error` with
/// `relay_unreachable` 40 s later. The relay server starts again. With
/// no command for 2 minutes, each profile reads `joined`, and a ping of
/// A passes over the Tailcat Path.
///
/// Falsification: let the watch thread in `lptr-transport` publish
/// `joined` for a failed check. The read after 40 s then gives `joined`,
/// and the state assertion goes RED.
#[test]
fn lan_tailcat_a_start_with_no_relay_joins_when_the_relay_returns() {
    run_case(|relay| async move {
        let mut two = tailcat_only(&relay).await;
        let b_full = two.b_id.full();
        two.b.stop_and_collect();
        relay.stop_relay();
        let start = Instant::now();
        two.a.restart().await;
        let a_status = first_status(two.a.dir(), start).await;
        let b_start = Instant::now();
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        let b_status = first_status(two.b_dir.path(), b_start).await;
        assert!(a_status.is_some(), "A answers status within 25 s");
        assert!(b_status.is_some(), "B answers status within 25 s");

        tokio::time::sleep(Duration::from_secs(40).saturating_sub(b_start.elapsed())).await;
        for dir in [two.a.dir(), two.b_dir.path()] {
            let value = shown(dir).await;
            assert!(
                is_error_with(&value, "relay_unreachable"),
                "the profile reads relay_unreachable after 40 s: {value}"
            );
        }

        relay.start_relay();
        tokio::time::sleep(RETURN_BOUND).await;
        for dir in [two.a.dir(), two.b_dir.path()] {
            let value = shown(dir).await;
            assert_eq!(value["state"], "joined", "the profile joins: {value}");
        }
        let ping = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            ping.status.success(),
            "the ping of A passes: {}",
            String::from_utf8_lossy(&ping.stderr)
        );
    });
}

/// The bound of one echo of the shell of B.
const ECHO_BOUND: Duration = Duration::from_secs(5);

/// The time of the typed lines after a relay stop.
const TYPE_SPAN: Duration = Duration::from_secs(130);

/// Take the Local Path of A to B away, and close the open Session. The
/// Tailcat Path is then the only Path of the next Session.
async fn take_local_path(two: &Services) {
    two.a
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock")
        .remove(&two.b_id);
    let a_closed = || two.log.lines_with("linked session closed").len();
    let b_closed = || two.b_lines_with("linked session closed");
    let (a_before, b_before) = (a_closed(), b_closed());
    close_session(two);
    assert!(
        wait_for(EXCHANGE_WAIT, || a_closed() > a_before
            && b_closed() > b_before)
        .await,
        "both ends remove the Session"
    );
}

/// Open a terminal session of A on B. Give the client after the shell of
/// B answers one typed line.
async fn open_shell(two: &Services) -> PtyClient {
    let work = two.b_dir.path().join("work");
    std::fs::create_dir(&work).expect("the work folder of B must exist");
    let work = work.display().to_string();
    let (dir, target) = (two.a.dir().to_path_buf(), two.b_id.full()[..12].to_string());
    let (shell, seen, screen) = tokio::task::spawn_blocking(move || {
        let mut shell = PtyClient::spawn(
            &dir,
            &[
                "terminal", "new", &target, "--name", "relay", "--cwd", &work, "--shell", "/bin/sh",
            ],
            &[],
            80,
            24,
        );
        shell.type_bytes(b"echo line-$((6*7))\r");
        let seen = shell.wait_text("line-42", COMMAND_BOUND);
        let screen = shell.screen_text();
        (shell, seen, screen)
    })
    .await
    .expect("the terminal task must end");
    assert!(seen, "the shell of B answers the typed line: {screen}");
    shell
}

/// Type `echo tick-$((1000+n))` into `shell`. Give the client back, and
/// whether the echo `tick-<1000+n>` arrives inside [`ECHO_BOUND`].
async fn echo_once(shell: PtyClient, n: u64) -> (PtyClient, bool) {
    tokio::task::spawn_blocking(move || {
        let mut shell = shell;
        shell.type_bytes(format!("echo tick-$((1000+{n}))\r").as_bytes());
        let seen = shell.wait_text(&format!("tick-{}", 1000 + n), ECHO_BOUND);
        (shell, seen)
    })
    .await
    .expect("the echo task must end")
}

/// Detach `shell`, and give its exit code.
async fn detach(shell: PtyClient) -> Option<i32> {
    tokio::task::spawn_blocking(move || {
        let mut shell = shell;
        shell.type_bytes(DETACH);
        shell.wait_exit(PTY_BOUND).and_then(|status| status.code())
    })
    .await
    .expect("the detach task must end")
}

/// Wait until the peer row of A reads the path `direct`. The answer is
/// false at the bound. A row that comes after the bound does not count.
async fn wait_direct(two: &Services) -> bool {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let direct = peer_rows(two.a.dir())
            .await
            .iter()
            .any(|row| row["path"] == "direct");
        if Instant::now() > deadline {
            return false;
        }
        if direct {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A terminal session runs over a direct tunnel, and the test relay
/// server stops. For 130 s, each typed line gets its echo inside 5 s.
/// The Session then closes. A ping of A then passes over the live tunnel
/// client, and the relay server is still down. The Service of A then
/// starts again, still with no relay server, and its profile reads
/// `error`. A new tunnel client needs the relay server, so the next ping
/// of A fails.
///
/// Falsification: let `dial_target` of `lptr-transport` make a new
/// client at each dial. The new client needs the relay server, so the
/// ping after the close fails, and that assertion goes RED.
#[test]
fn lan_tailcat_a_direct_tunnel_lives_through_a_relay_stop() {
    run_case(|relay| async move {
        let mut two = tailcat_only(&relay).await;
        let b_full = two.b_id.full();
        let a_net = profile_id(&two.a_profile());
        assert!(
            ping_until_pass(two.a.dir(), &b_full, Instant::now())
                .await
                .is_some(),
            "a ping of A passes over the Tailcat Path"
        );
        assert!(wait_direct(&two).await, "network peers reads direct");
        let mut shell = open_shell(&two).await;
        assert_eq!(
            a_session_profile(&two),
            Some(a_net),
            "the terminal session uses the Tailcat Path"
        );

        relay.stop_relay();
        let stopped = Instant::now();
        let mut late = Vec::new();
        let mut n = 0;
        while Duration::from_secs(10 * n) <= TYPE_SPAN {
            let due = stopped + Duration::from_secs(10 * n);
            tokio::time::sleep(due.saturating_duration_since(Instant::now())).await;
            let (back, seen) = echo_once(shell, n).await;
            shell = back;
            if !seen {
                late.push(n);
            }
            n += 1;
        }
        assert!(late.is_empty(), "each echo arrives inside 5 s: {late:?}");
        assert_eq!(detach(shell).await, Some(0), "the detach exits with 0");

        take_local_path(&two).await;
        let ping = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            ping.status.success(),
            "the ping passes over the live tunnel client: {}",
            String::from_utf8_lossy(&ping.stderr)
        );

        let restarted = Instant::now();
        two.a.restart().await;
        assert!(
            first_status(two.a.dir(), restarted).await.is_some(),
            "A answers status within 25 s"
        );
        let value = read_every_step(two.a.dir(), restarted, ERROR_WAIT, |value| {
            is_error_with(value, "relay_unreachable")
        })
        .await;
        assert!(
            value.is_ok(),
            "the start of A ends with relay_unreachable: {value:?}"
        );
        let ping = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            !ping.status.success(),
            "after the restart, a ping with no relay server fails"
        );
    });
}

/// The bound of the end of a relayed Session after a relay stop. It is
/// three liveness pings of 15 s, plus 15 s.
const LOST_BOUND: Duration = Duration::from_secs(60);

/// A terminal session runs over a relayed tunnel, and A also has a Local
/// Path to B. The test relay server stops. The session ends with the
/// lost-Session line within 60 s. A ping with no network then passes
/// over the Local Path.
///
/// Falsification: let the stop of the test relay server keep the open
/// connections. The stop is in the test hooks of the transport crate.
/// The session then lives, and the assertion of the lost line goes RED.
#[test]
fn lan_tailcat_a_relayed_tunnel_ends_with_the_lost_session_line() {
    run_case(|relay| async move {
        let two = exchanged(&relay).await;
        let _knob = ForceRelay::on();
        let b_full = two.b_id.full();
        let a_net = profile_id(&two.a_profile());
        take_local_path(&two).await;
        let shell = open_shell(&two).await;
        assert_eq!(
            a_session_profile(&two),
            Some(a_net.clone()),
            "the terminal session uses the Tailcat Path"
        );
        two.a.seed_peer_process(two.b_dir.path(), "b", two.b.port);
        assert_eq!(
            a_session_profile(&two),
            Some(a_net),
            "the terminal session stays on the Tailcat Path"
        );

        relay.stop_relay();
        let lost = Catalog::english().get("error-session-lost");
        let (seen, screen) = tokio::task::spawn_blocking(move || {
            let mut shell = shell;
            let seen = shell.wait_text(&lost, LOST_BOUND);
            let screen = shell.screen_text();
            let _ = shell.wait_exit(PTY_BOUND);
            (seen, screen)
        })
        .await
        .expect("the terminal task must end");
        assert!(
            seen,
            "the session ends with the lost line within 60 s: {screen}"
        );

        let ping = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            ping.status.success(),
            "the ping passes over the Local Path: {}",
            String::from_utf8_lossy(&ping.stderr)
        );
    });
}

/// The test relay server stops under two linked Services with a Tailcat
/// Path as the only Path. B also has a joined EasyTier profile. Within
/// 2 minutes the Tailcat profile of B reads `error` with
/// `relay_unreachable`, and the EasyTier profile still reads `joined`.
///
/// Falsification: let `relay_cause` in `lptr-transport` give
/// `relay_refused` for each target. The read then gives the wrong cause,
/// and the first assertion goes RED.
#[test]
fn lan_tailcat_a_relay_stop_reads_error_within_two_minutes() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let peer = tempfile::TempDir::new().expect("the peer folder must exist");
        let _peer = ServiceProcess::builder(peer.path())
            .without_local_discovery()
            .start();
        let (b_dir, peer_dir) = (two.b_dir.path().to_path_buf(), peer.path().to_path_buf());
        tokio::task::spawn_blocking(move || join_easytier(&b_dir, &peer_dir))
            .await
            .expect("the EasyTier join must end");

        relay.stop_relay();
        let stopped = Instant::now();
        let value = read_every_step(two.b_dir.path(), stopped, RETURN_BOUND, |value| {
            is_error_with(value, "relay_unreachable")
        })
        .await;
        assert!(
            value.is_ok(),
            "the profile reads relay_unreachable within 2 minutes: {value:?}"
        );
        let b_dir = two.b_dir.path().to_path_buf();
        let other = tokio::task::spawn_blocking(move || show_json(&b_dir, "et"))
            .await
            .expect("the show task must end");
        assert_eq!(other["state"], "joined", "the EasyTier profile: {other}");
    });
}

/// After a relay stop, the Tailcat profile of A reads `error`. The test
/// relay server starts again. With only reads of `network show`, the
/// profile reads `joined` within 2 minutes, and a ping of A then passes.
///
/// Falsification: let the watch thread in `lptr-transport` stop its
/// checks after the `error` state. The profile then stays in `error`,
/// and the state assertion goes RED.
#[test]
fn lan_tailcat_the_profile_joins_again_when_the_relay_returns() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let b_full = two.b_id.full();
        relay.stop_relay();
        let value = read_every_step(two.a.dir(), Instant::now(), RETURN_BOUND, |value| {
            is_error_with(value, "relay_unreachable")
        })
        .await;
        assert!(
            value.is_ok(),
            "the profile reads relay_unreachable: {value:?}"
        );

        relay.start_relay();
        let value = read_every_step(two.a.dir(), Instant::now(), RETURN_BOUND, |value| {
            value["state"] == "joined"
        })
        .await;
        assert!(
            value.is_ok(),
            "the profile joins within 2 minutes: {value:?}"
        );
        let ping = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            ping.status.success(),
            "the ping of A passes: {}",
            String::from_utf8_lossy(&ping.stderr)
        );
    });
}

/// A second host name of the test relay server. The certificate of the
/// test relay server covers it, and its token differs from the token of
/// [`OWN_RELAY_HOST`].
const SECOND_RELAY_HOST: &str = "relay-b.example.com";

/// The token of `peer` that the peer file of `profile` holds.
fn held_token(profile: &Path, peer: &lptr_identity::DeviceId) -> String {
    load_peer(profile, peer)
        .map(|file| file.peer_token().to_string())
        .expect("the peer file holds a token")
}

/// Wait until `condition` holds. The answer is false at the bound. A
/// hold that comes after the bound does not count.
async fn wait_for(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        let holds = condition();
        if Instant::now() > deadline {
            return false;
        }
        if holds {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The values of the peer files of both Points: each token and each
/// client key. No output may hold one of them.
fn secret_values(two: &Services) -> Vec<String> {
    let mut values = Vec::new();
    for (profile, peer) in [
        (two.a_profile(), two.b_id.clone()),
        (two.b_profile(), two.a.device_id()),
    ] {
        if let Some(file) = load_peer(&profile, &peer) {
            values.push(file.peer_token().to_string());
            values.push(file.peer_client_key().to_string());
            values.push(file.own_client_key().to_string());
        }
    }
    values
}

/// Run `network set cat --relay <second host>` on the Service of `dir`.
/// The command must pass. Give the stdout and the stderr.
async fn set_second_relay(dir: &Path) -> (String, String) {
    let output = lptr(
        dir,
        &["network", "set", NETWORK, "--relay", SECOND_RELAY_HOST],
    )
    .await;
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "the set must pass: {stderr}");
    (stdout, stderr)
}

/// Whether A holds the cause `relay_differs` for B.
fn a_refused_b(two: &Services) -> bool {
    two.a.daemon().tailcat_paths().offers().cause_of(&two.b_id) == Some("relay_differs")
}

/// The first point of the relay warning, in English.
const WARNING_OLD_TOKEN: &str = "A Point with the old token only has no Tailcat Path.";

/// The second point of the relay warning, in English.
const WARNING_SAME_SOURCE: &str = "Each linked Point needs the same relay source.";

/// Whether `stderr` holds each point of the relay warning one time.
fn warns_once(stderr: &str) -> bool {
    stderr.matches(WARNING_OLD_TOKEN).count() == 1
        && stderr.matches(WARNING_SAME_SOURCE).count() == 1
}

/// The log line of a Service that blocks the saved offer of `peer`.
fn blocked_line(peer: &lptr_identity::DeviceId) -> String {
    format!(
        "the saved path offer of {} is blocked: relay_differs",
        peer.short()
    )
}

/// Wait until the node of the Service of `dir` lists no peer. The answer
/// is false at the bound. A list that comes after the bound does not
/// count.
async fn lists_no_peer(dir: &Path) -> bool {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let empty = peer_rows(dir).await.is_empty();
        if Instant::now() > deadline {
            return false;
        }
        if empty {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Run `point ping --network cat <peer>` on the Service of `dir`.
async fn ping_over_cat(dir: &Path, peer: &str) -> std::process::Output {
    lptr(dir, &["point", "ping", "--network", NETWORK, peer]).await
}

/// Run `point ping --network cat <peer>` on the Service of `dir` until it
/// passes. The answer is false when no ping passes within `bound`. A
/// pass that comes after the bound does not count.
async fn ping_over_cat_passes(dir: &Path, peer: &str, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        let passed = ping_over_cat(dir, peer).await.status.success();
        if Instant::now() > deadline {
            return false;
        }
        if passed {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// B runs `network set cat --relay <second host>`. The roles of the case
/// swap: B is the Service that sets, and A is the Service that reads.
/// The test can take the Local Path away only on A.
///
/// The output names the changed field, the restart, and the exact
/// count of the closed Sessions. The Session runs over the Local Path,
/// so the count is 0. The warning names each point of the relay change
/// one time, in English. B keeps its tunnel address.
///
/// B checks the saved offer of A against its new relay source and
/// blocks it. So the node of B lists no peer. A gets the new offer of B
/// and refuses it with `relay_differs`. The old token of B passed the
/// same check, so the refused offer holds a new token. A keeps the old
/// token of B. That saved offer still passes the check of A, so A does
/// not block it. The node of A still lists B. With no Local Path, a
/// ping over the Tailcat network fails in each direction: B holds no
/// entry of A. No output holds a token or a client key.
///
/// Falsification: let `TailcatPaths::set_node` of `lptr-daemon` skip the
/// check of the saved offers. B then logs no block of A, and that
/// assertion goes RED.
#[test]
fn lan_tailcat_a_new_relay_source_changes_the_token_and_warns() {
    run_case(|relay| async move {
        let two = exchanged(&relay).await;
        let a_id = two.a.device_id();
        let address = own_tunnel_address(two.b_dir.path()).await;
        let a_held = held_token(&two.a_profile(), &two.b_id);
        let secrets = secret_values(&two);
        assert!(!a_refused_b(&two), "no refusal before the set");
        assert_eq!(two.b_lines_with(&blocked_line(&a_id)), 0, "no block");
        assert_eq!(a_session_profile(&two), None, "the Session is Local");

        let (stdout, stderr) = set_second_relay(two.b_dir.path()).await;
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.first(), Some(&"changed: relay"), "{stdout}");
        assert!(
            lines
                .get(1)
                .is_some_and(|line| line.starts_with("restarted \"cat\" (")),
            "the restart line: {stdout}"
        );
        assert_eq!(
            lines.get(2),
            Some(&"sessions closed: 0"),
            "the Local Session stays: {stdout}"
        );
        assert!(warns_once(&stderr), "each point once: {stderr}");
        for value in &secrets {
            assert!(
                !stdout.contains(value.as_str()) && !stderr.contains(value.as_str()),
                "the output holds no token and no client key"
            );
        }

        assert_eq!(
            own_tunnel_address(two.b_dir.path()).await,
            address,
            "B keeps its tunnel address"
        );
        assert!(
            wait_for(EXCHANGE_WAIT, || two.b_lines_with(&blocked_line(&a_id)) > 0).await,
            "B shows relay_differs for A"
        );
        assert!(
            wait_for(EXCHANGE_WAIT, || a_refused_b(&two)).await,
            "A shows relay_differs for B"
        );
        assert_eq!(
            held_token(&two.a_profile(), &two.b_id),
            a_held,
            "A keeps the old token of B"
        );
        assert!(
            load_peer(&two.b_profile(), &a_id).is_some(),
            "B keeps the peer file of A"
        );
        let a_show = shown(two.a.dir()).await;
        assert_eq!(a_show["state"], "joined", "the profile of A: {a_show}");
        assert!(
            lists_no_peer(two.b_dir.path()).await,
            "the node of B lists no peer"
        );
        assert_eq!(
            peer_rows(two.a.dir()).await.len(),
            1,
            "the node of A still lists B: its saved offer passes the check"
        );

        take_local_path(&two).await;
        let ping = ping_over_cat(two.a.dir(), &two.b_id.full()).await;
        assert!(
            !ping.status.success(),
            "the ping of A to B over the Tailcat network fails"
        );
        let ping = ping_over_cat(two.b_dir.path(), &a_id.full()).await;
        assert!(
            !ping.status.success(),
            "the ping of B to A over the Tailcat network fails"
        );
    });
}

/// The labels of the six fields of `network show` of a Tailcat profile,
/// in English and in their order.
const SIX_LABELS: [&str; 6] = [
    "Type:",
    "State:",
    "Enabled:",
    "Tunnel address:",
    "Relay:",
    "Relay region:",
];

/// The lines of `network show cat` on the Service of `dir`. The command
/// must pass.
async fn show_lines(dir: &Path) -> Vec<String> {
    let output = lptr(dir, &["network", "show", NETWORK]).await;
    let (stdout, stderr) = texts(&output);
    assert!(
        output.status.success(),
        "the network show must pass: {stderr}"
    );
    stdout.lines().map(str::to_string).collect()
}

/// B and then A run `network set cat --relay <second host>`. Within
/// 60 s of the second set, each peer file holds a new token of the other
/// Point. A ping over the Tailcat network then passes in each
/// direction.
///
/// A refuses the offers of B. Then `network show cat` on A prints the
/// six fields and one line with the cause and the name of B. The JSON
/// lists B with the cause. After A takes a later offer of B, the line is
/// gone and the list is empty.
///
/// Falsification: let `check_offer` of `lptr-daemon` refuse each offer
/// with `relay_differs`. No new token is saved, and the assertion goes
/// RED. Let `refused_points` of `lptr-daemon` give an empty list. The
/// show assertions then go RED.
#[test]
fn lan_tailcat_both_points_on_the_new_relay_get_the_path_again() {
    run_case(|relay| async move {
        let two = exchanged(&relay).await;
        let a_id = two.a.device_id();
        let a_held = held_token(&two.a_profile(), &two.b_id);
        let b_held = held_token(&two.b_profile(), &a_id);
        let lines = show_lines(two.a.dir()).await;
        assert_eq!(lines.len(), 6, "no cause line before the set: {lines:?}");
        assert_eq!(shown(two.a.dir()).await["refused"], serde_json::json!([]));
        set_second_relay(two.b_dir.path()).await;
        assert!(
            wait_for(EXCHANGE_WAIT, || a_refused_b(&two)).await,
            "A refuses the offer of B first"
        );

        let lines = show_lines(two.a.dir()).await;
        assert_eq!(lines.len(), 7, "six fields and one cause line: {lines:?}");
        for (line, label) in lines.iter().zip(SIX_LABELS) {
            assert!(line.starts_with(label), "{label} in its place: {lines:?}");
        }
        assert_eq!(lines[1], "State: joined", "{lines:?}");
        assert_eq!(lines[6], "Cause: relay_differs (b)", "{lines:?}");
        let a_show = shown(two.a.dir()).await;
        assert_eq!(
            a_show["refused"],
            serde_json::json!([{ "point": "b", "cause": "relay_differs" }]),
            "the JSON lists B: {a_show}"
        );

        set_second_relay(two.a.dir()).await;
        assert!(
            wait_for(EXCHANGE_WAIT, || {
                load_peer(&two.a_profile(), &two.b_id)
                    .is_some_and(|file| *file.peer_token().as_str() != *a_held.as_str())
                    && load_peer(&two.b_profile(), &a_id)
                        .is_some_and(|file| *file.peer_token().as_str() != *b_held.as_str())
            })
            .await,
            "both Points hold a new token within 60 s"
        );
        assert!(!a_refused_b(&two), "A no longer blocks B");
        let lines = show_lines(two.a.dir()).await;
        assert_eq!(lines.len(), 6, "the cause line is gone: {lines:?}");
        assert!(
            !lines.iter().any(|line| line.contains("relay_differs")),
            "{lines:?}"
        );
        let a_show = shown(two.a.dir()).await;
        assert_eq!(
            a_show["refused"],
            serde_json::json!([]),
            "the list is empty: {a_show}"
        );
        assert!(
            ping_over_cat_passes(two.a.dir(), &two.b_id.full(), EXCHANGE_WAIT).await,
            "the ping of A to B over the Tailcat network passes again"
        );
        assert!(
            ping_over_cat_passes(two.b_dir.path(), &a_id.full(), EXCHANGE_WAIT).await,
            "the ping of B to A over the Tailcat network passes again"
        );
    });
}

/// A joined Tailcat profile uses the own relay server, and the relay map
/// goes down. `network set cat --relay public` then saves the new relay
/// source, and its restart fails on the map fetch. The command exits 1.
/// Its error line names the saved relay source, and it gives each point
/// of the warning one time. The profile holds the new relay
/// source.
///
/// Falsification: let `set_profile` of `lptr-daemon` give `relay_saved`
/// false for a failed restart. The error line then names no saved relay
/// source, and that assertion goes RED.
#[test]
fn lan_tailcat_a_failed_restart_after_a_new_relay_source_still_warns() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().expect("the data folder must exist");
    let _svc = relay.service(tmp.path()).start();
    add_joined(tmp.path(), NETWORK, Some(OWN_RELAY_HOST));
    relay.set_map_down(true);

    let output = network(tmp.path(), &["set", NETWORK, "--relay", "public"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("join failed: ")
            && stderr.contains("The new relay source is saved, and the next start uses it."),
        "the error names the saved relay source: {stderr}"
    );
    assert!(warns_once(&stderr), "each point once: {stderr}");
    let shown = show_json(tmp.path(), NETWORK);
    assert_eq!(shown["relay"], "public", "{shown}");
}

/// One Service has a Tailcat profile in the `error` state, because the
/// test relay server is down. The relay server starts again, and
/// `network reconnect cat` runs at once. The profile reads `joined`, and
/// the output prints the `sessions closed` line. The key file has the
/// same bytes, and the tunnel address is the same.
///
/// Falsification: let the restart of `lptr-daemon` write a new key file.
/// The bytes then differ, and the key assertion goes RED.
#[test]
fn lan_tailcat_reconnect_starts_the_server_with_the_same_keys() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().expect("the data folder must exist");
    let _svc = relay.service(tmp.path()).start();
    add_joined(tmp.path(), NETWORK, Some(OWN_RELAY_HOST));
    let address = show_json(tmp.path(), NETWORK)["address"].clone();
    assert!(address.is_string(), "a tunnel address: {address}");

    relay.stop_relay();
    let value = wait_for_show(tmp.path(), NETWORK, ERROR_WAIT, |value| {
        is_error_with(value, "relay_unreachable")
    });
    assert!(is_error_with(&value, "relay_unreachable"), "{value}");
    let keys_file = profile_dir(tmp.path()).join(KEYS_FILE);
    let keys = std::fs::read(&keys_file).expect("the key file must read");

    relay.start_relay();
    let output = network(tmp.path(), &["reconnect", NETWORK]);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "the reconnect must pass: {stderr}");
    assert!(stdout.contains("\"cat\" (joined)"), "joined: {stdout}");
    assert!(
        stdout.contains("sessions closed: "),
        "the sessions line: {stdout}"
    );
    assert_eq!(
        std::fs::read(&keys_file).expect("the key file must read"),
        keys,
        "the key file keeps its bytes"
    );
    assert_eq!(
        show_json(tmp.path(), NETWORK)["address"],
        address,
        "the tunnel address stays"
    );
}
