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
use common::tailcat::{OWN_RELAY_HOST, TestRelay};
use common::{ServiceProcess, detail_field, lptr_cmd};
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
fn wait_for_show(
    dir: &Path,
    name: &str,
    bound: Duration,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + bound;
    loop {
        let shown = show_json(dir, name);
        if ready(&shown) || Instant::now() >= deadline {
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
    assert!(!relay_port_answers(&relay), "a stopped relay gives no answer");
    relay.start_relay();
    assert!(relay_port_answers(&relay), "the relay answers after the start");
    relay.set_relay_down(true);
    assert!(relay_port_answers(&relay), "a refusing relay takes the connection");
    relay.set_relay_down(false);
}
