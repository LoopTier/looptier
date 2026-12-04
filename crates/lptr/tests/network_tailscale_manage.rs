#![allow(missing_docs)]
#![cfg(feature = "net-tailscale")]
//! CLI tests of the shared network commands on a Tailscale profile,
//! against a headscale fixture.
//!
//! Each case with a node starts a Service with an embedded node, so the
//! binary runs in the node group of the test runner. No case names the
//! default control server: every profile names the fixture or a closed
//! loopback port.

mod common;

use common::headscale::{
    HeadscaleFixture, LinkedNodes, join_one, joined_address, linked_service, node_expiry_secs,
    node_id,
};
use common::watch::WatchChild;
use common::{ServiceProcess, address_hint, lptr_cmd, profile_id_of};
use std::path::Path;
use std::process::Output;
use std::time::{Duration, Instant};

/// The bound of one CLI call.
const CALL: Duration = Duration::from_secs(60);

/// The debug line of a tsnet server start in the Service log.
const STARTED_LINE: &str = "a tsnet server started";

/// The debug line of a tsnet node close in the Service log.
const CLOSED_LINE: &str = "a tsnet node closed";

/// The bound of the end of an exec after the command that ends its
/// Session.
const EXEC_LOST_BOUND: Duration = Duration::from_secs(20);

/// Run one CLI call with `LC_ALL=C` and return its output.
fn run(dir: &Path, args: &[&str]) -> Output {
    lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(CALL)
        .output()
        .expect("the command must run")
}

/// The texts of one output.
fn texts(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Read `network show <name> --json`.
fn show_json(dir: &Path, name: &str) -> serde_json::Value {
    let out = run(dir, &["network", "show", name, "--json"]);
    assert!(out.status.success(), "show must succeed: {}", texts(&out).1);
    serde_json::from_slice(&out.stdout).expect("show must print JSON")
}

/// Poll `network show <name> --json` until `done` holds, for `bound`,
/// and return the last document.
fn poll_show(
    dir: &Path,
    name: &str,
    bound: Duration,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + bound;
    loop {
        let show = show_json(dir, name);
        if done(&show) || Instant::now() >= deadline {
            return show;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The state word of a show document.
fn state_of(show: &serde_json::Value) -> &str {
    show["state"].as_str().unwrap_or("")
}

/// The count of the closed Sessions in a lifecycle output.
fn sessions_closed(stdout: &str) -> Option<u32> {
    common::easytier::sessions_closed(stdout)
}

/// The count of the log lines of one Service that hold `needle`.
fn log_count(service: &ServiceProcess, needle: &str) -> usize {
    service
        .captured_stdout()
        .into_iter()
        .chain(service.captured_stderr())
        .filter(|line| line.contains(needle))
        .count()
}

/// Wait for the first line of an exec: the Session runs.
fn wait_for_exec_start(exec: &mut WatchChild) {
    let (_, line) = exec.next(Duration::from_secs(60));
    assert_eq!(line.trim(), "started", "the exec runs over the tailnet");
}

/// The exec ends with the lost-Session line and exit 1.
fn assert_exec_lost(exec: &mut WatchChild, since: Instant) {
    let status = exec.wait(EXEC_LOST_BOUND);
    eprintln!("the exec ended {:?} after the command", since.elapsed());
    assert_eq!(
        status.code(),
        Some(1),
        "the exec exits 1 on the lost Session"
    );
    assert!(
        exec.stderr_text()
            .contains("the connection to the target point ended"),
        "the exec prints the lost-Session line: {}",
        exec.stderr_text()
    );
}

/// Seconds since the epoch, now.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock runs after the epoch")
        .as_secs() as i64
}

/// Plant one stopped Tailscale profile `t` before the Service starts.
///
/// The profile names a closed loopback port as its control server. It
/// is stopped, so no node starts, and no case reaches a control server.
fn plant_stopped_profile(dir: &Path) -> String {
    let id = "tailscale-0011223344556677";
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": id,
            "type": "tailscale",
            "display_name": "t",
            "origin": "configured",
            "enabled": false,
            "params": { "control_server": "http://127.0.0.1:9", "hostname": "node-p" },
            "added_utc": 1000
        }]
    });
    std::fs::write(
        dir.join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("net").join(id)).unwrap();
    id.to_string()
}

/// The registry entry of the profile `name`.
fn entry(dir: &Path, name: &str) -> Option<serde_json::Value> {
    common::easytier::registry_entry(dir, name)
}

/// Poll `network peers t` of one Service until `done` holds on its
/// output, for `bound`, and return the last output.
fn poll_peers(dir: &Path, bound: Duration, done: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + bound;
    loop {
        let out = run(dir, &["network", "peers", "t"]);
        let stdout = texts(&out).0;
        if done(&stdout) || Instant::now() >= deadline {
            return stdout;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Start `network peers t --watch --json` on one Service and read its
/// snapshot line.
fn peers_watch(dir: &Path) -> WatchChild {
    let mut watch = WatchChild::spawn(dir, &["network", "peers", "t", "--watch", "--json"], "C");
    let (_, snapshot) = watch.next(Duration::from_secs(30));
    let snapshot: serde_json::Value = serde_json::from_str(&snapshot).expect("JSON");
    assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
    watch
}

/// Read the lines of a peers watch until one holds `want`, and return
/// it. Each line has a bound of 30 s.
fn watch_until(
    watch: &mut WatchChild,
    want: &dyn Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    loop {
        let (_, line) = watch.next(Duration::from_secs(30));
        let value: serde_json::Value = serde_json::from_str(&line).expect("JSON");
        if want(&value) {
            return value;
        }
    }
}

/// Whether one watch line is a row event of `kind` for `address`.
fn is_row(value: &serde_json::Value, kind: &str, address: &str) -> bool {
    value["kind"] == kind && value["row"]["address"] == address
}

/// The state line of a peers watch with one value.
fn state_line(value: &str) -> serde_json::Value {
    serde_json::json!({"event": "change", "field": "state", "value": value})
}

/// Read a peers watch after a node stopped: the removed row of
/// `address`, then the state line `stopped`.
fn assert_watch_sees_the_stop(watch: &mut WatchChild, address: &str) {
    watch_until(watch, &|value| is_row(value, "removed", address));
    let stopped = watch_until(watch, &|value| value["field"] == "state");
    assert_eq!(
        stopped,
        state_line("stopped"),
        "the state line after the removed row"
    );
}

/// Read a peers watch after a node started again. The watch prints the
/// state line `joined` and the added row of `address`, in either order.
/// The answer is the added row.
fn assert_watch_sees_the_join(watch: &mut WatchChild, address: &str) -> serde_json::Value {
    let mut state_seen = None;
    let mut added_seen = None;
    while state_seen.is_none() || added_seen.is_none() {
        let value = watch_until(watch, &|value| {
            value["field"] == "state" || is_row(value, "added", address)
        });
        if value["field"] != "state" {
            added_seen = Some(value);
        } else if value["value"] == "joined" {
            state_seen = Some(value);
        } else {
            eprintln!("a state line before the joined state: {value}");
        }
    }
    assert_eq!(
        state_seen.expect("the state line"),
        state_line("joined"),
        "the state line after the start"
    );
    added_seen.expect("the added row")
}

/// `down` keeps the node, ends the Sessions, and reads `stopped`.
///
/// The Target stops while the Controller runs one exec. The command
/// prints `stopped` and `sessions closed: 1`. The exec gets the
/// lost-Session line. `show` reads `stopped` with no address and the
/// flag off. `peers` prints no row and `stopped`. No server close ran.
/// A second `down` exits 0 with `sessions closed: 0`.
///
/// Falsification: close the stack in the Tailscale arm of
/// `stop_profile`. A server close runs, and the close count goes RED.
#[test]
fn lan_down_keeps_the_node_and_reads_stopped() {
    let linked = LinkedNodes::start();
    let mut exec = linked.start_exec(30);
    wait_for_exec_start(&mut exec);
    let closes = log_count(&linked.target_service, CLOSED_LINE);

    let since = Instant::now();
    let down = run(linked.target(), &["network", "down", "t"]);
    let (stdout, stderr) = texts(&down);
    assert!(down.status.success(), "the down: {stderr}");
    assert!(
        stdout.contains("\"t\": stopped"),
        "the state line: {stdout}"
    );
    assert_eq!(sessions_closed(&stdout), Some(1), "{stdout}");
    assert_exec_lost(&mut exec, since);

    let show = poll_show(linked.target(), "t", Duration::from_secs(10), |show| {
        state_of(show) == "stopped"
    });
    assert_eq!(state_of(&show), "stopped", "{show}");
    assert_eq!(show["ips"], serde_json::json!([]), "no address: {show}");
    assert_eq!(show["enabled"], serde_json::json!(false), "{show}");
    let peers = poll_peers(linked.target(), Duration::from_secs(10), |out| {
        !out.contains(&linked.controller_address)
    });
    assert!(
        !peers.contains(&linked.controller_address),
        "no row: {peers}"
    );
    assert!(peers.contains("stopped"), "the state line: {peers}");
    let file = entry(linked.target(), "t").expect("the entry");
    assert_eq!(file["enabled"], serde_json::json!(false), "{file}");
    assert_eq!(
        log_count(&linked.target_service, CLOSED_LINE),
        closes,
        "no server close ran"
    );

    let again = run(linked.target(), &["network", "down", "t"]);
    let (stdout, _) = texts(&again);
    assert!(again.status.success(), "the second down");
    assert_eq!(sessions_closed(&stdout), Some(0), "{stdout}");
}

/// A stopped Tailscale profile stays stopped across a Service restart.
///
/// `network list` reads `stopped` and `-`. The log holds the line of
/// the skipped profile. The Controller shows the Target offline or not
/// at all. No node start ran.
///
/// Falsification: drop the skip of a stopped profile in
/// `rejoin_saved_profiles`. The node starts, and the start count goes
/// RED.
#[test]
fn lan_a_stopped_tailscale_profile_stays_stopped_across_a_restart() {
    let mut linked = LinkedNodes::start();
    let down = run(linked.target(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", texts(&down).1);
    let id = profile_id_of(linked.target(), "tailscale");
    linked.restart_target();

    let deadline = Instant::now() + Duration::from_secs(10);
    let row = loop {
        let list = run(linked.target(), &["network", "list"]);
        let stdout = texts(&list).0;
        let row = stdout
            .lines()
            .find(|line| line.starts_with(&id))
            .map(str::to_string);
        if row.as_deref().is_some_and(|row| row.contains("stopped")) || Instant::now() >= deadline {
            break row.unwrap_or_else(|| panic!("the list holds the row: {stdout}"));
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells.get(2), Some(&"stopped"), "{row}");
    assert_eq!(cells.get(3), Some(&"-"), "{row}");
    assert!(
        linked
            .target_service
            .wait_for_log_line(&format!("profile {id} skipped: stopped"), CALL)
            .is_some(),
        "the log names the skipped profile"
    );
    let peers = poll_peers(linked.controller(), Duration::from_secs(60), |out| {
        out.lines()
            .find(|line| line.contains(&linked.target_address))
            .is_none_or(|line| line.contains("offline"))
    });
    assert!(
        peers
            .lines()
            .find(|line| line.contains(&linked.target_address))
            .is_none_or(|line| line.contains("offline")),
        "the Controller shows the Target offline or absent: {peers}"
    );
    assert_eq!(
        log_count(&linked.target_service, STARTED_LINE),
        0,
        "no node start ran"
    );
}

/// `up` of a stopped node with a live node object starts it fresh.
///
/// The command exits 0 and reads `joined` within 10 s with an address.
/// The flag is on again. The Controller shows the Target online. A
/// second `up` exits 0 and changes nothing. The first `up` closed the
/// kept node and ran one server start, and the second ran none.
///
/// Falsification: answer `Running` for a kept node in
/// `start_tailscale_locked`. The node stays off, and the state
/// assertion goes RED.
#[test]
fn lan_up_of_a_live_stopped_node() {
    let linked = LinkedNodes::start();
    let down = run(linked.target(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", texts(&down).1);
    let starts = log_count(&linked.target_service, STARTED_LINE);
    let closes = log_count(&linked.target_service, CLOSED_LINE);

    let since = Instant::now();
    let up = run(linked.target(), &["network", "up", "t"]);
    let (stdout, stderr) = texts(&up);
    assert!(up.status.success(), "the up: {stderr}");
    assert!(
        since.elapsed() < Duration::from_secs(10),
        "joined within 10 s"
    );
    assert!(stdout.contains("\"t\": joined"), "the state line: {stdout}");
    let show = show_json(linked.target(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
    assert!(
        show["ips"]
            .as_array()
            .is_some_and(|ips| ips.iter().any(|ip| ip == linked.target_address.as_str())),
        "the address: {show}"
    );
    let file = entry(linked.target(), "t").expect("the entry");
    assert_eq!(file["enabled"], serde_json::json!(true), "{file}");
    let peers = poll_peers(linked.controller(), Duration::from_secs(30), |out| {
        out.lines()
            .any(|line| line.contains(&linked.target_address) && line.contains("online"))
    });
    assert!(
        peers
            .lines()
            .any(|line| line.contains(&linked.target_address) && line.contains("online")),
        "the Controller shows the Target online: {peers}"
    );
    assert_eq!(
        log_count(&linked.target_service, CLOSED_LINE),
        closes + 1,
        "the up closed the kept node"
    );
    assert_eq!(
        log_count(&linked.target_service, STARTED_LINE),
        starts + 1,
        "the up ran one server start"
    );
    let again = run(linked.target(), &["network", "up", "t"]);
    assert!(again.status.success(), "the second up");
    assert!(texts(&again).0.contains("\"t\": joined"), "no change");
    assert_eq!(
        log_count(&linked.target_service, STARTED_LINE),
        starts + 1,
        "the second up ran no server start"
    );
}

/// `up` after a Service restart starts the node from its state folder.
///
/// The command exits 0 and reads `joined` within 10 s with the same
/// address. The Controller shows the Target online. One server start
/// ran in the new Service.
///
/// Falsification: return `Running` without a node in
/// `start_tailscale_locked`. No node starts, and the state assertion
/// goes RED.
#[test]
fn lan_up_after_a_restart_starts_the_node_from_the_state_dir() {
    let mut linked = LinkedNodes::start();
    let down = run(linked.target(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", texts(&down).1);
    linked.restart_target();
    let since = Instant::now();
    let up = run(linked.target(), &["network", "up", "t"]);
    let (stdout, stderr) = texts(&up);
    assert!(up.status.success(), "the up: {stderr}");
    assert!(
        since.elapsed() < Duration::from_secs(10),
        "joined within 10 s"
    );
    assert!(stdout.contains("\"t\": joined"), "the state line: {stdout}");
    let show = show_json(linked.target(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
    assert!(
        show["ips"]
            .as_array()
            .is_some_and(|ips| ips.iter().any(|ip| ip == linked.target_address.as_str())),
        "the same address: {show}"
    );
    let file = entry(linked.target(), "t").expect("the entry");
    assert_eq!(file["enabled"], serde_json::json!(true), "{file}");
    let peers = poll_peers(linked.controller(), Duration::from_secs(30), |out| {
        out.lines()
            .any(|line| line.contains(&linked.target_address) && line.contains("online"))
    });
    assert!(
        peers
            .lines()
            .any(|line| line.contains(&linked.target_address) && line.contains("online")),
        "the Controller shows the Target online: {peers}"
    );
    assert_eq!(
        log_count(&linked.target_service, STARTED_LINE),
        1,
        "one server start ran"
    );
}

/// `up` of a node whose key expired meanwhile reads `needs-auth`.
///
/// The command exits 1 with a line that names `needs-auth` and
/// `network login`. `show` reads `needs-auth`, and the flag stays on.
/// The fresh node of `up` registers again, so the control server
/// reports the expiry. A kept node that only turns on again runs on its
/// old map and reads `joined`.
///
/// Falsification: turn the kept node on through its prefs in
/// `start_tailscale_locked`, with no fresh start. The command exits 0,
/// and the exit assertion goes RED.
#[test]
fn lan_up_of_an_expired_node_reads_needs_auth() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = linked_service(tmp.path());
    join_one(tmp.path(), "t", "node-e", &hs.url, &hs.key1);
    joined_address(tmp.path(), "t", CALL);
    let down = run(tmp.path(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", texts(&down).1);
    hs.expire_node("node-e");

    let up = run(tmp.path(), &["network", "up", "t"]);
    let (_, stderr) = texts(&up);
    assert_eq!(up.status.code(), Some(1), "the up fails: {stderr}");
    assert!(
        stderr.contains("needs-auth"),
        "the line names the state: {stderr}"
    );
    assert!(
        stderr.contains("network login"),
        "the line names the login: {stderr}"
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "needs-auth", "{show}");
    assert_eq!(show["enabled"], serde_json::json!(true), "{show}");
}

/// `reconnect` turns the node off and on again, and it keeps the node.
///
/// The command prints the restart line, `sessions closed: 1`, and the
/// state word `joined`. The exec gets the lost-Session line. A peers
/// watch on the Target sees the off step. It prints the removed row of
/// the Controller and the state line `stopped`. It then prints the
/// state line `joined` and the added row. `show` reads `joined` within 10 s.
/// No server close ran.
///
/// Falsification: close the stack in the Tailscale arm of
/// `restart_profile`. A server close runs, and the close count goes
/// RED. Drop the off step of `restart_profile`. The watch sees no
/// removed row, and the case goes RED.
#[test]
fn lan_reconnect_toggles_want_running() {
    let linked = LinkedNodes::start();
    let mut exec = linked.start_exec(30);
    wait_for_exec_start(&mut exec);
    let mut watch = peers_watch(linked.target());
    let address = linked.controller_address.clone();
    let closes = log_count(&linked.target_service, CLOSED_LINE);

    let since = Instant::now();
    let out = run(linked.target(), &["network", "reconnect", "t"]);
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the reconnect: {stderr}");
    assert!(
        stdout.contains("restarted \"t\" (joined)"),
        "the restart line with the state word: {stdout}"
    );
    assert_eq!(sessions_closed(&stdout), Some(1), "{stdout}");
    assert_exec_lost(&mut exec, since);
    assert_watch_sees_the_stop(&mut watch, &address);
    assert_watch_sees_the_join(&mut watch, &address);
    let show = poll_show(linked.target(), "t", Duration::from_secs(10), |show| {
        state_of(show) == "joined"
    });
    assert_eq!(state_of(&show), "joined", "{show}");
    assert!(
        since.elapsed() < Duration::from_secs(30),
        "the reconnect ended in time"
    );
    assert_eq!(
        log_count(&linked.target_service, CLOSED_LINE),
        closes,
        "no server close ran"
    );
}

/// `reconnect` of a stopped Tailscale profile is refused.
///
/// The command exits 1 with `network_stopped`. The line names `network
/// up`.
///
/// Falsification: drop the enabled check of `restart_profile`. The
/// node starts, and the exit assertion goes RED.
#[test]
fn lan_reconnect_of_a_stopped_tailscale_profile_is_refused() {
    let tmp = tempfile::TempDir::new().unwrap();
    plant_stopped_profile(tmp.path());
    let _svc = linked_service(tmp.path());
    let out = run(tmp.path(), &["network", "reconnect", "t"]);
    let (_, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1), "the refusal: {stderr}");
    assert!(
        stderr.contains("the network \"t\" is stopped. Run `lptr network up t` to start it."),
        "the line names network up: {stderr}"
    );
}

/// `set --hostname` changes the live node without a restart.
///
/// `show` reads the new hostname and `joined`. The fixture lists the
/// node under the new name within 10 s. The file holds the new
/// hostname. The exec still runs, and no Session closed.
///
/// Falsification: drop the prefs edit of the hostname in `set_profile`.
/// The fixture keeps the old name, and the node assertion goes RED.
#[test]
fn lan_set_hostname_changes_the_live_node() {
    let linked = LinkedNodes::start();
    let mut exec = linked.start_exec(30);
    wait_for_exec_start(&mut exec);

    let out = run(
        linked.target(),
        &["network", "set", "t", "--hostname", "node-c"],
    );
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the set: {stderr}");
    assert!(
        stdout.contains("changed: hostname"),
        "the changed line: {stdout}"
    );
    assert!(
        !stdout.contains("sessions closed"),
        "no Session closed: {stdout}"
    );
    let show = poll_show(linked.target(), "t", Duration::from_secs(10), |show| {
        show["hostname"] == "node-c"
    });
    assert_eq!(show["hostname"], "node-c", "{show}");
    assert_eq!(state_of(&show), "joined", "{show}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while linked.fixture.node_json("node-c").is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        linked.fixture.node_json("node-c").is_some(),
        "the fixture lists the new name: {:?}",
        linked.fixture.nodes()
    );
    let file = entry(linked.target(), "t").expect("the entry");
    assert_eq!(file["params"]["hostname"], "node-c", "{file}");
    assert!(exec.running(), "the exec still runs");
}

/// `set --name` changes the registry only.
///
/// Falsification: drop the rename of `set_profile`. The list keeps the
/// old name, and the case goes RED.
#[test]
fn lan_set_name_changes_the_registry_only() {
    let tmp = tempfile::TempDir::new().unwrap();
    let id = plant_stopped_profile(tmp.path());
    let _svc = linked_service(tmp.path());
    let out = run(tmp.path(), &["network", "set", "t", "--name", "u"]);
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the set: {stderr}");
    assert!(stdout.contains("changed: name"), "{stdout}");
    let file = entry(tmp.path(), "u").expect("the renamed entry");
    assert_eq!(file["id"], id.as_str(), "{file}");
    assert_eq!(
        file["params"]["hostname"], "node-p",
        "the params stay: {file}"
    );
    let show = show_json(tmp.path(), "u");
    assert_eq!(state_of(&show), "stopped", "{show}");
}

/// An EasyTier field on a Tailscale profile is a parameter error.
///
/// The command exits 1 with `invalid_params`, and the profile stays as
/// it was.
///
/// Falsification: drop the type check of `handle_network_set`. The
/// change reaches the file, and the exit assertion goes RED.
#[test]
fn lan_set_of_an_easytier_field_on_tailscale_is_invalid_params() {
    let tmp = tempfile::TempDir::new().unwrap();
    plant_stopped_profile(tmp.path());
    let _svc = linked_service(tmp.path());
    let before = entry(tmp.path(), "t").expect("the entry");
    let out = run(tmp.path(), &["network", "set", "t", "--address", "auto"]);
    let (_, stderr) = texts(&out);
    assert_eq!(out.status.code(), Some(1), "the refusal: {stderr}");
    assert!(
        stderr.contains("invalid command parameters"),
        "the invalid-params line: {stderr}"
    );
    assert_eq!(
        entry(tmp.path(), "t").expect("the entry"),
        before,
        "no change"
    );
}

/// `remove` logs out first, then drops the profile, its folder, and its
/// hints.
///
/// The command prints the removal and `sessions closed: 1`. The exec
/// gets the lost-Session line. The profile, `net/<id>/`, and the hints
/// of the profile are gone. The node row of the fixture shows an expiry
/// in the past. One server close ran.
///
/// Falsification: skip `logout_before_removal` in `remove_profile`.
/// The node row keeps no expiry, and the expiry assertion goes RED.
#[test]
fn lan_remove_logs_out_then_deletes() {
    let linked = LinkedNodes::start();
    let id = profile_id_of(linked.target(), "tailscale");
    let controller_id = common::link::self_device_id(linked.controller());
    assert!(
        address_hint(linked.target(), &controller_id, &id).is_some(),
        "the Target holds the hint of the Controller"
    );
    let mut exec = linked.start_exec(30);
    wait_for_exec_start(&mut exec);
    let closes = log_count(&linked.target_service, CLOSED_LINE);

    let since = Instant::now();
    let out = run(linked.target(), &["network", "remove", "t"]);
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the remove: {stderr}");
    assert!(
        stdout.contains("\"t\": removed"),
        "the removal line: {stdout}"
    );
    assert_eq!(sessions_closed(&stdout), Some(1), "{stdout}");
    assert!(!stdout.contains("stays on the control server"), "{stdout}");
    assert_exec_lost(&mut exec, since);
    assert!(entry(linked.target(), "t").is_none(), "the profile is gone");
    assert!(
        !linked.target().join("net").join(&id).exists(),
        "the state folder is gone"
    );
    assert!(
        address_hint(linked.target(), &controller_id, &id).is_none(),
        "the hint is gone"
    );
    let node = linked
        .fixture
        .node_json("node-b")
        .expect("the node stays listed");
    assert!(
        node_expiry_secs(&node).is_some_and(|secs| secs > 0 && secs <= now_secs()),
        "the node key expired: {node}"
    );
    assert_eq!(
        log_count(&linked.target_service, CLOSED_LINE),
        closes + 1,
        "one server close ran"
    );
}

/// `remove` with the control server gone still deletes, and it names
/// the machine that stays.
///
/// The command exits 0 inside the close deadline and the close time.
/// The output names `node-a` and says that it stays on the control
/// server with a valid key. The profile and its folder are gone.
///
/// Falsification: return no machine from `logout_before_removal` on a
/// failed logout. The line goes away, and the name assertion goes RED.
#[test]
fn lan_remove_with_an_unreachable_control_names_the_machine() {
    let mut hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = linked_service(tmp.path());
    join_one(tmp.path(), "t", "node-a", &hs.url, &hs.key1);
    joined_address(tmp.path(), "t", CALL);
    let id = profile_id_of(tmp.path(), "tailscale");
    hs.stop();

    let since = Instant::now();
    let out = run(tmp.path(), &["network", "remove", "t"]);
    let took = since.elapsed();
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the remove: {stderr}");
    assert!(
        took < Duration::from_secs(20),
        "the remove ends in time: {took:?}"
    );
    assert!(
        stdout.contains("the machine node-a stays on the control server with a valid key."),
        "the line names the machine: {stdout}"
    );
    assert!(entry(tmp.path(), "t").is_none(), "the profile is gone");
    assert!(
        !tmp.path().join("net").join(&id).exists(),
        "the folder is gone"
    );
}

/// `remove` of a profile without a node logs out through a temporary
/// node.
///
/// The profile joins, stops, and the Service restarts, so no node
/// runs. `remove` starts a node from the state folder for the logout.
/// The command prints the removal and names no machine. The node row of
/// the fixture shows an expiry in the past. One node started and closed.
/// The profile and its folder are gone.
///
/// Falsification: skip the temporary node in `logout_before_removal`.
/// The node row keeps no expiry, and the expiry assertion goes RED.
#[test]
fn lan_remove_without_a_node_logs_out_through_a_temporary_node() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = linked_service(tmp.path());
    join_one(tmp.path(), "t", "node-r", &hs.url, &hs.key1);
    joined_address(tmp.path(), "t", CALL);
    let id = profile_id_of(tmp.path(), "tailscale");
    let down = run(tmp.path(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", texts(&down).1);
    svc.stop_and_collect();
    let svc = linked_service(tmp.path());
    assert_eq!(state_of(&show_json(tmp.path(), "t")), "stopped");
    assert_eq!(log_count(&svc, STARTED_LINE), 0, "no node runs");

    let out = run(tmp.path(), &["network", "remove", "t"]);
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "the remove: {stderr}");
    assert!(
        stdout.contains("\"t\": removed"),
        "the removal line: {stdout}"
    );
    assert!(
        !stdout.contains("stays on the control server"),
        "no machine stays: {stdout}"
    );
    let node = hs.node_json("node-r").expect("the node stays listed");
    assert!(
        node_expiry_secs(&node).is_some_and(|secs| secs > 0 && secs <= now_secs()),
        "the node key expired: {node}"
    );
    assert_eq!(log_count(&svc, STARTED_LINE), 1, "one temporary node ran");
    assert_eq!(log_count(&svc, CLOSED_LINE), 1, "the temporary node closed");
    assert!(entry(tmp.path(), "t").is_none(), "the profile is gone");
    assert!(
        !tmp.path().join("net").join(&id).exists(),
        "the folder is gone"
    );
}

/// The peers watch of a Tailscale profile sees `down` and `up`.
///
/// After `down` the watch prints the removed row of the Controller and
/// the state line `stopped`. After `up` it prints the state line
/// `joined` and the added row within 30 s. The row carries the `path`
/// and the `relay` keys.
///
/// Falsification: give a stopped frame its peers in
/// `peers_from_status`. No removed row comes, and the case goes RED.
#[test]
fn lan_tailscale_peers_watch_sees_down_and_up() {
    let linked = LinkedNodes::start();
    let mut watch = peers_watch(linked.target());
    let address = linked.controller_address.clone();

    let down = run(linked.target(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down");
    assert_watch_sees_the_stop(&mut watch, &address);

    let up = run(linked.target(), &["network", "up", "t"]);
    assert!(up.status.success(), "the up: {}", texts(&up).1);
    let added = assert_watch_sees_the_join(&mut watch, &address);
    let row = added["row"].as_object().expect("a row object");
    assert!(
        row.contains_key("path") && row.contains_key("relay"),
        "the row carries the path keys: {added}"
    );
}

/// The keys of one peer row, sorted: the keys of the `network peers
/// --json` row.
const ROW_KEYS: [&str; 6] = ["address", "latency_ms", "name", "path", "presence", "relay"];

/// The bound of the wait for one row of a peers watch.
const ROW_WAIT: Duration = Duration::from_secs(90);

/// The sorted keys of the row of one watch line.
fn row_keys(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value["row"]
        .as_object()
        .map(|row| row.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// Read a peers watch until one line meets `want`, inside [`ROW_WAIT`],
/// and return that line as JSON.
fn watch_row(
    watch: &mut WatchChild,
    want: &dyn Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let (_, line) = watch.until(ROW_WAIT, |line| {
        serde_json::from_str::<serde_json::Value>(line).is_ok_and(|value| want(&value))
    });
    serde_json::from_str(&line).expect("JSON")
}

/// The peers watch reports a peer that joins, a change of its path, and
/// its leave, on a running node.
///
/// Two linked Services hold a joined profile `t`. The watch runs on the
/// Target. A third Service joins the fixture as `node-c`. It then
/// exchanges bytes with the Target over the tailnet. It offers control
/// of itself to the Target, and the Target pings it. The node gives no
/// event for a path, so the watch reads the paths at its next bus
/// message. The Target then takes a new host name, and that change
/// gives such a message. Last, the third Service removes its profile.
/// The fixture keeps a node that logged out in the map of its peers.
/// The test therefore waits for the offline row first, and then it
/// deletes the node on the fixture.
///
/// The watch prints one `added` row of `node-c`. Before the leave, it
/// prints one `updated` row with the path `direct` or `relay test`.
/// After the remove, it prints an `updated` row with the presence
/// `offline`. After the delete, it prints one `removed` row. Each row
/// carries the six keys of the peer row. The Controller stays in the
/// tailnet, so the watch prints no `removed` row of it. `network peers`
/// still lists it at the end.
///
/// Falsification: let the goroutine of `TsnetWatchPeers` skip the
/// removed peers of a message. The node runs, so no state line removes
/// the peer, and the wait for the `removed` row goes RED. A second
/// falsification: let the peer set of the goroutine read each changed
/// peer as online. The wait for the offline row goes RED.
#[test]
fn lan_the_watch_reports_a_join_a_path_change_and_a_leave() {
    let linked = LinkedNodes::start();
    let stays = linked.controller_address.clone();
    let mut watch = peers_watch(linked.target());

    let third = tempfile::TempDir::new().unwrap();
    let _third_service = linked_service(third.path());
    let key = linked.fixture.new_key();
    join_one(third.path(), "t", "node-c", &linked.fixture.url, &key);
    let address = joined_address(third.path(), "t", CALL);

    let added = watch_row(&mut watch, &|value| is_row(value, "added", &address));
    assert_eq!(row_keys(&added), ROW_KEYS, "the added row: {added}");
    assert_eq!(added["row"]["name"], "node-c", "{added}");

    assert!(
        common::wait_for_overlay_peer(third.path(), "t", &linked.target_address),
        "the third Service lists the Target"
    );
    let offer = common::link::drive_grant_add_network(
        third.path(),
        linked.target(),
        &linked.target_address,
        "t",
        common::link::Pick::True,
    );
    assert!(
        offer.request.success(),
        "the offer of the third Service: {} {}",
        offer.request.stdout_text(),
        offer.request.stderr_text()
    );
    let third_short = lptr_identity::DeviceId::parse(&common::link::self_device_id(third.path()))
        .expect("the Device ID of the third Service must parse")
        .short();
    let ping = run(
        linked.target(),
        &["point", "ping", "--network", "t", &third_short],
    );
    assert!(ping.status.success(), "the ping: {}", texts(&ping).1);
    // The node gives no event for a path. The watch reads the paths at
    // its next bus message, and a new host name of the Target gives one.
    let moved = run(
        linked.target(),
        &["network", "set", "t", "--hostname", "node-b-moved"],
    );
    assert!(moved.status.success(), "the set: {}", texts(&moved).1);
    let updated = watch_row(&mut watch, &|value| {
        is_row(value, "updated", &address) && !value["row"]["path"].is_null()
    });
    assert_eq!(row_keys(&updated), ROW_KEYS, "the updated row: {updated}");
    let row = &updated["row"];
    assert!(
        (row["path"] == "direct" && row["relay"].is_null())
            || (row["path"] == "relay" && row["relay"] == "test"),
        "the path of the updated row: {updated}"
    );

    while watch.try_next(Duration::from_secs(3)).is_some() {}
    let before_leave = watch.seen.len();

    let remove = run(third.path(), &["network", "remove", "t"]);
    assert!(remove.status.success(), "the remove: {}", texts(&remove).1);
    let offline = watch_row(&mut watch, &|value| {
        is_row(value, "updated", &address) && value["row"]["presence"] == "offline"
    });
    assert_eq!(row_keys(&offline), ROW_KEYS, "the offline row: {offline}");
    assert_eq!(offline["row"]["name"], "node-c", "{offline}");
    let node = linked
        .fixture
        .node_json("node-c")
        .expect("the fixture lists node-c");
    linked.fixture.admin(
        &[
            "nodes",
            "delete",
            "--identifier",
            &node_id(&node),
            "--force",
        ],
        "nodes delete",
    );
    let removed = watch_row(&mut watch, &|value| is_row(value, "removed", &address));
    assert_eq!(row_keys(&removed), ROW_KEYS, "the removed row: {removed}");

    while watch.try_next(Duration::from_secs(3)).is_some() {}
    let lines: Vec<serde_json::Value> = watch
        .seen
        .iter()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    for line in &lines {
        eprintln!("watch line: {line}");
    }
    let count = |kind: &str, at: &str| lines.iter().filter(|v| is_row(v, kind, at)).count();
    assert_eq!(count("added", &address), 1, "one added row: {lines:?}");
    let with_path = watch.seen[..before_leave]
        .iter()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|v| is_row(v, "updated", &address) && !v["row"]["path"].is_null())
        .count();
    assert_eq!(
        with_path, 1,
        "one updated row with a path before the leave: {lines:?}"
    );
    assert_eq!(count("removed", &address), 1, "one removed row: {lines:?}");
    assert_eq!(
        count("removed", &stays),
        0,
        "the Controller stays in the list: {lines:?}"
    );
    let peers = texts(&run(linked.target(), &["network", "peers", "t"])).0;
    assert!(
        peers.contains(&stays) && !peers.contains(&address),
        "the peers of the Target at the end: {peers}"
    );
}

/// `show` of a joined Tailscale profile carries the Tailscale fields.
///
/// The text form carries `Enabled`, `Hostname`, `Control server`, and
/// `Control: connected`, and no `Login URL` line. The JSON carries the
/// map poll flag, the health list, the flag, and the hostname. It also
/// carries the control server and the tailnet name, under English keys.
///
/// Falsification: read `Self.Online` as false in `tailscale_show`. The
/// control assertion goes RED.
#[test]
fn lan_show_tailscale_fields_and_json() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = linked_service(tmp.path());
    join_one(tmp.path(), "t", "node-s", &hs.url, &hs.key1);
    joined_address(tmp.path(), "t", CALL);
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        show["control_connected"] == true && show["health"] == serde_json::json!([])
    });
    assert_eq!(show["control_connected"], serde_json::json!(true), "{show}");
    assert_eq!(show["health"], serde_json::json!([]), "{show}");
    assert_eq!(show["enabled"], serde_json::json!(true), "{show}");
    assert_eq!(show["hostname"], "node-s", "{show}");
    assert_eq!(show["control_server"], hs.url.as_str(), "{show}");
    assert!(
        show["tailnet_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty()),
        "{show}"
    );
    let text = texts(&run(tmp.path(), &["network", "show", "t"])).0;
    for line in [
        "Enabled: true".to_string(),
        "Hostname: node-s".to_string(),
        format!("Control server: {}", hs.url),
        "Control: connected".to_string(),
    ] {
        assert!(text.lines().any(|l| l == line), "the line {line}: {text}");
    }
    assert!(!text.contains("Login URL"), "no login URL: {text}");
}

/// A lost control server keeps the Session.
///
/// With the fixture gone, a new exec over the Session prints `ok`. Both
/// nodes read `joined` with the map poll off. `logout` fails with
/// `logout_failed`, and the node stays `joined`. A new fixture on the
/// same port and state brings the map poll back with no `reconnect`.
/// With the fixture gone again, `reconnect` fails with `join_failed`
/// after the deadline. The node runs, but its control server does not
/// answer. Then `up` after `down` fails with `join_failed` and a cause
/// after the deadline.
///
/// The fixture comes back before the `down`. `up` starts a fresh node,
/// and a fresh node that cannot reach its control server closes at the
/// deadline. No node is then left to take the map poll back.
///
/// Falsification: drop the prefs restore of a failed logout in
/// `handle_network_logout`. The node stays off, and the joined
/// assertion goes RED. Count a running node as joined without its map
/// poll in `wait_for_tailscale_join`. The reconnect exits 0, and the
/// case goes RED.
#[test]
fn lan_control_loss_keeps_the_session() {
    let mut linked = LinkedNodes::start();
    let mut exec = linked.start_exec(60);
    wait_for_exec_start(&mut exec);
    linked.fixture.stop();

    let echo = run(
        linked.controller(),
        &[
            "terminal",
            "exec",
            &linked.target_short,
            "--network",
            "t",
            "--",
            "echo ok",
        ],
    );
    let (stdout, stderr) = texts(&echo);
    assert_eq!(
        stdout.trim(),
        "ok",
        "the echo runs over the Session: {stderr}"
    );
    for dir in [linked.target(), linked.controller()] {
        let show = poll_show(dir, "t", Duration::from_secs(30), |show| {
            show["control_connected"] == false
        });
        assert_eq!(state_of(&show), "joined", "{show}");
        assert_eq!(
            show["control_connected"],
            serde_json::json!(false),
            "{show}"
        );
    }

    let logout = run(linked.target(), &["network", "logout", "t"]);
    let (_, stderr) = texts(&logout);
    assert_eq!(logout.status.code(), Some(1), "the logout fails: {stderr}");
    assert!(stderr.contains("logout failed:"), "{stderr}");
    let show = poll_show(linked.target(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "joined"
    });
    eprintln!("the node after the failed logout: {show}");
    assert_eq!(state_of(&show), "joined", "the node stays joined: {show}");

    linked.fixture.restart();
    let show = poll_show(linked.target(), "t", Duration::from_secs(60), |show| {
        show["control_connected"] == true
    });
    assert_eq!(
        show["control_connected"],
        serde_json::json!(true),
        "the map poll comes back: {show}"
    );

    linked.fixture.stop();
    let since = Instant::now();
    let reconnect = run(linked.target(), &["network", "reconnect", "t"]);
    let took = since.elapsed();
    let (_, stderr) = texts(&reconnect);
    assert_eq!(
        reconnect.status.code(),
        Some(1),
        "the reconnect fails: {stderr}"
    );
    assert!(
        stderr.contains("join failed:"),
        "the join-failed line of the reconnect: {stderr}"
    );
    assert!(
        took >= Duration::from_secs(24),
        "the reconnect ends at the deadline: {took:?}"
    );

    let down = run(linked.target(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down");
    let since = Instant::now();
    let up = run(linked.target(), &["network", "up", "t"]);
    let took = since.elapsed();
    let (_, stderr) = texts(&up);
    assert_eq!(up.status.code(), Some(1), "the up fails: {stderr}");
    assert!(
        stderr.contains("join failed:"),
        "the join-failed line: {stderr}"
    );
    assert!(
        took >= Duration::from_secs(24),
        "the up ends at the deadline: {took:?}"
    );
}

/// Two Tailscale profiles in one Service both run.
///
/// Both read `joined` with an address. `net/` holds two folders. The
/// fixture lists two nodes.
///
/// Falsification: give both profiles the same state folder in
/// `handle_network_add`. The second node takes the identity of the
/// first, and the node count goes RED.
#[test]
fn lan_two_tailscale_profiles_in_one_service() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = linked_service(tmp.path());
    join_one(tmp.path(), "t1", "node-a", &hs.url, &hs.key1);
    join_one(tmp.path(), "t2", "node-b", &hs.url, &hs.key2);
    let first = joined_address(tmp.path(), "t1", CALL);
    let second = joined_address(tmp.path(), "t2", CALL);
    assert_ne!(first, second, "two addresses");
    let folders = std::fs::read_dir(tmp.path().join("net"))
        .expect("the net folder")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .count();
    assert_eq!(folders, 2, "two state folders");
    assert!(hs.node_json("node-a").is_some(), "{:?}", hs.nodes());
    assert!(hs.node_json("node-b").is_some(), "{:?}", hs.nodes());
}

/// Two Points linked over Local reach each other over a tailnet that
/// both join later.
///
/// `point ping --network t <A>` on B succeeds within 45 s with no
/// ceremony. `point paths <A>` lists the row of `t` with the Tailscale
/// address of A, and `paths.json` holds the hint. After a restart of B,
/// a second ping names the hint candidate and no peer-list candidate.
///
/// Falsification: return no candidate from `peer_list_candidates` in
/// `lptr-daemon/src/lib.rs`. The first ping finds no path on `t`, and
/// the success assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_late_join_over_tailscale() {
    let hs = HeadscaleFixture::start();
    let a_dir = tempfile::TempDir::new().unwrap();
    let b_dir = tempfile::TempDir::new().unwrap();
    let debug = |dir: &Path| {
        ServiceProcess::builder(dir)
            .env("RUST_LOG", "debug")
            .start()
    };
    let _a = debug(a_dir.path());
    let b = debug(b_dir.path());
    std::thread::sleep(Duration::from_secs(4));
    let a_id = common::link::self_device_id(a_dir.path());
    let run_link = common::link::drive_link(
        b_dir.path(),
        a_dir.path(),
        &a_id,
        None,
        common::link::Pick::True,
    );
    assert!(
        run_link.request.success() && run_link.allow.success(),
        "the local link must complete"
    );
    join_one(a_dir.path(), "t", "node-a", &hs.url, &hs.key1);
    join_one(b_dir.path(), "t", "node-b", &hs.url, &hs.key2);
    let a_address = joined_address(a_dir.path(), "t", CALL);
    joined_address(b_dir.path(), "t", CALL);
    assert!(
        common::wait_for_overlay_peer(b_dir.path(), "t", &a_address),
        "B lists A on the tailnet"
    );

    let ping = |dir: &Path| {
        let since = Instant::now();
        let out = run(dir, &["point", "ping", "--network", "t", &a_id]);
        (out, since.elapsed())
    };
    let (first, took) = ping(b_dir.path());
    let (stdout, stderr) = texts(&first);
    assert!(first.status.success(), "the ping: {stdout} {stderr}");
    assert!(took < Duration::from_secs(45), "the ping took {took:?}");
    assert!(!stdout.contains(" - 30s"), "no ceremony: {stdout}");
    let profile = profile_id_of(b_dir.path(), "tailscale");
    let paths = texts(&run(b_dir.path(), &["point", "paths", &a_id])).0;
    assert!(
        paths.lines().any(|line| {
            let cells: Vec<&str> = line.split_whitespace().collect();
            cells.contains(&profile.as_str()) && cells.contains(&a_address.as_str())
        }),
        "point paths lists the row of t: {paths}"
    );
    assert_eq!(
        address_hint(b_dir.path(), &a_id, &profile).map(|(address, _)| address),
        Some(a_address.clone()),
        "paths.json holds the hint"
    );

    drop(b);
    let b = debug(b_dir.path());
    assert!(
        common::wait_for_overlay_peer(b_dir.path(), "t", &a_address),
        "B lists A again after its restart"
    );
    let (again, _) = ping(b_dir.path());
    assert!(
        again.status.success(),
        "the second ping: {}",
        texts(&again).1
    );
    let lines: Vec<String> = b
        .captured_stdout()
        .into_iter()
        .chain(b.captured_stderr())
        .collect();
    let candidates = |source: &str| {
        let needle = format!("source {source},");
        lines
            .iter()
            .filter(|line| line.contains("dial candidate") && line.contains(&needle))
            .count()
    };
    assert!(
        candidates("hint") > 0,
        "the second dial names the hint: {lines:?}"
    );
    assert_eq!(
        candidates("peer_list"),
        0,
        "the second dial reads no peer list"
    );
}
