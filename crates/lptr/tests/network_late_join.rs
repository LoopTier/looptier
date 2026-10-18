#![allow(missing_docs)]
#![cfg(feature = "net-easytier")]
//! CLI tests of the late join: two Points that linked over the local
//! network reach each other over an EasyTier network that both join
//! later.
//!
//! The link runs over the local network, so the cases need a DNS-SD
//! daemon. They carry the `ignore` mark of the other live link cases.

mod common;

use common::easytier::{JOIN_ADDR, SEED_ADDR, THIRD_ADDR, wait_for_listener};
use common::link::{Pick, drive_link, self_device_id};
use common::{ServiceProcess, address_hint, lptr_cmd, profile_id_of, request_ids};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the discovery of the Services needs before the link.
const DISCOVERY_WAIT: Duration = Duration::from_secs(4);

/// The dial budget of the whole walk.
const WALK_BUDGET: Duration = Duration::from_secs(45);

/// The bound of one command of these cases. It stays above the walk
/// budget, so a slow walk fails its own assertion.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The network ID and the secret of the late network.
const LATE_NETWORK: (&str, &str) = ("late-net", "late-secret");

/// Start a Service that writes its debug records.
fn debug_service(data_dir: &Path) -> ServiceProcess {
    ServiceProcess::builder(data_dir)
        .env("RUST_LOG", "debug")
        .start()
}

/// Link `controller` to `target` over the local network. The
/// controller asks for control, and the person at the target picks the
/// true card.
fn link_over_local(controller: &Path, target: &Path) {
    std::thread::sleep(DISCOVERY_WAIT);
    let target_id = self_device_id(target);
    let run = drive_link(controller, target, &target_id, None, Pick::True);
    assert!(
        run.request.success() && run.allow.success(),
        "the local link must complete: {} {}",
        run.request.stderr_text(),
        run.allow.stderr_text()
    );
}

/// Add the late network `n` to one Service. The profile is a seed with
/// no peer, or a joiner toward the seed of this lane.
fn join_late(data_dir: &Path, address: &str, seed: bool) {
    let (network_id, secret) = LATE_NETWORK;
    let seed_url = common::easytier::seed_url();
    let peers: Vec<&str> = if seed { Vec::new() } else { vec![&seed_url] };
    common::easytier::add_profile(data_dir, "n", network_id, secret, address, &peers);
    if seed {
        assert!(wait_for_listener(15), "the seed must open the listener");
    }
}

/// Run `point ping --network n <point>` and return the output and the
/// elapsed time.
fn ping_on_late_network(data_dir: &Path, point: &str) -> (std::process::Output, Duration) {
    let started = Instant::now();
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["point", "ping", "--network", "n", point])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the ping must run");
    let elapsed = started.elapsed();
    eprintln!("the ping on n ended after {elapsed:?}");
    (output, elapsed)
}

/// The texts of one output.
fn texts(output: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Every captured log line of one Service, both streams.
fn log_lines(service: &ServiceProcess) -> Vec<String> {
    let mut lines = service.captured_stdout();
    lines.extend(service.captured_stderr());
    lines
}

/// The dial candidate lines of one source in a list of log lines.
fn candidate_lines<'a>(lines: &'a [String], source: &str) -> Vec<&'a String> {
    let needle = format!("source {source},");
    lines
        .iter()
        .filter(|line| line.contains("dial candidate") && line.contains(&needle))
        .collect()
}

/// Report whether a ping output shows the symbols of a ceremony.
///
/// The symbol line of a ceremony ends with the seconds that the window
/// still holds, as `- 30s`. A path without a ceremony prints no such
/// line.
fn shows_a_ceremony(stdout: &str, stderr: &str) -> bool {
    stdout.lines().chain(stderr.lines()).any(|line| {
        line.trim().rsplit_once(" - ").is_some_and(|(_, tail)| {
            tail.strip_suffix('s')
                .is_some_and(|secs| secs.parse::<u64>().is_ok())
        })
    })
}

/// Two Points linked over the local network reach each other over a
/// network that both joined later.
///
/// B controls A after the local link, and `paths.json` holds no overlay
/// hint. A then adds a seed of the network `n`, and B a joiner toward
/// it. `point ping --network n <A>` on B succeeds within 45 s with no
/// ceremony and no request on A. `point paths <A>` lists the row of `n`
/// (by its profile ID) with the address of A, and `paths.json` holds the
/// hint. After a
/// restart of B a second ping reads the hint. The debug log then names
/// a hint candidate and no peer-list candidate.
///
/// Falsification: return no candidate from `peer_list_candidates` in
/// `lptr-daemon/src/lib.rs`. The first ping then finds no path on `n`,
/// and the success assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_late_join_reaches_the_linked_point() {
    let a_dir = tempfile::TempDir::new().unwrap();
    let b_dir = tempfile::TempDir::new().unwrap();
    let _a = ServiceProcess::start(a_dir.path());
    let b = debug_service(b_dir.path());
    link_over_local(b_dir.path(), a_dir.path());
    let a_id = self_device_id(a_dir.path());
    assert!(
        !std::fs::read_to_string(b_dir.path().join("paths.json"))
            .unwrap_or_default()
            .contains(&a_id),
        "the local link leaves no overlay hint"
    );
    let requests_before = request_ids(a_dir.path());

    join_late(a_dir.path(), SEED_ADDR, true);
    join_late(b_dir.path(), JOIN_ADDR, false);
    assert!(
        common::easytier::wait_for_peer_address(b_dir.path(), "n", SEED_ADDR, 30),
        "B lists A on the late network"
    );

    let (ping, elapsed) = ping_on_late_network(b_dir.path(), &a_id);
    let (stdout, stderr) = texts(&ping);
    assert!(
        ping.status.success(),
        "the ping must succeed: {stdout} {stderr}"
    );
    assert!(elapsed < WALK_BUDGET, "the ping took {elapsed:?}");
    assert!(
        !shows_a_ceremony(&stdout, &stderr),
        "no ceremony: {stdout} {stderr}"
    );
    assert_eq!(
        request_ids(a_dir.path()),
        requests_before,
        "A holds no new request"
    );

    let paths = lptr_cmd(b_dir.path())
        .env("LC_ALL", "C")
        .args(["point", "paths", &a_id])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("point paths must run");
    let (paths_out, _) = texts(&paths);
    // The row names the profile by its ID.
    let profile = profile_id_of(b_dir.path(), "easytier");
    assert!(
        paths_out.lines().any(|line| {
            let cells: Vec<&str> = line.split_whitespace().collect();
            cells.contains(&profile.as_str()) && cells.contains(&SEED_ADDR)
        }),
        "point paths lists the row of n with the address of A: {paths_out}"
    );
    let hint = address_hint(b_dir.path(), &a_id, &profile);
    assert_eq!(
        hint.as_ref().map(|(address, _)| address.as_str()),
        Some(SEED_ADDR),
        "paths.json holds the hint of A on n"
    );

    // The restart ends the Session of the first ping, so the second
    // ping dials again.
    drop(b);
    let b = debug_service(b_dir.path());
    assert!(
        common::easytier::wait_for_peer_address(b_dir.path(), "n", SEED_ADDR, 30),
        "B lists A again after its restart"
    );
    let (again, _) = ping_on_late_network(b_dir.path(), &a_id);
    let (stdout, stderr) = texts(&again);
    assert!(again.status.success(), "the second ping: {stdout} {stderr}");
    let lines = log_lines(&b);
    assert!(
        !candidate_lines(&lines, "hint").is_empty(),
        "the second dial names the hint candidate: {lines:?}"
    );
    assert!(
        candidate_lines(&lines, "peer_list").is_empty(),
        "the second dial reads no peer list: {:?}",
        candidate_lines(&lines, "peer_list")
    );
}

/// A node of the late network with another key is skipped.
///
/// C is the seed at the lowest address, B and A join toward it. B and
/// A linked over the local network; C has no link with B. The peer
/// list of B sorts by address, so the walk dials C before A. The pin of
/// the key of A fails at C, and the walk goes on to A. The ping succeeds
/// within 45 s, and the hint names the address of A, not of C. The log
/// of C shows one refused handshake. C holds no request.
///
/// The order source: `list_peer_route_pair` of the EasyTier proto crate
/// sorts the pairs by the IPv4 address (`easytier-proto/src/api.rs`).
///
/// Falsification: end the walk in `dial_session_on` of
/// `lptr-daemon/src/lib.rs` at a failed peer-list handshake. The walk
/// then tries no next candidate. The ping then fails at C, and the
/// success assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_late_join_skips_a_peer_with_another_key() {
    let a_dir = tempfile::TempDir::new().unwrap();
    let b_dir = tempfile::TempDir::new().unwrap();
    let c_dir = tempfile::TempDir::new().unwrap();
    let _a = ServiceProcess::start(a_dir.path());
    let _b = ServiceProcess::start(b_dir.path());
    let c = debug_service(c_dir.path());
    link_over_local(b_dir.path(), a_dir.path());
    let a_id = self_device_id(a_dir.path());

    join_late(c_dir.path(), SEED_ADDR, true);
    join_late(b_dir.path(), JOIN_ADDR, false);
    join_late(a_dir.path(), THIRD_ADDR, false);
    for address in [SEED_ADDR, THIRD_ADDR] {
        assert!(
            common::easytier::wait_for_peer_address(b_dir.path(), "n", address, 30),
            "B lists {address}"
        );
    }

    let (ping, elapsed) = ping_on_late_network(b_dir.path(), &a_id);
    let (stdout, stderr) = texts(&ping);
    assert!(
        ping.status.success(),
        "the ping must succeed: {stdout} {stderr}"
    );
    assert!(elapsed < WALK_BUDGET, "the ping took {elapsed:?}");
    let profile = profile_id_of(b_dir.path(), "easytier");
    let hint = address_hint(b_dir.path(), &a_id, &profile);
    assert_eq!(
        hint.as_ref().map(|(address, _)| address.as_str()),
        Some(THIRD_ADDR),
        "the hint names A, not C"
    );

    let refused: Vec<String> = log_lines(&c)
        .into_iter()
        .filter(|line| {
            line.contains("inbound handshake failed") || line.contains("inbound connection closed")
        })
        .collect();
    eprintln!("the refusal on C: {refused:?}");
    assert_eq!(refused.len(), 1, "C refused one handshake: {refused:?}");
    assert!(request_ids(c_dir.path()).is_empty(), "C holds no request");
    assert!(
        !shows_a_ceremony(&stdout, &stderr),
        "no ceremony: {stdout} {stderr}"
    );
}

/// No node of the late network is the linked Point, so the dial fails
/// inside the budget.
///
/// B and A linked over the local network. B joins the network `n`,
/// whose only other node is the seed C. A has no profile. `point ping
/// --network n <A>` on B exits 1 with the no-path line that names `n`,
/// within 45 s. No ceremony starts, and `paths.json` gains no hint.
///
/// Falsification: give the walk of `dial_session_on` in
/// `lptr-daemon/src/lib.rs` the raw connection of a peer-list candidate.
/// The walk then runs no handshake of its own. The connection to C then ends the
/// walk, the handshake fails after it, and the code assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_late_join_without_the_point_fails_inside_the_budget() {
    let a_dir = tempfile::TempDir::new().unwrap();
    let b_dir = tempfile::TempDir::new().unwrap();
    let c_dir = tempfile::TempDir::new().unwrap();
    let _a = ServiceProcess::start(a_dir.path());
    let _b = ServiceProcess::start(b_dir.path());
    let _c = ServiceProcess::start(c_dir.path());
    link_over_local(b_dir.path(), a_dir.path());
    let a_id = self_device_id(a_dir.path());
    let requests_before = (request_ids(a_dir.path()), request_ids(c_dir.path()));

    join_late(c_dir.path(), SEED_ADDR, true);
    join_late(b_dir.path(), JOIN_ADDR, false);
    assert!(
        common::easytier::wait_for_peer_address(b_dir.path(), "n", SEED_ADDR, 30),
        "B lists C"
    );

    let (ping, elapsed) = ping_on_late_network(b_dir.path(), &a_id);
    let (stdout, stderr) = texts(&ping);
    assert_eq!(ping.status.code(), Some(1), "exit 1: {stdout} {stderr}");
    assert!(
        stderr.contains("no path to the Point on the network n"),
        "the no-path line names n: {stderr}"
    );
    assert!(elapsed < WALK_BUDGET, "the ping took {elapsed:?}");
    assert!(
        !shows_a_ceremony(&stdout, &stderr),
        "no ceremony: {stdout} {stderr}"
    );
    assert_eq!(
        (request_ids(a_dir.path()), request_ids(c_dir.path())),
        requests_before,
        "no request on A or C"
    );
    let profile = profile_id_of(b_dir.path(), "easytier");
    assert_eq!(
        address_hint(b_dir.path(), &a_id, &profile),
        None,
        "paths.json gains no hint"
    );
}
