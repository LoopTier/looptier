//! Command-line tests of `lptr grant add`.
//!
//! Every case starts a real service and drives the command through the
//! real binary. The ceremony cases use the shared driver of
//! `common::link`: the dialer runs `grant add`, the peer answers with
//! `grant requests` and `grant allow`, and one side picks a card.
//!
//! The cases that need a peer on the local network carry the `ignore`
//! mark of the other live link cases. They need a DNS-SD daemon.

mod common;

use common::link::{Pick, drive_grant_add, drive_link, self_device_id};
use common::{SeededMarker, ServiceProcess, lptr_cmd, write_seeded_record};
use lptr_identity::DeviceSigner;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// How long the discovery of both services needs before a command.
const DISCOVERY_WAIT: Duration = Duration::from_secs(4);

/// The bound of one short command of these cases.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The bound of the reverse path.
///
/// The path opens one stream on a Session and reads one answer. The
/// bound stays under the reply deadline of the client.
const REVERSE_BOUND: Duration = Duration::from_secs(30);

/// Read the trust file of one service.
fn trust_file(data_dir: &Path) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("trust.json")).ok()?;
    Some(
        serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("the trust file must be valid JSON: {e}")),
    )
}

/// Return the record of one peer in the trust file of a service.
fn record_of(data_dir: &Path, peer_id: &str) -> Option<serde_json::Value> {
    let value = trust_file(data_dir)?;
    let peers = value["peers"].as_array()?.clone();
    peers.into_iter().find(|row| row["device_id"] == peer_id)
}

/// Return how many records the trust file of one service holds.
fn record_count(data_dir: &Path) -> usize {
    match trust_file(data_dir) {
        Some(value) => value["peers"].as_array().map(Vec::len).unwrap_or(0),
        None => 0,
    }
}

/// Run one short `lptr` command and return its end.
fn run_lptr(data_dir: &Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the command must run")
}

/// Write the identity file of a service without a trust file.
///
/// The service creates no identity while a trust file exists, so a
/// seeded record goes in after this run.
fn write_identity(data_dir: &Path) {
    let _service = ServiceProcess::start(data_dir);
}

// ---------------------------------------------------------------------------
// The first-contact ceremony
// ---------------------------------------------------------------------------

/// `grant add` on first contact runs the ceremony and writes in order.
///
/// The dialer offers control of itself. The peer lists the offer with
/// the grant kind and picks the card that carries the symbols of the
/// dialer. The peer then holds the control-link marker, and the dialer
/// holds the grant with an empty capability list. A `point ping` from
/// the new Controller reaches the dialer.
///
/// Falsification: send the control kind in `run_first_contact_grant`.
/// The peer then writes the grant and the marker assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_first_contact_ceremony() {
    let tmp_dialer = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _dialer = ServiceProcess::start(tmp_dialer.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let id_dialer = self_device_id(tmp_dialer.path());
    let id_peer = self_device_id(tmp_peer.path());
    let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::True);

    assert!(
        run.request.success(),
        "the dialer must complete the offer: {} {}",
        run.request.stdout_text(),
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the peer must complete the link: {}",
        run.allow.stderr_text()
    );
    assert!(
        run.request.stdout_text().contains("can now control"),
        "the dialer must report the new grant: {}",
        run.request.stdout_text()
    );

    // The request list of the peer holds the grant kind.
    let header =
        run.requests_view.lines().next().unwrap_or_else(|| {
            panic!("the request list must hold a header: {}", run.requests_view)
        });
    let column = header
        .find("KIND")
        .unwrap_or_else(|| panic!("the request list must hold the KIND column: {header}"));
    let row = run
        .requests_view
        .lines()
        .find(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|word| word.len() == 8 && word.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .unwrap_or_else(|| panic!("the request list must hold a row: {}", run.requests_view));
    assert!(
        row[column..].starts_with("grant"),
        "the offer must read as the grant kind: {row}"
    );

    // The peer holds the control-link marker and no grant.
    let at_peer = record_of(tmp_peer.path(), &id_dialer).expect("the peer must hold the record");
    assert!(
        !at_peer["control_link"].is_null(),
        "the peer must hold the control-link marker: {at_peer}"
    );
    assert!(
        at_peer["control_grant"].is_null(),
        "the peer must write no grant: {at_peer}"
    );

    // The dialer holds the grant with an empty capability list.
    let at_dialer =
        record_of(tmp_dialer.path(), &id_peer).expect("the dialer must hold the record");
    let grant = &at_dialer["control_grant"];
    assert!(
        !grant.is_null(),
        "the dialer must hold the grant of the peer: {at_dialer}"
    );
    assert_eq!(
        grant["capabilities"],
        serde_json::json!([]),
        "the grant must carry an empty capability list"
    );
    assert!(
        at_dialer["control_link"].is_null(),
        "the dialer must write no control-link marker: {at_dialer}"
    );

    // The new Controller reaches the dialer.
    let ping = run_lptr(tmp_peer.path(), &["point", "ping", &id_dialer[..8]]);
    assert_eq!(
        ping.status.code(),
        Some(0),
        "the ping of the new Controller must pass: {} {}",
        String::from_utf8_lossy(&ping.stdout),
        String::from_utf8_lossy(&ping.stderr)
    );
}

// ---------------------------------------------------------------------------
// The stops
// ---------------------------------------------------------------------------

/// `grant add` to a Point with a grant stops with exit code 0.
///
/// The record of the peer already holds the grant, so the command
/// reports it and opens no connection. The service of the peer does not
/// run: a flow that dialed would fail. The trust file stays as it was.
///
/// Falsification: drop the existing-grant branch of `run_grant_add`.
/// The command then runs the first-contact path, the dial fails, and
/// the exit assertion goes RED.
#[test]
fn lan_grant_add_existing_grant_exits_zero() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_peer.path());
    write_identity(tmp.path());
    let peer_id = write_seeded_record(tmp.path(), tmp_peer.path(), SeededMarker::ControlGrant);
    let before = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must exist");

    let _service = ServiceProcess::start(tmp.path());
    let output = run_lptr(tmp.path(), &["grant", "add", &peer_id[..8]]);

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
    let after = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must stay");
    assert_eq!(
        before, after,
        "the stop must leave the trust file as it was"
    );
}

/// `grant add` to a Point that no source knows exits with code 1.
///
/// The argument of the first command reaches no candidate, so the
/// service answers the target-not-found error. The argument of the
/// second command is too short for a prefix, so the service answers the
/// prefix error. Both exit with code 1, and no trust file appears.
///
/// Falsification: resolve every argument to the first candidate in
/// `resolve_grant_target`. The first command then dials and the exit
/// assertion goes RED.
#[test]
fn lan_grant_add_unknown_point_exits_one() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let _service = ServiceProcess::start(tmp.path());

    let unknown = run_lptr(tmp.path(), &["grant", "add", "zzzz"]);
    let stderr = String::from_utf8_lossy(&unknown.stderr).into_owned();
    assert_eq!(
        unknown.status.code(),
        Some(1),
        "an unknown Point must exit with one: {stderr}"
    );
    assert!(
        stderr.contains("no target found"),
        "the command must name the missing target: {stderr}"
    );

    let short = run_lptr(tmp.path(), &["grant", "add", "zz"]);
    let stderr = String::from_utf8_lossy(&short.stderr).into_owned();
    assert_eq!(
        short.status.code(),
        Some(1),
        "a short prefix must exit with one: {stderr}"
    );
    assert!(
        stderr.contains("too short"),
        "the command must name the prefix rule: {stderr}"
    );
    assert_eq!(
        record_count(tmp.path()),
        0,
        "no failed command may write a record"
    );
}

// ---------------------------------------------------------------------------
// The reverse path
// ---------------------------------------------------------------------------

/// `grant add` for a Point that this Point controls needs no person.
///
/// The ceremony of `control request` runs first, so the controller
/// controls the peer. The command then uses the linked dial, opens the
/// grant stream, and completes. The peer shows no request and no card.
/// Both earlier markers stay.
///
/// Falsification: take the first-contact path for a record with the
/// control-link marker in `run_grant_add`. The command then waits for a
/// person at the peer and the bound assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_reverse_link_completes() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _controller = ServiceProcess::start(tmp_controller.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    // The controller gains control of the peer through the ceremony.
    let controller_id = self_device_id(tmp_controller.path());
    let peer_id = self_device_id(tmp_peer.path());
    let link = drive_link(
        tmp_controller.path(),
        tmp_peer.path(),
        &peer_id,
        None,
        Pick::True,
    );
    assert!(
        link.request.success(),
        "the control request must complete: {}",
        link.request.stderr_text()
    );

    let started = Instant::now();
    let output = run_lptr(tmp_controller.path(), &["grant", "add", &peer_id[..8]]);
    let elapsed = started.elapsed();

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(0),
        "the reverse path must exit with zero: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("can now control"),
        "the command must report the new grant: {stdout}"
    );
    assert!(
        elapsed < REVERSE_BOUND,
        "the reverse path must answer inside {REVERSE_BOUND:?}, it took {elapsed:?}"
    );

    // The peer shows no request.
    let requests = run_lptr(tmp_peer.path(), &["grant", "requests"]);
    let view = String::from_utf8_lossy(&requests.stdout).into_owned();
    assert!(
        view.contains("no pending requests"),
        "the reverse path must create no request: {view}"
    );

    // Both markers stand on both sides.
    let at_peer =
        record_of(tmp_peer.path(), &controller_id).expect("the peer must keep its record");
    assert!(
        !at_peer["control_grant"].is_null(),
        "the grant of the controller must stay: {at_peer}"
    );
    assert!(
        !at_peer["control_link"].is_null(),
        "the peer must write its control-link marker: {at_peer}"
    );
    let at_controller =
        record_of(tmp_controller.path(), &peer_id).expect("the controller must keep its record");
    assert!(
        !at_controller["control_link"].is_null(),
        "the marker of the controller must stay: {at_controller}"
    );
    assert!(
        !at_controller["control_grant"].is_null(),
        "the controller must write the grant of the peer: {at_controller}"
    );
}

// ---------------------------------------------------------------------------
// The refusals
// ---------------------------------------------------------------------------

/// A key that does not derive the Device ID is refused.
///
/// The test advertises a Device ID of its own on the port of another
/// service. The key of that service does not derive the advertised
/// identifier, so the handshake ends before any application byte. The
/// command names the mismatch, exits with one, and writes nothing.
///
/// Falsification: dial with the learn policy in
/// `run_first_contact_grant`. The dialer then accepts the key of the
/// impostor. The flow reaches the request list of that service, and
/// the error assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_key_mismatch_refused_before_app_byte() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_impostor = TempDir::new().expect("the data directory must exist");
    let _impostor = ServiceProcess::start(tmp_impostor.path());
    let _service = ServiceProcess::start(tmp.path());

    // A Device ID that no service owns, on the port of the impostor.
    let signer = lptr_identity::SoftwareSigner::generate().expect("the key must generate");
    let claimed = lptr_identity::DeviceId::from_spki(signer.public_key().as_bytes());
    let (_advert, error) = lptr_transport::dnssd::register(&claimed, _impostor.port, true)
        .expect("the advert must go out");
    assert!(
        error.is_none(),
        "the advert must reach the daemon: {error:?}"
    );
    std::thread::sleep(DISCOVERY_WAIT);

    let output = run_lptr(tmp.path(), &["grant", "add", &claimed.full()[..8]]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "the mismatch must exit with one: {stdout} {stderr}"
    );
    assert!(
        stderr.contains("does not match the target"),
        "the command must name the binding mismatch: {stdout} {stderr}"
    );
    assert_eq!(
        record_count(tmp.path()),
        0,
        "the refused handshake must write no record"
    );
    assert_eq!(
        record_count(tmp_impostor.path()),
        0,
        "the impostor must write no record"
    );
}

/// An expired ceremony leaves both ends unchanged.
///
/// The person at the peer allows the offer and then picks no card. The
/// verification window of the dialer runs out. No end writes a record,
/// and the dialer reports the failure.
///
/// Falsification: give the verification wait of the dialer an hour in
/// `lptr-trust/src/wire.rs`. The command then runs past the bound of
/// the driver and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_expiry_leaves_links_unchanged() {
    let tmp_dialer = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _dialer = ServiceProcess::start(tmp_dialer.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let id_peer = self_device_id(tmp_peer.path());
    let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::None);

    assert!(
        run.request.exited_with_failure(),
        "the dialer must abort without a pick: {}; stdout={}",
        run.request.end_text(),
        run.request.stdout_text()
    );
    assert_eq!(
        record_count(tmp_dialer.path()),
        0,
        "the dialer must hold no record"
    );
    assert_eq!(
        record_count(tmp_peer.path()),
        0,
        "the peer must hold no record"
    );
}
