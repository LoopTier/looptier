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
use common::{
    LINK_STATE_BOUND, SeededMarker, ServiceProcess, link_state, lptr_cmd, record_of, request_ids,
    trust_file, wait_for_link_failures, write_identity, write_seeded_record,
};
use data_encoding::BASE64;
use lptr_identity::DeviceSigner;
use std::os::unix::fs::PermissionsExt;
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

/// The variable of the test hook that holds the link state save.
///
/// The hook stands behind the `test-util` feature of the trust crate.
/// A released `lptr` never reads the variable.
const SLOW_SAVE_VAR: &str = "LPTR_TEST_SLOW_LINK_STATE_SECS";

/// How long the held save of the link state file takes.
///
/// The value stays under the grace of the prompt of `grant add`. The
/// last message of the service therefore still ends that prompt.
const SLOW_SAVE_SECS: u64 = 2;

/// How long both ends may hold a request after the client of the pick
/// went away.
const VANISH_BOUND: Duration = Duration::from_secs(5);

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

/// Report whether one line carries the symbols of the ceremony.
///
/// The symbol line ends with the seconds that the window still holds,
/// as `- 30s`. The dialer of a ceremony prints it, and the person at
/// the peer compares it with the cards. A path without a ceremony
/// prints no such line.
fn is_symbol_line(line: &str) -> bool {
    match line.trim().rsplit_once(" - ") {
        Some((_, tail)) => tail.ends_with('s') && tail[..tail.len() - 1].parse::<u64>().is_ok(),
        None => false,
    }
}

/// Report whether one line of a request list is a request row.
///
/// A row starts with the eight characters of the request identifier.
/// Without a row no person can run `grant allow`, so no card appears.
fn is_request_row(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .is_some_and(|word| word.len() == 8 && word.chars().all(|c| c.is_ascii_hexdigit()))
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
/// second command reaches two records, so the prefix names no single
/// Point. The service answers the same error. The argument of the
/// third command is too short for a prefix, so the service answers the
/// prefix error. Every command exits with code 1 and writes no record.
/// `control request` gives the same text for the two prefixes that it
/// resolves.
///
/// Falsification: resolve every argument to the first candidate in
/// `resolve_grant_target`. The first command then dials and the exit
/// assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_unknown_point_exits_one() {
    let tmp = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    // Two records of two Points that share the first four characters of
    // their Device ID. The prefix of that length names both.
    let shared = write_two_records_with_one_prefix(tmp.path());
    let before = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must exist");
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

    let ambiguous = run_lptr(tmp.path(), &["grant", "add", &shared]);
    let ambiguous_stderr = String::from_utf8_lossy(&ambiguous.stderr).into_owned();
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "a prefix of two Points must exit with one: {ambiguous_stderr}"
    );
    assert!(
        ambiguous_stderr.contains("no target found"),
        "the command must name the prefix that found no single Point: {ambiguous_stderr}"
    );

    let short = run_lptr(tmp.path(), &["grant", "add", "zz"]);
    let short_stderr = String::from_utf8_lossy(&short.stderr).into_owned();
    assert_eq!(
        short.status.code(),
        Some(1),
        "a short prefix must exit with one: {short_stderr}"
    );
    assert!(
        short_stderr.contains("too short"),
        "the command must name the prefix rule: {short_stderr}"
    );

    // The request command reads the same prefix rules, so its text for
    // the same argument is the same text.
    for argument in [&"zzzz".to_string(), &shared] {
        let offer = run_lptr(tmp.path(), &["grant", "add", argument]);
        let request = run_lptr(tmp.path(), &["control", "request", argument]);
        assert_eq!(
            request.status.code(),
            offer.status.code(),
            "both commands must end the same way for \"{argument}\""
        );
        assert_eq!(
            String::from_utf8_lossy(&request.stderr),
            String::from_utf8_lossy(&offer.stderr),
            "both commands must name \"{argument}\" with the same text"
        );
    }

    let after = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must stay");
    assert_eq!(before, after, "no failed command may change the trust file");
    assert_eq!(
        record_count(tmp.path()),
        2,
        "no failed command may add a record"
    );
}

/// Write two records whose Device IDs share the first four characters.
///
/// The two keys come from the generator of the identity crate. Each
/// record therefore holds the key that derives its Device ID. The call
/// returns the shared prefix. The service reads that prefix as the name
/// of two Points.
fn write_two_records_with_one_prefix(data_dir: &Path) -> String {
    /// How many characters the two Device IDs share.
    const PREFIX_LEN: usize = 4;
    /// The bound of the search. The two identifiers are random, so the
    /// search needs about 1300 keys.
    const KEY_BOUND: usize = 400_000;

    let mut seen: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut found: Option<((String, String), (String, String))> = None;
    for _ in 0..KEY_BOUND {
        let signer = lptr_identity::SoftwareSigner::generate().expect("the key must generate");
        let key = signer.public_key();
        let id = lptr_identity::DeviceId::from_spki(key.as_bytes()).full();
        let encoded = BASE64.encode(key.as_bytes());
        let prefix = id[..PREFIX_LEN].to_string();
        if let Some(first) = seen.remove(&prefix) {
            found = Some((first, (id, encoded)));
            break;
        }
        seen.insert(prefix, (id, encoded));
    }
    let (first, second) = found.expect("two Device IDs must share a prefix inside the bound");

    // Every record of the store holds one marker. The marker of these
    // two records says that this Point controls both.
    let record = |id: &str, key: &str| {
        serde_json::json!({
            "device_id": id,
            "public_key_spki": key,
            "display_name": "peer",
            "linked_at": 1_789_000_000u64,
            "last_seen": 1_789_000_000u64,
            "control_link": { "since": 1_789_000_000u64 },
        })
    };
    let file = serde_json::json!({
        "schema_version": 3,
        "peers": [record(&first.0, &first.1), record(&second.0, &second.1)],
    });
    let path = data_dir.join("trust.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the records must serialize"),
    )
    .expect("the trust file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the trust file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the trust file must hold the store mode");
    first.0[..PREFIX_LEN].to_string()
}

// ---------------------------------------------------------------------------
// The reverse path
// ---------------------------------------------------------------------------

/// `grant add` for a Point that this Point controls needs no person.
///
/// The ceremony of `control request` runs first, so the controller
/// controls the peer. The command then uses the linked dial, opens the
/// grant stream, and completes. The peer shows no request, and the
/// command shows no symbol line of the ceremony. No person sees a card.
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

    // The command shows no symbol line. The capture holds every line
    // that the command wrote, so a line during the run reaches it too.
    // Without symbols no person at the peer can pick a card.
    let symbol_line = stdout.lines().find(|line| is_symbol_line(line));
    assert!(
        symbol_line.is_none(),
        "the reverse path must show no symbols: {symbol_line:?}"
    );

    // The peer shows no request.
    let requests = run_lptr(tmp_peer.path(), &["grant", "requests"]);
    let view = String::from_utf8_lossy(&requests.stdout).into_owned();
    assert!(
        view.contains("no pending requests"),
        "the reverse path must create no request: {view}"
    );
    assert!(
        !view.lines().any(is_request_row),
        "the peer must hold no request that a person could allow: {view}"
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

/// The reverse path reports a grant that the peer took back.
///
/// The controller holds its control-link marker for the peer. The peer
/// took the grant of the controller back and keeps its own marker. Its
/// record therefore holds the key of the controller and no grant. The
/// linked dial passes, and the gate of the peer refuses the grant
/// stream. The command names the missing grant, exits with code 1, and
/// writes nothing. The marker of the controller stays.
///
/// Falsification: drop the grant check of the reverse branch in
/// `StreamGate::write_reverse_link`. The peer then admits the stream,
/// the command exits with zero, and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_after_revoke_exits_one() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_peer.path());
    let peer_id = write_seeded_record(
        tmp_controller.path(),
        tmp_peer.path(),
        SeededMarker::ControlLink,
    );
    let controller_id = write_seeded_record(
        tmp_peer.path(),
        tmp_controller.path(),
        SeededMarker::ControlLink,
    );
    let before =
        std::fs::read(tmp_controller.path().join("trust.json")).expect("the file must exist");

    let _controller = ServiceProcess::start(tmp_controller.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let output = run_lptr(tmp_controller.path(), &["grant", "add", &peer_id[..8]]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "the missing grant must exit with one: {stdout} {stderr}"
    );
    assert!(
        stderr.contains("no grant exists for that point"),
        "the command must name the missing grant: {stdout} {stderr}"
    );

    let after =
        std::fs::read(tmp_controller.path().join("trust.json")).expect("the file must stay");
    assert_eq!(
        before, after,
        "the refusal must leave the file of the controller as it was"
    );
    let at_controller =
        record_of(tmp_controller.path(), &peer_id).expect("the controller must keep its record");
    assert!(
        !at_controller["control_link"].is_null(),
        "the marker of the controller must stay: {at_controller}"
    );
    assert!(
        at_controller["control_grant"].is_null(),
        "the refusal must write no grant: {at_controller}"
    );
    let at_peer =
        record_of(tmp_peer.path(), &controller_id).expect("the peer must keep its record");
    assert!(
        at_peer["control_grant"].is_null(),
        "the peer must hold no grant of the controller: {at_peer}"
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

/// An expired ceremony and a wrong card leave both ends unchanged.
///
/// The first round allows the offer at the peer and picks no card at
/// the dialer. The window of the dialer runs out, and the peer reports
/// the failed ceremony. The next rounds pick a card that carries other
/// symbols. The dialer writes the grant, so the dialer validates every
/// pick and its failure counter counts every round. No round writes a
/// record. The cooldown of the dialer then refuses its own next offer.
///
/// Falsification: give the verification wait of the dialer an hour in
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. The first round
/// then runs past the bound of the driver and the case goes RED. Count
/// the failure of a grant flow at the peer again, in `record_failure`
/// of `lptr-trust/src/link.rs`. The counter assertions then go RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_expiry_leaves_links_unchanged() {
    /// How many wrong cards follow the expired round.
    ///
    /// The expired round counts one failure at the dialer, and the
    /// cooldown of that end starts at three.
    const WRONG_ROUNDS: usize = 2;

    let tmp_dialer = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _dialer = ServiceProcess::start(tmp_dialer.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let id_dialer = self_device_id(tmp_dialer.path());
    let id_peer = self_device_id(tmp_peer.path());

    // The window of the ceremony runs out. The person at the dialer
    // picks no card. The service ends the flow, and the command of the
    // dialer ends by itself. The peer reads the failed ceremony.
    let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::None);
    assert!(
        run.allow.exited_with_failure(),
        "the peer must report the failed ceremony: {}; stdout={}",
        run.allow.end_text(),
        run.allow.stdout_text()
    );
    assert_eq!(
        record_count(tmp_dialer.path()),
        0,
        "the expired window must leave the dialer without a record"
    );
    assert_eq!(
        record_count(tmp_peer.path()),
        0,
        "the expired window must leave the peer without a record"
    );
    // The service writes the counter after the end of the flow. That
    // write can end after the exit of the command, so the check polls.
    wait_for_link_failures(tmp_dialer.path(), 1, LINK_STATE_BOUND);

    // Every wrong card raises the counter of the end that validates it.
    for round in 1..=WRONG_ROUNDS {
        let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::Wrong);
        assert!(
            run.request.exited_with_failure(),
            "round {round}: the wrong card must abort the offer: {}",
            run.request.end_text()
        );
        assert!(
            run.request.stderr_text().contains("wrong pick"),
            "round {round}: the dialer must name the wrong pick: {}",
            run.request.stderr_text()
        );
        assert_eq!(
            record_count(tmp_dialer.path()),
            0,
            "round {round}: the dialer must hold no record"
        );
        assert_eq!(
            record_count(tmp_peer.path()),
            0,
            "round {round}: the peer must hold no record"
        );
        let counted = u64::try_from(round + 1).expect("the round must fit the counter");
        wait_for_link_failures(tmp_dialer.path(), counted, LINK_STATE_BOUND);
    }

    // The peer validates no pick, so it counts no failure.
    wait_for_link_failures(tmp_peer.path(), 0, LINK_STATE_BOUND);

    // The cooldown of the dialer refuses its own next offer.
    let blocked = run_lptr(tmp_dialer.path(), &["grant", "add", &id_peer[..8]]);
    let stderr = String::from_utf8_lossy(&blocked.stderr).into_owned();
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "the cooldown must refuse the next attempt: {stderr}"
    );
    assert!(
        stderr.contains("cooldown active"),
        "the refusal must name the cooldown: {stderr}"
    );
    let _ = id_dialer;
}

/// The prompt of `grant add` ends when the flow ends.
///
/// The person at the peer allows the offer, and the dialer shows the
/// three cards. The person at the dialer picks no card. The window of
/// the verification runs out, and the service ends the flow. The
/// command reads that end at its open prompt. It prints the expiry
/// line and exits with code 1, and no person presses a key.
///
/// The service of the dialer counts the expiry, because that end
/// validates the pick. The counter reaches the file before the command
/// exits. The service of this case holds every save of that file for
/// [`SLOW_SAVE_SECS`]. The order of the two is then plain, and the
/// last read of the case takes no wait.
///
/// Falsification: read the pick with `read_card_pick` in
/// `cmd_grant_add` of `lptr/src/main.rs`. The command then holds its
/// prompt past the window, the driver ends it, and the status
/// assertion goes RED. Drop the grace of the fallback timer in
/// `read_pick_or_end` of the same file. The command then ends at the
/// window, before the held save, and the counter assertion goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_add_prompt_ends_at_the_expiry() {
    let tmp_dialer = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _dialer = ServiceProcess::builder(tmp_dialer.path())
        .env(SLOW_SAVE_VAR, &SLOW_SAVE_SECS.to_string())
        .start();
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let id_peer = self_device_id(tmp_peer.path());
    let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::None);

    assert!(
        run.request.exited_with_failure(),
        "the command must end by itself with a failure: {}; stdout={} stderr={}",
        run.request.end_text(),
        run.request.stdout_text(),
        run.request.stderr_text()
    );
    assert_eq!(
        run.request.status.and_then(|status| status.code()),
        Some(1),
        "the expiry must give exit code 1: {}",
        run.request.stderr_text()
    );
    assert!(
        run.request.stderr_text().contains("verification window"),
        "the command must name the expiry: {}",
        run.request.stderr_text()
    );
    assert_eq!(
        record_count(tmp_dialer.path()),
        0,
        "the expired window must leave the dialer without a record"
    );
    assert_eq!(
        record_count(tmp_peer.path()),
        0,
        "the expired window must leave the peer without a record"
    );

    // The service holds each save of the state file. The counter
    // therefore stands in the file only when the write came first.
    // This read takes no wait, so it reads that order.
    let state = link_state(tmp_dialer.path()).unwrap_or_else(|| {
        panic!(
            "the exit of the command must follow the write of the counter; \
             the dialer kept no link state: {}",
            run.request.stderr_text()
        )
    });
    assert_eq!(
        state["consecutive_failures"], 1,
        "the counter must stand in the file at the exit of the command: {state}"
    );
}

// ---------------------------------------------------------------------------
// A client that ends at the card prompt
// ---------------------------------------------------------------------------

/// Return the number of open link requests that `lptr status` reports.
///
/// The status line reads `requests: N pending`. The count holds both
/// directions of the Point.
fn open_request_count(data_dir: &Path) -> Option<u64> {
    let output = run_lptr(data_dir, &["status"]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("requests: "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|count| count.parse().ok())
}

/// Wait until neither Point holds a link request.
///
/// The wait ends at `deadline`. Each end must report no open request,
/// and the peer must list no inbound request. The call panics at the
/// deadline and names the last reading.
fn wait_for_no_request(dialer: &Path, peer: &Path, deadline: Instant, flow: &str) {
    loop {
        let at_dialer = open_request_count(dialer);
        let at_peer = open_request_count(peer);
        let listed = request_ids(peer);
        if at_dialer == Some(0) && at_peer == Some(0) && listed.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{flow}: no request may stay {VANISH_BOUND:?} after the client went away; \
             dialer={at_dialer:?} peer={at_peer:?} listed={listed:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A client that ends with an open pick counts one failure.
///
/// The grant flow runs first. The dialer validates the pick, so its
/// command shows the cards. The driver kills that command at the card
/// prompt. Within five seconds neither end holds a request, and the
/// peer lists none. The counter of the dialer grows by one, and the
/// counter of the peer stays. The peer reads the cancel of the
/// requester, and no end writes a record. The next `grant add` then
/// runs the whole ceremony and grants.
///
/// The control flow follows with the same steps. The target validates
/// the pick there, so its `grant allow` shows the cards, and the driver
/// kills that command. Within five seconds neither end holds a request.
/// The counter of the target grows by one, and the command of the
/// dialer ends with the failed flow. The next `control request` then
/// links.
///
/// Falsification: drop the signal of the vanished client unsent in
/// `stream_outbound_flow` of `lptr-daemon/src/ipc_server.rs`. The
/// counter of the dialer then stays at zero, and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_vanished_client_counts_a_failure() {
    let tmp_dialer = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    let _dialer = ServiceProcess::start(tmp_dialer.path());
    let _peer = ServiceProcess::start(tmp_peer.path());
    std::thread::sleep(DISCOVERY_WAIT);

    let id_dialer = self_device_id(tmp_dialer.path());
    let id_peer = self_device_id(tmp_peer.path());

    // The grant flow. The dialer shows the cards, and its client ends.
    let run = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::Vanish);
    let vanished_at = run
        .vanished_at
        .expect("the driver must end the command at the card prompt");
    let deadline = vanished_at + VANISH_BOUND;
    wait_for_no_request(
        tmp_dialer.path(),
        tmp_peer.path(),
        deadline,
        "the grant flow",
    );
    wait_for_link_failures(
        tmp_dialer.path(),
        1,
        deadline.saturating_duration_since(Instant::now()),
    );
    wait_for_link_failures(tmp_peer.path(), 0, LINK_STATE_BOUND);
    assert!(
        run.allow.success() && run.allow.stdout_text().contains("cancelled"),
        "the peer must read the cancel of the requester: {}; stdout={} stderr={}",
        run.allow.end_text(),
        run.allow.stdout_text(),
        run.allow.stderr_text()
    );
    assert_eq!(
        record_count(tmp_dialer.path()),
        0,
        "the dialer must write no record"
    );
    assert_eq!(
        record_count(tmp_peer.path()),
        0,
        "the peer must write no record"
    );

    // The next offer starts clean and grants.
    let next = drive_grant_add(tmp_dialer.path(), tmp_peer.path(), &id_peer, Pick::True);
    assert!(
        next.request.success() && next.allow.success(),
        "the next offer must grant: {} {}; {}",
        next.request.stdout_text(),
        next.request.stderr_text(),
        next.allow.stderr_text()
    );
    let at_dialer = record_of(tmp_dialer.path(), &id_peer).expect("the dialer must hold the grant");
    assert!(
        !at_dialer["control_grant"].is_null(),
        "the next offer must write the grant: {at_dialer}"
    );

    // The control flow. The target shows the cards, and its client ends.
    let run = drive_link(
        tmp_dialer.path(),
        tmp_peer.path(),
        &id_peer,
        None,
        Pick::Vanish,
    );
    let vanished_at = run
        .vanished_at
        .expect("the driver must end the command at the card prompt");
    let deadline = vanished_at + VANISH_BOUND;
    wait_for_no_request(
        tmp_dialer.path(),
        tmp_peer.path(),
        deadline,
        "the control flow",
    );
    wait_for_link_failures(
        tmp_peer.path(),
        1,
        deadline.saturating_duration_since(Instant::now()),
    );
    assert!(
        run.request.exited_with_failure(),
        "the command of the dialer must end with the failed flow: {}; stdout={} stderr={}",
        run.request.end_text(),
        run.request.stdout_text(),
        run.request.stderr_text()
    );

    // The next control request starts clean and links.
    let next = drive_link(
        tmp_dialer.path(),
        tmp_peer.path(),
        &id_peer,
        None,
        Pick::True,
    );
    assert!(
        next.request.success() && next.allow.success(),
        "the next control request must link: {} {}; {}",
        next.request.stdout_text(),
        next.request.stderr_text(),
        next.allow.stderr_text()
    );
    let at_peer = record_of(tmp_peer.path(), &id_dialer).expect("the peer must hold the record");
    assert!(
        !at_peer["control_grant"].is_null() && !at_peer["control_link"].is_null(),
        "the peer must hold both markers after the two flows: {at_peer}"
    );
}
