//! Command-line tests of the link on the TLS channel.
//!
//! Every case starts two real services and drives the link through the
//! real binaries. The shared driver of `common::link` runs the flow: the
//! requester sends `control request`, the target answers with `grant allow`,
//! and one side picks a card.
//!
//! The symbols themselves have their own unit tests. `lptr-trust` holds
//! `verify::triple_from_material` for the mapping of the 32 exporter bytes.
//! `lptr-secure` holds `handshake::exporter_equal` and
//! `handshake::mitm_materials_differ` for the material of the two ends. This
//! file does not repeat them. It checks what the two users see and what the
//! two trust files keep.
//!
//! The local cases need a DNS-SD daemon, so they carry the `ignore` mark of
//! the other live link cases. The overlay case needs the headscale
//! fixture of the test host.

mod common;

#[cfg(feature = "net-tailscale")]
use common::headscale::{HeadscaleFixture, join_tailnet};
use common::link::{Pick, drive_link, emoji_body, self_device_id};
use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_trust::link::LinkKind;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

/// How long the discovery of both services needs before a link.
const DISCOVERY_WAIT: Duration = Duration::from_secs(4);

/// How long a session needs to close after `point remove`.
const REMOVE_WAIT: Duration = Duration::from_secs(2);

/// The bound of one short command of these cases.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// The trust file
// ---------------------------------------------------------------------------

/// Read the trust file of one service.
///
/// Returns `None` when the service never wrote one.
fn trust_file(data_dir: &Path) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("trust.json")).ok()?;
    Some(
        serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("the trust file must be valid JSON: {e}")),
    )
}

/// Return how many peers the trust file of one service holds.
fn linked_count(data_dir: &Path) -> usize {
    match trust_file(data_dir) {
        Some(value) => value["peers"].as_array().map(Vec::len).unwrap_or(0),
        None => 0,
    }
}

/// Assert that the trust file of one service pins the key of the peer.
///
/// The record must hold the public key of the peer as base64
/// SubjectPublicKeyInfo DER. It must also hold the Device ID that this key
/// derives. The test computes that identifier itself from the identity file
/// of the peer.
fn assert_trust_pins(data_dir: &Path, peer_data_dir: &Path) {
    let value = trust_file(data_dir).unwrap_or_else(|| {
        panic!(
            "the service in {} must hold a trust file",
            data_dir.display()
        )
    });
    assert_eq!(
        value["schema_version"], 3,
        "the trust file must carry the version 3 schema"
    );
    let peers = value["peers"]
        .as_array()
        .expect("the trust file must hold a peer list");
    assert_eq!(peers.len(), 1, "the link must write one record");

    let identity = std::fs::read_to_string(peer_data_dir.join("identity").join("identity.toml"))
        .expect("the identity file of the peer must exist");
    let table: toml::Table = identity
        .parse()
        .expect("the identity file of the peer must be valid TOML");
    let peer_key = table["public_key_spki"]
        .as_str()
        .expect("the identity file must hold the public key");
    let spki = BASE64
        .decode(peer_key.as_bytes())
        .expect("the public key must be base64");
    let peer_id = BASE32_NOPAD
        .encode(&Sha256::digest(&spki))
        .to_ascii_lowercase();

    assert_eq!(
        peers[0]["public_key_spki"], peer_key,
        "the record must pin the public key of the peer"
    );
    assert_eq!(
        peers[0]["device_id"], peer_id,
        "the record must pin the Device ID that the key derives"
    );
}

/// Start two services with a fresh data directory each.
///
/// The call waits for the discovery of both services.
fn two_services(tmp_a: &TempDir, tmp_b: &TempDir) -> (ServiceProcess, ServiceProcess) {
    let service_a = ServiceProcess::start(tmp_a.path());
    let service_b = ServiceProcess::start(tmp_b.path());
    std::thread::sleep(DISCOVERY_WAIT);
    (service_a, service_b)
}

// ---------------------------------------------------------------------------
// The full link
// ---------------------------------------------------------------------------

/// Two services link on the local network with matching symbols.
///
/// The requester shows three symbols. The target shows three cards, and one
/// of them carries those symbols. The user picks that card, and both trust
/// files pin the key of the other end.
///
/// The exporter of the TLS handshake gives both ends the same 32 bytes, so
/// the symbols agree. Only one card can therefore match.
///
/// Falsification: export the material under a second label on the listener
/// in `export_sas`. The two ends then derive different symbols, no card
/// matches, and the driver ends the case.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn full_link() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_b = self_device_id(tmp_b.path());
    let run = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);

    assert!(
        run.request.success(),
        "the requester must complete the link: {}",
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the target must complete the link: {}",
        run.allow.stderr_text()
    );
    assert_eq!(
        run.matching_cards,
        1,
        "one card must carry the symbols of the requester; symbols=[{}] cards={:?}",
        emoji_body(&run.triple),
        run.cards
    );
    assert_trust_pins(tmp_a.path(), tmp_b.path());
    assert_trust_pins(tmp_b.path(), tmp_a.path());
}

// ---------------------------------------------------------------------------
// The refusal paths
// ---------------------------------------------------------------------------

/// A wrong card aborts, and three of them start the cooldown.
///
/// Each round picks a card that carries other symbols. Both commands must
/// end by themselves inside the bound of the driver, and both must report a
/// failure. The target names the wrong pick. The requester learns the
/// failed verification, which is the abort on both ends. No trust record
/// appears. The counter of the target counts the three failures, because the
/// cooldown protects the side that shows the cards.
///
/// The cooldown then closes the gate of the target. A request of the target
/// itself meets the cooldown message. The next request of the requester meets
/// the closed gate and reports the refusal.
///
/// Falsification: compare the pick with any card index in the responder of
/// `lptr-trust/src/wire.rs`. The first round then links and the case goes
/// RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn wrong_card_aborts() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_a = self_device_id(tmp_a.path());
    let id_b = self_device_id(tmp_b.path());
    for round in 1..=3 {
        let run = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::Wrong);
        assert!(
            run.allow.exited_with_failure(),
            "round {round}: the wrong card must abort the link on the target: {}",
            run.allow.end_text()
        );
        assert!(
            run.allow.stderr_text().contains("wrong pick"),
            "round {round}: the target must name the wrong pick: {}",
            run.allow.stderr_text()
        );
        assert!(
            run.request.exited_with_failure(),
            "round {round}: the wrong card must abort the link on the requester: {}",
            run.request.end_text()
        );
        assert!(
            run.request.stderr_text().contains("link failed"),
            "round {round}: the requester must report the failed link: {}",
            run.request.stderr_text()
        );
        assert_eq!(
            linked_count(tmp_a.path()),
            0,
            "round {round}: the requester must hold no record"
        );
        assert_eq!(
            linked_count(tmp_b.path()),
            0,
            "round {round}: the target must hold no record"
        );
    }

    // The three failures stand in the state file of the target.
    let state = std::fs::read_to_string(tmp_b.path().join("link-state.json"))
        .expect("the target must keep its link state");
    let state: serde_json::Value =
        serde_json::from_str(&state).expect("the link state must be valid JSON");
    assert_eq!(
        state["consecutive_failures"], 3,
        "the target must count the three failures: {state}"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock must run")
        .as_secs();
    assert!(
        state["cooldown_until_unix"].as_u64().unwrap_or(0) > now,
        "the third failure must start the cooldown: {state}"
    );

    // A request of the target itself meets the cooldown message.
    let own = lptr_cmd(tmp_b.path())
        .env("LC_ALL", "C")
        .args(["control", "request", &id_a])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("control request must run");
    let own_stderr = String::from_utf8_lossy(&own.stderr).into_owned();
    assert!(
        !own.status.success(),
        "the cooldown must refuse the request of the target"
    );
    assert!(
        own_stderr.contains("cooldown"),
        "the refusal must name the cooldown: {own_stderr}"
    );

    // The gate of the target is closed, so the next request of the requester
    // meets the refusal of the listener.
    let again = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "request", &id_b])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("control request must run");
    let again_stderr = String::from_utf8_lossy(&again.stderr).into_owned();
    assert!(
        !again.status.success(),
        "the fourth request must fail at the closed gate"
    );
    assert!(
        again_stderr.contains("the peer rejected the connection"),
        "the closed gate must reach the requester as a refusal: {again_stderr}"
    );
}

/// A link without a pick aborts at the verification window.
///
/// The target never sends a card number. The service of the target ends the
/// verification at its window, and the requester aborts. The requester must
/// end by itself inside the bound of the driver. A requester that the driver
/// has to end fails the case. Neither end writes a record.
///
/// The case asserts the failed exit, not one message. Two aborts race in the
/// requester. One is its own read timeout. The other is the negative result
/// of the target at the end of the window. Both bounds are 30 seconds, so
/// either text can appear.
///
/// The case waits the real window. The window is a service value, and no
/// build of the command line can shorten it.
///
/// Falsification: the abort has two sources, so it needs two mutations.
/// Multiply the pick timeout of the grant handler in
/// `lptr-daemon/src/ipc_server.rs` by 1000. Then give the verification wait
/// of the requester in `lptr-trust/src/wire.rs` an hour on both of its
/// bounds. No end then reaches the requester. The observed failure is:
/// `the requester must abort without a pick: the command still ran after
/// 45s`. The mutation of the grant handler alone leaves the case green:
/// the requester ends on its own read bound.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn verify_timeout_aborts() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_b = self_device_id(tmp_b.path());
    let run = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::None);

    assert!(
        run.request.exited_with_failure(),
        "the requester must abort without a pick: {}; stdout={}",
        run.request.end_text(),
        run.request.stdout_text()
    );
    assert_eq!(
        linked_count(tmp_a.path()),
        0,
        "the requester must hold no record"
    );
    assert_eq!(
        linked_count(tmp_b.path()),
        0,
        "the target must hold no record"
    );
}

// ---------------------------------------------------------------------------
// The recovery after a removal
// ---------------------------------------------------------------------------

/// A removed peer is refused, and a new link brings it back.
///
/// The target removes the peer, so its key leaves the trust store. The next
/// linked dial of that peer meets the listener refusal. The message sends
/// the user to `point remove` and to a new `control request`, and that path
/// links the two Devices again.
///
/// Falsification: drop the recovery sentence from the `error-peer-rejected`
/// message of the English catalog. The hint assertion then goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn remove_then_refused() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_a = self_device_id(tmp_a.path());
    let id_b = self_device_id(tmp_b.path());

    let first = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);
    assert!(
        first.request.success() && first.allow.success(),
        "the first link must complete: {} {}",
        first.request.stderr_text(),
        first.allow.stderr_text()
    );

    // The target removes the peer.
    let removed = lptr_cmd(tmp_b.path())
        .env("LC_ALL", "C")
        .args(["point", "remove", &id_a])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("point remove must run");
    assert!(
        removed.status.success(),
        "the removal must succeed: {}",
        String::from_utf8_lossy(&removed.stderr)
    );
    assert_eq!(
        linked_count(tmp_b.path()),
        0,
        "the removal must empty the trust file of the target"
    );
    std::thread::sleep(REMOVE_WAIT);

    // The removed peer dials as a linked peer and meets the refusal.
    let ping = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "ping", &id_b])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("point ping must run");
    let stderr = String::from_utf8_lossy(&ping.stderr).into_owned();
    assert!(
        !ping.status.success(),
        "the ping of a removed peer must fail: {}",
        String::from_utf8_lossy(&ping.stdout)
    );
    assert!(
        stderr.contains("the peer rejected the connection"),
        "the message must name the refusal: {stderr}"
    );
    assert!(
        stderr.contains("lptr point remove") && stderr.contains("lptr control request"),
        "the message must hold the recovery hint: {stderr}"
    );

    // The user follows the hint: remove the peer, then link again.
    let remove_back = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["point", "remove", &id_b])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("point remove must run");
    assert!(
        remove_back.status.success(),
        "the removal on the other end must succeed: {}",
        String::from_utf8_lossy(&remove_back.stderr)
    );

    let second = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);
    assert!(
        second.requests_view.contains(&second.request_id),
        "the request view of the target must hold the new request: {}",
        second.requests_view
    );
    assert_eq!(
        second.cards.len(),
        3,
        "the new request must reach the cards"
    );
    assert!(
        second.request.success() && second.allow.success(),
        "the new link must complete: {} {}",
        second.request.stderr_text(),
        second.allow.stderr_text()
    );
    assert_trust_pins(tmp_a.path(), tmp_b.path());
    assert_trust_pins(tmp_b.path(), tmp_a.path());
}

// ---------------------------------------------------------------------------
// The overlay path
// ---------------------------------------------------------------------------

/// A link over the tailnet learns the peer key from the handshake.
///
/// The requester names an overlay candidate, not a Device ID. The dial
/// therefore runs the learn policy, and the peer identity comes from the key
/// of the handshake. The trust record then pins that key.
///
/// The local discovery of both services is off, so the link can only use
/// the overlay path.
///
/// Falsification: refuse every key in the `Learn` arm of `verify_server_cert`
/// in `lptr-secure`. The dial then fails and the case goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
#[ignore = "requires the headscale fixture; included in the VM acceptance run"]
fn overlay_link_learn() {
    let fixture = HeadscaleFixture::start();
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");

    // An invalid bus address keeps the local discovery of both services
    // away from the link. The overlay path is then the only one.
    let bus = format!("unix:path=/nonexistent-{}", std::process::id());
    let _service_a = ServiceProcess::builder(tmp_a.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &bus)
        .start();
    let _service_b = ServiceProcess::builder(tmp_b.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &bus)
        .start();

    join_tailnet(
        tmp_a.path(),
        tmp_b.path(),
        &fixture.url,
        &fixture.key1,
        &fixture.key2,
    );

    let run = drive_link(
        tmp_a.path(),
        tmp_b.path(),
        "node-b",
        Some("ts-a"),
        Pick::True,
    );

    // The requester named an overlay candidate. The identity of the peer can
    // only come from the key of the handshake.
    let learned = lptr_identity::DeviceId::parse(&self_device_id(tmp_b.path()))
        .expect("the target must print a Device ID")
        .short();
    assert!(
        run.peer_line.contains(&learned),
        "the requester must name the learned peer [{learned}]: {}",
        run.peer_line
    );
    assert!(
        run.request.success(),
        "the overlay link must complete: {}",
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the target must complete the overlay link: {}",
        run.allow.stderr_text()
    );
    assert_eq!(
        run.matching_cards, 1,
        "one card must carry the symbols of the requester"
    );
    assert_trust_pins(tmp_a.path(), tmp_b.path());
    assert_trust_pins(tmp_b.path(), tmp_a.path());
}

// ---------------------------------------------------------------------------
// The stop per direction and the kind column
// ---------------------------------------------------------------------------

/// The one marker that a seeded record carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SeededMarker {
    /// This Point controls the peer.
    ControlLink,
    /// The peer controls this Point.
    ControlGrant,
}

/// Build a trust file with one record of the peer and one marker.
///
/// The record carries the key of the peer, the Device ID that the key
/// derives, and the named marker alone. The file keeps the mode of the
/// store, so the service reads it. The call returns the Device ID of
/// the peer.
fn write_seeded_record(data_dir: &Path, peer_data_dir: &Path, marker: SeededMarker) -> String {
    let identity = std::fs::read_to_string(peer_data_dir.join("identity").join("identity.toml"))
        .expect("the identity file of the peer must exist");
    let table: toml::Table = identity
        .parse()
        .expect("the identity file of the peer must be valid TOML");
    let peer_key = table["public_key_spki"]
        .as_str()
        .expect("the identity file must hold the public key")
        .to_string();
    let spki = BASE64
        .decode(peer_key.as_bytes())
        .expect("the public key must be base64");
    let peer_id = BASE32_NOPAD
        .encode(&Sha256::digest(&spki))
        .to_ascii_lowercase();

    let mut record = serde_json::json!({
        "device_id": peer_id,
        "public_key_spki": peer_key,
        "display_name": "peer",
        "linked_at": 1_789_000_000u64,
        "last_seen": 1_789_000_000u64,
    });
    match marker {
        SeededMarker::ControlLink => {
            record["control_link"] = serde_json::json!({ "since": 1_789_000_000u64 });
        }
        SeededMarker::ControlGrant => {
            record["control_grant"] = serde_json::json!({
                "controller_id": peer_id,
                "granted_at": 1_789_000_000u64,
                "capabilities": [],
            });
        }
    }
    let file = serde_json::json!({ "schema_version": 3, "peers": [record] });
    let path = data_dir.join("trust.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the record must serialize"),
    )
    .expect("the trust file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the trust file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the trust file must hold the store mode");
    peer_id
}

/// A control request to a Point that this Point controls stops locally.
///
/// The record of the target holds the control-link marker only. The
/// service reports the existing link, opens no connection, and the
/// command exits with zero.
///
/// The service of the peer does not run. A flow that dials would end
/// in the target-not-found error with exit code one. The exit code and
/// the report line therefore show that the stop came first. The status
/// of the service then holds no link request. A flow that reached the
/// handshake would leave one.
///
/// Falsification: read every record in the stop of `handle_control_
/// request_flow` and keep the error reply. The exit assertion then goes
/// RED.
#[test]
fn lan_control_request_to_controlled_point_exits_zero() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");

    // One short run of each service writes its identity file. The
    // service creates no identity while a trust file exists, so the
    // record goes in after these two runs.
    {
        let _peer = ServiceProcess::start(tmp_peer.path());
    }
    {
        let _first_run = ServiceProcess::start(tmp_a.path());
    }
    let peer_id = write_seeded_record(tmp_a.path(), tmp_peer.path(), SeededMarker::ControlLink);
    let _service_a = ServiceProcess::start(tmp_a.path());

    let output = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "request", &peer_id[..8]])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the request must run");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(0),
        "the stop must exit with zero: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("a link with the target exists"),
        "the command must report the existing link: {stdout}"
    );

    // No link request exists after the stop. The service creates one
    // right after the handshake, so an empty status shows that no
    // connection ran.
    let status = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "status"])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the status must run");
    let status_err = String::from_utf8_lossy(&status.stderr).into_owned();
    assert_eq!(
        status.status.code(),
        Some(1),
        "the status of a service without a request must exit with one: {status_err}"
    );
    assert!(
        status_err.contains("request not found"),
        "the service must hold no link request: {status_err}"
    );
}

/// The request list of the target shows the kind of a control request.
///
/// The target runs `grant requests` while the requester waits. The row
/// of the request holds the KIND column with the control value.
///
/// Falsification: send the grant kind in `handle_control_request_flow`.
/// The row then reads the other kind and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_requests_show_the_control_kind() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_b = self_device_id(tmp_b.path());
    let run = drive_link(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);

    assert!(
        run.request.success(),
        "the requester must complete the link: {}",
        run.request.stderr_text()
    );
    assert_kind_column(&run.requests_view, "control");
}

/// Assert that the one request row holds the expected kind.
///
/// The header names the KIND column, and the row carries the value at
/// the column. A row starts with the eight characters of the request
/// ID.
fn assert_kind_column(view: &str, expected: &str) {
    let header = view
        .lines()
        .next()
        .unwrap_or_else(|| panic!("the request list must hold a header: {view}"));
    assert!(
        header.contains("KIND"),
        "the request list must hold the KIND column: {view}"
    );
    let kind_column = header.find("KIND").expect("the header holds the column");
    let row = view
        .lines()
        .find(|line| is_request_row(line))
        .unwrap_or_else(|| panic!("the request list must hold a row: {view}"));
    assert!(
        row[kind_column..].starts_with(expected),
        "the KIND column of the row must read {expected}: {view}"
    );
}

/// Return true when the line starts with a request ID.
fn is_request_row(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .map(|word| word.len() == 8 && word.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

/// A deny of the target that names the existing link exits with zero.
///
/// The record of the target already holds the grant of the requester,
/// and the requester holds no record. The target therefore denies the
/// request with the link reason. The requester names the peer as the
/// source of that report and exits with zero. The line of the local
/// stop stays out of the output, because this Point holds no record.
/// Neither trust file changes.
///
/// Falsification: drop the reason mapping in
/// `send_control_request_final`. The command then reports a failed
/// request and exits with one, so the case goes RED. A second
/// falsification: give the reply the key of the local stop. The line
/// assertion then goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_remote_deny_link_exists_exits_zero() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");

    // One short run of each service writes its identity file. The
    // service creates no identity while a trust file exists, so the
    // record goes in after these two runs.
    {
        let _first_a = ServiceProcess::start(tmp_a.path());
    }
    {
        let _first_b = ServiceProcess::start(tmp_b.path());
    }
    let id_a = write_seeded_record(tmp_b.path(), tmp_a.path(), SeededMarker::ControlGrant);
    assert_eq!(
        linked_count(tmp_b.path()),
        1,
        "the target must hold one record"
    );

    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);
    let id_b = self_device_id(tmp_b.path());

    let output = lptr_cmd(tmp_a.path())
        .env("LC_ALL", "C")
        .args(["control", "request", &id_b[..8]])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the request must run");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(0),
        "the deny of the existing link must exit with zero: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("the peer reports an existing link"),
        "the command must name the peer as the source: {stdout} {stderr}"
    );
    assert!(
        !stdout.contains("a link with the target exists"),
        "the report of the peer must not read as the local stop: {stdout}"
    );
    assert_eq!(
        linked_count(tmp_a.path()),
        0,
        "the requester must write no record"
    );
    let target = trust_file(tmp_b.path()).expect("the target must keep its trust file");
    let peers = target["peers"]
        .as_array()
        .expect("the trust file must hold a peer list");
    assert_eq!(peers.len(), 1, "the target must keep one record");
    assert_eq!(
        peers[0]["device_id"], id_a,
        "the record of the target must stay with the requester"
    );
    assert!(
        peers[0]["control_link"].is_null(),
        "the deny must write no control-link marker: {}",
        peers[0]
    );
}

/// The request list shows the grant kind of an inbound offer.
///
/// A peer dials the service with the link dial and sends `link_info`
/// with the grant kind. The service creates the pending request, and
/// the row of the request holds the KIND column with the grant value.
/// The dialer keeps the stream open, so the request stays pending.
///
/// Falsification: write the control kind in `handle_grant_requests`.
/// The row then reads the other kind and the case goes RED.
#[test]
fn lan_grant_requests_show_the_grant_kind() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let service = ServiceProcess::start(tmp.path());

    // The stream stays open while the list runs, so the request of the
    // service stays pending.
    let runtime = tokio::runtime::Runtime::new().expect("the runtime must start");
    let _stream = runtime.block_on(async { open_link_stream(service.port, LinkKind::Grant).await });

    let view = wait_for_request_row(tmp.path());
    assert_kind_column(&view, "grant");
}

/// Dial the service and send `link_info` of one kind.
///
/// The call returns the open stream. The caller holds it, so the
/// request of the service stays pending. The type of the stream comes
/// from the secure crate, and this crate never names it.
async fn open_link_stream(port: u16, kind: LinkKind) -> impl Sized {
    let signer: std::sync::Arc<dyn lptr_identity::DeviceSigner> = std::sync::Arc::new(
        lptr_identity::SoftwareSigner::generate().expect("the key of the peer must generate"),
    );
    let config = lptr_secure::client_config(signer, lptr_secure::ClientPolicy::Learn)
        .expect("the dialer configuration must build");
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("the service must accept the connection");
    let (mut stream, outcome) = lptr_secure::connect(tcp, config, lptr_secure::DialKind::Link)
        .await
        .expect("the link dial must complete");

    let mut session = lptr_secure::session::Session::new(
        outcome.peer_device_id().clone(),
        lptr_secure::SessionMode::LinkOnly,
        true,
    );
    let stream_id = session
        .mux_mut()
        .open_stream()
        .expect("the link stream must open");
    let open_frame = session
        .mux()
        .build_open_stream(stream_id, "link")
        .expect("the open frame must build");
    lptr_secure::session::write_frame(&mut stream, &open_frame)
        .await
        .expect("the open frame must go out");
    let body = lptr_trust::wire::encode_msg(&lptr_trust::wire::LinkMsg::link_info(
        "the offering peer",
        kind,
    ))
    .expect("the message must encode");
    let data_frame = session
        .mux()
        .build_data_frame(stream_id, &body)
        .expect("the data frame must build");
    lptr_secure::session::write_frame(&mut stream, &data_frame)
        .await
        .expect("the message must go out");
    stream
}

/// Poll `grant requests` until one request row appears.
fn wait_for_request_row(data_dir: &Path) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut last = String::new();
    while std::time::Instant::now() < deadline {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["grant", "requests"])
            .timeout(COMMAND_BOUND)
            .output()
            .expect("the request list must run");
        last = String::from_utf8_lossy(&output.stdout).into_owned();
        if last.lines().any(is_request_row) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("no request appeared in the list: {last}");
}
