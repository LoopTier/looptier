//! Command-line tests of the pairing on the TLS channel.
//!
//! Every case starts two real services and drives the pairing through the
//! real binaries. The shared driver of `common::pairing` runs the flow: the
//! requester sends `pair request`, the target answers with `access allow`,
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
//! the other live pairing cases. The overlay case needs the headscale
//! fixture of the test host.

mod common;

#[cfg(feature = "net-tailscale")]
use common::headscale::{HeadscaleFixture, join_tailnet};
use common::pairing::{Pick, drive_pairing, emoji_body, self_device_id};
use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

/// How long the discovery of both services needs before a pairing.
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
fn paired_count(data_dir: &Path) -> usize {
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
        value["schema_version"], 2,
        "the trust file must carry the version 2 schema"
    );
    let peers = value["peers"]
        .as_array()
        .expect("the trust file must hold a peer list");
    assert_eq!(peers.len(), 1, "the pairing must write one record");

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
// The full pairing
// ---------------------------------------------------------------------------

/// Two services pair on the local network with matching symbols.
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
fn full_pairing() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_b = self_device_id(tmp_b.path());
    let run = drive_pairing(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);

    assert!(
        run.request.success(),
        "the requester must complete the pairing: {}",
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the target must complete the pairing: {}",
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
/// `lptr-trust/src/wire.rs`. The first round then pairs and the case goes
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
        let run = drive_pairing(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::Wrong);
        assert!(
            run.allow.exited_with_failure(),
            "round {round}: the wrong card must abort the pairing on the target: {}",
            run.allow.end_text()
        );
        assert!(
            run.allow.stderr_text().contains("wrong pick"),
            "round {round}: the target must name the wrong pick: {}",
            run.allow.stderr_text()
        );
        assert!(
            run.request.exited_with_failure(),
            "round {round}: the wrong card must abort the pairing on the requester: {}",
            run.request.end_text()
        );
        assert!(
            run.request.stderr_text().contains("pairing failed"),
            "round {round}: the requester must report the failed pairing: {}",
            run.request.stderr_text()
        );
        assert_eq!(
            paired_count(tmp_a.path()),
            0,
            "round {round}: the requester must hold no record"
        );
        assert_eq!(
            paired_count(tmp_b.path()),
            0,
            "round {round}: the target must hold no record"
        );
    }

    // The three failures stand in the state file of the target.
    let state = std::fs::read_to_string(tmp_b.path().join("pairing-state.json"))
        .expect("the target must keep its pairing state");
    let state: serde_json::Value =
        serde_json::from_str(&state).expect("the pairing state must be valid JSON");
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
        .args(["pair", "request", &id_a])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("pair request must run");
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
        .args(["pair", "request", &id_b])
        .timeout(COMMAND_BOUND)
        .output()
        .expect("pair request must run");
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

/// A pairing without a pick aborts at the verification window.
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
/// Multiply the pick timeout of the access handler in
/// `lptr-daemon/src/ipc_server.rs` by 1000. Then give the verification wait
/// of the requester in `lptr-trust/src/wire.rs` an hour on both of its
/// bounds. No end then reaches the requester. The observed failure is:
/// `the requester must abort without a pick: the command still ran after
/// 45s`. The mutation of the access handler alone leaves the case green:
/// the requester ends on its own read bound.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn verify_timeout_aborts() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");
    let (_service_a, _service_b) = two_services(&tmp_a, &tmp_b);

    let id_b = self_device_id(tmp_b.path());
    let run = drive_pairing(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::None);

    assert!(
        run.request.exited_with_failure(),
        "the requester must abort without a pick: {}; stdout={}",
        run.request.end_text(),
        run.request.stdout_text()
    );
    assert_eq!(
        paired_count(tmp_a.path()),
        0,
        "the requester must hold no record"
    );
    assert_eq!(
        paired_count(tmp_b.path()),
        0,
        "the target must hold no record"
    );
}

// ---------------------------------------------------------------------------
// The recovery after a removal
// ---------------------------------------------------------------------------

/// A removed peer is refused, and a new pairing brings it back.
///
/// The target removes the peer, so its key leaves the trust store. The next
/// paired dial of that peer meets the listener refusal. The message sends
/// the user to `point remove` and to a new `pair request`, and that path
/// pairs the two Devices again.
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

    let first = drive_pairing(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);
    assert!(
        first.request.success() && first.allow.success(),
        "the first pairing must complete: {} {}",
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
        paired_count(tmp_b.path()),
        0,
        "the removal must empty the trust file of the target"
    );
    std::thread::sleep(REMOVE_WAIT);

    // The removed peer dials as a paired peer and meets the refusal.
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
        stderr.contains("lptr point remove") && stderr.contains("lptr pair request"),
        "the message must hold the recovery hint: {stderr}"
    );

    // The user follows the hint: remove the peer, then pair again.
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

    let second = drive_pairing(tmp_a.path(), tmp_b.path(), &id_b, None, Pick::True);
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
        "the new pairing must complete: {} {}",
        second.request.stderr_text(),
        second.allow.stderr_text()
    );
    assert_trust_pins(tmp_a.path(), tmp_b.path());
    assert_trust_pins(tmp_b.path(), tmp_a.path());
}

// ---------------------------------------------------------------------------
// The overlay path
// ---------------------------------------------------------------------------

/// A pairing over the tailnet learns the peer key from the handshake.
///
/// The requester names an overlay candidate, not a Device ID. The dial
/// therefore runs the learn policy, and the peer identity comes from the key
/// of the handshake. The trust record then pins that key.
///
/// The local discovery of both services is off, so the pairing can only use
/// the overlay path.
///
/// Falsification: refuse every key in the `Learn` arm of `verify_server_cert`
/// in `lptr-secure`. The dial then fails and the case goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
#[ignore = "requires the headscale fixture; included in the VM acceptance run"]
fn overlay_pairing_learn() {
    let fixture = HeadscaleFixture::start();
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");

    // An invalid bus address keeps the local discovery of both services
    // away from the pairing. The overlay path is then the only one.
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

    let run = drive_pairing(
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
        "the overlay pairing must complete: {}",
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the target must complete the overlay pairing: {}",
        run.allow.stderr_text()
    );
    assert_eq!(
        run.matching_cards, 1,
        "one card must carry the symbols of the requester"
    );
    assert_trust_pins(tmp_a.path(), tmp_b.path());
    assert_trust_pins(tmp_b.path(), tmp_a.path());
}
