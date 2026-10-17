#![allow(missing_docs)]
#![cfg(feature = "net-easytier")]
//! CLI tests for the embedded EasyTier stack.

mod common;

use common::link::{Pick, drive_grant_add_network, self_device_id};
use common::{
    ServiceProcess, address_hint, holds_local_row, lptr_cmd, profile_id_of, record_of, request_ids,
};
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_ipc::{
    CMD_NETWORK_ADD, CMD_NETWORK_LIST, CMD_NETWORK_PEERS, CMD_NETWORK_SHOW, ClientMsg,
    NetworkAddExtraParams, NetworkAddParams, NetworkPeersParams, NetworkShowParams,
    PROTOCOL_VERSION, ServerMsg, decode_frame, encode_body, encode_frame,
};
use std::hash::Hasher;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

/// The virtual address of the seed profile.
const SEED_ADDR: &str = "198.51.100.1";
/// The virtual address of the joiner profile.
const JOIN_ADDR: &str = "198.51.100.2";
/// The overlay port of a seed profile.
///
/// The value matches the listener port of the embedded stack. It is
/// not the EasyTier default port 11010, which a local EasyTier tool
/// can already own on a validation host.
///
/// One process owns the port at a time. The test runner gives each
/// case its own process, so no two cases of this file share the port.
/// A run of this file in one process, as `cargo test` does, meets a
/// port in use. The log capture of `common::log_sink` makes the same
/// assumption.
const SEED_PORT: u16 = 21010;

/// A synthetic credential with escaped and non-ASCII characters.
const DEBUG_SECRET: &str = "credential-\"quoted\"\\path-雪-9c42";

/// The network ID of the diagnostic regression.
const DEBUG_NETWORK_ID: &str = "debug-redaction-network";

/// Start a service with debug logging and local discovery disabled.
fn debug_overlay_service(data_dir: &std::path::Path) -> ServiceProcess {
    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    ServiceProcess::builder(data_dir)
        .env("RUST_LOG", "debug")
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start()
}

/// Start a Service that no peer reaches over the local network.
///
/// The builder stops the contact with the discovery daemon of the
/// platform. The EasyTier network is then the only path of the
/// Service. The Service writes its debug records.
fn isolated_debug_service(data_dir: &std::path::Path) -> ServiceProcess {
    ServiceProcess::builder(data_dir)
        .env("RUST_LOG", "debug")
        .without_local_discovery()
        .start()
}

/// Add both streams of one command to a scan set.
fn capture_command(
    captures: &mut Vec<(String, Vec<u8>)>,
    label: &str,
    output: &std::process::Output,
) {
    captures.push((format!("{label} stdout"), output.stdout.clone()));
    captures.push((format!("{label} stderr"), output.stderr.clone()));
}

/// Report whether one byte string holds another byte string.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Derive the digest that EasyTier stores for a network credential.
fn easytier_secret_digest(network_name: &str, network_secret: &str) -> [u8; 32] {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    hasher.write(network_name.as_bytes());
    hasher.write(network_secret.as_bytes());

    let mut digest = [0u8; 32];
    for index in 0..4 {
        let end = (index + 1) * 8;
        digest[index * 8..end].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&digest[..end]);
    }
    digest
}

/// Assert that one capture contains no encoded credential bytes.
fn assert_no_material(capture: &[u8], material: &[u8], label: &str) {
    let text = String::from_utf8_lossy(capture);
    let lower = text.to_ascii_lowercase();
    let base64 = BASE64.encode(material);
    let base32 = BASE32_NOPAD.encode(material).to_ascii_lowercase();
    let hex: String = material.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal = format!("{material:?}");
    let json = serde_json::to_string(material).expect("the byte list must serialize");
    let toml = toml::Value::Array(
        material
            .iter()
            .map(|byte| toml::Value::Integer(i64::from(*byte)))
            .collect(),
    )
    .to_string();

    assert!(!text.contains(&base64), "{label} contains base64 material");
    assert!(!lower.contains(&base32), "{label} contains base32 material");
    assert!(
        !lower.contains(&hex),
        "{label} contains hexadecimal material"
    );
    assert!(!text.contains(&decimal), "{label} contains Debug material");
    assert!(!text.contains(&json), "{label} contains JSON material");
    assert!(!text.contains(&toml), "{label} contains TOML material");
    assert!(
        !holds_bytes(capture, material),
        "{label} contains raw material"
    );
}

/// Assert that all outputs hide one network credential and its digest.
fn assert_no_network_credential(captures: &[(String, Vec<u8>)], network_name: &str, secret: &str) {
    let secret_debug = format!("{secret:?}");
    let secret_json = serde_json::to_string(secret).expect("the secret must serialize");
    let secret_toml = toml::Value::String(secret.to_string()).to_string();
    let digest = easytier_secret_digest(network_name, secret);

    for (label, capture) in captures {
        let text = String::from_utf8_lossy(capture);
        assert!(!text.contains(secret), "{label} contains the credential");
        assert!(!text.contains(&secret_debug), "{label} contains Debug text");
        assert!(!text.contains(&secret_json), "{label} contains JSON text");
        assert!(!text.contains(&secret_toml), "{label} contains TOML text");
        assert_no_material(capture, secret.as_bytes(), &format!("{label} credential"));
        assert_no_material(capture, &digest, &format!("{label} digest"));
    }
}

/// Send one IPC request and return every reply frame byte.
fn ipc_reply(
    data_dir: &std::path::Path,
    command: &str,
    params: Vec<u8>,
    expected_ok: bool,
) -> Vec<u8> {
    let mut socket = UnixStream::connect(data_dir.join("lptr.sock"))
        .expect("the service socket must accept the request");
    let timeout = std::time::Duration::from_secs(40);
    socket
        .set_read_timeout(Some(timeout))
        .expect("the reply timeout must apply");
    socket
        .set_write_timeout(Some(timeout))
        .expect("the request timeout must apply");

    let request = ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: command.to_string(),
        params,
    };
    let request = encode_frame(&request).expect("the request must encode");
    socket
        .write_all(&request)
        .expect("the service must read the request");
    socket
        .shutdown(std::net::Shutdown::Write)
        .expect("the request stream must close");

    let mut reply = Vec::new();
    socket
        .read_to_end(&mut reply)
        .expect("the service must finish the reply");
    assert!(!reply.is_empty(), "the service must send a reply");

    let mut offset = 0usize;
    let mut final_ok = None;
    while offset < reply.len() {
        let (message, used) = decode_frame::<ServerMsg>(&reply[offset..])
            .expect("each service reply frame must decode");
        offset += used;
        if let ServerMsg::Final { ok, .. } = message {
            assert!(final_ok.is_none(), "the service must send one final reply");
            final_ok = Some(ok);
        }
    }
    assert_eq!(
        final_ok,
        Some(expected_ok),
        "the final reply result must match"
    );
    reply
}

/// Capture useful command output and complete IPC replies for one profile.
fn capture_network_views(
    data_dir: &std::path::Path,
    profile: &str,
    label: &str,
    captures: &mut Vec<(String, Vec<u8>)>,
) {
    for args in [
        vec!["network", "list"],
        vec!["network", "show", profile],
        vec!["network", "peers", profile],
    ] {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(&args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the network view must run");
        assert!(
            output.status.success(),
            "the network view must succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        capture_command(captures, &format!("{label} {}", args.join(" ")), &output);
    }

    let list = ipc_reply(data_dir, CMD_NETWORK_LIST, Vec::new(), true);
    captures.push((format!("{label} raw network list reply"), list));

    let show = encode_body(&NetworkShowParams {
        network: profile.to_string(),
    })
    .expect("the show parameters must encode");
    captures.push((
        format!("{label} raw network show reply"),
        ipc_reply(data_dir, CMD_NETWORK_SHOW, show, true),
    ));

    let peers = encode_body(&NetworkPeersParams {
        network: profile.to_string(),
    })
    .expect("the peers parameters must encode");
    captures.push((
        format!("{label} raw network peers reply"),
        ipc_reply(data_dir, CMD_NETWORK_PEERS, peers, true),
    ));
}

/// Require useful handshake and maintenance diagnostics.
fn assert_useful_debug_diagnostics(
    capture: &common::ServiceCapture,
    network_name: &str,
    handshake_message: &str,
    label: &str,
) {
    let text = String::from_utf8_lossy(&capture.stdout).to_string()
        + &String::from_utf8_lossy(&capture.stderr);
    let maintenance = text
        .lines()
        .find(|line| line.contains("clear_expired_peer"))
        .unwrap_or_else(|| panic!("{label} must contain route maintenance"));
    assert!(
        maintenance.contains("service_impl=PeerRouteServiceImpl"),
        "{label} maintenance must contain the route service"
    );
    assert_redacted_network_identity(maintenance, network_name, label);

    let route_drop = text
        .lines()
        .find(|line| line.contains("PeerRoute drop"))
        .unwrap_or_else(|| panic!("{label} must contain PeerRoute drop"));
    assert!(
        route_drop.contains("service=PeerRouteServiceImpl"),
        "{label} route drop must contain the route service"
    );
    assert_redacted_network_identity(route_drop, network_name, label);

    let handshake = text
        .lines()
        .find(|line| line.contains(handshake_message))
        .unwrap_or_else(|| panic!("{label} must contain {handshake_message}"));
    for field in [
        "INFO",
        "magic",
        "my_peer_id",
        "version",
        "features",
        "network_name",
        "network_secret_digest: Some(\"<redacted>\")",
    ] {
        assert!(handshake.contains(field), "{label} must contain {field}");
    }
}

/// Require the expected redacted network identity on one event.
fn assert_redacted_network_identity(line: &str, network_name: &str, label: &str) {
    assert!(line.contains(network_name), "{label} must name the network");
    assert!(
        line.contains("network_secret: Some(\"<redacted>\")"),
        "{label} must redact the network secret"
    );
    assert!(
        line.contains("network_secret_digest: Some(\"<redacted>\")"),
        "{label} must redact the network digest"
    );
}

/// Require the remaining shutdown diagnostics from one Service.
fn assert_complete_teardown(capture: &common::ServiceCapture, label: &str) {
    let text = String::from_utf8_lossy(&capture.stdout).to_string()
        + &String::from_utf8_lossy(&capture.stderr);
    let peer_map_drop = text
        .lines()
        .find(|line| line.contains("PeerMap is dropped"))
        .unwrap_or_else(|| panic!("{label} must contain PeerMap drop"));
    assert!(
        peer_map_drop.contains("network=NetworkIdentity"),
        "{label} PeerMap drop must contain its network"
    );
    assert!(
        !text.contains("did not close within the deadline"),
        "{label} must complete the overlay close"
    );
}

/// Require a successful child exit and complete pipe reads.
fn assert_complete_capture(capture: &common::ServiceCapture, label: &str) {
    assert!(capture.status.success(), "{label} must exit successfully");
    assert_eq!(
        capture.stdout_read_error, None,
        "{label} stdout must reach EOF"
    );
    assert_eq!(
        capture.stderr_read_error, None,
        "{label} stderr must reach EOF"
    );
}

/// Wait for the periodic route-maintenance record.
fn wait_for_maintenance(service: &ServiceProcess, network_name: &str, label: &str) {
    let line = service
        .wait_for_log_line("clear_expired_peer", std::time::Duration::from_secs(70))
        .unwrap_or_else(|| panic!("{label} must emit route maintenance"));
    assert!(
        line.contains(network_name),
        "the record must name the network"
    );
}

/// Wait until the seed listener accepts a connection.
///
/// The stack binds the listener after the add command returns, so the
/// check polls.
fn wait_for_listener(secs: u64) -> bool {
    for _ in 0..secs {
        if std::net::TcpStream::connect(("127.0.0.1", SEED_PORT)).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

/// Run `network show` for one profile and return its output.
fn show_output(dir: &std::path::Path, name: &str) -> String {
    let show = lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(["network", "show", name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("show must run");
    String::from_utf8_lossy(&show.stdout).into_owned()
}

/// Read the virtual address from `network show` output.
///
/// Returns an empty string when the output holds no address line. The
/// command prints the line only for a nonempty address.
fn virtual_address(show_out: &str) -> String {
    show_out
        .lines()
        .find_map(|line| line.strip_prefix("Virtual IP:"))
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

/// Poll `network show` until the profile reports the joined state.
///
/// Returns the last output.
fn wait_for_joined(dir: &std::path::Path, name: &str, secs: u64) -> String {
    let mut last = String::new();
    for _ in 0..secs {
        last = show_output(dir, name);
        if last.contains("joined") {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    last
}

/// Poll `network show` until the profile reports a virtual address.
///
/// Returns an empty string when no address appears in time.
fn wait_for_address(dir: &std::path::Path, name: &str, secs: u64) -> String {
    for _ in 0..secs {
        let address = virtual_address(&show_output(dir, name));
        if !address.is_empty() {
            return address;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    String::new()
}

/// Poll `network peers` until the given address appears in the list.
///
/// Returns false when the address does not appear in time.
fn wait_for_peer_address(dir: &std::path::Path, name: &str, address: &str, secs: u64) -> bool {
    for _ in 0..secs {
        let peers = lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "peers", name])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("peers must run");
        if String::from_utf8_lossy(&peers.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

/// The bound of one short overlay command of the live case.
const OVERLAY_COMMAND_BOUND: std::time::Duration = std::time::Duration::from_secs(90);

/// The network identifier of the live grant case.
const GRANT_NETWORK_ID: &str = "grant-add-live-net";

/// The network secret of the live grant case.
const GRANT_NETWORK_SECRET: &str = "grant-add-live-secret";

/// Add one EasyTier profile and check that the command succeeded.
///
/// `peer` holds the dial URL of the seed, or `None` for the seed
/// itself. The seed binds the overlay listener, and the joiner dials it.
fn add_grant_profile(data_dir: &std::path::Path, name: &str, address: &str, peer: Option<&str>) {
    let mut args = vec![
        "network",
        "add",
        "easytier",
        "--name",
        name,
        "--network-id",
        GRANT_NETWORK_ID,
        "--secret-stdin",
        "--address",
        address,
    ];
    if let Some(url) = peer {
        args.push("--peer");
        args.push(url);
    }
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(&args)
        .write_stdin(format!("{GRANT_NETWORK_SECRET}\n"))
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("the profile must be added");
    assert!(
        output.status.success(),
        "the join of {name} must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `grant add --network` over EasyTier, then one exec from the
/// Controller.
///
/// The case runs the three paths of the command over one EasyTier
/// network.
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
/// route of the link-only branch in `spawn_overlay_accept` of
/// `lptr-daemon/src/lib.rs`. Step 1 then records no route, and the
/// ping of step 2 fails.
#[test]
fn lan_grant_add_over_easytier_then_ping() {
    let tmp_a = tempfile::TempDir::new().expect("the data directory must exist");
    let tmp_b = tempfile::TempDir::new().expect("the data directory must exist");

    let svc_a = isolated_debug_service(tmp_a.path());
    let _svc_b = isolated_debug_service(tmp_b.path());

    add_grant_profile(tmp_a.path(), "et-a", SEED_ADDR, None);
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    add_grant_profile(tmp_b.path(), "et-b", JOIN_ADDR, Some(&peer_url));

    assert!(
        wait_for_joined(tmp_a.path(), "et-a", 30).contains("joined"),
        "the seed must reach the joined state"
    );
    assert!(
        wait_for_joined(tmp_b.path(), "et-b", 30).contains("joined"),
        "the joiner must reach the joined state"
    );
    assert!(
        wait_for_peer_address(tmp_a.path(), "et-a", JOIN_ADDR, 30),
        "B must reach the peer list of A"
    );
    assert!(
        wait_for_peer_address(tmp_b.path(), "et-b", SEED_ADDR, 30),
        "A must reach the peer list of B"
    );

    let id_a = self_device_id(tmp_a.path());
    let id_b = self_device_id(tmp_b.path());

    // Step 1: the ceremony over the overlay. B offers control of itself
    // and A picks the card that carries the symbols of B.
    let run = drive_grant_add_network(tmp_b.path(), tmp_a.path(), SEED_ADDR, "et-b", Pick::True);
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
    let profile_a = profile_id_of(tmp_a.path(), "easytier");
    let recorded = address_hint(tmp_a.path(), &id_b, &profile_a).unwrap_or_else(|| {
        panic!("the ceremony must give A the route of B on profile {profile_a}")
    });
    assert_eq!(
        recorded,
        (JOIN_ADDR.to_string(), lptr_transport::DEFAULT_PORT),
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
    let _svc_a = isolated_debug_service(tmp_a.path());
    assert!(
        wait_for_listener(30),
        "the seed profile must open its listener again after the restart"
    );
    assert!(
        wait_for_joined(tmp_a.path(), "et-a", 30).contains("joined"),
        "the profile of A must join again after the restart"
    );
    assert!(
        wait_for_peer_address(tmp_a.path(), "et-a", JOIN_ADDR, 60),
        "B must reach the peer list of A again"
    );
    let paths = tmp_a.path().join("paths.json");
    let saved = tmp_a.path().join("paths.saved");
    std::fs::rename(&paths, &saved).expect("the route file must move aside");

    let before_ids = request_ids(tmp_b.path());
    let mut ceremony = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp_a.path())
        .env("LC_ALL", "C")
        .args(["grant", "add", "--network", "et-a", JOIN_ADDR])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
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
        .args(["grant", "add", "--network", "et-a", JOIN_ADDR])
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
        overlay_row.contains(JOIN_ADDR),
        "the overlay row must name the address of the peer: [{overlay_row}]"
    );
}

/// The command that writes to both descriptors and ends with three.
const TWO_STREAM_COMMAND: &str = "echo one; echo first 1>&2; echo two; echo second 1>&2; exit 3";

/// One command over the EasyTier network keeps both streams and its
/// code.
///
/// The seed is the Controller and the joiner is the Target. Both
/// Services reach each other over the overlay alone. Neither one
/// reaches the discovery daemon of the platform, so the local network
/// carries no candidate of this case.
///
/// The Target offers control of itself, so the grant comes from the
/// real ceremony. The command then writes to both descriptors in turn
/// and ends with the code three. Each stream keeps its own order at
/// the command line. The path list names the overlay row as the active
/// path, so the EasyTier network carried the command.
///
/// Falsification: write every block on the standard output in
/// `write_output` (`lptr/src/commands/terminal.rs`). The error output
/// of the case then holds no line of the command and it goes RED.
#[test]
fn lan_exec_over_easytier() {
    let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    // The session holder of the Target runs the command and outlives the
    // Service. The guard ends it with the case.
    let _holder = common::holders::HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };

    let _controller_service = isolated_debug_service(controller_dir.path());
    let _target_service = isolated_debug_service(target_dir.path());

    add_grant_profile(controller_dir.path(), "et-a", SEED_ADDR, None);
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    add_grant_profile(target_dir.path(), "et-b", JOIN_ADDR, Some(&peer_url));

    assert!(
        wait_for_joined(controller_dir.path(), "et-a", 30).contains("joined"),
        "the seed must reach the joined state"
    );
    assert!(
        wait_for_joined(target_dir.path(), "et-b", 30).contains("joined"),
        "the joiner must reach the joined state"
    );
    assert!(
        wait_for_peer_address(controller_dir.path(), "et-a", JOIN_ADDR, 30),
        "the Target must reach the peer list of the Controller"
    );
    assert!(
        wait_for_peer_address(target_dir.path(), "et-b", SEED_ADDR, 30),
        "the Controller must reach the peer list of the Target"
    );

    let controller_id = self_device_id(controller_dir.path());
    let target_id = self_device_id(target_dir.path());

    // The Target offers control of itself over the overlay. The person
    // at the Controller picks the card of the Target.
    let run = drive_grant_add_network(
        target_dir.path(),
        controller_dir.path(),
        SEED_ADDR,
        "et-b",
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
    let controller_profile = profile_id_of(controller_dir.path(), "easytier");
    let recorded = address_hint(controller_dir.path(), &target_id, &controller_profile)
        .unwrap_or_else(|| panic!("the ceremony must record the route of the Target"));
    assert_eq!(
        recorded,
        (JOIN_ADDR.to_string(), lptr_transport::DEFAULT_PORT),
        "the Controller must record the address of the Target"
    );

    let target_short = lptr_identity::DeviceId::parse(&target_id)
        .expect("the Device ID of the Target must parse")
        .short();
    let exec = lptr_cmd(controller_dir.path())
        .env("LC_ALL", "C")
        .args([
            "terminal",
            "exec",
            target_short.as_str(),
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

    // The path list holds the overlay row of the recorded route.
    let listed = lptr_cmd(controller_dir.path())
        .env("LC_ALL", "C")
        .args(["point", "paths", target_short.as_str()])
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
        .find(|line| line.contains(&controller_profile))
        .unwrap_or_else(|| panic!("the path list must hold the overlay row: {paths_out}"));
    assert!(
        overlay_row.starts_with('*'),
        "the overlay row must be the active path: [{overlay_row}]"
    );
    assert!(
        overlay_row.contains(JOIN_ADDR),
        "the overlay row must name the address of the Target: [{overlay_row}]"
    );
}

/// Debug diagnostics retain useful records without exposing credentials.
///
/// Two embedded nodes add matching profiles and join over loopback.
/// Both Services then restart and rejoin the same profiles.
/// Local discovery stays disabled through an invalid D-Bus address.
///
/// The scan reads every command output and every raw IPC reply.
/// It stops each Service before it reads the complete diagnostics.
///
/// Falsification: restore derived `Debug` on the runtime identity.
/// The maintenance or teardown scan then finds the credential.
#[test]
fn lan_easytier_network_debug_output_redacts_secrets() {
    let seed_dir = tempfile::TempDir::new().expect("the seed directory must exist");
    let joiner_dir = tempfile::TempDir::new().expect("the joiner directory must exist");
    let mut captures = Vec::<(String, Vec<u8>)>::new();

    let mut seed_service = debug_overlay_service(seed_dir.path());
    let mut joiner_service = debug_overlay_service(joiner_dir.path());

    let seed_add = lptr_cmd(seed_dir.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-debug-seed",
            "--network-id",
            DEBUG_NETWORK_ID,
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin(format!("{DEBUG_SECRET}\n"))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the seed add must run");
    assert!(
        seed_add.status.success(),
        "the seed add must succeed: {}",
        String::from_utf8_lossy(&seed_add.stderr)
    );
    assert!(
        String::from_utf8_lossy(&seed_add.stdout).contains("et-debug-seed"),
        "the seed add must name its profile"
    );
    capture_command(&mut captures, "initial seed add", &seed_add);
    assert!(
        wait_for_listener(15),
        "the seed must open the overlay listener"
    );

    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let joiner_add = lptr_cmd(joiner_dir.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-debug-joiner",
            "--network-id",
            DEBUG_NETWORK_ID,
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin(format!("{DEBUG_SECRET}\n"))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the joiner add must run");
    assert!(
        joiner_add.status.success(),
        "the joiner add must succeed: {}",
        String::from_utf8_lossy(&joiner_add.stderr)
    );
    capture_command(&mut captures, "initial joiner add", &joiner_add);

    let initial_seed = wait_for_joined(seed_dir.path(), "et-debug-seed", 40);
    assert!(
        initial_seed.contains(SEED_ADDR),
        "the seed must show its virtual address: {initial_seed}"
    );
    let initial_joiner = wait_for_joined(joiner_dir.path(), "et-debug-joiner", 40);
    assert!(
        initial_joiner.contains(JOIN_ADDR),
        "the joiner must show its virtual address: {initial_joiner}"
    );
    assert!(
        wait_for_peer_address(seed_dir.path(), "et-debug-seed", JOIN_ADDR, 40),
        "the seed must list the joiner address"
    );
    capture_network_views(
        seed_dir.path(),
        "et-debug-seed",
        "initial seed",
        &mut captures,
    );
    capture_network_views(
        joiner_dir.path(),
        "et-debug-joiner",
        "initial joiner",
        &mut captures,
    );

    wait_for_maintenance(&seed_service, DEBUG_NETWORK_ID, "the initial seed");
    wait_for_maintenance(&joiner_service, DEBUG_NETWORK_ID, "the initial joiner");

    let joiner_capture = joiner_service.stop_and_collect();
    let seed_capture = seed_service.stop_and_collect();
    let initial_outputs = vec![
        (
            "initial seed stdout".to_string(),
            seed_capture.stdout.clone(),
        ),
        (
            "initial seed stderr".to_string(),
            seed_capture.stderr.clone(),
        ),
        (
            "initial joiner stdout".to_string(),
            joiner_capture.stdout.clone(),
        ),
        (
            "initial joiner stderr".to_string(),
            joiner_capture.stderr.clone(),
        ),
    ];
    assert_no_network_credential(&captures, DEBUG_NETWORK_ID, DEBUG_SECRET);
    assert_no_network_credential(&initial_outputs, DEBUG_NETWORK_ID, DEBUG_SECRET);
    captures.extend(initial_outputs);

    let mut restored_seed_service = debug_overlay_service(seed_dir.path());
    let mut restored_joiner_service = debug_overlay_service(joiner_dir.path());
    assert!(
        wait_for_listener(20),
        "the restored seed must open the overlay listener"
    );

    let restored_seed = wait_for_joined(seed_dir.path(), "et-debug-seed", 40);
    assert!(
        restored_seed.contains(SEED_ADDR),
        "the restored seed must rejoin: {restored_seed}"
    );
    let restored_joiner = wait_for_joined(joiner_dir.path(), "et-debug-joiner", 40);
    assert!(
        restored_joiner.contains(JOIN_ADDR),
        "the restored joiner must rejoin: {restored_joiner}"
    );
    assert!(
        wait_for_peer_address(seed_dir.path(), "et-debug-seed", JOIN_ADDR, 40),
        "the restored seed must list the joiner"
    );
    capture_network_views(
        seed_dir.path(),
        "et-debug-seed",
        "restored seed",
        &mut captures,
    );
    capture_network_views(
        joiner_dir.path(),
        "et-debug-joiner",
        "restored joiner",
        &mut captures,
    );

    wait_for_maintenance(
        &restored_seed_service,
        DEBUG_NETWORK_ID,
        "the restored seed",
    );
    wait_for_maintenance(
        &restored_joiner_service,
        DEBUG_NETWORK_ID,
        "the restored joiner",
    );

    let restored_joiner_capture = restored_joiner_service.stop_and_collect();
    let restored_seed_capture = restored_seed_service.stop_and_collect();
    let restored_outputs = vec![
        (
            "restored seed stdout".to_string(),
            restored_seed_capture.stdout.clone(),
        ),
        (
            "restored seed stderr".to_string(),
            restored_seed_capture.stderr.clone(),
        ),
        (
            "restored joiner stdout".to_string(),
            restored_joiner_capture.stdout.clone(),
        ),
        (
            "restored joiner stderr".to_string(),
            restored_joiner_capture.stderr.clone(),
        ),
    ];
    assert_no_network_credential(&restored_outputs, DEBUG_NETWORK_ID, DEBUG_SECRET);
    captures.extend(restored_outputs);
    assert_no_network_credential(&captures, DEBUG_NETWORK_ID, DEBUG_SECRET);

    assert_complete_capture(&seed_capture, "initial seed capture");
    assert_complete_capture(&joiner_capture, "initial joiner capture");
    assert_complete_capture(&restored_seed_capture, "restored seed capture");
    assert_complete_capture(&restored_joiner_capture, "restored joiner capture");

    assert_useful_debug_diagnostics(
        &seed_capture,
        DEBUG_NETWORK_ID,
        "handshake request:",
        "initial seed diagnostics",
    );
    assert_useful_debug_diagnostics(
        &joiner_capture,
        DEBUG_NETWORK_ID,
        "handshake response:",
        "initial joiner diagnostics",
    );
    assert_useful_debug_diagnostics(
        &restored_seed_capture,
        DEBUG_NETWORK_ID,
        "handshake request:",
        "restored seed diagnostics",
    );
    assert_useful_debug_diagnostics(
        &restored_joiner_capture,
        DEBUG_NETWORK_ID,
        "handshake response:",
        "restored joiner diagnostics",
    );

    assert_complete_teardown(&seed_capture, "initial seed teardown");
    assert_complete_teardown(&joiner_capture, "initial joiner teardown");
    assert_complete_teardown(&restored_seed_capture, "restored seed teardown");
    assert_complete_teardown(&restored_joiner_capture, "restored joiner teardown");
}

/// Two services with EasyTier profiles joined over localhost with a
/// peer address: the seed listens on the overlay port; both nodes reach
/// the joined state and report their virtual addresses; the secret file
/// mode is exactly 0600; the registry content is correct; both profiles
/// survive a service restart.
///
/// Falsification: remove the EasyTier join path -> the first add
/// command fails.
#[test]
fn two_profiles() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();

    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-1",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );

    let stdout1 = String::from_utf8_lossy(&add1.stdout);
    assert!(
        stdout1.contains("et-node-1"),
        "add1 output must contain the profile name: {stdout1}"
    );

    // The seed profile has no peer to dial, so it must listen. The
    // check reads the real OS listener, not the reported state.
    //
    // Falsification: drop the listeners key from the seed config ->
    // no process binds the overlay port and this assertion fails.
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    // Add service 2 WITH --peer pointing at service 1. A joiner binds
    // no listener, so the two profiles coexist on one host.
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-2",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Both nodes must reach the joined state and report the virtual
    // address of their own side.
    //
    // Falsification: emit the network name and the secret as top-level
    // keys again -> the two nodes join different networks, no route
    // appears, and the state stays connecting.
    let show1_out = wait_for_joined(tmp1.path(), "et-node-1", 30);
    assert!(
        show1_out.contains("joined"),
        "node-1 must report joined: {show1_out}"
    );
    assert!(
        show1_out.contains(SEED_ADDR),
        "node-1 must show the virtual address {SEED_ADDR}: {show1_out}"
    );

    let show2_out = wait_for_joined(tmp2.path(), "et-node-2", 30);
    assert!(
        show2_out.contains("joined"),
        "node-2 must report joined: {show2_out}"
    );
    assert!(
        show2_out.contains(JOIN_ADDR),
        "node-2 must show the virtual address {JOIN_ADDR}: {show2_out}"
    );

    // The secret file mode must be exactly 0600. The check must
    // visit at least one file; fail if zero files were checked.
    let mut secret_files_checked = 0usize;
    for dir in [tmp1.path(), tmp2.path()] {
        let net_dir = dir.join("net");
        if let Ok(entries) = std::fs::read_dir(&net_dir) {
            for entry in entries.flatten() {
                let secret_path = entry.path().join("secret");
                if secret_path.exists() {
                    secret_files_checked += 1;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(&secret_path)
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(
                            mode,
                            0o600,
                            "secret file must be mode 0600: {}",
                            secret_path.display()
                        );
                    }
                }
            }
        }
    }
    assert!(
        secret_files_checked >= 2,
        "must check at least 2 secret files; checked {secret_files_checked}"
    );

    // The registry must contain both profiles. The secret must not
    // appear in the registry file.
    for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
        let content = std::fs::read_to_string(dir.join("networks.json")).unwrap_or_default();
        assert!(
            content.contains(name),
            "the registry must contain {name}: {content}"
        );
        assert!(
            !content.contains("test-secret"),
            "the secret must not appear in networks.json for {name}"
        );
    }

    // Both profiles must survive a service restart. After the restart
    // the profiles must rejoin: each one reports the joined state with
    // its virtual address, and the seed answers the joiner again.
    //
    // Falsification: remove the rejoin_saved_profiles call -> the
    // profiles show error or vanish after restart and the list assertion
    // fails.
    drop(_svc1);
    drop(_svc2);
    {
        let _svc1b = ServiceProcess::start(tmp1.path());
        let _svc2b = ServiceProcess::start(tmp2.path());

        for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
            let list = lptr_cmd(dir)
                .env("LC_ALL", "C")
                .args(["network", "list"])
                .timeout(std::time::Duration::from_secs(10))
                .output()
                .unwrap();
            let list_out = String::from_utf8_lossy(&list.stdout);
            assert!(
                list_out.contains("easytier"),
                "{name} profile must survive a restart: {list_out}"
            );
        }

        // Re-assert joined plus the address after restart on node-1.
        let after_out = wait_for_joined(tmp1.path(), "et-node-1", 40);
        assert!(
            after_out.contains("joined"),
            "node-1 must report joined after a restart: {after_out}"
        );
        assert!(
            after_out.contains(SEED_ADDR),
            "node-1 must show the virtual address after a restart: {after_out}"
        );

        // Node 2 must rejoin too. A listed profile proves nothing on
        // its own: the node must reach the joined state again and must
        // report the same virtual address.
        let after2_out = wait_for_joined(tmp2.path(), "et-node-2", 40);
        assert!(
            after2_out.contains("joined"),
            "node-2 must report joined after a restart: {after2_out}"
        );
        assert_eq!(
            virtual_address(&after2_out),
            JOIN_ADDR,
            "node-2 must show its virtual address after a restart: {after2_out}"
        );

        // The rejoin must reach the overlay, not only the local state:
        // the address of node 2 must answer on node 1 again.
        assert!(
            wait_for_peer_address(tmp1.path(), "et-node-1", JOIN_ADDR, 40),
            "the seed must list the rejoined virtual address {JOIN_ADDR} again"
        );
    }
}

/// A failed EasyTier add must report the real reason from the stack,
/// and the reason must not carry the network secret.
///
/// Falsification: return the generic "the instance failed to start"
/// text for every failure -> the error carries no reason and the first
/// assertion fails.
#[test]
fn lan_add_failure_reports_the_stack_reason() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut service = debug_overlay_service(tmp.path());
    let network_name = "bad-net";
    let secret = "bad-\"peer\"\\secret-雪-7f12";
    let mut captures = Vec::new();

    // A peer value that is not a URL fails inside the config parser.
    let add = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-bad-peer",
            "--network-id",
            network_name,
            "--secret-stdin",
            "--peer",
            "not-a-url",
        ])
        .write_stdin(format!("{secret}\n"))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");
    assert!(
        !add.status.success(),
        "an invalid peer URL must fail the add command"
    );
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        stderr.contains("parse config"),
        "the error must carry the reason from the stack: {stderr}"
    );
    assert!(
        !stderr.contains(secret),
        "the error must not carry the network secret: {stderr}"
    );
    capture_command(&mut captures, "invalid peer add", &add);

    let params = encode_body(&NetworkAddParams {
        network_type: "easytier".to_string(),
        name: "et-bad-peer-reply".to_string(),
        secret: Some(secret.to_string()),
        params: Some(NetworkAddExtraParams {
            control_server: None,
            hostname: None,
            network_id: Some(network_name.to_string()),
            peer: Some("not-a-url".to_string()),
            peers: None,
            address: Some("auto".to_string()),
        }),
    })
    .expect("the failed add parameters must encode");
    captures.push((
        "invalid peer raw reply".to_string(),
        ipc_reply(tmp.path(), CMD_NETWORK_ADD, params, false),
    ));

    let service_capture = service.stop_and_collect();
    assert_complete_capture(&service_capture, "invalid peer service capture");
    captures.push((
        "invalid peer service stdout".to_string(),
        service_capture.stdout,
    ));
    captures.push((
        "invalid peer service stderr".to_string(),
        service_capture.stderr,
    ));
    assert_no_network_credential(&captures, network_name, secret);
}

/// A seed profile whose listener port is already taken must fail the
/// add command with the reason from the stack.
///
/// The start call only spawns the startup task, so the bind failure
/// arrives later. The join must read it and report it.
///
/// Falsification: drop the error_msg branch from the start check in the
/// EasyTier join -> the add reports success and the first assertion
/// fails.
#[test]
fn lan_occupied_listener_port_fails_the_add() {
    let tmp = tempfile::TempDir::new().unwrap();
    let network_name = "busy-net";
    let secret = "busy-\"port\"\\secret-雪-8a34";
    let mut captures = Vec::new();
    // Hold the overlay port before the service starts, so the seed
    // listener cannot bind it.
    let blocker = std::net::TcpListener::bind(("0.0.0.0", SEED_PORT))
        .expect("the test must hold the overlay port");

    let mut service = debug_overlay_service(tmp.path());

    let add = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-busy-port",
            "--network-id",
            network_name,
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin(format!("{secret}\n"))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");

    assert!(
        !add.status.success(),
        "an occupied listener port must fail the add command: {}",
        String::from_utf8_lossy(&add.stdout)
    );
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        stderr.to_lowercase().contains("address")
            || stderr.contains(&SEED_PORT.to_string())
            || stderr.to_lowercase().contains("listener"),
        "the error must carry the bind reason from the stack: {stderr}"
    );
    assert!(
        !stderr.contains(secret),
        "the error must not carry the network secret: {stderr}"
    );
    capture_command(&mut captures, "occupied listener add", &add);

    let params = encode_body(&NetworkAddParams {
        network_type: "easytier".to_string(),
        name: "et-busy-port-reply".to_string(),
        secret: Some(secret.to_string()),
        params: Some(NetworkAddExtraParams {
            control_server: None,
            hostname: None,
            network_id: Some(network_name.to_string()),
            peer: None,
            peers: None,
            address: Some(SEED_ADDR.to_string()),
        }),
    })
    .expect("the occupied add parameters must encode");
    captures.push((
        "occupied listener raw reply".to_string(),
        ipc_reply(tmp.path(), CMD_NETWORK_ADD, params, false),
    ));

    // The failed add must roll the profile back, so the list stays empty
    // of the EasyTier row.
    let list = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("list must run");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(
        !list_out.contains("et-busy-port"),
        "a failed add must leave no profile behind: {list_out}"
    );
    capture_command(&mut captures, "list after occupied add", &list);
    captures.push((
        "list reply after occupied add".to_string(),
        ipc_reply(tmp.path(), CMD_NETWORK_LIST, Vec::new(), true),
    ));

    drop(blocker);
    let service_capture = service.stop_and_collect();
    assert_complete_capture(&service_capture, "occupied listener service capture");
    captures.push((
        "occupied listener service stdout".to_string(),
        service_capture.stdout,
    ));
    captures.push((
        "occupied listener service stderr".to_string(),
        service_capture.stderr,
    ));
    assert_no_network_credential(&captures, network_name, secret);
}

/// One isolation identity for a seed or a joiner profile.
struct Identity<'a> {
    /// The profile name.
    name: &'a str,
    /// The network ID.
    network_id: &'a str,
    /// The network secret.
    secret: &'a str,
}

/// Run one isolation case: a seed and a joiner that must not meet.
///
/// The joiner reaches the seed port. When the two identities differ,
/// the handshake fails, so no route and no peer appear on either side.
fn assert_profiles_stay_isolated(seed: Identity<'_>, joiner: Identity<'_>) {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            seed.name,
            "--network-id",
            seed.network_id,
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin(format!("{}\n", seed.secret))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    // The joiner dials the seed port with its own identity.
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            joiner.name,
            "--network-id",
            joiner.network_id,
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin(format!("{}\n", joiner.secret))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Give the stack more time than a matching route needs.
    std::thread::sleep(std::time::Duration::from_secs(10));

    // The seed keeps the joiner out of its network, so it gets no
    // route and no peer.
    let show1_out = show_output(tmp1.path(), seed.name);
    assert!(
        show1_out.contains("connecting"),
        "the seed must stay connecting: {show1_out}"
    );
    let peers1 = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", seed.name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let peers1_out = String::from_utf8_lossy(&peers1.stdout);
    assert!(
        peers1_out.contains("no network peers") || peers1_out.lines().count() <= 1,
        "the seed must list no peer: {peers1_out}"
    );

    // The joiner reaches the seed port, and the stack can use the
    // remote node as a public relay for its own network. A relay holds
    // no address in this network, so it is no overlay peer: the peer
    // list must stay empty and must not carry the relay row.
    //
    // Falsification: keep the public server route in peers_sync -> the
    // relay row appears and the last two assertions fail.
    let peers2 = lptr_cmd(tmp2.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", joiner.name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let peers2_out = String::from_utf8_lossy(&peers2.stdout);
    assert!(
        !peers2_out.contains(SEED_ADDR),
        "the joiner must not list the seed address: {peers2_out}"
    );
    assert!(
        !peers2_out.contains("PublicServer"),
        "the joiner must not list the relay as a peer: {peers2_out}"
    );
    assert!(
        peers2_out.contains("no network peers") || peers2_out.lines().count() <= 1,
        "the joiner must list no peer: {peers2_out}"
    );
}

/// Two profiles with a different network ID and a different secret must
/// stay isolated.
///
/// Falsification: emit the network name and the secret as top-level
/// keys -> the parser ignores both, the two profiles land in the same
/// default network with an empty secret, the route appears, and the
/// state assertions fail.
#[test]
fn different_networks_stay_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-iso-1",
            network_id: "iso-net-one",
            secret: "iso-secret-one",
        },
        Identity {
            name: "et-iso-2",
            network_id: "iso-net-two",
            secret: "iso-secret-two",
        },
    );
}

/// Two profiles that share the network ID but hold a different secret
/// must stay isolated. This case gives the emitted network secret its
/// own falsification.
///
/// Falsification: drop the network_secret key from the emitted config
/// -> both nodes hold the empty secret, the identities match, a route
/// appears, and the connecting assertion fails.
#[test]
fn same_network_id_with_different_secrets_stays_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-sec-1",
            network_id: "shared-id-net",
            secret: "secret-side-one",
        },
        Identity {
            name: "et-sec-2",
            network_id: "shared-id-net",
            secret: "secret-side-two",
        },
    );
}

/// Two profiles that share the secret but hold a different network ID
/// must stay isolated. This case gives the emitted network name its own
/// falsification.
///
/// Falsification: emit a constant network name in place of the profile
/// network ID -> both nodes hold one name, the identities match, a
/// route appears, and the connecting assertion fails.
#[test]
fn different_network_ids_with_one_secret_stays_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-id-1",
            network_id: "id-net-one",
            secret: "shared-net-secret",
        },
        Identity {
            name: "et-id-2",
            network_id: "id-net-two",
            secret: "shared-net-secret",
        },
    );
}

/// A profile added with the automatic address gets a virtual address
/// from the stack. Both sides join without an address flag, so the
/// command uses its `auto` default.
///
/// Falsification: drop the dhcp key for the auto value -> the stack
/// assigns no address, `network show` prints no virtual address line,
/// and the address assertions fail.
#[test]
fn auto_address_assigns_a_virtual_address() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-auto-1",
            "--network-id",
            "auto-net",
            "--secret-stdin",
        ])
        .write_stdin("auto-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-auto-2",
            "--network-id",
            "auto-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
        ])
        .write_stdin("auto-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Each side must report an address that the stack assigned. The
    // two addresses must differ.
    let mut assigned = Vec::new();
    for (dir, name) in [(tmp1.path(), "et-auto-1"), (tmp2.path(), "et-auto-2")] {
        let joined = wait_for_joined(dir, name, 40);
        assert!(
            joined.contains("joined"),
            "{name} must report joined: {joined}"
        );
        let address = wait_for_address(dir, name, 40);
        assert!(
            !address.is_empty(),
            "{name} must report a virtual address with the auto default"
        );
        let parsed = address.parse::<std::net::Ipv4Addr>();
        assert!(
            parsed.is_ok_and(|ip| !ip.is_unspecified()),
            "{name} must report a real IPv4 address, got {address}"
        );
        assigned.push(address);
    }
    assert_ne!(
        assigned[0], assigned[1],
        "the two profiles must get different addresses: {assigned:?}"
    );
}

/// The service stops inside the close bound with one joined EasyTier
/// profile.
///
/// The close of an embedded EasyTier node ends the data-plane session
/// and then deletes the network instance. The instance delete runs a
/// blocking FFI call, so the service runs the whole close on a
/// blocking thread. It waits for each stack under
/// [`lptr_daemon::NETWORK_CLOSE_DEADLINE`]. A stop after SIGTERM must
/// stay inside that bound and a margin.
///
/// This case measures the ordinary stop. The close of a live node ends
/// well inside the bound, so the pass proves the healthy path only. It
/// does not prove the bound for a close that overruns the deadline.
/// [`stop_bound_with_a_slow_close`] holds that positive control.
///
/// Falsification: give the service the slow-close hook
/// (`LPTR_TEST_SLOW_CLOSE_SECS=30`) and take the per-stack timeout out
/// of `shutdown_overlays`. The stop then waits for the whole close,
/// and the time assertion fails. The hook alone leaves this case
/// green: the service abandons the close at the deadline.
#[test]
fn stop_bound_with_one_joined_profile() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-stop",
            "--network-id",
            "stop-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("stop-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the add must run");
    assert!(
        add.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // The node must run a live instance, so the close has real work.
    // The listener proves the instance and its data plane are up.
    assert!(
        wait_for_listener(15),
        "the profile must open a listener on port {SEED_PORT} before the stop"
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
    println!("the stop with one joined EasyTier profile took {elapsed:?}");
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
/// the hook closes the node in well under a second, and it prints no
/// such warning.
///
/// Falsification: take the `close_started` check out of
/// `impl Drop for EasytierNode`. The drop of the abandoned stack then
/// runs the close a second time, on the thread of the drop. The
/// shutdown waits for that thread, and the time assertion fails.
#[test]
fn stop_bound_with_a_slow_close() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("LPTR_TEST_SLOW_CLOSE_SECS", SLOW_CLOSE_SECS)
        .start();

    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-slow-stop",
            "--network-id",
            "slow-stop-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("stop-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the add must run");
    assert!(
        add.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // The node must run a live instance, so the close has real work.
    // The listener proves the instance and its data plane are up.
    assert!(
        wait_for_listener(15),
        "the profile must open a listener on port {SEED_PORT} before the stop"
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
    println!("the stop with a slow EasyTier close took {elapsed:?}");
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
